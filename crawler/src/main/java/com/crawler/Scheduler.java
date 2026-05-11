package com.dreadnought;

import com.dreadnought.controller.ApiClient;
import com.dreadnought.parser.*;
import com.dreadnought.sql.SqlConn;
import com.dreadnought.sql.SqlDump;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import org.springframework.stereotype.Component;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream;
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream;
import org.apache.commons.compress.compressors.gzip.GzipCompressorInputStream;
import org.apache.commons.compress.compressors.gzip.GzipCompressorOutputStream;

import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;

/**
 * Core scheduling and orchestration component for the Dreadnought security scanning system.
 * Manages the complete scan lifecycle: host discovery, crawler result retrieval,
 * image vulnerability scanning with Trivy and Grype, configuration scanning with Checkov,
 * capability analysis, database persistence, and result aggregation.
 * Uses a thread pool for parallel scan execution and maintains scan contexts
 * for coordinating asynchronous scanner results.
 * 
 * @author Maksim Ivantsov
 * @version 1.0
 */
@Component
public class Scheduler {
    /** Number of threads in the executor pool, injected from application properties. */
    @Value("${threads.num}")
    private int threads;
    /** Thread pool for executing scan tasks in parallel. */
    ExecutorService executor;

    /** Base temporary directory for all file operations */
    private static final Path BASE_TMP_DIR = Paths.get("/tmp").normalize().toAbsolutePath();
    
    /** Base directory for host dumps */
    private static final Path HOST_DUMP_DIR = BASE_TMP_DIR.resolve("hostDump").normalize().toAbsolutePath();
    
    /** Base directory for full dumps */
    private static final Path FULL_DUMP_DIR = BASE_TMP_DIR.resolve("fullDump").normalize().toAbsolutePath();
    
    /** Base directory for grype results */
    private static final Path GRYPE_RESULTS_DIR = BASE_TMP_DIR.resolve("grype").normalize().toAbsolutePath();
    
    /** Base directory for trivy results */
    private static final Path TRIVY_RESULTS_DIR = BASE_TMP_DIR.resolve("trivy").normalize().toAbsolutePath();

    /** Kubernetes client for managing scanner pod assignments. */
    @Autowired
    private K8sClient k8sClient;

    /** Database dump utility for exporting scan results. */
    SqlDump sqlDump = new SqlDump();

    /**
     * Context object that tracks the state of a dual-scanner (Trivy + Grype) image scan.
     * Coordinates completion and error states from both scanners and holds
     * all metadata needed to process results when both scanners finish.
     */
    public class ScanContext {
        /** Hash identifier of the image being scanned. */
        String imageHash;
        /** Path to the image archive file. */
        String imgPath;
        /** Name of the image being scanned. */
        String imageName;
        /** Host identifier associated with this scan. */
        String host;
        /** Whether the Trivy scan has completed. */
        boolean trivyDone = false;
        /** Whether the Grype scan has completed. */
        boolean grypeDone = false;
        /** Whether the Trivy scan encountered an error. */
        boolean trivyError = false;
        /** Whether the Grype scan encountered an error. */
        boolean grypeError = false;
        
        /**
         * Creates a new scan context for tracking an image vulnerability scan.
         *
         * @param imageHash the hash of the image
         * @param imgPath the file path to the image archive
         * @param imageName the name of the image
         * @param host the host identifier
         */
        public ScanContext(String imageHash, String imgPath, String imageName, String host) {
            this.imageHash = imageHash;
            this.imgPath = imgPath;
            this.imageName = imageName;
            this.host = host;
        }

        /** @return true if Trivy scan has completed */
        public boolean isTrivyDone() { return trivyDone; }
        /** @param trivyDone set Trivy completion status */
        public void setTrivyDone(boolean trivyDone) { this.trivyDone = trivyDone; }
        
        /** @return true if Grype scan has completed */
        public boolean isGrypeDone() { return grypeDone; }
        /** @param grypeDone set Grype completion status */
        public void setGrypeDone(boolean grypeDone) { this.grypeDone = grypeDone; }
        
        /** @return true if Trivy scan encountered an error */
        public boolean isTrivyError() { return trivyError; }
        /** @param trivyError set Trivy error status */
        public void setTrivyError(boolean trivyError) { this.trivyError = trivyError; }
        
        /** @return true if Grype scan encountered an error */
        public boolean isGrypeError() { return grypeError; }
        /** @param grypeError set Grype error status */
        public void setGrypeError(boolean grypeError) { this.grypeError = grypeError; }
        
        /** @return the image hash */
        public String getImageHash() { return imageHash; }
        /** @return the image archive path */
        public String getImgPath() { return imgPath; }
        /** @return the image name */
        public String getImageName() { return imageName; }
        /** @return the host identifier */
        public String getHost() { return host; }
    }

    /** Thread-safe map of scan IDs to their active scan contexts. */
    private final Map<String, ScanContext> scanContexts = new ConcurrentHashMap<>();

    /** Database user name injected from application properties. */
    @Value("${sql.user}")
    private String user;
    
    /** Database password injected from application properties. */
    @Value("${sql.password}")
    private String password;
    
    /** JDBC connection URL injected from application properties. */
    @Value("${sql.url}")
    private String url;
    
    /** Database connection manager instance, initialized after dependency injection. */
    private SqlConn db;
    
    /**
     * Initializes the scheduler after dependency injection.
     * Creates the database connection and fixed thread pool executor.
     */
    @PostConstruct
    public void init() {
        db = new SqlConn(url, user, password);
        executor = Executors.newFixedThreadPool(threads);
    }

    /**
     * Normalizes and validates a path component to prevent path traversal attacks.
     * Only allows alphanumeric characters, underscores, hyphens, and dots.
     *
     * @param input the path component to sanitize
     * @return sanitized path component
     * @throws IllegalArgumentException if input contains invalid characters
     */
    private static String sanitizePathComponent(String input) {
        if (input == null || input.isEmpty()) {
            throw new IllegalArgumentException("Path component cannot be null or empty");
        }
        // Remove any path traversal attempts
        String sanitized = input.replaceAll("[./\\\\]", "");
        // Only allow safe characters
        if (!sanitized.matches("^[a-zA-Z0-9_\\-]+$")) {
            throw new IllegalArgumentException("Invalid characters in path component: " + input);
        }
        return sanitized;
    }

    /**
     * Creates a safe path within the base temporary directory.
     *
     * @param baseDir the base directory
     * @param components path components to resolve
     * @return normalized and validated path
     * @throws IllegalArgumentException if path escapes the base directory
     */
    private static Path createSafePath(Path baseDir, String... components) {
        Path result = baseDir;
        for (String component : components) {
            String sanitized = sanitizePathComponent(component);
            result = result.resolve(sanitized);
        }
        Path normalized = result.normalize().toAbsolutePath();
        
        // Ensure the path doesn't escape the base directory
        if (!normalized.startsWith(baseDir)) {
            throw new IllegalArgumentException("Path traversal detected: " + normalized + 
                                             " is outside of " + baseDir);
        }
        return normalized;
    }

    /**
     * Renames a file by replacing underscores with double dashes and slashes with underscores.
     * Used to create safe filenames from paths that may contain special characters.
     *
     * @param name the original filename or path
     * @return the sanitized filename
     */
    private static String renameFile(String name) {
        // Sanitize the filename first
        String sanitized = sanitizePathComponent(name.replace("/", "_"));
        return sanitized.replace("_", "--");
    }
    
    /**
     * Loads a list of host entries from a file, ignoring empty lines and comments.
     * Each non-empty, non-comment line is trimmed and added to the result list.
     *
     * @param filename the path to the hosts file
     * @return list of host entry strings
     */
    private List<String> loadHosts(String filename) {
        List<String> out = new ArrayList<String>();
        try {
            Path filePath = Paths.get(filename).normalize().toAbsolutePath();
            // Ensure the file is in a safe location
            if (!filePath.startsWith(BASE_TMP_DIR) && !filePath.startsWith(Paths.get(".").toAbsolutePath())) {
                System.err.println("Security: Attempted to load hosts from unsafe location: " + filename);
                return out;
            }
            
            if (Files.exists(filePath)) {
                Files.lines(filePath).forEach(line -> {
                    line = line.trim();
                    if (!line.isEmpty() && !line.startsWith("#")) {
                        out.add(line);
                    }
                });
            } else {
                System.out.println("File " + filename + " not found, skipping load");
            }
        } catch (IOException e) {
            System.err.println("Error reading file: " + e.getMessage());
        }
        return out;
    }

    /**
     * Composes a combined vulnerability report from Grype and Trivy results.
     * Merges Grype results with any Trivy-unique vulnerabilities appended with
     * a null EPSS marker. Returns empty string if either result is empty.
     *
     * @param pathGrype path to the Grype result file
     * @param pathTrivy path to the Trivy result file
     * @return combined vulnerability data string, or empty if either input is empty
     */
    public String composeVuln(String pathGrype, String pathTrivy) {
        try {
            // Validate paths
            Path grypePath = Paths.get(pathGrype).normalize().toAbsolutePath();
            Path trivyPath = Paths.get(pathTrivy).normalize().toAbsolutePath();
            
            if (!grypePath.startsWith(GRYPE_RESULTS_DIR) || !trivyPath.startsWith(TRIVY_RESULTS_DIR)) {
                System.err.println("Security: Attempted to access files outside allowed directories");
                return "";
            }
            
            String out = GrypeParsing.parsFile(grypePath.toString());
            String trivy = TrivyParsing.parsFile(trivyPath.toString());
            
            if (!(out.equals("") || trivy.equals(""))) {
                for (String vuln : trivy.split("\n")) {
                    // Validate vulnerability data format
                    String[] parts = vuln.split(" ");
                    if (parts.length >= 2) {
                        String vulnId = parts[0].replaceAll("[^a-zA-Z0-9\\-_\\.]", "");
                        // Check if this vulnerability (without the last token) is already present
                        String searchPattern = vuln.substring(0, Math.min(vuln.lastIndexOf(" "), vuln.length()));
                        if (!out.contains(searchPattern)) {
                            out += vuln + " null\n";
                        }
                    }
                }
            }
            return out;
        } catch (Exception e) {
            System.err.println("Error composing vulnerabilities: " + e.getMessage());
            return "";
        }
    }

    /**
     * Extracts a tar.gz archive to the specified output directory.
     * Creates the output directory if it does not exist and validates
     * that entry paths are safe (do not escape the output directory).
     *
     * @param tarGzPath path to the tar.gz archive
     * @param outputDir directory to extract contents to
     * @throws IOException if extraction fails or an unsafe path is detected
     */
    public static void extractTarGz(Path tarGzPath, Path outputDir) throws IOException {
        // Normalize and validate paths
        Path normalizedTarPath = tarGzPath.normalize().toAbsolutePath();
        Path normalizedOutputDir = outputDir.normalize().toAbsolutePath();
        
        // Ensure output directory is within allowed base
        if (!normalizedOutputDir.startsWith(BASE_TMP_DIR)) {
            throw new IOException("Security: Output directory is outside allowed base: " + normalizedOutputDir);
        }
        
        Files.createDirectories(normalizedOutputDir);
        
        try (InputStream fis = Files.newInputStream(normalizedTarPath);
            BufferedInputStream bis = new BufferedInputStream(fis);
            GzipCompressorInputStream gzis = new GzipCompressorInputStream(bis);
            TarArchiveInputStream tais = new TarArchiveInputStream(gzis)) {
            
            TarArchiveEntry entry;
            while ((entry = tais.getNextTarEntry()) != null) {
                // Sanitize entry name to prevent path traversal
                String entryName = sanitizePathComponent(entry.getName());
                Path entryPath = normalizedOutputDir.resolve(entryName).normalize();
                
                // Prevent zip slip attacks
                if (!entryPath.startsWith(normalizedOutputDir)) {
                    throw new IOException("Security: Invalid path in archive: " + entry.getName());
                }
                
                if (entry.isDirectory()) {
                    Files.createDirectories(entryPath);
                } else {
                    Files.createDirectories(entryPath.getParent());
                    Files.copy(tais, entryPath, StandardCopyOption.REPLACE_EXISTING);
                }
            }
        }
    }

    /**
     * Creates a tar.gz archive from the contents of a directory.
     * Walks the directory tree recursively, preserving the relative path structure
     * and using GNU long filename mode for files exceeding standard tar limits.
     *
     * @param sourceDir path to the source directory
     * @param outputFile path for the output tar.gz file
     * @throws IOException if archive creation fails
     */
    public static void createTarGz(String sourceDir, String outputFile) throws IOException {
        Path sourcePath = Paths.get(sourceDir).normalize().toAbsolutePath();
        Path outputPath = Paths.get(outputFile).normalize().toAbsolutePath();
        
        // Validate paths are within allowed directories
        if (!sourcePath.startsWith(BASE_TMP_DIR)) {
            throw new IOException("Security: Source directory is outside allowed base: " + sourcePath);
        }
        if (!outputPath.startsWith(BASE_TMP_DIR)) {
            throw new IOException("Security: Output file is outside allowed base: " + outputPath);
        }
        
        try (FileOutputStream fos = new FileOutputStream(outputPath.toFile());
             BufferedOutputStream bos = new BufferedOutputStream(fos);
             GzipCompressorOutputStream gzos = new GzipCompressorOutputStream(bos);
             TarArchiveOutputStream tarOut = new TarArchiveOutputStream(gzos)) {
            
            tarOut.setLongFileMode(TarArchiveOutputStream.LONGFILE_GNU);
            
            Files.walkFileTree(sourcePath, new SimpleFileVisitor<Path>() {
                @Override
                public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
                    // Use sanitized relative path
                    Path relativePath = sourcePath.relativize(file);
                    String entryName = relativePath.toString().replace("\\", "/");
                    
                    // Validate entry name
                    if (entryName.contains("..") || entryName.startsWith("/") || entryName.startsWith("\\")) {
                        throw new IOException("Security: Invalid path in archive entry: " + entryName);
                    }
                    
                    TarArchiveEntry entry = new TarArchiveEntry(file.toFile(), entryName);
                    entry.setSize(attrs.size());
                    tarOut.putArchiveEntry(entry);
                    
                    Files.copy(file, tarOut);
                    
                    tarOut.closeArchiveEntry();
                    return FileVisitResult.CONTINUE;
                }
                
                @Override
                public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) throws IOException {
                    if (!dir.equals(sourcePath)) {
                        Path relativePath = sourcePath.relativize(dir);
                        String entryName = relativePath.toString().replace("\\", "/") + "/";
                        
                        // Validate entry name
                        if (entryName.contains("..") || entryName.startsWith("/") || entryName.startsWith("\\")) {
                            throw new IOException("Security: Invalid path in archive directory: " + entryName);
                        }
                        
                        TarArchiveEntry entry = new TarArchiveEntry(entryName);
                        tarOut.putArchiveEntry(entry);
                        tarOut.closeArchiveEntry();
                    }
                    return FileVisitResult.CONTINUE;
                }
            });
            
            tarOut.finish();
        }
    }

    /**
     * Reads all lines from a file and returns them as a string array.
     *
     * @param file path to the file
     * @return array of file lines, or empty array on error
     */
    public static String[] loadMatches(String file) {
        try {
            Path filePath = Paths.get(file).normalize().toAbsolutePath();
            
            // Validate file is in a safe location
            if (!filePath.startsWith(BASE_TMP_DIR) && !filePath.startsWith(Paths.get(".").toAbsolutePath())) {
                System.err.println("Security: Attempted to load matches from unsafe location: " + file);
                return new String[0];
            }
            
            return Files.readAllLines(filePath).toArray(new String[0]);
        } catch (IOException e) {
            e.printStackTrace();
            return new String[0]; 
        }
    }    

    /**
     * Determines the crawler service name for a given IP address
     * by matching it against patterns from the patterns.txt configuration file.
     * Each pattern consists of a regex rule and crawler name separated by "::".
     * Returns the default crawler (first pattern) if no specific match is found.
     *
     * @param ip the IP address to match
     * @return the crawler service name, or empty string on error
     */
    public static String getCrawlerName(String ip) {
        try {
            // Validate IP address format
            if (ip == null || !ip.matches("^[0-9.]+$")) {
                System.err.println("Invalid IP address format: " + ip);
                return "";
            }
            
            Path patternsPath = Paths.get("patterns.txt").normalize().toAbsolutePath();
            String[] patterns = Files.readAllLines(patternsPath).toArray(new String[0]);
            
            for (String pattern : patterns) {
                String[] rule_out = pattern.split("::");
                if (rule_out.length >= 2 && ip.matches(rule_out[0])) {
                    // Sanitize crawler name
                    return rule_out[1].replaceAll("[^a-zA-Z0-9_\\-]", "");
                }
            }
            
            // Return sanitized default crawler name
            String defaultCrawler = patterns[0].split("::")[1];
            return defaultCrawler.replaceAll("[^a-zA-Z0-9_\\-]", "");
        } 
        catch (IOException e) {
            e.printStackTrace();
            return ""; 
        }
    }
    
    /**
     * Initiates vulnerability scanning for a single container image.
     * Registers the image in the database, creates a scan context, and
     * dispatches parallel scans to Trivy and Grype pods.
     * Runs on a thread pool executor thread.
     *
     * @param host the host identifier
     * @param line the image data line in "name|hash" format
     */
    private void scanImg(String host, String line) {
        String[] imgData = line.split("\\|");
        if (imgData.length < 2) {
            System.err.println("Invalid image data format: " + line);
            return;
        }
        
        String imageName = sanitizePathComponent(imgData[0]);
        String imageHash = imgData[1].replaceAll("[^a-fA-F0-9]", ""); // Only hex characters for hash
        
        // Use parameterized queries through the existing SqlConn interface
        if (db.connect() == 1) {
            db.addImage(imageName, imageHash, host);
            db.disconnect();
        }
        
        try {
            Path imgPath = createSafePath(BASE_TMP_DIR, host, "imgs", imageName + ".tar.gz");
            
            if (Files.exists(imgPath)) {
                String scanId = sanitizePathComponent(host + "_" + imageName);
                scanContexts.put(scanId, new ScanContext(imageHash, imgPath.toString(), imageName, host));
                
                // Dispatch Trivy scan
                String serviceTrivy = k8sClient.getFreeTrivyPod();
                String scannerTrivy = serviceTrivy + "/trivy";
                ApiClient.scanArtifact(scannerTrivy, imgPath.toString(), imageName);
                k8sClient.assignTaskToPod(serviceTrivy);
                
                // Dispatch Grype scan in parallel
                String serviceGrype = k8sClient.getFreeGrypePod();
                String scannerGrype = serviceGrype + "/grype";
                ApiClient.scanArtifact(scannerGrype, imgPath.toString(), imageName);
                k8sClient.assignTaskToPod(serviceGrype);
            }
        } catch (IllegalArgumentException e) {
            System.err.println("Security error scanning image: " + e.getMessage());
        }
    }

    /**
     * Processes combined scan results when both Trivy and Grype have completed.
     * Parses the merged vulnerability report, persists packages and vulnerabilities
     * to the database using parameterized queries, and cleans up the scan context.
     * Called automatically when both scanners signal completion.
     *
     * @param scanId the scan context identifier
     */
    public void processScanResults(String scanId) {
        ScanContext context = scanContexts.get(scanId);
        if (context == null) {
            return;
        }
        
        try {
            // Create safe paths for result files
            Path grypeResultPath = createSafePath(GRYPE_RESULTS_DIR, 
                context.host + "_" + context.imageName);
            Path trivyResultPath = createSafePath(TRIVY_RESULTS_DIR, 
                context.host + "_" + context.imageName);
            
            String vulns = composeVuln(grypeResultPath.toString(), trivyResultPath.toString());
            
            if (!vulns.isEmpty()) {
                if (db.connect() == 1) {
                    for (String vuln : vulns.split("\n")) {
                        String[] data = vuln.split(" ");
                        if (data.length >= 4) {
                            // Sanitize data before passing to database
                            String vulnId = data[0].replaceAll("[^a-zA-Z0-9\\-_\\.]", "");
                            String packageName = data[1].replaceAll("[^a-zA-Z0-9\\-_\\.]", "");
                            String severity = data[2].replaceAll("[^a-zA-Z0-9\\-_]", "");
                            String epss = data[3].replaceAll("[^0-9.]", "");
                            
                            // Use parameterized queries through SqlConn
                            db.addPack(packageName, context.imageHash);
                            db.addVuln(vulnId, packageName, severity, epss);
                        }
                    }
                    db.disconnect();
                }
            }
        } catch (Exception e) {
            System.err.println("Error processing scan results for " + scanId + ": " + e.getMessage());
        } finally {
            // Remove the context to free memory after processing
            scanContexts.remove(scanId);
        }
    }

    /**
     * Returns the map of active scan contexts for external access.
     * Used by the API controller to update scan states when results arrive.
     *
     * @return the concurrent map of scan IDs to scan contexts
     */
    public Map<String, ScanContext> getScanContexts() {
        return scanContexts;
    }

    /**
     * Persists container capability information for a host to the database.
     * Reads the capability data from a text file in the host's temporary directory.
     * Runs on a thread pool executor thread.
     *
     * @param host the host identifier
     * @param line the capability filename
     */
    private void scanCaps(String host, String line) {
        try {
            String sanitizedLine = sanitizePathComponent(line);
            Path capsPath = createSafePath(BASE_TMP_DIR, host, "caps", sanitizedLine + ".txt");
            
            if (db.connect() == 1) {
                try {
                    String capsContent = Files.readString(capsPath);
                    // Sanitize content - remove any SQL injection attempts
                    String sanitizedContent = capsContent.replaceAll("[^a-zA-Z0-9\\s\\-_.,:;()\\[\\]{}]", "");
                    db.addCaps(sanitizedContent, host);
                } catch (IOException e) {
                    e.printStackTrace();
                }
                db.disconnect();
            }
        } catch (IllegalArgumentException e) {
            System.err.println("Security error scanning capabilities: " + e.getMessage());
        }
    }

    /**
     * Initiates a Checkov configuration scan for a file on a host.
     * Dispatches the scan to a free Checkov pod and marks it as busy.
     * Runs on a thread pool executor thread.
     *
     * @param host the host identifier
     * @param fileName the configuration filename to scan
     */
    private void scanConf(String host, String fileName) {
        try {
            String sanitizedFileName = sanitizePathComponent(fileName);
            String service = k8sClient.getFreeCheckovPod();
            String scanner = service + "/checkov";
            
            Path confPath = createSafePath(BASE_TMP_DIR, host, "confs", renameFile(sanitizedFileName));
            ApiClient.scanArtifact(scanner, confPath.toString(), sanitizedFileName);
            k8sClient.assignTaskToPod(service);
        } catch (IllegalArgumentException e) {
            System.err.println("Security error scanning config: " + e.getMessage());
        }
    }
    
    /**
     * Processes Checkov configuration scan results and persists findings to the database.
     * Each line of the result data is parsed as a line-number and problem description pair.
     * Uses parameterized queries to prevent SQL injection.
     *
     * @param host the host identifier
     * @param file the configuration filename
     * @param data the parsed Checkov result data with one finding per line
     */
    public void processScanConfs(String host, String file, String data) {
        // Sanitize inputs
        String sanitizedHost = sanitizePathComponent(host);
        String sanitizedFile = sanitizePathComponent(file);
        
        if (db.connect() == 1) {
            for (String line : data.split("\n")) {
                String[] str_prb = line.split(" ");
                if (str_prb.length >= 2) {
                    // Sanitize data before passing to database
                    String lineNumber = str_prb[0].replaceAll("[^0-9]", "");
                    String problem = str_prb[1].replaceAll("[^a-zA-Z0-9\\s\\-_,.]", "");
                    
                    // Use parameterized query through db interface
                    db.addConfs(sanitizedHost, sanitizedFile, lineNumber, problem);
                }
            }
            db.disconnect();
        }
    }
    
    /**
     * Scans a single host by extracting its result archive and dispatching
     * all configuration, capability, and image scans in parallel using the executor.
     * Reads the index.txt file from the extracted archive to determine what to scan.
     *
     * @param host the host identifier
     * @param filePath path to the host's result archive (without .tar.gz extension)
     */
    public void scanHost(String host, String filePath) {
        if (filePath != null && !filePath.isEmpty()) {
            try {
                String sanitizedHost = sanitizePathComponent(host);
                Path hostDir = createSafePath(BASE_TMP_DIR, sanitizedHost);
                Path archivePath = Paths.get(filePath + ".tar.gz").normalize().toAbsolutePath();
                
                // Validate archive path
                if (!archivePath.startsWith(BASE_TMP_DIR)) {
                    System.err.println("Security: Archive path is outside allowed directory");
                    return;
                }
                
                extractTarGz(archivePath, hostDir);
                
                Path indexFile = hostDir.resolve("index.txt");
                if (!Files.exists(indexFile)) {
                    System.err.println("Index file not found for host: " + sanitizedHost);
                    return;
                }
                
                List<String> lines = Files.readAllLines(indexFile);
                
                String currentSection = "";
                for (String line : lines) {
                    line = line.trim();
                    
                    if (line.equals("confs") || line.equals("caps") || line.equals("imgs")) {
                        currentSection = line;
                        continue;
                    }
                    
                    if (line.isEmpty()) continue;
                    
                    // Sanitize line content
                    String sanitizedLine = line.replaceAll("[^a-zA-Z0-9_\\-|.]", "");
                    
                    switch (currentSection) {
                        case "confs":
                            final String confLine = sanitizedLine;
                            executor.execute(() -> scanConf(sanitizedHost, confLine));
                            break;
                            
                        case "caps":
                            final String capsLine = sanitizedLine;
                            executor.execute(() -> scanCaps(sanitizedHost, capsLine));
                            break;
                            
                        case "imgs":
                            final String imgLine = sanitizedLine;
                            executor.execute(() -> scanImg(sanitizedHost, imgLine));
                            break;
                    }
                }
            } catch (IOException | IllegalArgumentException e) {
                System.err.println("Error scanning host " + host + ": " + e.getMessage());
                e.printStackTrace();
            }
        }
    }

    /**
     * Performs a complete scan cycle for a single host including database updates and result export.
     * Scans the host, updates aggregate statistics in the database, creates a database dump,
     * and sends the results to the mothership service.
     *
     * @param host the host identifier
     * @param resultPath path to the host's result archive (without .tar.gz extension)
     */
    public void singleHost(String host, String resultPath) {
        try {
            String sanitizedHost = sanitizePathComponent(host);
            
            scanHost(sanitizedHost, resultPath);
            
            if (db.connect() == 1) {
                db.uploadHost(sanitizedHost);
                db.disconnect();
            }
            
            sqlDump.dumpHost(sanitizedHost);
            
            // Create and send database dump with safe paths
            Path dumpPath = createSafePath(BASE_TMP_DIR, sanitizedHost + "_db.tar.gz");
            createTarGz(HOST_DUMP_DIR.toString(), dumpPath.toString());
            ApiClient.sendDB(dumpPath.toString());
            
            // Clean up safely
            SqlDump.resetFolder(HOST_DUMP_DIR);
            SqlDump.resetFolder(dumpPath);
            
        } catch (IOException | IllegalArgumentException e) {
            System.err.println("Error processing single host " + host + ": " + e.getMessage());
            e.printStackTrace();
        }
    }

    /**
     * Scheduled entry point that runs daily at 00:00:03.
     * Loads all hosts from the hosts.txt file, retrieves their scan results
     * from crawler services, processes them in parallel, updates aggregate
     * database statistics, and exports a full database dump to the mothership.
     */
    @PostConstruct
    @Scheduled(cron = "3 0 0 * * ?")
    public void start() {
        List<String> hosts = loadHosts("hosts.txt");
        
        for (String host : hosts) {
            String[] name_ip = host.split("\\|");
            if (name_ip.length >= 2) {
                String hostName = sanitizePathComponent(name_ip[0]);
                String hostIp = name_ip[1].replaceAll("[^0-9.]", "");
                
                if (!hostName.isEmpty() && !hostIp.isEmpty()) {
                    if (db.connect() == 1) {
                        db.addHost(hostName, hostIp);
                        db.disconnect();
                    }
                    
                    String crawlerName = getCrawlerName(hostIp);
                    if (!crawlerName.isEmpty()) {
                        String filePath = ApiClient.getResults(crawlerName, hostIp);
                        final String finalHostName = hostName;
                        executor.execute(() -> scanHost(finalHostName, filePath));
                    }
                }
            }
        }
        
        if (db.connect() == 1) {
            db.uploadHosts();
            db.disconnect();
        }
        
        try {
            // Create and send full dump with safe paths
            Path fullDumpPath = createSafePath(BASE_TMP_DIR, "fullDump.tar.gz");
            createTarGz(FULL_DUMP_DIR.toString(), fullDumpPath.toString());
            ApiClient.sendDB(fullDumpPath.toString());
            
            // Clean up safely
            SqlDump.resetFolder(FULL_DUMP_DIR);
            SqlDump.resetFolder(fullDumpPath);
            
        } catch (IOException | IllegalArgumentException e) {
            System.err.println("Error creating full dump: " + e.getMessage());
            e.printStackTrace();
        }
    }
    
    /**
     * Shuts down the executor service gracefully when the application context is destroyed.
     * Attempts to stop all actively executing tasks and halts the processing of waiting tasks.
     */
    @PreDestroy
    public void shutdown() {
        if (executor != null && !executor.isShutdown()) {
            executor.shutdownNow();
        }
    }
}