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
     * Renames a file by replacing underscores with double dashes and slashes with underscores.
     * Used to create safe filenames from paths that may contain special characters.
     *
     * @param name the original filename or path
     * @return the sanitized filename
     */
    private static String renameFile(String name) {
        return name.replace("_", "--").replace("/", "_");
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
            Path filePath = Paths.get(filename);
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
        String out = GrypeParsing.parsFile(pathGrype);
        String trivy = TrivyParsing.parsFile(pathTrivy);
        if (!(out.equals("") || trivy.equals(""))) {
            for (String vuln : trivy.split("\n")) {
                // Check if this vulnerability (without the last token) is already present
                if (!out.contains(vuln.substring(0, vuln.lastIndexOf(" ")))) {
                    out += vuln + " null\n";
                }
            }
        }
        return out;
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
        Files.createDirectories(outputDir);
        
        try (InputStream fis = Files.newInputStream(tarGzPath);
            BufferedInputStream bis = new BufferedInputStream(fis);
            GzipCompressorInputStream gzis = new GzipCompressorInputStream(bis);
            TarArchiveInputStream tais = new TarArchiveInputStream(gzis)) {
            
            TarArchiveEntry entry;
            while ((entry = tais.getNextTarEntry()) != null) {
                Path entryPath = outputDir.resolve(entry.getName()).normalize();
                
                // Prevent zip slip attacks
                if (!entryPath.startsWith(outputDir.normalize())) {
                    throw new IOException("Invalid path in archive: " + entry.getName());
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
        try (FileOutputStream fos = new FileOutputStream(outputFile);
             BufferedOutputStream bos = new BufferedOutputStream(fos);
             GzipCompressorOutputStream gzos = new GzipCompressorOutputStream(bos);
             TarArchiveOutputStream tarOut = new TarArchiveOutputStream(gzos)) {
            
            tarOut.setLongFileMode(TarArchiveOutputStream.LONGFILE_GNU);
            
            Path sourcePath = Paths.get(sourceDir);
            
            Files.walkFileTree(sourcePath, new SimpleFileVisitor<Path>() {
                @Override
                public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
                    String entryName = sourcePath.relativize(file).toString().replace("\\", "/");
                    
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
                        String entryName = sourcePath.relativize(dir).toString().replace("\\", "/") + "/";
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
            return Files.readAllLines(Paths.get(file)).toArray(new String[0]);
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
            String[] patterns = Files.readAllLines(Paths.get("patterns.txt")).toArray(new String[0]);
            for (String pattern : patterns) {
                String[] rule_out = pattern.split("::");
                if (ip.matches(rule_out[0])) {
                    return rule_out[1];
                }
            }
            return patterns[0].split("::")[1];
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
        String imageName = imgData[0];
        String imageHash = imgData[1];
        if (db.connect() == 1) {
            db.addImage(imageName, imageHash, host);
            db.disconnect();
        }
        String imgPath = "/tmp/" + host + "/imgs/" + imageName + ".tar.gz";
        if (Files.exists(Paths.get(imgPath))) {
            String scanId = host + "_" + imageName;
            scanContexts.put(scanId, new ScanContext(imageHash, imgPath, imageName, host));
            
            // Dispatch Trivy scan
            String serviceTrivy = k8sClient.getFreeTrivyPod();
            String scannerTrivy = serviceTrivy + "/trivy";
            ApiClient.scanArtifact(scannerTrivy, imgPath, imageName);
            k8sClient.assignTaskToPod(serviceTrivy);
            
            // Dispatch Grype scan in parallel
            String serviceGrype = k8sClient.getFreeGrypePod();
            String scannerGrype = serviceGrype + "/grype";
            ApiClient.scanArtifact(scannerGrype, imgPath, imageName);
            k8sClient.assignTaskToPod(serviceGrype);
        }
    }

    /**
     * Processes combined scan results when both Trivy and Grype have completed.
     * Parses the merged vulnerability report, persists packages and vulnerabilities
     * to the database, and cleans up the scan context.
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
            String grypeResultPath = "/tmp/grype/" + context.host + "_" + context.imageName;
            String trivyResultPath = "/tmp/trivy/" + context.host + "_" + context.imageName;
            
            String vulns = composeVuln(grypeResultPath, trivyResultPath);
            
            if (!vulns.isEmpty()) {
                for (String vuln : vulns.split("\n")) {
                    String[] data = vuln.split(" ");
                    if (db.connect() == 1) {
                        db.addPack(data[1], context.imageHash);
                        db.disconnect();
                    }
                    if (data.length >= 4) {
                        db.addVuln(data[0], data[1], data[2], data[3]);
                    }
                }
                db.disconnect();
            }
        } catch (Exception e) {
            System.err.println("Error processing scan results for " + scanId + ": " + e);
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
        String capsPath = "/tmp/" + host + "/caps/" + line + ".txt";
        if (db.connect() == 1) {
            try {
                db.addCaps(Files.readString(Paths.get(capsPath)), host);
            } catch (IOException e) {
                e.printStackTrace();
            }
            db.disconnect();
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
        String service = k8sClient.getFreeCheckovPod();
        String scanner = service + "/checkov";
        String confPath = "/tmp/" + host + "/confs/" + renameFile(fileName);
        ApiClient.scanArtifact(scanner, confPath, fileName);
        k8sClient.assignTaskToPod(service);
    }
    
    /**
     * Processes Checkov configuration scan results and persists findings to the database.
     * Each line of the result data is parsed as a line-number and problem description pair.
     *
     * @param host the host identifier
     * @param file the configuration filename
     * @param data the parsed Checkov result data with one finding per line
     */
    public void processScanConfs(String host, String file, String data) {
        for (String line : data.split("\n")) {
            String[] str_prb = line.split(" ");
            if (db.connect() == 1) {
                db.addConfs(host, file, str_prb[0], str_prb[1]);
                db.disconnect();
            }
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
        if (!filePath.isEmpty()) {
            try {
                extractTarGz(Path.of(filePath + ".tar.gz"), Path.of("/tmp", host));
                
                List<String> lines = Files.readAllLines(Paths.get("/tmp/" + host + "/index.txt"));
                
                String currentSection = "";
                for (String line : lines) {
                    if (line.equals("confs") || line.equals("caps") || line.equals("imgs")) {
                        currentSection = line;
                        continue;
                    }
                    
                    if (line.isEmpty()) continue;
                    
                    switch (currentSection) {
                        case "confs":
                            executor.execute(() -> scanConf(host, line));
                            break;
                            
                        case "caps":
                            executor.execute(() -> scanCaps(host, line));
                            break;
                            
                        case "imgs":
                            executor.execute(() -> scanImg(host, line));
                            break;
                    }
                }
            } catch (IOException e) {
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
        scanHost(host, resultPath);
        if (db.connect() == 1) {
            db.uploadHost(host);
            db.disconnect();
        }
        sqlDump.dumpHost(host);
        try {
            createTarGz("/tmp/hostDump/", "/tmp/" + host + "_db.tar.gz");
            ApiClient.sendDB("/tmp/" + host + "_db.tar.gz");
            SqlDump.resetFolder(Paths.get("/tmp/hostDump/"));
            SqlDump.resetFolder(Paths.get("/tmp/" + host + "_db.tar.gz"));
        } catch (IOException e) {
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
            if (db.connect() == 1) {
                db.addHost(name_ip[0], name_ip[1]);
                db.disconnect();
            }
            String crawlerName = getCrawlerName(name_ip[1]);
            if (!crawlerName.isEmpty()) {
                String filePath = ApiClient.getResults(crawlerName, host);
                executor.execute(() -> scanHost(name_ip[0], filePath));
            }
        }
        if (db.connect() == 1) {
            db.uploadHosts();
            db.disconnect();
        }
        try {
            createTarGz("/tmp/fullDump/", "/tmp/fullDump.tar.gz"); 
            ApiClient.sendDB("/tmp/fullDump.tar.gz");
            SqlDump.resetFolder(Paths.get("/tmp/fullDump/"));
            SqlDump.resetFolder(Paths.get("/tmp/fullDump.tar.gz"));
        } catch (IOException e) {
            e.printStackTrace();
        }
    }
    
    /**
     * Shuts down the executor service gracefully when the application context is destroyed.
     * Attempts to stop all actively executing tasks and halts the processing of waiting tasks.
     */
    @PreDestroy
    public void shutdown() {
        executor.shutdownNow();
    }
}