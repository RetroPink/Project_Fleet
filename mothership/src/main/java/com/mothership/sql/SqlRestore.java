package com.mothership.sql;

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;

/**
 * Database restoration service for the Mothership application.
 * 
 * This class provides functionality to restore database state from CSV dump files.
 * It supports both full database restoration and single-host restoration operations.
 * The restoration process reads CSV files from a specified directory and inserts
 * the data into the appropriate database tables using the SqlConn service.
 * 
 * Features:
 * - Full database restoration with proper table ordering (respecting foreign key constraints)
 * - Single-host restoration for targeted recovery operations
 * - CSV file parsing with support for quoted fields
 * - Automatic handling of alternative file names (e.g., PackVulns.cvs vs PackImages.cvs)
 * - Dump validation to verify file completeness before restoration
 * - Transaction-based operations with manual commit/rollback support
 * 
 * Expected dump directory structure:
 * - Hosts.cvs       : Host records
 * - Caps.cvs        : Container capabilities (host-specific)
 * - Confs.cvs       : Configuration records (host-specific)
 * - HostImages.cvs  : Host-to-Image relationships
 * - Images.cvs      : Container image records
 * - ImagePacks.cvs  : Image-to-Package relationships (also accepts ImagePack.cvs)
 * - Packs.cvs       : Software package records
 * - PackVulns.cvs   : Package-to-Vulnerability relationships (also accepts PackImages.cvs)
 * - Vulns.cvs       : Vulnerability/CVE records
 * 
 * All CSV files use standard comma-separated format with optional double-quote
 * escaping for fields containing commas.
 * 
 * @author Maksim Ivantsov
 * @version 1.0
 */
public class SqlRestore {
    /** JDBC connection URL pointing to the PostgreSQL database */
    String url;
    
    /** Database user name for authentication */
    String user;
    
    /** Database password for authentication */
    String password;
    
    /** Database connection manager instance for executing SQL operations */
    SqlConn db;

    /**
     * Constructs a new SqlRestore instance with the specified connection parameters.
     * 
     * Creates an internal SqlConn instance configured with the provided credentials.
     * The actual database connection is not established until a restore operation
     * is initiated.
     * 
     * @param url      JDBC connection URL (e.g., jdbc:postgresql://host:port/dbname)
     * @param user     database user name for authentication
     * @param password database password for authentication
     */
    public SqlRestore(String url, String user, String password) {
        this.url = url;
        this.user = user;
        this.password = password;
        db = new SqlConn(url, user, password);
    }
    
    /**
     * Restores database records for a specific host from dump files.
     * 
     * This method performs a targeted restoration for a single host, including:
     * - Host records from Hosts.cvs
     * - Container capabilities from Caps.cvs (filtered for the specified host)
     * - Configuration records from Confs.cvs (filtered for the specified host)
     * - Host-Image relationships from HostImages.cvs (filtered for the specified host)
     * - All related images, packages, and vulnerabilities
     * 
     * The restoration process:
     * 1. Reads and imports all host records
     * 2. Imports capabilities for the specified host
     * 3. Imports configurations for the specified host
     * 4. Imports host-image relationships (all, to maintain referential integrity)
     * 5. Imports all referenced images, packages, and vulnerabilities
     * 
     * Database connection is managed automatically: connected at the start
     * and disconnected in the finally block.
     * 
     * @param host     the host identifier to restore data for
     * @param dumpPath path to the directory containing CSV dump files
     */
    public void restoreHost(String host, String dumpPath) {
        if (db.connect() == 1) {
            try {
                // Restore hosts from dump
                List<String> hosts = readFile(dumpPath + "/Hosts.cvs");
                for (String hostLine : hosts) {
                    if (!hostLine.trim().isEmpty()) {
                        db.insertHost(parseCSVLine(hostLine));
                    }
                }
                
                // Restore container capabilities for the specified host
                List<String> caps = readFile(dumpPath + "/Caps.cvs");
                for (String cap : caps) {
                    if (!cap.trim().isEmpty()) {
                        db.insertCap(cap, host);
                    }
                }
                
                // Restore configuration records for the specified host
                List<String> confs = readFile(dumpPath + "/Confs.cvs");
                for (String conf : confs) {
                    if (!conf.trim().isEmpty()) {
                        db.insertConf(conf, host);
                    }
                }
                
                // Restore host-image relationships
                Map<String, List<String>> hostImagesMap = new HashMap<>();
                List<String> hostImages = readFile(dumpPath + "/HostImages.cvs");
                for (String hi : hostImages) {
                    if (!hi.trim().isEmpty()) {
                        String[] parts = hi.split(",", 2);
                        if (parts.length >= 2) {
                            String hostId = parts[0];
                            String imageId = parts[1];
                            hostImagesMap.computeIfAbsent(hostId, k -> new ArrayList<>()).add(imageId);
                            db.insertHostImage(hostId, imageId);
                        }
                    }
                }
                
                // Restore container images
                List<String> images = readFile(dumpPath + "/Images.cvs");
                for (String image : images) {
                    if (!image.trim().isEmpty()) {
                        db.insertImage(parseCSVLine(image));
                    }
                }
                
                // Restore image-package relationships
                Map<String, List<String>> imagePacksMap = new HashMap<>();
                List<String> imagePacks = readFile(dumpPath + "/ImagePacks.cvs");
                for (String ip : imagePacks) {
                    if (!ip.trim().isEmpty()) {
                        String[] parts = ip.split(",", 2);
                        if (parts.length >= 2) {
                            String imageId = parts[0];
                            String packId = parts[1];
                            imagePacksMap.computeIfAbsent(imageId, k -> new ArrayList<>()).add(packId);
                            db.insertImagePack(imageId, packId);
                        }
                    }
                }
                
                // Restore software packages
                List<String> packs = readFile(dumpPath + "/Packs.cvs");
                for (String pack : packs) {
                    if (!pack.trim().isEmpty()) {
                        db.insertPack(parseCSVLine(pack));
                    }
                }
                
                // Restore package-vulnerability relationships
                // Try PackVulns.cvs first, fall back to PackImages.cvs (legacy naming)
                List<String> packVulns = readFile(dumpPath + "/PackVulns.cvs");
                if (packVulns.isEmpty()) {
                    packVulns = readFile(dumpPath + "/PackImages.cvs");
                }
                for (String pv : packVulns) {
                    if (!pv.trim().isEmpty()) {
                        String[] parts = pv.split(",", 2);
                        if (parts.length >= 2) {
                            String packId = parts[0];
                            String vulnId = parts[1];
                            db.insertPackVuln(packId, vulnId);
                        }
                    }
                }
                
                // Restore vulnerability/CVE records
                List<String> vulns = readFile(dumpPath + "/Vulns.cvs");
                for (String vuln : vulns) {
                    if (!vuln.trim().isEmpty()) {
                        db.insertVuln(parseCSVLine(vuln));
                    }
                }
                
                System.out.println("Host " + host + " successfully restored from " + dumpPath);
                
            } catch (IOException e) {
                System.err.println("Error restoring host: " + e.getMessage());
            } finally {
                db.disconnect();
            }
        }
    }
    
    /**
     * Performs a full database restoration from dump files.
     * 
     * Restores all tables in the correct order to satisfy foreign key constraints:
     * 1. Hosts - base host records
     * 2. Images - container image records
     * 3. Packs - software package records
     * 4. Vulns - vulnerability/CVE records
     * 5. Caps - container capabilities (depends on hosts)
     * 6. Confs - configuration records (depends on hosts)
     * 7. HostImages - host-image relationships (depends on hosts and images)
     * 8. ImagePacks - image-package relationships (depends on images and packs)
     * 9. PackVulns - package-vulnerability relationships (depends on packs and vulns)
     * 
     * Note: This method does NOT clear existing data before restoration.
     * To replace all data, call db.clearAll() before calling this method,
     * or uncomment the clearAll() call in the implementation.
     * 
     * Database connection is managed automatically: connected at the start
     * and disconnected in the finally block.
     * 
     * @param dumpPath path to the directory containing CSV dump files
     */
    public void restoreFull(String dumpPath) {
        if (db.connect() == 1) {
            try {
                // Optionally clear existing data before restoration
                // Uncomment the line below to replace all existing data
                // db.clearAll();
                
                // Restore in correct order due to foreign key dependencies
                
                // 1. Hosts - no dependencies
                restoreTable(dumpPath + "/Hosts.cvs", "host");
                
                // 2. Images - no dependencies
                restoreTable(dumpPath + "/Images.cvs", "image");
                
                // 3. Packs - no dependencies
                restoreTable(dumpPath + "/Packs.cvs", "pack");
                
                // 4. Vulns - no dependencies
                restoreTable(dumpPath + "/Vulns.cvs", "vuln");
                
                // 5. Caps - depends on hosts
                restoreTable(dumpPath + "/Caps.cvs", "cap");
                
                // 6. Confs - depends on hosts
                restoreTable(dumpPath + "/Confs.cvs", "conf");
                
                // 7. HostImages - depends on hosts and images
                restoreRelationTable(dumpPath + "/HostImages.cvs", "hostImage");
                
                // 8. ImagePacks - depends on images and packs
                restoreRelationTable(dumpPath + "/ImagePacks.cvs", "imagePack");
                
                // 9. PackVulns - depends on packs and vulns
                // Try PackVulns.cvs first, fall back to PackImages.cvs (legacy naming)
                String packVulnsFile = dumpPath + "/PackVulns.cvs";
                if (!Files.exists(Paths.get(packVulnsFile))) {
                    packVulnsFile = dumpPath + "/PackImages.cvs";
                }
                restoreRelationTable(packVulnsFile, "packVuln");
                
                System.out.println("Full database successfully restored from " + dumpPath);
                
            } catch (IOException e) {
                System.err.println("Error restoring full database: " + e.getMessage());
            } finally {
                db.disconnect();
            }
        }
    }
    
    /**
     * Restores a single entity table from a CSV file.
     * 
     * Reads all lines from the specified CSV file and inserts each record
     * into the appropriate database table based on the table type.
     * 
     * Table type mappings:
     * - "host"  : inserts into hosts table
     * - "image" : inserts into images table
     * - "pack"  : inserts into packs table
     * - "vuln"  : inserts into vuls table
     * - "cap"   : inserts into caps table (requires host extraction from CSV line)
     * - "conf"  : inserts into configs table (requires host extraction from CSV line)
     * 
     * @param filePath  path to the CSV file to restore
     * @param tableType type of table to restore into
     * @throws IOException if there is an error reading the file
     */
    private void restoreTable(String filePath, String tableType) throws IOException {
        List<String> lines = readFile(filePath);
        for (String line : lines) {
            if (!line.trim().isEmpty()) {
                String[] fields = parseCSVLine(line);
                switch (tableType) {
                    case "host":
                        db.insertHost(fields);
                        break;
                    case "image":
                        db.insertImage(fields);
                        break;
                    case "pack":
                        db.insertPack(fields);
                        break;
                    case "vuln":
                        db.insertVuln(fields);
                        break;
                    case "cap":
                        // Caps require host extraction as the host is stored
                        // separately from the CSV fields
                        db.insertCap(line, extractHostFromCap(line));
                        break;
                    case "conf":
                        // Configs require host extraction as the host is stored
                        // separately from the CSV fields
                        db.insertConf(line, extractHostFromConf(line));
                        break;
                }
            }
        }
    }
    
    /**
     * Restores a relationship (junction) table from a CSV file.
     * 
     * Reads relationship records from the specified CSV file and inserts
     * each pair into the appropriate junction table. Each line should contain
     * two comma-separated identifiers representing the relationship.
     * 
     * Relationship type mappings:
     * - "hostImage" : inserts into hosts_images table (host, hash)
     * - "imagePack" : inserts into images_packs table (hash, pack)
     * - "packVuln"  : inserts into packs_vuls table (pack, cve)
     * 
     * @param filePath     path to the CSV file containing relationship records
     * @param relationType type of relationship to restore
     * @throws IOException if there is an error reading the file
     */
    private void restoreRelationTable(String filePath, String relationType) throws IOException {
        List<String> lines = readFile(filePath);
        for (String line : lines) {
            if (!line.trim().isEmpty()) {
                String[] parts = line.split(",", 2);
                if (parts.length >= 2) {
                    String firstId = parts[0].trim();
                    String secondId = parts[1].trim();
                    
                    switch (relationType) {
                        case "hostImage":
                            db.insertHostImage(firstId, secondId);
                            break;
                        case "imagePack":
                            db.insertImagePack(firstId, secondId);
                            break;
                        case "packVuln":
                            db.insertPackVuln(firstId, secondId);
                            break;
                    }
                }
            }
        }
    }
    
    /**
     * Reads all lines from a file into a list of strings.
     * 
     * If the file does not exist, logs a message and returns an empty list
     * instead of throwing an exception. This allows the restoration process
     * to continue even if some optional files are missing.
     * 
     * @param filePath path to the file to read
     * @return list of strings, each representing a line from the file.
     *         Returns empty list if the file does not exist.
     * @throws IOException if there is an error reading an existing file
     */
    private List<String> readFile(String filePath) throws IOException {
        Path path = Paths.get(filePath);
        if (!Files.exists(path)) {
            System.out.println("File not found: " + filePath + ", skipping...");
            return new ArrayList<>();
        }
        
        List<String> lines = new ArrayList<>();
        try (BufferedReader br = new BufferedReader(new FileReader(filePath))) {
            String line;
            while ((line = br.readLine()) != null) {
                lines.add(line);
            }
        }
        return lines;
    }
    
    /**
     * Parses a CSV line into an array of field values.
     * 
     * This parser correctly handles quoted fields, allowing commas to appear
     * within field values when enclosed in double quotes. The parser processes
     * the line character by character, tracking whether it is currently inside
     * a quoted section.
     * 
     * Parsing rules:
     * - Double quotes toggle "inside quotes" mode
     * - Commas outside quotes act as field separators
     * - Commas inside quotes are treated as literal characters
     * - Leading and trailing whitespace is trimmed from each field
     * 
     * Example input:  value1,"value,with,commas",value3
     * Example output: ["value1", "value,with,commas", "value3"]
     * 
     * @param line the CSV line to parse
     * @return array of field values extracted from the line
     */
    private String[] parseCSVLine(String line) {
        // Simple CSV parser with quote handling
        List<String> fields = new ArrayList<>();
        boolean inQuotes = false;
        StringBuilder currentField = new StringBuilder();
        
        for (char c : line.toCharArray()) {
            if (c == '"') {
                inQuotes = !inQuotes;
            } else if (c == ',' && !inQuotes) {
                fields.add(currentField.toString().trim());
                currentField = new StringBuilder();
            } else {
                currentField.append(c);
            }
        }
        fields.add(currentField.toString().trim());
        
        return fields.toArray(new String[0]);
    }
    
    /**
     * Extracts the host identifier from a capabilities CSV line.
     * 
     * Assumes the host identifier is stored as the first field in the
     * comma-separated line. This is used to associate capabilities
     * records with their corresponding host.
     * 
     * @param capLine the capabilities CSV line
     * @return host identifier extracted from the line, or empty string if not found
     */
    private String extractHostFromCap(String capLine) {
        // Extract host from cap line
        // Assumes host is the first field or part of the string
        String[] parts = capLine.split(",");
        return parts.length > 0 ? parts[0] : "";
    }
    
    /**
     * Extracts the host identifier from a configuration CSV line.
     * 
     * Assumes the host identifier is stored as the first field in the
     * comma-separated line. This is used to associate configuration
     * records with their corresponding host.
     * 
     * @param confLine the configuration CSV line
     * @return host identifier extracted from the line, or empty string if not found
     */
    private String extractHostFromConf(String confLine) {
        // Extract host from conf line
        String[] parts = confLine.split(",");
        return parts.length > 0 ? parts[0] : "";
    }
    
    /**
     * Validates a dump directory to ensure all required files are present.
     * 
     * Checks for the existence of all required CSV files in the specified
     * directory. Supports alternative file names for certain files:
     * - ImagePacks.cvs or ImagePack.cvs
     * - PackVulns.cvs or PackImages.cvs
     * 
     * Required files:
     * - Hosts.cvs
     * - Caps.cvs
     * - Confs.cvs
     * - HostImages.cvs
     * - Images.cvs
     * - ImagePacks.cvs (or ImagePack.cvs)
     * - Packs.cvs
     * - Vulns.cvs (or PackVulns.cvs or PackImages.cvs)
     * 
     * @param dumpPath path to the directory containing CSV dump files
     * @return true if all required files are present, false otherwise
     */
    public boolean validateDump(String dumpPath) {
        try {
            boolean isValid = true;
            
            // Check for all required files
            String[] requiredFiles = {
                "Hosts.cvs", "Caps.cvs", "Confs.cvs", "HostImages.cvs",
                "Images.cvs", "ImagePacks.cvs", "Packs.cvs", "Vulns.cvs"
            };
            
            for (String file : requiredFiles) {
                Path filePath = Paths.get(dumpPath, file);
                if (!Files.exists(filePath)) {
                    // Check for alternative file names
                    if (file.equals("ImagePacks.cvs")) {
                        filePath = Paths.get(dumpPath, "ImagePack.cvs");
                        if (!Files.exists(filePath)) {
                            System.err.println("Missing required file: " + file);
                            isValid = false;
                        }
                    } else if (file.equals("Vulns.cvs")) {
                        filePath = Paths.get(dumpPath, "PackVulns.cvs");
                        if (!Files.exists(filePath)) {
                            filePath = Paths.get(dumpPath, "PackImages.cvs");
                            if (!Files.exists(filePath)) {
                                System.err.println("Missing required file: " + file);
                                isValid = false;
                            }
                        }
                    } else {
                        System.err.println("Missing required file: " + file);
                        isValid = false;
                    }
                }
            }
            
            return isValid;
        } catch (Exception e) {
            System.err.println("Error validating dump: " + e.getMessage());
            return false;
        }
    }
}