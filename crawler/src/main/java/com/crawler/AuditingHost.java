package com.crawler;

import java.nio.file.*;
import java.io.BufferedWriter;
import java.io.FileWriter;
import java.io.IOException;
import java.util.*;
import java.util.stream.Collectors;
import java.util.logging.Level;
import java.util.logging.Logger;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Spring component that performs security auditing of Docker hosts.
 * 
 * This class connects to remote hosts via SSH and collects security-relevant information
 * including Docker configuration files, container images, and container security settings.
 * The collected data is packaged into an archive and downloaded for analysis.
 * 
 * The auditing process collects three main categories of data:
 * - Configuration files (Dockerfile, docker-compose files)
 * - Docker images with their hashes for deduplication
 * - Container security capabilities and configurations
 * 
 * @author Ivantsov Maksim
 * @version 1.0
 */
@Component
public class AuditingHost {
    /** Logger instance for recording audit operations and errors */
    private static final Logger logger = Logger.getLogger(AuditingHost.class.getName());

    /** SSH username injected from application properties */
    @Value("${ssh.user}")
    private String sshUser;
    
    /** SSH password injected from application properties */
    @Value("${ssh.password}")
    private String sshPassword;
    
    /** SSH port with default value of 22 if not specified in properties */
    @Value("${ssh.port:22}")
    private int sshPort;
    
    /**
     * Renames a file path to be safe for use in filenames.
     * Replaces underscores with double dashes and forward slashes with underscores
     * to avoid filesystem conflicts and path traversal issues.
     * 
     * @param name The original file path or name to be transformed
     * @return A sanitized filename safe for the filesystem
     */
    private static String renameFile(String name){
        return name.replace("_", "--").replace("/", "_");
    }

    /**
     * Reads hash values from a file, filtering out comments and empty lines.
     * Creates the file if it doesn't exist.
     * 
     * This method is used for Docker image deduplication - images that have already
     * been saved are skipped based on their hash values stored in this file.
     * 
     * @param fileName Path to the hash storage file
     * @return List of hash strings, empty list if file doesn't exist or error occurs
     */
    private static List<String> readHashs(String fileName){
        try {
            if (Files.exists(Paths.get(fileName))) {
                // Read all lines, trim whitespace, and filter out empty lines and comments
                List<String> hashList = Files.readAllLines(Paths.get(fileName))
                .stream()
                .map(String::trim)
                .filter(line -> !line.isEmpty() && !line.startsWith("#"))
                .collect(Collectors.toList());
                logger.info("Loaded hashes: " + hashList.size());
                return hashList;
            } else {
                // Create a new hash file if it doesn't exist
                logger.info("Hash file not found, creating new one");
                Files.createFile(Paths.get(fileName));
                return new ArrayList<String>();
            }
        } catch (IOException e) {
            // Log error but return empty list to allow the operation to continue
            logger.log(Level.SEVERE, "Error reading hash file: " + e.getMessage(), e);
            return new ArrayList<String>();
        }
    }

    /**
     * Appends a new hash value to the hash storage file.
     * This method is synchronized to prevent concurrent write issues
     * when multiple threads are processing different hosts.
     * 
     * @param filename Path to the hash storage file
     * @param hash The hash value to append
     */
    private synchronized static void appendHash(String filename, String hash) {
        // Use try-with-resources to ensure proper file handling
        try (FileWriter fw = new FileWriter(filename, true);
            BufferedWriter bw = new BufferedWriter(fw)) {
            bw.write(hash);
            bw.newLine();
            logger.fine("Hash appended to file: " + hash);
        } catch (IOException e) {
            logger.log(Level.SEVERE, "Error saving hash to file: " + e.getMessage(), e);
        }
    }

    /**
     * Performs a comprehensive security scan of a remote Docker host.
     * 
     * The scanning process includes:
     * 1. Finding and collecting Docker configuration files (Dockerfile, docker-compose files)
     * 2. Identifying all Docker images and saving new ones (using hash deduplication)
     * 3. Capturing security configurations of all containers (privileges, capabilities, mounts, etc.)
     * 4. Creating an archive of all collected data and downloading it locally
     * 
     * This method is synchronized to prevent concurrent scanning of the same host
     * and ensure thread-safe access to shared hash storage.
     * 
     * @param host The hostname or IP address of the Docker host to scan
     * @return Map containing three lists: "confs" (config file paths), "imgs" (image names with hashes),
     *         and "caps" (container IDs with their security configurations captured)
     */
    public synchronized Map<String, List<String>> scan(String host){
        logger.info("Starting scan for host: " + host);
        
        // Initialize the result map with empty lists for each data category
        Map<String, List<String>> ScanData = new HashMap<>();
        String[] folders = {"confs","caps","imgs"};
        for (String folder : folders){
            ScanData.put(folder, new ArrayList<>());
        }
        
        // Establish SSH connection to the target host
        SshConn con = new SshConn(host, sshPort, sshUser, sshPassword);

        if (con.connect() == 1){
            // Create a temporary working directory on the remote host
            String folder = "/tmp/" + host;
            
            // PHASE 1: Find and collect Docker configuration files
            // Uses find command with pruning to skip system directories for efficiency
            // nice/ionice ensure the operation doesn't impact host performance too much
            String command = "nice -n 19 ionice -c 3 find / \\( -path /proc -o -path /sys -o -path /dev -o -path /run \\) -prune -o \\( -name \"Dockerfile\" -o -name \"docker-compose.yml\" -o -name \"docker-compose.prod.yml\" -o -name \"docker-compose.dev.yml\" \\) -type f -print 2>/dev/null || true";
            String commandOut = con.execCommand(command);
            
            // Process found configuration files if the command was successful
            if (!commandOut.contains("Error ") && !(commandOut=="")){
                String[] configFiles = commandOut.split("\n");
                logger.info("Found " + configFiles.length + " config files on " + host);
                
                // Create directory structure for storing configurations
                if (!con.execCommand("mkdir -p " + folder).contains("Error ")){
                    if (!con.execCommand("mkdir -p " + folder + "/confs").contains("Error ")){
                        // Copy each found configuration file to the staging directory
                        for (int i = 0; i < configFiles.length; i++){
                            String copyResult = con.execCommand("cp "+configFiles[i]+" "+folder+"/confs/"+renameFile(configFiles[i]));
                            if (!copyResult.contains("Error ")) {
                                ScanData.get("confs").add(configFiles[i]);
                                logger.fine("Copied config file: " + configFiles[i]);
                            } else {
                                logger.warning("Failed to copy config file: " + configFiles[i]);
                            }
                        }
                    }
                }
            }

            // PHASE 2: Identify and save Docker images
            // Get list of all Docker images with their repository:tag and ID
            command = "docker images --format '{{.Repository}}:{{.Tag}} {{.ID}}' | awk '{print $1}' | xargs -r -n1 -I{} sh -c 'printf \"%s \" \"{}\"; docker inspect --format \"{{.Id}}\" \"{}\"'";
            commandOut = con.execCommand(command);
            
            if (!commandOut.contains("Error ")){
                if (!con.execCommand("mkdir -p " + folder + "/images").contains("Error ")){
                    String[] images = commandOut.split("\n");
                    logger.info("Found " + images.length + " Docker images on " + host);
                    
                    // Process each image: check hash for deduplication before saving
                    for (int i = 0; i<images.length; i++){
                        logger.fine("Processing image: " + images[i]);
                        String[] name_hash = images[i].split(" ");
                        
                        if (name_hash.length >= 2) {
                            // Load existing hashes to check for duplicates
                            List<String> hashList = readHashs("hashs.txt");
                            
                            // Only save images that haven't been seen before (hash-based deduplication)
                            if (!hashList.contains(name_hash[1])){
                                // Save the Docker image as a tar archive
                                command = "docker save -o /tmp/"+host+"/images/" + name_hash[0]+".tar.gz " + name_hash[0];
                                String saveResult = con.execCommand(command);
                                logger.fine("Docker save result: " + saveResult);
                                
                                // Record the hash to avoid saving the same image again
                                appendHash("hashs.txt", name_hash[1]);
                                logger.info("New Docker image saved: " + name_hash[0]);
                            }
                            // Store image name with hash for reference
                            ScanData.get("imgs").add(name_hash[0]+"|"+name_hash[1]);
                        }
                    }
                }
            }

            // PHASE 3: Collect container security configurations
            logger.fine("Checking running containers on " + host);
            commandOut = con.execCommand("docker ps -a");
            logger.fine("Docker ps output: " + commandOut);
            
            if (commandOut.contains("CONTAINER ID")){
                if (!con.execCommand("mkdir -p " + folder + "/caps").contains("Error ")){
                    String[] dockerContainers = commandOut.split("\n");
                    logger.info("Processing " + (dockerContainers.length - 1) + " containers on " + host);
                    String out = "";
                    
                    // Process each container (skip header line starting from index 1)
                    for (int i = 1; i < dockerContainers.length; i++){
                        String[] container = dockerContainers[i].split(" ");
                        if (container.length > 0) {
                            // Get the container ID (last element in the split array)
                            String containerId = container[container.length-1];
                            logger.fine("Inspecting container: " + containerId);
                            
                            // Collect comprehensive security configuration for the container
                            // Includes: privileged mode, capabilities, user, readonly filesystem,
                            // network mode, mounts, memory limits, CPU limits, PID limits, logging config
                            out = con.execCommand("docker inspect -f 'Privileged:{{.HostConfig.Privileged}}\nCapAdd:{{.HostConfig.CapAdd}}\nUser:{{if .Config.User}}{{.Config.User}}{{else}}<no value>{{end}}\nReadonlyRootfs:{{.HostConfig.ReadonlyRootfs}}\nNetworkMode:{{.HostConfig.NetworkMode}}\nMounts:{{range .Mounts}}{{.Source}}:{{.Destination}} {{.Mode}} {{else}}[]{{end}}\nMemory:{{.HostConfig.Memory}}\nNanoCpus:{{.HostConfig.NanoCpus}}\nPidsLimit:{{.HostConfig.PidsLimit}}\nLogConfig:{{.HostConfig.LogConfig.Type}}' " + containerId);
                            
                            // Save the container inspection output to a file
                            String catResult = con.execCommand("cat > " + folder + "/caps/" + containerId + ".txt" + " << 'EOF'\n" + out + "\nEOF");
                            if (!catResult.contains("Error ")) {
                                ScanData.get("caps").add(containerId);
                            }
                        }
                    }
                }
            }

            // PHASE 4: Create an index file summarizing all collected data
            String out = "";
            for (String elem : folders){
                out += elem +"\n";
                for (String str : ScanData.get(elem)){
                    out += str +"\n";
                }
                out += "\n";
            }
            con.execCommand("cat > " + folder +"/index.txt" + " << 'EOF'\n" + out + "\nEOF");
            logger.info("Created index file for " + host);

            // PHASE 5: Package and download all collected data
            // Create a compressed archive of the entire collection
            commandOut = con.execCommand("tar -czf "+host+".tar.gz  -C /tmp "+folder);
            // Clean up the temporary directory
            con.execCommand("rm -rf "+folder);
            
            if (!commandOut.contains("Error ")){
                logger.info("Downloading archive for " + host);
                // Download the archive to local /tmp/ directory
                int downloadResult = con.download(host+".tar.gz","/tmp/");
                if (downloadResult == 1) {
                    logger.info("Successfully downloaded archive for " + host);
                } else {
                    logger.severe("Failed to download archive for " + host);
                }
                // Clean up the remote archive file
                con.execCommand("rm -rf "+host+".tar.gz");
            } else {
                logger.severe("Failed to create archive for " + host);
            }
            
            // Terminate the SSH connection
            con.disconnect();
            logger.info("Scan completed for host: " + host);
        } else {
            logger.severe("Failed to connect to host: " + host);
        }
        
        // Return the scan results map
        return ScanData;
    }
}