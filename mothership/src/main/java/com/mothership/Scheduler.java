package com.mothership;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.springframework.scheduling.annotation.Scheduled;

import com.mothership.controller.ApiClient;

import jakarta.annotation.PostConstruct;

/**
 * Scheduled task executor for the Mothership application.
 * 
 * This class manages the periodic scanning of hosts by distributing scan requests
 * to appropriate Dreadnought scanning services based on routing rules defined in
 * a patterns configuration file.
 * 
 * Key responsibilities:
 * - Routing hosts to Dreadnought instances based on segment matching patterns
 * - Scheduling periodic full scans of all configured hosts
 * - Distributing scan workloads across multiple Dreadnought services
 * 
 * Configuration files:
 * - patterns.txt: Defines routing rules for directing hosts to specific Dreadnought instances
 * - hosts.txt: Contains the list of hosts to scan with their network information
 * 
 * The scan schedule is configured via the {@code scan.cron} application property.
 * 
 * @author Maksim Ivantsov
 * @version 1.0
 */
public class Scheduler {
    
    /**
     * Resolves the Dreadnought service name for a given network segment.
     * 
     * Uses pattern matching rules defined in patterns.txt to determine which
     * Dreadnought instance should handle scans for hosts in a particular segment.
     * The patterns file uses a simple rule format where each line defines a
     * regex pattern and the corresponding Dreadnought service name.
     * 
     * Patterns file format:
     * Each line contains a rule in the format: {@code regex_pattern::dreadnought_name}
     * Rules are evaluated in order, and the first matching pattern is used.
     * If no pattern matches, the Dreadnought from the first rule is used as default.
     * 
     * Example patterns.txt entries:
     * <pre>
     * SEG-A.*::dreadnought-east:8080
     * SEG-B.*::dreadnought-west:8080
     * .*::dreadnought-default:8080
     * </pre>
     * 
     * @param seg the network segment identifier to resolve (must match a regex pattern)
     * @return the Dreadnought service name for the matching pattern,
     *         or empty string if patterns.txt cannot be read
     */
    public static String getDreadnoughtName(String seg){
        try {
            String[] patterns = Files.readAllLines(Paths.get("patterns.txt")).toArray(new String[0]);
            for (String pattern: patterns){
                String[] rule_out = pattern.split("::");
                if (seg.matches(rule_out[0])){
                    return rule_out[1];
                }
            }
            // Fall back to the first rule's Dreadnought if no pattern matches
            return patterns[0].split("::")[1];
        } 
        catch (IOException e) {
            e.printStackTrace();
            return ""; 
        }
    }

    /**
     * Scheduled task that initiates full scans of all configured hosts.
     * 
     * This method is automatically invoked according to the cron schedule defined
     * in the {@code scan.cron} application property. It performs the following steps:
     * 
     * 1. Reads the hosts.txt file containing all hosts to be scanned
     * 2. Parses each host entry to extract hostname, IP address, and network segment
     * 3. Groups hosts by their assigned Dreadnought service using routing patterns
     * 4. Sends batch scan requests to each Dreadnought service with its assigned hosts
     * 
     * Hosts file format (hosts.txt):
     * Each line contains a pipe-delimited host entry:
     * {@code hostname|ip_address|segment|additional_field|...}
     * Minimum 5 fields required per line.
     * 
     * The method groups hosts by Dreadnought service to minimize the number of
     * HTTP requests and efficiently distribute the scanning workload.
     * 
     * Cron expression format (standard Spring cron):
     * {@code second minute hour day-of-month month day-of-week}
     * 
     * Error handling:
     * If hosts.txt cannot be read, the exception is logged but the application
     * continues running. The next scheduled execution will attempt to read
     * the file again.
     */
    @PostConstruct
    @Scheduled(cron = "${scan.cron}")
    public void start() {
        Path filePath = Path.of("hosts.txt");
        
        Map<String, List<String>> hostsByDreadnought = new HashMap<>();
        
        try {
            // Read the hosts file line by line
            List<String> lines = Files.readAllLines(filePath);
            
            for (String line : lines) {
                String[] parts = line.split("\\|");
                if (parts.length >= 5) {
                    String hostname = parts[0].trim();  
                    String ip = parts[1].trim();         
                    String seg = parts[2].trim();       
                    String hostWithIp = hostname + "|" + ip; 
                    
                    // Determine which Dreadnought should scan this host
                    String crawlerName = Scheduler.getDreadnoughtName(seg);
                    
                    // Group hosts by their assigned Dreadnought
                    hostsByDreadnought.computeIfAbsent(crawlerName, k -> new ArrayList<>()).add(hostWithIp);
                }
            }
            
            // Send batch scan requests to each Dreadnought service
            for (Map.Entry<String, List<String>> entry : hostsByDreadnought.entrySet()) {
                String crawlerName = entry.getKey();
                String[] ipsForCrawler = entry.getValue().toArray(new String[0]);
                ApiClient.sendScanHosts(crawlerName, ipsForCrawler);
            }
            
        } catch (IOException e) {
            e.printStackTrace();
        }
    }
}