package com.mothership;

import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Input validation utility for the Mothership application configuration entries.
 * 
 * This class provides static validation methods for two core configuration formats:
 * host definitions and routing rules. All validation is performed against strict
 * format requirements without external dependencies.
 * 
 * Features:
 * - Host entry validation covering hostname, IPv4 address, segment, server type,
 *   administrator full name (Cyrillic), and system name fields
 * - Routing rule validation covering segment, Dreadnought IP, routing regex pattern,
 *   and Crawler IP fields with :: delimiter
 * - IPv4 address validation for each octet in range 0-255
 * - Regular expression compilability check for routing patterns
 * 
 * Note: This class does not perform semantic validation such as IP reachability
 * or duplicate entry detection. It only validates syntactic correctness of
 * individual configuration lines.
 * 
 * @author Maksim Ivantsov
 * @version 1.0
 */
public class Validator {
    
    /**
     * Validates a host definition line for the Mothership hosts configuration.
     * 
     * Validates that the input string contains exactly six comma-separated fields
     * in the following order:
     * 
     * Field structure:
     * - hostname - server hostname starting with alphanumeric character,
     *   containing alphanumeric characters, dots and hyphens, ending with
     *   a dot followed by at least 2 letters (e.g., server.example.com)
     * - ip - IPv4 address with each octet in range 0-255
     * - segment - network segment identifier (non-empty, no commas)
     * - server_type - server classification label such as Test or Production
     *   (non-empty, no commas)
     * - admin_full_name - administrator full name in Cyrillic with three parts:
     *   Surname, Name, and Patronymic, each starting with a capital letter
     *   and followed by lowercase letters (e.g., Иванов Иван Иванович)
     * - system_name - identifier of the system this server belongs to
     *   (non-empty, no commas, no newlines)
     * 
     * @param line the host configuration line to validate
     * @return true if the line matches all format requirements, false otherwise
     */
    public static boolean valHosts(String line){
        String regex = "^[a-zA-Z0-9][a-zA-Z0-9.-]+\\.[a-zA-Z]{2,},\\b(25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.(25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.(25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.(25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\b,[^,]+,[^,]+,[А-ЯЁ][а-яё]+ [А-ЯЁ][а-яё]+ [А-ЯЁ][а-яё]+,[^,\\n]+$";
        return line.matches(regex);
    }

    /**
     * Validates a routing rule definition line for the Mothership routing configuration.
     * 
     * Validates that the input string contains exactly four fields separated by
     * double colon (::) delimiter in the following order:
     * 
     * Field structure:
     * - segment - network segment identifier (non-empty, no commas)
     * - dreadnought_ip - IPv4 address of the Dreadnought server acting as
     *   the entry point for this routing rule (each octet in range 0-255)
     * - routing_regex - Java regular expression pattern used for request
     *   routing decisions (must be compilable by java.util.regex.Pattern)
     * - crawler_ip - IPv4 address of the Crawler server that receives
     *   forwarded requests matching the routing regex
     * 
     * @param line the routing rule configuration line to validate,
     *             expected format: segment::dreadnought_ip::routing_regex::crawler_ip
     * @return true if the line contains exactly 4 parts with valid IPs and
     *         a compilable regex pattern, false otherwise
     */
    public static boolean valRout(String line) {
        // Split into four parts using :: as delimiter, preserving empty trailing strings
        String[] parts = line.split("::", -1);
        
        // Exactly 4 parts expected: segment, dreadnought IP, regex, crawler IP
        if (parts.length != 4) {
            return false;
        }

        String seg = parts[0].trim();
        String ip1 = parts[1].trim();
        String regexMiddle = parts[2].trim();
        String ip2 = parts[3].trim();
        
        // Segment must not contain commas
        if (!seg.matches("^[^,]+")){
            return false;
        }

        // IPv4 octet validation pattern: each octet from 0 to 255
        String ipPattern = "^(25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\." +
                        "(25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\." +
                        "(25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\." +
                        "(25[0-5]|2[0-4]\\d|[01]?\\d\\d?)$";
        
        // Validate Dreadnought server IP
        if (!ip1.matches(ipPattern)) {
            return false;
        }
        
        // Validate Crawler server IP
        if (!ip2.matches(ipPattern)) {
            return false;
        }
        
        // Verify routing regex is syntactically valid by attempting compilation
        try {
            Pattern.compile(regexMiddle);
        } catch (PatternSyntaxException e) {
            return false;
        }
        
        return true;
    }
}