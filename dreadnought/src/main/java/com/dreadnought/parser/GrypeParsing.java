package com.dreadnought.parser;

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import com.dreadnought.sql.SqlConn;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonMappingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Parser for Grype vulnerability scan results.
 * Extracts vulnerability information including CVE IDs, CVSS scores,
 * EPSS scores, and affected artifact details from Grype JSON output.
 * Provides severity-to-numeric-score mapping when CVSS data is unavailable.
 * 
 * @author Maksim Ivantsov
 * @version 1.0
 */
public class GrypeParsing {
    /** Database connection URL for the mothership PostgreSQL database. */
    String url = "jdbc:postgresql://localhost:5432/mothershipdb";
    /** Database username for authentication. */
    String user = "mothership";
    /** Database password for authentication. */
    String password = "qwerty123";
    
    /** Database connection instance for persisting parsed results. */
    SqlConn db = new SqlConn(url, user, password);

    /**
     * Converts a severity label to its corresponding upper-bound CVSS numeric score.
     * Maps qualitative severity levels to quantitative scores used when CVSS
     * metrics are not available in the scan results.
     *
     * @param severity the qualitative severity label from Grype output
     * @return the upper-bound numeric score as a string for the given severity,
     *         or "0" for unrecognized severity levels
     */
    public static String parsSev2Num(String severity) {
        String out = "";
        switch (severity) {
            case "Low":
                out = "3.9";
                break;
            case "Medium":
                out = "6.9";
                break;
            case "High":
                out = "8.9";
                break;
            case "Critical":
                out = "10.0";
                break;
            default:
                out = "0";
                break;
        }
        return out;
    }

    /**
     * Parses a Grype JSON result string and extracts vulnerability matches.
     * For each match, retrieves the vulnerability ID, CVSS base score (falling back
     * to severity-based estimation if unavailable), EPSS score, and affected artifact
     * name and version. Prints each parsed entry to stdout and builds a formatted
     * string with all entries separated by newlines.
     *
     * @param json the raw JSON string from a Grype scan result
     * @return a formatted string containing space-separated vulnerability details
     *         for each match, one per line
     * @throws JsonMappingException if the JSON structure cannot be mapped
     * @throws JsonProcessingException if the JSON cannot be processed
     */
    public static String pars2Json(String json) throws JsonMappingException, JsonProcessingException {
        String out = "";
        ObjectMapper mapper = new ObjectMapper();
        JsonNode root = mapper.readTree(json);
        JsonNode matchesNode = root.get("matches");
        if (matchesNode.isArray()) {
            for (JsonNode match : matchesNode) {
                String vulnId = match.get("vulnerability").get("id").asText();
                // Attempt to extract CVSS base score; may be null if not provided
                String vulnCVSS = match.path("vulnerability").path("cvss").path(0).path("metrics").path("baseScore").asText(null);
                if (vulnCVSS == null) {
                    // Fall back to severity-based estimation using related vulnerabilities
                    vulnCVSS = parsSev2Num(match.get("relatedVulnerabilities").get(0).get("severity").asText());
                }
                String vulnEPSS = match.get("vulnerability").get("epss").get(0).get("epss").asText();
                String artifactName = match.get("artifact").get("name").asText();
                String artifactVer = match.get("artifact").get("version").asText();
                System.out.println(vulnId + " " + artifactName + " " + artifactVer + " " + vulnCVSS + " " + vulnEPSS);
                out += vulnId + " " + artifactName + " " + artifactVer + " " + vulnCVSS + " " + vulnEPSS + "\n";
            }
        }
        return out;
    }

    /**
     * Reads a Grype JSON result file from the filesystem and parses its contents.
     * Reads only the first line of the file, which contains the complete JSON result.
     * Returns an empty string if the file does not exist or cannot be read.
     *
     * @param filePath the path to the Grype result file
     * @return the parsed and formatted vulnerability summary, or empty string if file not found
     */
    public static String parsFile(String filePath) {
        Path file = Paths.get(filePath);
        if (Files.exists(file)) {
            try (BufferedReader reader = new BufferedReader(new FileReader(filePath))) {
                return pars2Json(reader.readLine());
            } catch (IOException e) {
                e.printStackTrace();
            }
        } else {
            System.out.println("File " + filePath + " not found, skipping load");
        }
        return "";
    }
}