package com.dreadnought.parser;

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonMappingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Parser for Trivy vulnerability scan results.
 * Extracts vulnerability information including CVE IDs, CVSS scores,
 * and affected package details from Trivy JSON output.
 * Provides severity-to-numeric-score mapping when CVSS data is unavailable,
 * and attempts multiple fallback strategies to locate CVSS scores in the JSON structure.
 * 
 * @author Maksim Ivantsov
 * @version 1.0
 */
public class TrivyParsing {

    /**
     * Converts a Trivy severity label to its corresponding upper-bound CVSS numeric score.
     * Maps qualitative severity levels (uppercase) to quantitative scores used when
     * CVSS metrics are not available in the scan results.
     *
     * @param severity the qualitative severity label from Trivy output (LOW, MEDIUM, HIGH, CRITICAL)
     * @return the upper-bound numeric score as a string for the given severity,
     *         or "0" for unrecognized severity levels
     */
    public static String parsSev2Num(String severity) {
        String out = "";
        switch (severity) {
            case "LOW":
                out = "3.9";
                break;
            case "MEDIUM":
                out = "6.9";
                break;
            case "HIGH":
                out = "8.9";
                break;
            case "CRITICAL":
                out = "10.0";
                break;
            default:
                out = "0";
                break;
        }
        return out;
    }

    /**
     * Parses a Trivy JSON result string and extracts vulnerability information.
     * For each vulnerability found, retrieves the vulnerability ID, affected package
     * name and version, and attempts to extract a CVSS score using multiple fallback
     * strategies. The fallback chain is: NVD V3 score, NVD V2 score, first available
     * source V3 score, first available source V2 score, and finally severity-based
     * estimation if no CVSS data is available.
     *
     * @param json the raw JSON string from a Trivy scan result
     * @return a formatted string containing space-separated vulnerability details
     *         for each match, one per line
     * @throws JsonMappingException if the JSON structure cannot be mapped
     * @throws JsonProcessingException if the JSON cannot be processed
     */
    public static String pars2Json(String json) throws JsonMappingException, JsonProcessingException {
        String out = "";
        ObjectMapper mapper = new ObjectMapper();
        JsonNode root = mapper.readTree(json);
        JsonNode matchesNode = root.get("Results").get(0).get("Vulnerabilities");
        if (matchesNode.isArray()) {
            for (JsonNode match : matchesNode) {
                String vulnId = match.get("VulnerabilityID").asText();
                String artifactName = match.get("PkgName").asText();
                String artifactVer = match.get("InstalledVersion").asText();
                String vulnCVSS = "";
                if (match.has("CVSS")) {
                    // Attempt multiple fallback strategies to find a CVSS score
                    vulnCVSS = match.path("CVSS").path("nvd").path("V3Score").asText(null);
                    if (vulnCVSS == null) {
                        vulnCVSS = match.path("CVSS").path("nvd").path("V2Score").asText(null);
                        if (vulnCVSS == null) {
                            // Try the first available CVSS source
                            vulnCVSS = match.path("CVSS").path(match.path("CVSS").fieldNames().next()).path("V3Score").asText(null);
                            if (vulnCVSS == null) {
                                vulnCVSS = match.path("CVSS").path(match.path("CVSS").fieldNames().next()).path("V2Score").asText(null);
                            }
                        }
                    }
                } else {
                    // No CVSS block available, estimate from severity
                    vulnCVSS = parsSev2Num(match.get("Severity").asText());
                }
                System.out.println(vulnId + " " + artifactName + ":" + artifactVer + " " + vulnCVSS);
                out += vulnId + " " + artifactName + ":" + artifactVer + " " + vulnCVSS + "\n";
            }
        }
        return out;
    }

    /**
     * Reads a Trivy JSON result file from the filesystem and parses its contents.
     * Unlike Grype and Checkov parsers, this method reads the entire file content
     * line by line and concatenates it before parsing, as Trivy output may span
     * multiple lines. Returns an empty string if the file does not exist or cannot be read.
     *
     * @param filePath the path to the Trivy result file
     * @return the parsed and formatted vulnerability summary, or empty string if file not found
     */
    public static String parsFile(String filePath) {
        Path file = Paths.get(filePath);
        if (Files.exists(file)) {
            try (BufferedReader reader = new BufferedReader(new FileReader(filePath))) {
                String json = "";
                String line = reader.readLine();
                while (line != null) {
                    json += line;
                    line = reader.readLine();
                }
                return pars2Json(json);
            } catch (IOException e) {
                e.printStackTrace();
            }
        } else {
            System.out.println("File " + filePath + " not found, skipping load");
        }
        return "";
    }
}