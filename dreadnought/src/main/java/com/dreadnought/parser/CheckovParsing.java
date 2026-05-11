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
 * Parser for Checkov infrastructure-as-code security scan results.
 * Extracts failed check information from Checkov JSON output and
 * formats it as a readable text summary with line numbers and code snippets.
 */
public class CheckovParsing {

    /**
     * Parses a Checkov JSON result string and extracts failed check details.
     * Iterates through all failed checks in the results, printing check IDs
     * and names to stdout, and building a formatted string with code block
     * line numbers and their corresponding code snippets.
     *
     * @param json the raw JSON string from a Checkov scan result
     * @return a formatted string containing line numbers and code for all failed checks,
     *         with each entry on a new line
     * @throws JsonMappingException if the JSON structure cannot be mapped
     * @throws JsonProcessingException if the JSON cannot be processed
     */
    public static String pars2Json(String json) throws JsonMappingException, JsonProcessingException {
        ObjectMapper mapper = new ObjectMapper();
        String out = "";
        JsonNode root = mapper.readTree(json);
        JsonNode matchesNode = root.path("results").path("failed_checks");
        if (matchesNode.isArray()) {
            for (JsonNode match : matchesNode) {
                System.out.println(match.path("check_id").asText());
                System.out.println(match.path("check_name").asText());
                // Each element in code_block is a two-value array: [line_number, code_snippet]
                for (JsonNode elem : match.path("code_block")) {
                    System.out.println(elem.get(0).asText() + " " + elem.get(1).asText());
                    out += elem.get(0).asText() + " " + elem.get(1).asText() + "\n";
                }
            }
        }
        return out;
    }

    /**
     * Reads a Checkov JSON result file from the filesystem and parses its contents.
     * Reads only the first line of the file, which contains the complete JSON result.
     * Returns an empty string if the file does not exist or cannot be read.
     *
     * @param filePath the path to the Checkov result file
     * @return the parsed and formatted failed check summary, or empty string if file not found
     */
    public String parsFile(String filePath) {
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