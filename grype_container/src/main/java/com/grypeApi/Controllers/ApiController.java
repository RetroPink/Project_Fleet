package com.grypeApi.Controllers;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.nio.file.Path;
import java.util.concurrent.CompletableFuture;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.scheduling.annotation.Async;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import com.grypeApi.ExecGrype;

/**
 * REST Controller for Grype security scanner API.
 * 
 * This controller provides endpoints for:
 * - Health checking the service
 * - Scanning container image artifacts for vulnerabilities
 * - Retrieving Grype version information
 * - Loading vulnerability databases
 * 
 * The controller uses asynchronous processing for scan operations to
 * immediately respond to clients while processing scans in the background.
 * Results are sent to a Dreadnought server via API calls.
 * 
 * Environment variables required:
 * - DREADNOUGHT: URL of the Dreadnought server for sending results
 * - HOSTNAME: Identifier for this service instance
 * 
 * @author Maksim Ivantsov
 * @version 1.0
 */
@RestController
@RequestMapping("/grype/api")
public class ApiController {
    
    /** SLF4J Logger for structured application logging */
    private static final Logger logger = LoggerFactory.getLogger(ApiController.class);
    
    /** Dreadnought server address from environment configuration */
    String dreadnoughtName = System.getenv("DREADNOUGHT");
    
    /** Instance of Grype command executor for running vulnerability scans */
    ExecGrype execGrype = new ExecGrype();
    
    /** Hostname identifier for this service instance */
    String hostName = System.getenv("HOSTNAME");

    /**
     * Asynchronously processes a vulnerability scan for an uploaded artifact.
     * 
     * This method runs in a separate thread to avoid blocking the HTTP response.
     * After scanning, it sends results to the Dreadnought server, then cleans up
     * temporary files. Error handling includes sending error notifications and
     * cleaning up temporary files even in failure scenarios.
     * 
     * Flow:
     * 1. Execute Grype scan on the uploaded file
     * 2. If successful, send scan results to Dreadnought
     * 3. If failed, send error notification to Dreadnought
     * 4. Clean up temporary files
     * 
     * @param filePath Absolute path to the temporary uploaded file
     * @param originalFileName Original filename of the uploaded artifact
     * @return CompletableFuture that completes when async processing is done
     */
    @Async
    public CompletableFuture<Void> processScanAsync(String filePath, String originalFileName) {
        logger.info("Starting async scan processing for file: {}", originalFileName);
        logger.debug("File path: {}", filePath);
        
        try {
            // Execute the vulnerability scan on the artifact
            logger.info("Executing Grype scan for file: {}", originalFileName);
            String scanResult = execGrype.scan(originalFileName);
            
            // Check if scan completed successfully (no "Error" prefix in result)
            if (!scanResult.contains("Error ")) {
                logger.info("Scan completed successfully for file: {}", originalFileName);
                logger.debug("Scan result path: {}", scanResult);
                
                // Send the scan result file to Dreadnought server
                ResponseEntity<String> response = ApiClient.sendFile(
                    "http://" + dreadnoughtName + "/api/grype/ans_file",
                    scanResult,  // Path to the generated results file
                    originalFileName, 
                    hostName
                );
                
                logger.info("Response status from Dreadnought server: {}", response.getStatusCode().value());
                
                // Check if file was sent successfully (HTTP 2xx status codes)
                if (response.getStatusCode().value() < 300) {
                    logger.info("Result file sent successfully for: {}", originalFileName);
                    
                    // Clean up: Delete the temporary uploaded image file
                    try {
                        Files.deleteIfExists(Path.of(filePath));
                        logger.debug("Deleted temporary file: {}", filePath);
                    } catch (IOException e) {
                        logger.warn("Failed to delete temporary file: {}", filePath, e);
                    }
                    
                    // Clean up: Delete the generated scan result file
                    try {
                        Files.deleteIfExists(Path.of(scanResult));
                        logger.debug("Deleted scan result file: {}", scanResult);
                    } catch (IOException e) {
                        logger.warn("Failed to delete scan result file: {}", scanResult, e);
                    }
                } else {
                    // Server rejected the result file delivery
                    logger.warn("Failed to send result file for: {}. Status code: {}", 
                        originalFileName, response.getStatusCode().value());
                }
            } else {
                // Scan failed - send error notification to Dreadnought
                logger.error("Scan failed for file: {}. Result: {}", originalFileName, scanResult);
                
                // Notify Dreadnought about the scan failure
                ApiClient.sendText(
                    "http://" + dreadnoughtName + "/api/grype/ans_error",
                    "Scan failed: " + scanResult, 
                    hostName,
                    originalFileName
                );
                logger.info("Error notification sent for file: {}", originalFileName);
            }
        } catch (Exception e) {
            // Catch any unexpected exceptions during processing
            logger.error("Unexpected error processing file: {}", originalFileName, e);
            
            // Attempt to send error notification even for unexpected exceptions
            try {
                ApiClient.sendText(
                    "http://" + dreadnoughtName + "/grype/ans_error",
                    "Processing error: " + e.getMessage(), 
                    hostName,
                    originalFileName
                );
                logger.info("Error notification sent for exception in file: {}", originalFileName);
            } catch (Exception ex) {
                // Log failure to send error notification (critical, as we're in error recovery)
                logger.error("Failed to send error notification for file: {}", originalFileName, ex);
            }
        }
        
        logger.info("Async scan processing completed for file: {}", originalFileName);
        return CompletableFuture.completedFuture(null);
    }

    /**
     * Health check endpoint to verify service availability.
     * 
     * Returns HTTP 200 OK without body content. Used by load balancers
     * and monitoring systems to verify the service is running.
     */
    @GetMapping("/")
    @ResponseStatus(HttpStatus.OK)
    public void healthCheck() {
        logger.debug("Health check called");
    }

    /**
     * Endpoint for uploading and scanning container image artifacts.
     * 
     * Accepts multipart file upload, saves it temporarily to /tmp directory,
     * and initiates asynchronous vulnerability scanning using Grype. Returns 
     * immediate response to client without waiting for scan completion.
     * 
     * @param file MultipartFile containing the container image artifact to scan
     * @return ResponseEntity with success message or error details
     */
    @PostMapping("/scan/artifact")
    public ResponseEntity<String> postScanImage(@RequestParam("file") MultipartFile file) {
        String fileName = file.getOriginalFilename();
        logger.info("Received scan request for artifact: {}", fileName);
        logger.debug("File size: {} bytes", file.getSize());
        
        try {
            // Define temporary file path in /tmp directory
            Path tempFilePath = Paths.get("/tmp/" + fileName);
            
            // Save uploaded file bytes to temporary location
            byte[] bytes = file.getBytes();
            Files.write(tempFilePath, bytes);
            logger.info("File saved to temporary location: {}", tempFilePath);
            logger.debug("Bytes written: {}", bytes.length);
            
            // Start asynchronous processing (doesn't block the response)
            logger.info("Starting async processing for file: {}", fileName);
            processScanAsync(tempFilePath.toString(), fileName);
            
            // Return immediate response - actual scan runs in background
            logger.info("Returning immediate response for file: {}", fileName);
            return ResponseEntity.ok("File received. Processing started.");
            
        } catch (IOException e) {
            // Handle file save failures
            logger.error("Error saving uploaded file: {}", fileName, e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body("Error saving file: " + e.getMessage());
        }
    }

    /**
     * Retrieves the installed Grype version information.
     * 
     * Endpoint for checking which version of Grype scanner is available
     * in the service environment.
     * 
     * @return ResponseEntity containing Grype version string
     */
    @GetMapping("/info")
    public ResponseEntity<String> getGrypeVersion() {
        logger.info("Requesting Grype version info");
        String version = execGrype.version();
        logger.debug("Grype version response: {}", version);
        return ResponseEntity.ok(version);
    }

    /**
     * Endpoint for uploading vulnerability database files.
     * 
     * Allows updating Grype's local vulnerability database by uploading
     * database files. The file is saved to Grype's cache directory.
     * 
     * Note: The path uses "~/.cache/grype/db/" which may need to be expanded
     * to the actual home directory path for the user running the service.
     * 
     * @param file MultipartFile containing the vulnerability database
     * @return ResponseEntity with "OK" on success or error details on failure
     */
    @PostMapping("/load_db")
    public ResponseEntity<String> postLoadDB(@RequestParam("file") MultipartFile file) {
        String fileName = file.getOriginalFilename();
        logger.info("Received database file upload: {}", fileName);
        logger.debug("File size: {} bytes", file.getSize());
        
        try {
            // Get bytes from uploaded database file
            byte[] bytes = file.getBytes();
            
            // Save database file to Grype's cache directory
            // Note: The tilde (~) path expansion may need manual resolution
            Path dbPath = Paths.get("~/.cache/grype/db/" + fileName);
            Files.write(dbPath, bytes);
            logger.info("Database file saved to: {}", dbPath);
            logger.debug("Bytes written: {}", bytes.length);
            
            return ResponseEntity.ok("OK");
        } catch (IOException e) {
            // Handle database file save failures
            logger.error("Error saving database file: {}", fileName, e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body("Error saving database file: " + e.getMessage());
        }
    }
}