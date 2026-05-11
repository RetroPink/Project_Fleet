package com.grypeApi.Controllers;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.FileSystemResource;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.MultipartBodyBuilder;
import org.springframework.web.client.RestClient;

/**
 * HTTP client utility for communicating with the Dreadnought server from Grype service.
 * 
 * This class provides static methods for sending Grype scan results and error
 * notifications to a remote Dreadnought server. It supports two types of
 * communication:
 * 
 * 1. File uploads - Sending Grype JSON scan result files via multipart/form-data
 * 2. Text messages - Sending error notifications and status updates as plain text
 * 
 * The client uses Spring's RestClient for HTTP communication with comprehensive
 * error handling and logging at various levels for debugging and monitoring.
 * 
 * Logging levels used:
 * - INFO: Successful operations and important milestones
 * - DEBUG: Detailed operation parameters and response details
 * - TRACE: Full content of sent data (may contain sensitive information)
 * - ERROR: Failed operations with full exception details
 * 
 * @author Maksim Ivantsov
 * @version 1.0
 */
public class ApiClient {
    
    /** Logger for tracking HTTP client operations and debugging communication issues */
    private static final Logger logger = LoggerFactory.getLogger(ApiClient.class);
    
    /**
     * Sends a file to the specified URL using multipart form data.
     * 
     * This method uploads a file (typically a Grype scan result JSON) to the
     * Dreadnought server. The file is sent as a multipart form data request
     * with the original filename preserved.
     * 
     * Request format:
     * - Method: POST
     * - Content-Type: multipart/form-data
     * - Part name: "file"
     * - Headers: Host (identifies the sending service instance)
     * 
     * @param url The target URL endpoint on the Dreadnought server
     * @param filePath Absolute path to the file that needs to be sent
     * @param fileName Original name of the file to be preserved in the request
     * @param hostName Identifier of the sending host/service instance
     * @return ResponseEntity containing the server's response status and body
     * @throws RuntimeException if the file sending fails for any reason
     */
    public static ResponseEntity<String> sendFile(String url, String filePath, String fileName, String hostName) {
        logger.info("Sending Grype scan file to URL: {}", url);
        logger.debug("File details - path: {}, name: {}, host: {}", filePath, fileName, hostName);
        
        try {
            // Create a new REST client instance for this request
            RestClient client = RestClient.create();
            
            // Build multipart form data request body
            MultipartBodyBuilder builder = new MultipartBodyBuilder();
            
            // Add file as a multipart part with the specified filename
            // FileSystemResource handles reading the file from disk
            builder.part("file", new FileSystemResource(filePath)).filename(fileName);
            
            logger.debug("Built multipart request for Grype scan file: {}", fileName);
            
            // Execute POST request with custom response handling
            ResponseEntity<String> response = client.post()
                .uri(url)                                    // Target endpoint URL
                .header("Host", hostName)                    // Identify the sending host
                .contentType(MediaType.MULTIPART_FORM_DATA)  // Set content type for file upload
                .body(builder.build())                       // Attach multipart body
                .exchange((request, response1) ->            // Custom response handler
                    ResponseEntity.status(response1.getStatusCode())  // Preserve status code
                                .body(response1.bodyTo(String.class))  // Convert body to String
                );
            
            logger.info("Grype scan file sent successfully. Response status: {}", response.getStatusCode().value());
            logger.debug("Response body: {}", response.getBody());
            
            return response;
            
        } catch (Exception e) {
            // Log complete error details for debugging failed file transfers
            logger.error("Failed to send Grype scan file to URL: {}. File: {}", url, fileName, e);
            
            // Re-throw exception to be handled by the caller
            throw e;
        }
    }

    /**
     * Sends a text message notification to the specified URL.
     * 
     * This method is typically used to send error notifications and status
     * updates from the Grype scanner to the Dreadnought server. The message 
     * is sent as plain text with additional context in custom headers.
     * 
     * Request format:
     * - Method: POST
     * - Content-Type: text/plain
     * - Headers: 
     *   - Host: Identifies the sending service instance
     *   - File: Original filename that the notification relates to
     * - Body: Plain text message content
     * 
     * @param url The target URL endpoint on the Dreadnought server
     * @param text The plain text message content to send
     * @param hostName Identifier of the sending host/service instance
     * @param fileName Original filename associated with this notification
     * @return String containing the server's response body
     * @throws RuntimeException if the text sending fails for any reason
     */
    public static String sendText(String url, String text, String hostName, String fileName) {
        logger.info("Sending Grype text notification to URL: {}", url);
        
        // Log notification details (with null-safe text length calculation)
        logger.debug("Notification details - host: {}, file: {}, text length: {}", 
            hostName, fileName, text != null ? text.length() : 0);
        
        // Trace-level logging of the complete text content
        // Note: This may log sensitive information and should be disabled in production
        logger.trace("Text content: {}", text);
        
        try {
            // Create a new REST client instance for this request
            RestClient client = RestClient.create();
        
            logger.debug("Sending POST request with Grype text body");
            
            // Execute synchronous POST request and retrieve response body
            String response = client.post()
                    .uri(url)                        // Target endpoint URL
                    .header("Host", hostName)         // Identify the sending host
                    .header("File", fileName)         // Associate with original file
                    .contentType(MediaType.TEXT_PLAIN) // Set content type for text
                    .body(text)                       // Attach text body
                    .retrieve()                       // Execute and start response retrieval
                    .body(String.class);              // Convert response body to String
            
            logger.info("Grype text notification sent successfully");
            logger.debug("Response: {}", response);
            
            return response;
            
        } catch (Exception e) {
            // Log complete error details including context information
            logger.error("Failed to send Grype text notification to URL: {}. Host: {}, File: {}", 
                url, hostName, fileName, e);
            
            // Log the failed text content at debug level for troubleshooting
            logger.debug("Failed text content: {}", text);
            
            // Re-throw exception to be handled by the caller
            throw e;
        }
    }
}