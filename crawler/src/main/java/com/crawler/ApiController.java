package com.crawler;

import org.springframework.http.*;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.beans.factory.annotation.Value;

import javax.security.cert.X509Certificate;
import java.util.*;
import java.util.concurrent.CompletableFuture;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.util.logging.Level;
import java.util.logging.Logger;
import jakarta.servlet.http.HttpServletRequest;

/**
 * REST API Controller that provides endpoints for managing Docker host security scanning.
 * 
 * This controller exposes endpoints for:
 * - Health checking
 * - Managing the list of hosts to scan
 * - Initiating scans for specific hosts
 * - Retrieving scan results
 * - Managing hash databases for image deduplication
 * 
 * All endpoints are mapped under the "/api" base path and require valid mTLS client certificates.
 * 
 * @author Maksim Ivantsov
 * @version 1.0
 */
@RestController
@RequestMapping("/api")
public class ApiController {
    /** Check host rex **/
    private static final Pattern HOST_PATTERN = Pattern.compile("^[a-zA-Z0-9]([a-zA-Z0-9\\-]{0,61}[a-zA-Z0-9])?(\\.[a-zA-Z0-9]([a-zA-Z0-9\\-]{0,61}[a-zA-Z0-9])?)*$");

    /** Logger instance for recording API operations */
    private static final Logger logger = Logger.getLogger(ApiController.class.getName());
    
    /** Reference to the scheduler component for managing scan tasks */
    private final Scheduler scheduler;
    
    /** Set of trusted certificate fingerprints loaded from configuration */
    private final Set<String> trustedCertificates;
    
    /**
     * Constructor-based dependency injection of the Scheduler component.
     * Loads trusted certificates from configuration.
     * 
     * @param scheduler The scheduler instance to use for managing scan tasks
     * @param trustedCerts Comma-separated list of trusted certificate SHA-256 fingerprints
     */
    public ApiController(
            Scheduler scheduler,
            @Value("${security.trusted-certificates:}") String trustedCerts) {
        this.scheduler = scheduler;
        this.trustedCertificates = loadTrustedCertificates(trustedCerts);
        logger.info("Loaded " + trustedCertificates.size() + " trusted certificates");
    }
    
    /**
     * Loads trusted certificate fingerprints from configuration string.
     * 
     * @param trustedCertsConfig Comma-separated SHA-256 fingerprints
     * @return Set of trusted certificate fingerprints
     */
    private Set<String> loadTrustedCertificates(String trustedCertsConfig) {
        Set<String> certs = new HashSet<>();
        if (trustedCertsConfig != null && !trustedCertsConfig.trim().isEmpty()) {
            String[] fingerprints = trustedCertsConfig.split(",");
            for (String fp : fingerprints) {
                String trimmed = fp.trim().toLowerCase().replaceAll("[^a-f0-9]", "");
                if (!trimmed.isEmpty()) {
                    certs.add(trimmed);
                    logger.fine("Added trusted certificate fingerprint: " + trimmed);
                }
            }
        }
        return certs;
    }

    /**
     * Validates the client certificate from the request.
     * Uses ResponseStatusException to return proper HTTP status codes:
     * - 401 Unauthorized: No certificate provided
     * - 403 Forbidden: Certificate expired, not yet valid, or not trusted
     * 
     * @param request The HTTP servlet request containing the client certificate
     * @throws ResponseStatusException with appropriate HTTP status code
     */
    private void validateClientCertificate(HttpServletRequest request) {
        try {
            X509Certificate[] certs = (X509Certificate[]) request.getAttribute("jakarta.servlet.request.X509Certificate");
            
            // Check if certificate is provided - 401 Unauthorized
            if (certs == null || certs.length == 0) {
                logger.warning("No client certificate provided");
                throw new ResponseStatusException(
                    HttpStatus.UNAUTHORIZED, 
                    "Client certificate required for mTLS authentication"
                );
            }
            
            // Get the first certificate (client certificate)
            X509Certificate clientCert = certs[0];
            String subjectDN = clientCert.getSubjectDN();
            
            // Check if certificate is valid (not expired) - 403 Forbidden
            try {
                clientCert.checkValidity();
            } catch (Exception e) {
                String reason = e.getMessage();
                if (e instanceof java.security.cert.CertificateExpiredException) {
                    reason = "Certificate has expired";
                } else if (e instanceof java.security.cert.CertificateNotYetValidException) {
                    reason = "Certificate is not yet valid";
                }
                logger.warning("Invalid certificate validity for " + subjectDN + ": " + reason);
                throw new ResponseStatusException(
                    HttpStatus.FORBIDDEN, 
                    "Certificate validation failed: " + reason
                );
            }
            
            // If no trusted certificates configured, allow all valid certificates
            if (trustedCertificates.isEmpty()) {
                logger.fine("No trusted certificates configured, allowing all valid certificates");
                return;
            }
            
            // Calculate certificate fingerprint for trust check
            String fingerprint = calculateCertificateFingerprint(clientCert);
            logger.fine("Client certificate fingerprint: " + fingerprint + " for " + subjectDN);
            
            // Check if the certificate is in the trusted list - 403 Forbidden
            if (!trustedCertificates.contains(fingerprint)) {
                logger.warning("Untrusted certificate from " + subjectDN + ", fingerprint: " + fingerprint);
                throw new ResponseStatusException(
                    HttpStatus.FORBIDDEN, 
                    "Certificate is not in the trusted certificates list. Subject: " + subjectDN
                );
            }
            
            logger.fine("Client certificate validated successfully: " + subjectDN);
            
        } catch (ResponseStatusException e) {
            // Re-throw ResponseStatusException to return proper HTTP status
            throw e;
        } catch (Exception e) {
            // Any other unexpected errors - 500 Internal Server Error
            logger.log(Level.SEVERE, "Unexpected error during certificate validation", e);
            throw new ResponseStatusException(
                HttpStatus.INTERNAL_SERVER_ERROR, 
                "Certificate validation error: " + e.getMessage()
            );
        }
    }
    
    /**
     * Calculates SHA-256 fingerprint of the certificate.
     * 
     * @param certificate The X509 certificate
     * @return Hexadecimal string of the SHA-256 fingerprint
     * @throws Exception if fingerprint calculation fails
     */
    private String calculateCertificateFingerprint(X509Certificate certificate) throws Exception {
        // Convert javax.security.cert.X509Certificate to java.security.cert.X509Certificate
        byte[] encoded = certificate.getEncoded();
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        java.security.cert.X509Certificate javaCert = 
            (java.security.cert.X509Certificate) cf.generateCertificate(new java.io.ByteArrayInputStream(encoded));
        
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] digest = md.digest(javaCert.getEncoded());
        
        // Convert to hex string
        StringBuilder sb = new StringBuilder();
        for (byte b : digest) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    /**
     * Health check endpoint to verify the API is running.
     * Requires valid mTLS client certificate.
     * Returns HTTP 200 OK with no body content.
     * 
     * Endpoint: GET /api/
     */
    @GetMapping("/")
    @ResponseStatus(HttpStatus.OK)
    public void healthCheck(HttpServletRequest request) {
        validateClientCertificate(request);
        logger.fine("Health check endpoint called");
    }

    /**
     * Updates the list of hosts to be scanned by replacing the hosts.txt file.
     * Requires valid mTLS client certificate.
     * 
     * This endpoint accepts a list of host addresses, deletes the existing hosts.txt
     * file, and creates a new one with the provided hosts. This affects the next
     * daily reload and provides the initial list for scanning.
     * 
     * Endpoint: POST /api/hosts/set_scan
     * 
     * @param hosts List of host addresses to set as the scan targets
     * @param request HTTP request for certificate validation
     * @return Number of hosts written to the file, or 0 if the operation failed
     */
    @PostMapping("/hosts/set_scan")
    public ResponseEntity<Map<String, Object>> setScanHosts(
            @RequestBody List<String> hosts, 
            HttpServletRequest request) {
        validateClientCertificate(request);
        for (String host : hosts) {
            if (!HOST_PATTERN.matcher(host).matches()) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, 
                    "Invalid host: " + host);
            }
        }


        logger.info("Setting scan hosts list with " + hosts.size() + " hosts");
        Path filePath = Path.of("hosts.txt"); 
        
        try {
            // Remove existing hosts file if present
            Files.deleteIfExists(filePath);
            
            // Join all hosts with newlines and write to file
            String content = String.join("\n", hosts);
            Files.writeString(filePath, content);
            
            logger.info("Successfully updated hosts.txt with " + hosts.size() + " hosts");
            
            Map<String, Object> response = new HashMap<>();
            response.put("success", true);
            response.put("hosts_count", hosts.size());
            response.put("message", "Hosts list updated successfully");
            
            return ResponseEntity.ok(response);
            
        } catch (IOException e) {
            logger.log(Level.SEVERE, "Failed to write hosts.txt file", e);
            
            Map<String, Object> response = new HashMap<>();
            response.put("success", false);
            response.put("error", "Failed to write hosts file: " + e.getMessage());
            
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(response);
        }
    }

    /**
     * Retrieves the current hosts.txt file as a downloadable resource.
     * Requires valid mTLS client certificate.
     * 
     * Returns the file as an attachment with appropriate headers for browser download.
     * If the file doesn't exist, returns HTTP 404 Not Found.
     * 
     * Endpoint: GET /api/hosts/get_scan
     * 
     * @param request HTTP request for certificate validation
     * @return ResponseEntity containing the file resource, or 404 if not found
     */
    @GetMapping("/hosts/get_scan")
    public ResponseEntity<Resource> getScanHosts(HttpServletRequest request){
        validateClientCertificate(request);
        
        logger.fine("Retrieving hosts list");
        File file = new File("hosts.txt");
        
        // Check if the file exists before attempting to serve it
        if (!file.exists()) {
            logger.warning("hosts.txt not found when attempting to retrieve");
            return ResponseEntity.notFound().build();
        }

        // Wrap the file as a Spring Resource for efficient streaming
        Resource resource = new FileSystemResource(file);

        // Set headers to indicate a file download
        HttpHeaders headers = new HttpHeaders();
        headers.add(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + file.getName() + "\"");
        
        logger.info("Serving hosts.txt file, size: " + file.length() + " bytes");

        return ResponseEntity.ok()
                .headers(headers)
                .contentLength(file.length())
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .body(resource);
    }

    /**
     * Retrieves the hash database file used for Docker image deduplication.
     * Requires valid mTLS client certificate.
     * 
     * This file contains hashes of previously saved Docker images to avoid
     * downloading the same image multiple times. Returns the file as a download
     * or 404 if it doesn't exist.
     * 
     * Endpoint: GET /api/hashs/get_hashs
     * 
     * @param request HTTP request for certificate validation
     * @return ResponseEntity containing the hash database file, or 404 if not found
     */
    @GetMapping("/hashs/get_hashs")
    public ResponseEntity<Resource> getHashBase(HttpServletRequest request){
        validateClientCertificate(request);
        
        logger.fine("Retrieving hash database");
        File file = new File("hashs.txt");
        
        // Verify file existence before serving
        if (!file.exists()) {
            logger.warning("hashs.txt not found when attempting to retrieve");
            return ResponseEntity.notFound().build();
        }

        Resource resource = new FileSystemResource(file);

        // Configure download headers
        HttpHeaders headers = new HttpHeaders();
        headers.add(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + file.getName() + "\"");
        
        logger.info("Serving hashs.txt file, size: " + file.length() + " bytes");

        return ResponseEntity.ok()
                .headers(headers)
                .contentLength(file.length())
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .body(resource);
    }

    /**
     * Initiates a scan for a specific host.
     * Requires valid mTLS client certificate.
     * 
     * This endpoint adds the specified host to the scan queue with high priority (0).
     * The scan will be processed asynchronously by the scheduler's worker threads.
     * Priority 0 ensures this manually requested scan will be processed before
     * any automatically loaded hosts (which have priority 1).
     * 
     * Endpoint: POST /api/scan?h={hostname}
     * 
     * @param h The hostname or IP address to scan (required parameter)
     * @param request HTTP request for certificate validation
     */
    @PostMapping("/scan")
    public ResponseEntity<Map<String, Object>> scanHost(
            @RequestParam(required = true) String h, 
            HttpServletRequest request){
        validateClientCertificate(request);
        if (!HOST_PATTERN.matcher(h).matches()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid host");
        }
        logger.info("Scan request received for host: " + h);
        
        // Add to queue with priority 0 (highest priority) for immediate processing
        scheduler.addTask(h, 0);
        logger.info("Host " + h + " added to scan queue with priority 0");
        
        Map<String, Object> response = new HashMap<>();
        response.put("success", true);
        response.put("host", h);
        response.put("message", "Scan initiated for host: " + h);
        
        return ResponseEntity.ok(response);
    }

    /**
     * Retrieves the scan results for a specific host.
     * Requires valid mTLS client certificate.
     * 
     * Returns the compressed tar.gz archive containing all scan data for the
     * specified host. The file is scheduled for automatic deletion 5 seconds
     * after the response is sent to manage disk space.
     * 
     * The asynchronous deletion is performed using CompletableFuture to avoid
     * blocking the response thread while still ensuring cleanup occurs.
     * 
     * Endpoint: GET /api/get_results?h={hostname}
     * 
     * @param h The hostname to retrieve results for (required parameter)
     * @param request HTTP request for certificate validation
     * @return ResponseEntity with the results file, or 404 if not found
     */
    @GetMapping("/get_results")
    public ResponseEntity<Resource> getScanResults(
            @RequestParam(required = true) String h, 
            HttpServletRequest request) {
        validateClientCertificate(request);
        
        logger.info("Results requested for host: " + h);
        
        // Results are stored in /tmp/ with the hostname as the filename
        if (!HOST_PATTERN.matcher(h).matches()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid host");
        }
    
        Path tmpDir = Path.of("/tmp/").toRealPath();
        Path filePath = tmpDir.resolve(h + ".tar.gz").normalize();
        
        if (!filePath.startsWith(tmpDir)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Access denied");
        }
    
        File file = filePath.toFile();
        
        // Return 404 if the scan results haven't been generated yet
        if (!file.exists()) {
            logger.warning("Results file not found for host: " + h + " at path: " + file.getAbsolutePath());
            return ResponseEntity.notFound().build();
        }

        Resource resource = new FileSystemResource(file);

        // Configure response headers for file download
        HttpHeaders headers = new HttpHeaders();
        headers.add(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + file.getName() + "\"");
        
        logger.info("Serving results file for host " + h + ", size: " + file.length() + " bytes");
        
        // Schedule asynchronous file deletion after a 5-second delay
        // This allows the client time to download the file before cleanup
        CompletableFuture.runAsync(() -> {
            try {
                // Wait 5 seconds to ensure the file has been served
                Thread.sleep(5000);
                if (file.exists()) {
                    boolean deleted = file.delete();
                    if (deleted) {
                        logger.info("Successfully deleted temporary file for host: " + h);
                    } else {
                        logger.warning("Failed to delete temporary file for host: " + h);
                    }
                }
            } catch (InterruptedException e) {
                // Restore the interrupt status
                Thread.currentThread().interrupt();
                logger.warning("File deletion task interrupted for host: " + h);
            }
        });

        return ResponseEntity.ok()
                .headers(headers)
                .contentLength(file.length())
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .body(resource);
    }
}