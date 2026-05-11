package com.mothership.controller;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.HashSet;
import java.util.Set;
import java.util.logging.Level;
import java.util.logging.Logger;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

import com.mothership.sql.SqlRestore;

import jakarta.annotation.PostConstruct;
import jakarta.servlet.http.HttpServletRequest;

/**
 * REST API controller for database backup and restore operations.
 * 
 * This controller provides endpoints for database restoration from SQL dump files.
 * It handles the complete lifecycle of the restore operation:
 * 1. Receiving the SQL dump file via multipart upload
 * 2. Creating a temporary file to store the uploaded content
 * 3. Executing the database restore using SqlRestore service
 * 4. Cleaning up temporary files after the operation
 * 
 * The controller manages its own database connection lifecycle through the
 * SqlRestore instance, which is initialized once after dependency injection.
 * 
 * Security considerations:
 * - This endpoint performs a full database restoration, which will overwrite
 *   all existing data. Appropriate access controls should be implemented
 *   at the infrastructure level.
 * - File size limits should be configured through Spring's multipart settings
 *   to prevent excessive memory usage.
 * - mTLS authentication ensures only trusted clients with valid certificates
 *   can access this endpoint. Certificate validation includes expiration check
 *   and fingerprint verification against configured trusted certificates.
 * 
 * @author Maksim Ivantsov
 * @version 1.1
 */
@RestController
@RequestMapping("/api")
public class ApiBackController {
    
    private static final Logger logger = Logger.getLogger(ApiBackController.class.getName());
    
    /** Database user name injected from application properties */
    @Value("${sql.user}")
    private String user;
    
    /** Database password injected from application properties */
    @Value("${sql.password}")
    private String password;
    
    /** JDBC connection URL injected from application properties */
    @Value("${sql.url}")
    private String url;

    /** 
     * Database restoration manager instance, initialized after dependency injection.
     * This instance is reused across all requests and handles the database connection
     * lifecycle for restore operations.
     */
    private SqlRestore db;
    
    /** 
     * Set of trusted certificate fingerprints for mTLS authentication.
     * Loaded from configuration property 'security.trusted-certificates'.
     * If empty, all valid certificates are accepted.
     */
    private Set<String> trustedCertificates;

    /**
     * Constructor-based initialization of trusted certificates.
     * Loads trusted certificate fingerprints from configuration.
     * 
     * @param trustedCerts Comma-separated list of trusted certificate SHA-256 fingerprints
     */
    public ApiBackController(
            @Value("${security.trusted-certificates:}") String trustedCerts) {
        this.trustedCertificates = loadTrustedCertificates(trustedCerts);
        logger.info("Loaded " + trustedCertificates.size() + " trusted certificates for backup controller");
    }

    /**
     * Initializes the database restoration manager after bean construction.
     * 
     * Called automatically by the Spring container after all dependencies are injected.
     * Creates a new SqlRestore instance configured with the database connection
     * parameters from application properties.
     * 
     * The SqlRestore instance is responsible for:
     * - Managing database connections
     * - Executing SQL restoration commands
     * - Handling transaction management during restore
     */
    @PostConstruct
    public void init() {
        db = new SqlRestore(url, user, password);
    }

    /**
     * Loads trusted certificate fingerprints from configuration string.
     * 
     * @param trustedCertsConfig Comma-separated SHA-256 fingerprints
     * @return Set of trusted certificate fingerprints (normalized to lowercase hex)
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
            (java.security.cert.X509Certificate) cf.generateCertificate(new ByteArrayInputStream(encoded));
        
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
     * Restores the database from an uploaded SQL dump file.
     * 
     * This endpoint receives a database dump file through multipart file upload,
     * saves it temporarily to the filesystem, and executes a full database restore
     * operation. After the restore is completed (successfully or with error),
     * the temporary file is automatically deleted.
     * 
     * mTLS Authentication:
     * - Requires valid client certificate (401 if missing)
     * - Validates certificate expiration (403 if expired or not yet valid)
     * - Verifies certificate fingerprint against trusted list (403 if not trusted)
     * - If no trusted certificates configured, accepts all valid certificates
     * 
     * The restore operation:
     * 1. Validates mTLS client certificate
     * 2. Validates that the uploaded file is not empty
     * 3. Creates a temporary file with prefix "db_restore_" and suffix ".sql"
     * 4. Transfers the uploaded content to the temporary file
     * 5. Executes the full database restore using SqlRestore
     * 6. Cleans up the temporary file
     * 
     * Response messages:
     * - Success: "Database restored successfully" (200 OK)
     * - Empty file: "file is empty" (400 Bad Request)
     * - Missing certificate: "Client certificate required" (401 Unauthorized)
     * - Invalid/expired certificate: "Certificate validation failed" (403 Forbidden)
     * - Untrusted certificate: "Certificate is not in trusted list" (403 Forbidden)
     * - Processing error: "Error processing file: {error details}" (500 Internal Server Error)
     * 
     * Warning: This operation performs a complete database restoration, which will
     * overwrite all existing data in the target database. Use with caution and
     * ensure proper backups are in place before performing this operation.
     * 
     * @param file the SQL dump file to restore from (required, multipart/form-data)
     *             Expected format: SQL text file containing database dump commands
     *             The file must not be empty
     * @param request the HTTP servlet request, used for mTLS certificate validation
     * @return ResponseEntity with a status message:
     *         200 OK on successful restore
     *         400 Bad Request if the file is empty
     *         401 Unauthorized if no client certificate provided
     *         403 Forbidden if certificate is invalid or not trusted
     *         500 Internal Server Error if there's an error processing the file
     * @throws IOException if there are issues with temporary file creation or deletion
     * @see SqlRestore#restoreFull(String) for details on the restore implementation
     */
    @PostMapping("/db")
    public ResponseEntity<String> receiveDB(
            @RequestParam("file") MultipartFile file,
            HttpServletRequest request) {
        
        // Validate mTLS client certificate first
        validateClientCertificate(request);
        
        if (file.isEmpty()) {
            return ResponseEntity.badRequest()
                    .body("file is empty");
        }
        
        try {
            Path tempFile = Files.createTempFile("db_restore_", ".sql");
            
            file.transferTo(tempFile.toFile());
            
            db.restoreFull(tempFile.toString());
            
            Files.deleteIfExists(tempFile);
            
            return ResponseEntity.ok("Database restored successfully");
            
        } catch (IOException e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body("Error processing file: " + e.getMessage());
        }
    }

}