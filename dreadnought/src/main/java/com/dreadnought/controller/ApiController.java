package com.dreadnought.controller;

import com.dreadnought.parser.*;
import com.dreadnought.K8sClient;
import com.dreadnought.Scheduler;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.logging.Level;
import java.util.logging.Logger;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.scheduling.annotation.Async;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

/**
 * REST controller that provides endpoints for orchestrating security scans.
 * Handles web crawling initiation, host distribution to crawlers, and
 * receiving scan results from Trivy, Grype, and Checkov scanners.
 * Enforces mTLS authentication via client certificate validation.
 * 
 * @author Maksim Ivantsov
 * @version 1.1
 */
@RestController
@RequestMapping("/api")
public class ApiController {
    
    private static final Logger logger = Logger.getLogger(ApiController.class.getName());
    
    private K8sClient k8sClient;
    private Scheduler scheduler;
    private Set<String> trustedCertificates;

    /**
     * Constructor-based dependency injection with trusted certificates configuration.
     * Loads trusted certificates from configuration.
     * 
     * @param k8sClient The Kubernetes client for pod management
     * @param scheduler The scheduler instance to use for managing scan tasks
     * @param trustedCerts Comma-separated list of trusted certificate SHA-256 fingerprints
     */
    public ApiController(
            K8sClient k8sClient,
            Scheduler scheduler,
            @Value("${security.trusted-certificates:}") String trustedCerts) {
        this.k8sClient = k8sClient;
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
            X509Certificate[] certs = (X509Certificate[]) request.getAttribute(
                "jakarta.servlet.request.X509Certificate");
            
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
            String subjectDN = clientCert.getSubjectX500Principal().getName();
            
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
                logger.warning("Untrusted certificate from " + subjectDN + 
                             ", fingerprint: " + fingerprint);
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
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] digest = md.digest(certificate.getEncoded());
        
        // Convert to hex string
        StringBuilder sb = new StringBuilder();
        for (byte b : digest) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    /**
     * Extracts the image name from the provided file name.
     * Currently returns the file name as-is, serving as an identity function
     * that can be extended to strip extensions or apply naming conventions.
     *
     * @param fileName the original file name from the scan result
     * @return the extracted image name
     */
    private String extractImageName(String fileName) {
        return fileName;
    }
    
    /**
     * Handles scan errors by marking the scanner as failed and checking
     * if both scanners have completed. When both scanners are done,
     * triggers result processing to handle whatever data was collected.
     *
     * @param host the host identifier associated with the scan
     * @param fileName the name of the file being scanned
     * @param scanner the scanner name that encountered the error, either "trivy" or "grype"
     */
    private void handleScanError(String host, String fileName, String scanner) {
        String imageName = extractImageName(fileName);
        String scanId = host + "_" + imageName;
        
        Scheduler.ScanContext context = scheduler.getScanContexts().get(scanId);
        if (context != null) {
            if ("trivy".equals(scanner)) {
                context.setTrivyError(true);
                context.setTrivyDone(true);
            } else {
                context.setGrypeError(true);
                context.setGrypeDone(true);
            }

            if (context.isTrivyDone() && context.isGrypeDone()) {
                scheduler.processScanResults(scanId);
            }
        }
    }

    // Add validateClientCertificate(request); to each endpoint method below:

    @Async
    public CompletableFuture<Void> webScanResults(String crawlerService, String h) {
        for (int i = 0; i < 3; i++) {
            try {
                Thread.sleep(300000);
                String resultPath = ApiClient.getResults(crawlerService, h);
                if (!resultPath.isEmpty()) {
                    scheduler.singleHost(h, resultPath);
                    break;
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        return CompletableFuture.completedFuture(null);
    }

    @GetMapping("/")
    @ResponseStatus(HttpStatus.OK)
    public void healthCheck(HttpServletRequest request) {
        validateClientCertificate(request);
    }

    @GetMapping("/scan")
    @ResponseStatus(HttpStatus.OK)
    public void webScan(
            @RequestParam(required = true) String h,
            HttpServletRequest request) {
        validateClientCertificate(request);
        String crawlerService = Scheduler.getCrawlerName(h);
        ApiClient.scanHost(crawlerService, h);
        webScanResults(crawlerService, h);
    }

    @PostMapping("/hosts")
    @ResponseStatus(HttpStatus.OK)
    public void setHosts(@RequestBody String[] hosts, HttpServletRequest request) {
        validateClientCertificate(request);
        Path filePath = Path.of("hosts.txt"); 
        try {
            Files.deleteIfExists(filePath);
            String content = String.join("\n", hosts);
            Files.writeString(filePath, content);
        } catch (IOException e) {
            e.printStackTrace();
        }

        Map<String, List<String>> hostsByCrawler = new HashMap<>();
        for (String host : hosts) {
            String[] parts = host.split("\\|");
            if (parts.length == 2) {
                String ip = parts[1].trim();
                String crawlerName = Scheduler.getCrawlerName(ip);
                hostsByCrawler.computeIfAbsent(crawlerName, k -> new ArrayList<>()).add(ip);
            }
        }
        
        for (Map.Entry<String, List<String>> entry : hostsByCrawler.entrySet()) {
            String crawlerName = entry.getKey();
            String[] ipsForCrawler = entry.getValue().toArray(new String[0]);
            ApiClient.sendScanHosts(crawlerName, ipsForCrawler);
        }
    }

    @PostMapping("/trivy/ans_file")
    @ResponseStatus(HttpStatus.OK)
    public void trivyAns(@RequestParam("file") MultipartFile file,
                         @RequestHeader("Host") String host,
                         HttpServletRequest request) {
        validateClientCertificate(request);
        try {
            k8sClient.releasePod(host);
            String fileName = file.getOriginalFilename();
            Path tempFilePath = Paths.get("/tmp/trivy/" + fileName);
            byte[] bytes = file.getBytes();
            Files.write(tempFilePath, bytes);
            String imageName = extractImageName(fileName);
            String scanId = host + "_" + imageName;
            Scheduler.ScanContext context = scheduler.getScanContexts().get(scanId);
            if (context != null) {
                context.setTrivyDone(true);
                if (context.isGrypeDone()) {
                    scheduler.processScanResults(scanId);
                }
            }
        } catch (IOException e) {
            System.out.println("Error IOException: " + e);
            handleScanError(host, file.getOriginalFilename(), "trivy");
        }
    }

    @GetMapping("/trivy/ans_error")
    @ResponseStatus(HttpStatus.OK)
    public void trivyErr(@RequestHeader("Host") String host,
                         @RequestHeader("File") String file,
                         HttpServletRequest request) {
        validateClientCertificate(request);
        k8sClient.releasePod(host);
        handleScanError(host, file, "trivy");
    }

    @PostMapping("/grype/ans_file")
    @ResponseStatus(HttpStatus.OK)
    public void grypeAns(@RequestParam("file") MultipartFile file,
                         @RequestHeader("Host") String host,
                         HttpServletRequest request) {
        validateClientCertificate(request);
        try {
            k8sClient.releasePod(host);
            String fileName = file.getOriginalFilename();
            Path tempFilePath = Paths.get("/tmp/grype/" + fileName);
            byte[] bytes = file.getBytes();
            Files.write(tempFilePath, bytes);
            String imageName = extractImageName(fileName);
            String scanId = host + "_" + imageName;
            Scheduler.ScanContext context = scheduler.getScanContexts().get(scanId);
            if (context != null) {
                context.setGrypeDone(true);
                if (context.isTrivyDone()) {
                    scheduler.processScanResults(scanId);  
                }
            }
        } catch (IOException e) {
            System.out.println("Error IOException: " + e);
            handleScanError(host, file.getOriginalFilename(), "grype");
        }
    }
    
    @GetMapping("/grype/ans_error")
    @ResponseStatus(HttpStatus.OK)
    public void grypeErr(@RequestHeader("Host") String host,
                         @RequestHeader("File") String file,
                         HttpServletRequest request) {
        validateClientCertificate(request);
        k8sClient.releasePod(host);
        handleScanError(host, file, "grype");
    }

    @PostMapping("/checkov/ans_file")
    @ResponseStatus(HttpStatus.OK)
    public void checkovAns(@RequestParam("file") MultipartFile file,
                           @RequestHeader("Host") String host,
                           HttpServletRequest request) {
        validateClientCertificate(request);
        try {
            k8sClient.releasePod(host);
            String fileName = file.getOriginalFilename();
            Path tempFilePath = Paths.get("/tmp/checkov/" + fileName);
            byte[] bytes = file.getBytes();
            Files.write(tempFilePath, bytes);
            scheduler.processScanConfs(host, fileName, 
                CheckovParsing.pars2Json("/tmp/checkov/" + fileName));
        } catch (IOException e) {
            System.out.println("Error IOException: " + e);
        }
    }

    @GetMapping("/checkov/ans_error")
    @ResponseStatus(HttpStatus.OK)
    public void checkovErr(@RequestHeader("Host") String host,
                           HttpServletRequest request) {
        validateClientCertificate(request);
        k8sClient.releasePod(host);
    }
}