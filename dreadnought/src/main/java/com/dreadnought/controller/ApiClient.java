package com.dreadnought.controller;

import org.springframework.web.client.RestClient;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.KeyStore;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.apache.hc.client5.http.io.HttpClientConnectionManager;
import org.apache.hc.client5.http.ssl.SSLConnectionSocketFactory;
import org.apache.hc.client5.http.ssl.SSLConnectionSocketFactoryBuilder;
import org.apache.hc.core5.ssl.SSLContextBuilder;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.HttpComponentsClientHttpRequestFactory;
import org.springframework.http.client.MultipartBodyBuilder;
import org.springframework.util.ResourceUtils;

/**
 * Utility client for communicating with external services in the Dreadnought system.
 * Provides static methods for interacting with the mothership database, crawler services,
 * and scanner services. Handles file uploads, scan initiation, and result retrieval
 * through REST API calls with mTLS authentication.
 * 
 * @author Maksim Ivantsov
 * @version 1.0
 */
public class ApiClient {
    /** Default address of the mothership service for database operations. */
    @Value("${mothership.name}")
    static String mothership;
    
    /** Path to the keystore containing client certificate for mTLS */
    private static final String KEYSTORE_PATH = "classpath:client-keystore.jks";
    
    /** Password for the client keystore */
    private static final String KEYSTORE_PASSWORD = "changeit";
    
    /** Type of keystore (JKS, PKCS12, etc.) */
    private static final String KEYSTORE_TYPE = "JKS";
    
    /** Path to the truststore containing trusted server certificates */
    private static final String TRUSTSTORE_PATH = "classpath:client-truststore.jks";
    
    /** Password for the truststore */
    private static final String TRUSTSTORE_PASSWORD = "changeit";

    /**
     * Creates a RestClient configured with mTLS for secure communication.
     * Uses PKCS12 keystore for client certificate and JKS truststore for server certificates.
     *
     * @return RestClient configured with SSL/TLS client authentication
     * @throws RuntimeException if SSL context initialization fails
     */
    private static RestClient createSecureRestClient() {
        try {
            // Load client keystore (contains client certificate and private key)
            KeyStore clientKeyStore = KeyStore.getInstance("PKCS12");
            clientKeyStore.load(
                ResourceUtils.getURL("classpath:client-keystore.p12").openStream(),
                KEYSTORE_PASSWORD.toCharArray()
            );

            // Load truststore (contains trusted server certificates)
            KeyStore trustStore = KeyStore.getInstance(TRUSTSTORE_TYPE);
            trustStore.load(
                ResourceUtils.getURL(TRUSTSTORE_PATH).openStream(),
                TRUSTSTORE_PASSWORD.toCharArray()
            );

            // Build SSL context with both keystore and truststore
            SSLContext sslContext = SSLContextBuilder.create()
                .loadKeyMaterial(clientKeyStore, KEYSTORE_PASSWORD.toCharArray())
                .loadTrustMaterial(trustStore, null)
                .build();

            // Create SSL socket factory
            SSLConnectionSocketFactory sslSocketFactory = SSLConnectionSocketFactoryBuilder.create()
                .setSslContext(sslContext)
                .build();

            // Create connection manager with SSL configuration
            HttpClientConnectionManager connectionManager = PoolingHttpClientConnectionManagerBuilder.create()
                .setSSLSocketFactory(sslSocketFactory)
                .build();

            // Build the HTTP client with mTLS configuration
            var httpClient = HttpClients.custom()
                .setConnectionManager(connectionManager)
                .build();

            // Create and return RestClient with secure HTTP client
            return RestClient.builder()
                .requestFactory(new HttpComponentsClientHttpRequestFactory(httpClient))
                .build();
                
        } catch (Exception e) {
            throw new RuntimeException("Failed to create secure RestClient with mTLS: " + e.getMessage(), e);
        }
    }

    /**
     * Sends a file to the mothership database endpoint as a multipart upload.
     * Uses mTLS for secure communication.
     *
     * @param filePath the local path to the file to upload
     * @return a ResponseEntity containing the server's string response
     */
    public static ResponseEntity<String> sendDB(String filePath) {
        RestClient client = createSecureRestClient();
        
        String url = "https://" + mothership + "/api/db";

        MultipartBodyBuilder builder = new MultipartBodyBuilder();
        builder.part("file", new FileSystemResource(filePath));
        
        return client.post()
            .uri(url)
            .contentType(MediaType.MULTIPART_FORM_DATA)
            .body(builder.build())
            .exchange((request, response) -> 
                ResponseEntity.status(response.getStatusCode())
                            .body(response.bodyTo(String.class))
        );
    }

    /**
     * Sends a list of hosts to a specified crawler service for scanning.
     * Uses mTLS for secure communication.
     *
     * @param crawler the crawler service identifier or address
     * @param hosts array of host IP addresses or identifiers to scan
     * @return the crawler's string response confirming receipt
     */
    public static String sendScanHosts(String crawler, String[] hosts) {
        RestClient client = createSecureRestClient();
        
        String url = "https://" + crawler + "/api/hosts/set_scan";

        return client.post()
                .uri(url)
                .contentType(MediaType.TEXT_PLAIN)
                .body(hosts)
                .retrieve()
                .body(String.class);
    }

    /**
     * Initiates a scan for a single host on the specified crawler service.
     * Uses mTLS for secure communication.
     *
     * @param crawler the crawler service identifier or address
     * @param host the host IP address or identifier to scan
     * @return the crawler's string response confirming scan initiation
     */
    public static String scanHost(String crawler, String host) {
        RestClient client = createSecureRestClient();
        
        String url = "https://" + crawler + "/api/scan?h=" + host;

        return client.get()
                .uri(url)
                .retrieve()
                .body(String.class);
    }

    /**
     * Retrieves scan results from a crawler service for a specific host.
     * Uses mTLS for secure communication.
     *
     * @param crawler the crawler service identifier or address
     * @param host the host whose results are being retrieved
     * @return the local file path to the saved results archive, or empty string on failure
     */
    public static String getResults(String crawler, String host) {
        RestClient client = createSecureRestClient();
        String url = "https://" + crawler + "/api/get_results?h=" + host;
        
        Resource fileResource = client.get()
                .uri(url)
                .retrieve()
                .body(Resource.class);
        
        String fileName = "results_" + host + ".tar.gz";
        Path filePath = Path.of("/tmp", fileName);
        try {
            Files.copy(fileResource.getInputStream(), filePath, StandardCopyOption.REPLACE_EXISTING);
            return filePath.toString();
        } catch (IOException e) {
            System.out.println("Error IOException: " + e);
        }
        return "";
    }

    /**
     * Sends an artifact file to a scanner service for vulnerability analysis.
     * Uses mTLS for secure communication.
     *
     * @param scanner the scanner service identifier or address
     * @param filePath the local path to the artifact file to scan
     * @param fileName the name to assign to the uploaded file
     * @return a ResponseEntity containing the scanner's string response
     */
    public static ResponseEntity<String> scanArtifact(String scanner, String filePath, String fileName) {
        RestClient client = createSecureRestClient();
        
        String url = "https://" + scanner + "/api/scan/artifact";

        MultipartBodyBuilder builder = new MultipartBodyBuilder();
        builder.part("file", new FileSystemResource(filePath)).filename(fileName);
        
        return client.post()
            .uri(url)
            .contentType(MediaType.MULTIPART_FORM_DATA)
            .body(builder.build())
            .exchange((request, response) -> 
                ResponseEntity.status(response.getStatusCode())
                            .body(response.bodyTo(String.class))
        );
    }

    /**
     * Alternative method using environment variables for keystore paths.
     * Can be used instead of hardcoded paths for more flexible configuration.
     *
     * @return RestClient configured with SSL/TLS from environment variables
     */
    private static RestClient createSecureRestClientFromEnv() {
        try {
            String keystorePath = System.getenv().getOrDefault(
                "CLIENT_KEYSTORE_PATH", "classpath:client-keystore.p12");
            String keystorePassword = System.getenv().getOrDefault(
                "CLIENT_KEYSTORE_PASSWORD", KEYSTORE_PASSWORD);
            String truststorePath = System.getenv().getOrDefault(
                "CLIENT_TRUSTSTORE_PATH", TRUSTSTORE_PATH);
            String truststorePassword = System.getenv().getOrDefault(
                "CLIENT_TRUSTSTORE_PASSWORD", TRUSTSTORE_PASSWORD);

            KeyStore clientKeyStore = KeyStore.getInstance("PKCS12");
            clientKeyStore.load(
                ResourceUtils.getURL(keystorePath).openStream(),
                keystorePassword.toCharArray()
            );

            KeyStore trustStore = KeyStore.getInstance(TRUSTSTORE_TYPE);
            trustStore.load(
                ResourceUtils.getURL(truststorePath).openStream(),
                truststorePassword.toCharArray()
            );

            SSLContext sslContext = SSLContextBuilder.create()
                .loadKeyMaterial(clientKeyStore, keystorePassword.toCharArray())
                .loadTrustMaterial(trustStore, null)
                .build();

            SSLConnectionSocketFactory sslSocketFactory = SSLConnectionSocketFactoryBuilder.create()
                .setSslContext(sslContext)
                .build();

            HttpClientConnectionManager connectionManager = PoolingHttpClientConnectionManagerBuilder.create()
                .setSSLSocketFactory(sslSocketFactory)
                .build();

            var httpClient = HttpClients.custom()
                .setConnectionManager(connectionManager)
                .build();

            return RestClient.builder()
                .requestFactory(new HttpComponentsClientHttpRequestFactory(httpClient))
                .build();
                
        } catch (Exception e) {
            throw new RuntimeException("Failed to create secure RestClient: " + e.getMessage(), e);
        }
    }
}