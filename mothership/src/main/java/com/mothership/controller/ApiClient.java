package com.mothership.controller;

import org.springframework.web.client.RestClient;
import org.springframework.http.MediaType;
import org.springframework.http.client.HttpComponentsClientHttpRequestFactory;

import javax.net.ssl.SSLContext;
import java.security.KeyStore;
import java.security.cert.X509Certificate;

import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.apache.hc.client5.http.io.HttpClientConnectionManager;
import org.apache.hc.client5.http.ssl.SSLConnectionSocketFactory;
import org.apache.hc.client5.http.ssl.SSLConnectionSocketFactoryBuilder;
import org.apache.hc.core5.ssl.SSLContextBuilder;
import org.springframework.util.ResourceUtils;

/**
 * HTTP client utility for communicating with Dreadnought scanning services.
 * 
 * This class provides static methods for initiating scan operations on remote
 * Dreadnought instances using mTLS (mutual TLS) authentication. It handles 
 * the HTTP communication details, including SSL/TLS configuration with client
 * certificates, allowing the rest of the application to trigger scans without 
 * dealing with HTTP client configuration.
 * 
 * The Dreadnought service is expected to expose REST endpoints for:
 * - Batch host scanning at POST /api/hosts
 * - Single host scanning at GET /api/scan
 * 
 * All methods in this class are synchronous and will block until the remote
 * service responds. The actual scan operations on the Dreadnought side may
 * be asynchronous.
 * 
 * @author Maksim Ivantsov
 * @version 1.0
 */
public class ApiClient {
    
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
     * Uses JKS keystore for client certificate and JKS truststore for server certificates.
     *
     * @return RestClient configured with SSL/TLS client authentication
     * @throws RuntimeException if SSL context initialization fails
     */
    private static RestClient createSecureRestClient() {
        try {
            // Load client keystore (contains client certificate and private key)
            KeyStore clientKeyStore = KeyStore.getInstance(KEYSTORE_TYPE);
            clientKeyStore.load(
                ResourceUtils.getURL(KEYSTORE_PATH).openStream(),
                KEYSTORE_PASSWORD.toCharArray()
            );

            // Load truststore (contains trusted server certificates)
            KeyStore trustStore = KeyStore.getInstance(KEYSTORE_TYPE);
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
     * Sends a batch scan request for multiple hosts to a Dreadnought instance.
     * 
     * Initiates scanning of multiple hosts in a single request by sending a
     * POST request with the array of host identifiers in the request body.
     * The request body is sent as text/plain content type.
     * 
     * Uses mTLS for secure communication with the Dreadnought service.
     * 
     * This method blocks until the Dreadnought service responds. The response
     * is returned as a raw string, which typically contains status information
     * or an acknowledgment from the scanning service.
     * 
     * @param dreadnought the Dreadnought service address (hostname or IP, possibly with port)
     *                    Example: "dreadnought.example.com:8080" or "192.168.1.100"
     * @param hosts       array of host identifiers to scan, each representing a target host
     *                    in the infrastructure to be scanned for vulnerabilities
     * @return String response from the Dreadnought service, typically a status message
     *         or acknowledgment of the scan request
     * @throws org.springframework.web.client.RestClientException if the HTTP request fails
     *         (connection refused, timeout, non-2xx response, etc.)
     */
    public static String sendScanHosts(String dreadnought, String[] hosts){
        RestClient client = createSecureRestClient();
        
        String url = "https://"+dreadnought+"/api/hosts";

        return client.post()
                .uri(url)
                .contentType(MediaType.TEXT_PLAIN)
                .body(hosts)
                .retrieve()
                .body(String.class);
    }

    /**
     * Sends a scan request for a single host to a Dreadnought instance.
     * 
     * Initiates scanning of an individual host by sending a GET request with
     * the host identifier as a query parameter. This is the preferred method
     * for on-demand scanning of specific hosts.
     * 
     * Uses mTLS for secure communication with the Dreadnought service.
     * 
     * This method blocks until the Dreadnought service responds. The response
     * is returned as a raw string, which typically contains status information
     * or scan result acknowledgment from the scanning service.
     * 
     * Example request URL: https://dreadnought:8080/api/scan?h=webserver-01
     * 
     * @param dreadnought the Dreadnought service address (hostname or IP, possibly with port)
     *                    Example: "dreadnought.example.com:8080" or "192.168.1.100"
     * @param host        the host identifier to scan, representing a single target host
     *                    in the infrastructure to be scanned for vulnerabilities
     * @return String response from the Dreadnought service, typically a status message
     *         or acknowledgment of the scan request
     * @throws org.springframework.web.client.RestClientException if the HTTP request fails
     *         (connection refused, timeout, non-2xx response, etc.)
     */
    public static String scanHost(String dreadnought, String host){
        RestClient client = createSecureRestClient();
        
        String url = "https://"+dreadnought+"/api/scan?h="+host;

        return client.get()
                .uri(url)
                .retrieve()
                .body(String.class);
    }

    /**
     * Alternative method using environment variables for keystore paths.
     * Can be used instead of hardcoded paths for more flexible configuration.
     *
     * Environment variables:
     * - CLIENT_KEYSTORE_PATH: path to client keystore (default: classpath:client-keystore.jks)
     * - CLIENT_KEYSTORE_PASSWORD: password for client keystore (default: changeit)
     * - CLIENT_TRUSTSTORE_PATH: path to truststore (default: classpath:client-truststore.jks)
     * - CLIENT_TRUSTSTORE_PASSWORD: password for truststore (default: changeit)
     *
     * @return RestClient configured with SSL/TLS from environment variables
     * @throws RuntimeException if SSL context initialization fails
     */
    private static RestClient createSecureRestClientFromEnv() {
        try {
            String keystorePath = System.getenv().getOrDefault(
                "CLIENT_KEYSTORE_PATH", KEYSTORE_PATH);
            String keystorePassword = System.getenv().getOrDefault(
                "CLIENT_KEYSTORE_PASSWORD", KEYSTORE_PASSWORD);
            String truststorePath = System.getenv().getOrDefault(
                "CLIENT_TRUSTSTORE_PATH", TRUSTSTORE_PATH);
            String truststorePassword = System.getenv().getOrDefault(
                "CLIENT_TRUSTSTORE_PASSWORD", TRUSTSTORE_PASSWORD);

            // Determine keystore type based on file extension
            String keystoreType = keystorePath.endsWith(".p12") || keystorePath.endsWith(".pfx") 
                ? "PKCS12" : KEYSTORE_TYPE;

            KeyStore clientKeyStore = KeyStore.getInstance(keystoreType);
            clientKeyStore.load(
                ResourceUtils.getURL(keystorePath).openStream(),
                keystorePassword.toCharArray()
            );

            KeyStore trustStore = KeyStore.getInstance(KEYSTORE_TYPE);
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