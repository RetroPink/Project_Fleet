package com.trivyApi;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Main entry point for the Trivy Vulnerability Scanner API application.
 * 
 * This is a Spring Boot application that provides a REST API for automated
 * vulnerability scanning of container images. The application receives image
 * artifacts, executes Trivy security scans asynchronously, and returns
 * vulnerability reports in JSON format through integration with a Dreadnought
 * server for result aggregation.
 * 
 * Key features:
 * - REST API for receiving container image artifacts
 * - Asynchronous vulnerability scanning with Trivy
 * - Automatic result delivery to Dreadnought server
 * - Vulnerability database management
 * - Thread-safe scan execution
 * - Comprehensive logging to both file and console
 * - Temporary file cleanup after processing
 * - Error notification system
 * 
 * The application is configured through environment variables for:
 * - DREADNOUGHT: URL of the result aggregation server
 * - HOSTNAME: Identifier for this service instance
 * 
 * Additional configuration can be set in application.properties for:
 * - Server port
 * - Async thread pool size
 * - Logging levels
 * 
 * @SpringBootApplication annotation enables:
 * - @Configuration: Marks this as a configuration class
 * - @EnableAutoConfiguration: Enables Spring Boot's auto-configuration
 * - @ComponentScan: Scans for components in the com.trivyApi package and subpackages
 * 
 * @author Maskim Ivantsov
 * @version 1.0
 * @see com.trivyApi.Controllers.ApiController
 * @see com.trivyApi.Controllers.ApiClient
 * @see com.trivyApi.ExecTrivy
 */
@SpringBootApplication
public class TrivyApiApplication {
    
    /**
     * Application entry point that bootstraps the Spring Boot application context.
     * 
     * This method initializes the Spring application context, which triggers:
     * - Component scanning and dependency injection
     * - Auto-configuration of embedded web server (Tomcat by default)
     * - Registration of REST API endpoints
     * - Configuration of async task executor
     * - Setting up the logging framework
     * - Initialization of ExecTrivy service
     * 
     * The application will continue running and listening for HTTP requests
     * until it receives a shutdown signal, at which point:
     * - In-progress scans will be completed or interrupted
     * - Temporary files will be cleaned up
     * - Logger resources will be released
     * 
     * Successful startup indicators in logs:
     * - Spring Boot version and banner
     * - Tomcat started on port(s): [port]
     * - Async task executor initialized
     * - Logger configuration confirmed
     * 
     * @param args Command line arguments passed to the application.
     *             Can be used to override application properties or
     *             pass Spring Boot specific arguments (e.g., --server.port=8080)
     */
    public static void main(String[] args) {
        // Launch the Spring Boot application
        // This will:
        // 1. Create the application context
        // 2. Scan for components in the com.trivyApi package
        // 3. Initialize the REST controllers
        // 4. Configure async processing support
        // 5. Start the embedded web server
        // 6. Register all API endpoints for handling requests
        SpringApplication.run(TrivyApiApplication.class, args);
    }
}