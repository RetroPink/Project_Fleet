package com.grypeApi;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Main entry point for the Grype Vulnerability Scanner API application.
 * 
 * This is a Spring Boot application that provides a REST API for automated
 * vulnerability scanning of container images and filesystems. The application 
 * receives image artifacts, executes Grype security scans asynchronously, 
 * and returns vulnerability reports in JSON format through integration with 
 * a Dreadnought server for result aggregation.
 * 
 * Key features:
 * - REST API for receiving container image artifacts
 * - Asynchronous vulnerability scanning with Grype
 * - Automatic result delivery to Dreadnought server
 * - Vulnerability database management and updates
 * - Thread-safe scan execution with synchronization
 * - Comprehensive logging to both file and console
 * - Temporary file cleanup after processing
 * - Error notification system for failed scans
 * - Support for both image files and filesystem scans
 * - JSON report generation with detailed vulnerability information
 * 
 * The application is configured through environment variables for:
 * - DREADNOUGHT: URL of the result aggregation server
 * - HOSTNAME: Identifier for this service instance
 * 
 * Additional configuration can be set in application.properties for:
 * - Server port (default: 8080)
 * - Async thread pool size
 * - Logging levels and file paths
 * - File upload size limits
 * - Request timeout settings
 * 
 * @SpringBootApplication annotation enables:
 * - @Configuration: Marks this as a configuration class
 * - @EnableAutoConfiguration: Enables Spring Boot's auto-configuration
 * - @ComponentScan: Scans for components in the com.grypeApi package and subpackages
 * 
 * Dependencies:
 * - Spring Boot Starter Web: For REST API capabilities
 * - Spring Boot Starter Async: For asynchronous processing support
 * - Grype binary: Must be installed and accessible in system PATH
 * 
 * @author Maksim Ivantsov
 * @version 1.0
 * @see com.grypeApi.Controllers.ApiController
 * @see com.grypeApi.Controllers.ApiClient
 * @see com.grypeApi.ExecGrype
 */
@SpringBootApplication
public class GrypeApiApplication {
    
    /**
     * Application entry point that bootstraps the Spring Boot application context.
     * 
     * This method initializes the Spring application context, which triggers:
     * - Component scanning and dependency injection for all Grype API components
     * - Auto-configuration of embedded web server (Tomcat by default)
     * - Registration of REST API endpoints for scan operations
     * - Configuration of async task executor for background scan processing
     * - Setting up the dual logging framework (file and console)
     * - Initialization of ExecGrype service with Grype command validation
     * - Preparation of temporary file storage in /tmp directory
     * 
     * The application will continue running and listening for HTTP requests
     * until it receives a shutdown signal (SIGTERM, SIGINT, or equivalent), 
     * at which point:
     * - In-progress scans will be completed or safely interrupted
     * - Temporary image files will be cleaned up from /tmp
     * - Generated JSON report files will be removed
     * - Logger resources and file handlers will be properly released
     * - Active HTTP connections will be gracefully closed
     * 
     * Successful startup indicators in logs:
     * - Spring Boot version and banner displayed
     * - "Tomcat started on port(s): [port]" message
     * - Async task executor initialized confirmation
     * - Logger configuration confirmed with file handler
     * - Grype executable found and version verified in PATH
     * - Environment variables DREADNOUGHT and HOSTNAME loaded
     * 
     * Common startup issues:
     * - Missing Grype installation: "grype: command not found"
     * - Missing environment variables: DREADNOUGHT or HOSTNAME not set
     * - Port already in use: "Address already in use"
     * - Insufficient permissions for /tmp directory
     * - Insufficient disk space for log files
     * 
     * @param args Command line arguments passed to the application.
     *             Can be used to override application properties or
     *             pass Spring Boot specific arguments:
     *             - --server.port=9090 (change default port)
     *             - --spring.servlet.multipart.max-file-size=500MB (increase upload limit)
     *             - --logging.level.com.grypeApi=DEBUG (enable debug logging)
     *             - --spring.task.execution.pool.core-size=5 (set async thread pool size)
     */
    public static void main(String[] args) {
        // Launch the Spring Boot application with Grype API configuration
        // This initialization process will:
        // 1. Create the Spring application context with Grype-specific beans
        // 2. Scan for components in the com.grypeApi package and subpackages
        // 3. Initialize the REST controllers for scan operations
        // 4. Configure async processing support for non-blocking scans
        // 5. Start the embedded Tomcat web server on configured port
        // 6. Register all API endpoints:
        //    - GET  /grype/api/         : Health check
        //    - POST /grype/api/scan/artifact : Image scanning
        //    - GET  /grype/api/info     : Grype version information
        //    - POST /grype/api/load_db  : Vulnerability database upload
        // 7. Initialize ExecGrype service and verify Grype availability
        // 8. Set up logging to both grype.log file and console output
        SpringApplication.run(GrypeApiApplication.class, args);
    }
}