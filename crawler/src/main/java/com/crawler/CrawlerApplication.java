package com.crawler;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Main entry point for the Docker Host Security Crawler application.
 * 
 * This is a Spring Boot application that provides automated security auditing
 * of Docker hosts. The application connects to remote hosts via SSH, collects
 * security-relevant information about Docker configurations, containers, and
 * images, and makes the results available through a REST API.
 * 
 * Key features:
 * - Automated scanning of multiple Docker hosts
 * - Collection of Docker configuration files (Dockerfile, docker-compose)
 * - Docker image inventory with hash-based deduplication
 * - Container security configuration auditing (privileges, capabilities, mounts)
 * - REST API for managing scans and retrieving results
 * - Scheduled daily host list reloading
 * - Concurrent scanning with configurable thread pool
 * - Priority-based task queuing
 * 
 * The application is configured through application.properties with settings for:
 * - SSH credentials (user, password, port)
 * - Number of worker threads for concurrent scanning
 * - Cron expression for daily host list reload
 * 
 * @SpringBootApplication annotation enables:
 * - @Configuration: Marks this as a configuration class
 * - @EnableAutoConfiguration: Enables Spring Boot's auto-configuration
 * - @ComponentScan: Scans for components in the com.crawler package and subpackages
 * 
 * @author Maksim Ivantsov
 * @version 1.0
 * @see Scheduler
 * @see AuditingHost
 * @see ApiController
 * @see SshConn
 */
@SpringBootApplication
public class CrawlerApplication {
    
    /**
     * Application entry point that bootstraps the Spring Boot application context.
     * 
     * This method initializes the Spring application context, which triggers:
     * - Component scanning and dependency injection
     * - Auto-configuration of embedded web server (Tomcat by default)
     * - Registration of scheduled tasks
     * - Execution of @PostConstruct methods
     * - Setting up the REST API endpoints
     * 
     * The application will continue running until it receives a shutdown signal,
     * at which point @PreDestroy methods will be called for graceful cleanup.
     * 
     * @param args Command line arguments passed to the application.
     *             Can be used to override application properties or
     *             pass Spring Boot specific arguments (e.g., --server.port=8080)
     */
    public static void main(String[] args) {
        // Launch the Spring Boot application
        // This will:
        // 1. Create the application context
        // 2. Scan for components in the com.crawler package
        // 3. Initialize the scheduler with worker threads
        // 4. Start the embedded web server
        // 5. Begin processing any queued scan tasks
        SpringApplication.run(CrawlerApplication.class, args);
    }
}