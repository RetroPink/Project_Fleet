package com.mothership;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Main entry point for the Mothership application.
 * 
 * Mothership is a centralized vulnerability management and container security
 * monitoring platform. It provides:
 * 
 * - REST API for querying hosts, container images, software packages, and vulnerabilities
 * - Scheduled scanning of infrastructure through distributed Dreadnought services
 * - Database management with backup and restore capabilities
 * - Administrative configuration file management
 * - Severity threshold configuration for vulnerability classification
 * 
 * The application is built on the Spring Boot framework and uses:
 * - Spring MVC for REST API endpoints
 * - Spring Scheduling for automated scan operations
 * - PostgreSQL database for persistent storage
 * - JDBC for direct database access with manual transaction management
 * 
 * Key components:
 * - {@link com.mothership.controller.ApiWebController} : Main REST API for data queries and admin operations
 * - {@link com.mothership.controller.ApiBackController} : Database backup and restore endpoints
 * - {@link com.mothership.controller.ApiClient} : HTTP client for communicating with Dreadnought services
 * - {@link com.mothership.sql.SqlConn} : Database connection manager and query service
 * - {@link com.mothership.sql.SqlRestore} : Database restoration from CSV dump files
 * - {@link com.mothership.Scheduler} : Scheduled scan task executor
 * - {@link com.mothership.Validator} : Input validation utilities
 * 
 * Configuration:
 * Application properties should be configured in application.properties or application.yml:
 * sql.user=db_username
 * sql.password=db_password
 * sql.url=jdbc:postgresql://host:port/dbname
 * app.data.path=/path/to/data/directory
 * scan.cron=0 0 2 * * *
 * 
 * Required files in the working directory:
 * - hosts.txt : List of hosts to scan (pipe-delimited format)
 * - patterns.txt : Routing rules for Dreadnought service assignment
 * - severity.txt : CVSS and EPSS threshold values (auto-generated)
 * 
 * @author Maksim Ivantsov
 * @version 1.0
 * @see org.springframework.boot.autoconfigure.SpringBootApplication
 */
@SpringBootApplication
public class MothershipApplication {
    
    /**
     * Application entry point.
     * 
     * Bootstraps the Spring Boot application context, which:
     * 1. Scans for components in the com.mothership package and subpackages
     * 2. Configures auto-wired dependencies
     * 3. Initializes the embedded web server (Tomcat by default)
     * 4. Executes {@code @PostConstruct} initialization methods
     * 5. Starts scheduled tasks defined with {@code @Scheduled} annotations
     * 6. Begins listening for HTTP requests on configured endpoints
     * 
     * The application will continue running until the JVM process is terminated.
     * Use Ctrl+C or SIGTERM for graceful shutdown.
     * 
     * @param args command line arguments passed to the application.
     *             Standard Spring Boot arguments are supported (e.g., --server.port=8080)
     */
    public static void main(String[] args) {
        SpringApplication.run(MothershipApplication.class, args);
    }
}