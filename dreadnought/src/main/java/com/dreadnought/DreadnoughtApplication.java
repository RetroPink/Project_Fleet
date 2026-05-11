package com.dreadnought;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Main entry point for the Dreadnought security scanning application.
 * A Spring Boot application that orchestrates container and configuration
 * vulnerability scanning using Trivy, Grype, and Checkov scanners deployed
 * as Kubernetes pods.
 *
 * The application provides:
*  REST API for receiving scan results and triggering scans</li>
 * Scheduled daily full-scan cycles with parallel execution</li>
 * Database persistence of scan results with aggregate statistics</li>
 * Integration with crawler services for host discovery</li>
 * Result export and transmission to a mothership service</li>
 * 
 * @author Maksim Ivantsov
 * @version 1.0
 */
@SpringBootApplication
public class DreadnoughtApplication {
    public static void main(String[] args) {
        SpringApplication.run(DreadnoughtApplication.class, args);
    }
}