package com.trivyApi;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.File;
import java.io.IOException;
import java.util.logging.FileHandler;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.logging.SimpleFormatter;

/**
 * Utility class for executing Trivy security scanner commands.
 * 
 * This class provides methods to run Trivy commands for vulnerability scanning
 * of container images. It includes comprehensive logging to both file and console,
 * error handling, and process management.
 * 
 * Features:
 * - Execute Trivy version check
 * - Perform vulnerability scans on image files
 * - Thread-safe scan operations
 * - Dual logging (file and console)
 * - Process exit code handling
 * 
 * @author Maksim Ivantsov
 * @version 1.0
 */
public class ExecTrivy {
    
    /** Logger instance for recording operations, errors, and debug information */
    private static final Logger logger = Logger.getLogger(ExecTrivy.class.getName());
    
    /**
     * Static initializer block that configures the logging system.
     * 
     * Sets up dual logging:
     * 1. File logging - all log levels are written to logs/trivy.log
     * 2. Console logging - only INFO level and above are displayed in console
     * 
     * Creates the logs directory if it doesn't exist.
     * Disables parent handlers to prevent duplicate logging.
     */
    static {
        try {
            // Create logs directory if it doesn't exist
            File logDir = new File("logs");
            if (!logDir.exists()) {
                logDir.mkdir();
            }
            
            // Configure file handler for persistent logging
            // 'true' parameter enables append mode to preserve previous logs
            FileHandler fileHandler = new FileHandler("logs/trivy.log", true);
            fileHandler.setFormatter(new SimpleFormatter());
            fileHandler.setLevel(Level.ALL);  // Log everything to file
            logger.addHandler(fileHandler);
            logger.setLevel(Level.ALL);
            
            // Disable parent handlers to prevent duplicate log entries
            logger.setUseParentHandlers(false);
            
            // Configure console handler for real-time monitoring
            java.util.logging.ConsoleHandler consoleHandler = new java.util.logging.ConsoleHandler();
            consoleHandler.setFormatter(new SimpleFormatter());
            consoleHandler.setLevel(Level.INFO);  // Only show important messages in console
            logger.addHandler(consoleHandler);
            
        } catch (IOException e) {
            // If logging configuration fails, output error to stderr
            System.err.println("Failed to configure file logging: " + e.getMessage());
        }
    }
    
    /**
     * Executes a system command and captures its output.
     * 
     * This method runs the specified command in the /tmp directory,
     * captures both standard output and error streams, and handles
     * the process exit code.
     * 
     * @param com The command string to execute (e.g., "trivy -v")
     * @return Command output as String if successful, error details if failed
     * 
     * @throws SecurityException if the security manager denies process creation
     */
    private String command(String com) {
        logger.info("Executing command: " + com);
        
        try {
            // Split command string into command and arguments for ProcessBuilder
            ProcessBuilder pd = new ProcessBuilder(com.split(" "));
            
            // Set working directory for the process
            pd.directory(new File("/tmp"));
            
            // Start the process
            Process process = pd.start();
            
            // Reader for capturing error stream (stderr)
            BufferedReader errorReader = new BufferedReader(
                new InputStreamReader(process.getErrorStream())
            );
            
            // Reader for capturing standard output stream (stdout)
            BufferedReader reader = new BufferedReader(
                new InputStreamReader(process.getInputStream())
            );

            String line;
            StringBuilder out = new StringBuilder();
            
            // Read standard output line by line
            while ((line = reader.readLine()) != null) { 
                out.append(line).append("\n");
                logger.fine(line);  // Fine-level logging for detailed output
                System.out.println(line);  // Print to console for real-time feedback
            }
            
            // Read error output line by line
            StringBuilder errorOut = new StringBuilder();
            while ((line = errorReader.readLine()) != null) {
                errorOut.append(line).append("\n");
                logger.warning("STDERR: " + line);  // Log errors as warnings
            }
            
            // Wait for process completion and get exit code
            int exitCode = process.waitFor();
            
            if (exitCode == 0) {
                // Success case - command completed without errors
                logger.info("Command completed successfully, exit code: " + exitCode);
                return out.toString();
            } else {
                // Failure case - command returned non-zero exit code
                String errorMessage = "exitCode " + String.valueOf(exitCode) + 
                                     "\nCommand out:\n" + out.toString();
                
                // Include stderr output if present
                if (errorOut.length() > 0) {
                    errorMessage += "\nError output:\n" + errorOut.toString();
                }
                
                logger.severe("Command failed with error: " + errorMessage);
                return errorMessage;
            }
            
        } catch (IOException e) {
            // Handle I/O errors during process execution
            logger.log(Level.SEVERE, "IO error while executing command: " + com, e);
            return "Error IO: " + e.getMessage() + "\n";
            
        } catch (InterruptedException e) {
            // Handle thread interruption and preserve interrupt status
            logger.log(Level.SEVERE, "Process interrupted while executing command: " + com, e);
            Thread.currentThread().interrupt();  // Restore interrupted status
            return "Error process interrupted: " + e.getMessage() + "\n";
        }
    }

    /**
     * Retrieves the installed Trivy version.
     * 
     * Executes the 'trivy -v' command and parses the output to confirm
     * the version string is present.
     * 
     * @return String containing version information if successful,
     *         or error message with output if version check fails
     */
    public String version() {
        logger.info("Requesting Trivy version");
        
        // Execute version command
        String out = command("trivy -v");
        
        // Validate that the output contains version information
        if (out.contains("Version:")) {
            logger.info("Trivy version successfully retrieved");
            return out;
        }
        
        // Version check failed
        logger.warning("Failed to get Trivy version: " + out);
        return "Error: somthing wrong\n" + out;
    }

    /**
     * Performs a security scan on the specified image file.
     * 
     * This method is synchronized to ensure thread-safe operation when
     * multiple threads attempt to run scans simultaneously.
     * 
     * The scan produces a JSON output file with vulnerability information.
     * Command flags:
     * - image: Scan a container image
     * - --input: Input file path
     * - --skip-db-update: Skip vulnerability database update for faster execution
     * - --format json: Output results in JSON format
     * - --output: Specify output file path
     * 
     * @param fileName Path to the image file to scan
     * @return Path to the generated JSON file if scan successful,
     *         or error message with details if scan failed
     */
    public synchronized String scan(String fileName) {
        logger.info("Starting scan for file: " + fileName);
        
        // Build and execute Trivy scan command
        String out = command("trivy image --input " + fileName + 
                           " --skip-db-update --format json --output " + 
                           fileName + ".json");
        
        // Check if scan completed successfully (no "Error" in output)
        if (!out.contains("Error ")) {
            logger.info("Scan completed successfully for file: " + fileName + 
                       ". Result saved to " + fileName + ".json");
            System.out.println(fileName + ".json");
            return fileName + ".json";
        } 
        
        // Scan failed - log error and return error information
        logger.severe("Scan failed for file: " + fileName + ". Details: " + out);
        System.out.println("Error : " + out);
        return "Error : " + out;
    }
}