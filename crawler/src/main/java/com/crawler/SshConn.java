package com.crawler;

import com.jcraft.jsch.*;
import java.io.InputStream;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * SSH Connection handler class that provides functionality for establishing
 * SSH connections, executing remote commands, and transferring files via SFTP.
 * 
 * This class wraps the JSch library to provide a simplified interface for
 * common SSH operations including:
 * - Establishing and terminating SSH sessions
 * - Downloading files from remote servers using SFTP
 * - Executing shell commands on remote hosts
 * 
 * @author Maksim Ivantsov
 * @version 1.0
 */
public class SshConn {
    /** Logger instance for recording SSH operations and errors */
    private static final Logger logger = Logger.getLogger(SshConn.class.getName());
    
    /** Target hostname or IP address for SSH connection */
    String host;
    /** Port number for SSH connection (typically 22) */
    int port;
    /** Username for SSH authentication */
    String user;
    /** Password for SSH authentication */
    String password;
    /** Active JSch session object */
    Session session;

    /**
     * Constructs a new SSH connection handler with the specified connection parameters.
     * Note: The actual connection is not established until connect() is called.
     * 
     * @param host The hostname or IP address of the remote server
     * @param port The SSH port number (default is 22)
     * @param user The username for authentication
     * @param password The password for authentication
     */
    public SshConn(String host, int port, String user, String password){
        this.host = host;
        this.port = port;
        this.user = user;
        this.password = password;
    }

    /**
     * Establishes an SSH connection to the configured remote host.
     * 
     * This method creates a new JSch session, configures it to skip host key checking
     * (not recommended for production use), and connects with a 30-second timeout.
     * 
     * @return 1 if connection is successful, 0 if connection fails
     */
    public int connect(){
        try{
            // Initialize JSch instance for creating SSH connections
            JSch jsch = new JSch();
            
            // Create a new session with the specified credentials
            this.session = jsch.getSession(user, host, port);
            
            // Set the password for authentication
            session.setPassword(password);
            
            // Configure session properties
            java.util.Properties config = new java.util.Properties();
            // Disable strict host key checking (accepts all host keys automatically)
            // WARNING: This is insecure for production use
            config.put("StrictHostKeyChecking", "no");
            session.setConfig(config);
            
            // Establish the connection with 30-second timeout
            session.connect(30000);
            logger.info("Connected to " + host + " successfully");
            return 1;
        } catch (JSchException e) {
            // Log the connection failure with full stack trace
            logger.log(Level.SEVERE, "Connection error to " + host + ": " + e.getMessage(), e);
            return 0;
        }
    }

    /**
     * Terminates the current SSH session if it's active.
     * 
     * This method safely disconnects from the remote host and logs the action.
     * It checks for null or already disconnected sessions before attempting disconnect.
     * 
     * @return 1 if disconnect is successful, 0 if session was already inactive
     */
    public int disconnect(){
        // Check if session exists and is still connected
        if (session == null || !session.isConnected()){
            logger.warning("Attempt to disconnect inactive session for " + host);
            return 0;
        }
        // Terminate the SSH session
        session.disconnect();
        logger.info("Disconnected from " + host);
        return 1;
    }

    /**
     * Downloads a file from the remote server to a local directory using SFTP.
     * 
     * This method opens an SFTP channel over the existing SSH session and transfers
     * the specified file from the remote server to the local filesystem.
     * 
     * @param remoteFilePath Full path to the file on the remote server
     * @param localFolder Local directory where the file will be saved
     * @return 1 if download is successful, 0 if download fails, 2 if session is invalid
     */
    public int download(String remoteFilePath, String localFolder){
        // Validate that the session is active before attempting file transfer
        if (session == null || !session.isConnected()) {
            logger.warning("Cannot download file - session is null or disconnected for " + host);
            return 2;
        }
        try{
            // Open an SFTP channel for secure file transfer
            ChannelSftp channel = (ChannelSftp) session.openChannel("sftp");
            channel.connect();
            
            logger.info("Downloading file: " + remoteFilePath + " to " + localFolder);
            // Transfer the file from remote to local system
            channel.get(remoteFilePath, localFolder);
            
            // Close the SFTP channel after transfer
            channel.disconnect();
            logger.info("File downloaded successfully: " + remoteFilePath);
            return 1;
        } catch (JSchException | SftpException e) {
            // Log file transfer errors with detailed information
            logger.log(Level.SEVERE, "Error downloading file " + remoteFilePath + ": " + e.getMessage(), e);
            return 0;
        }
    }

    /**
     * Executes a shell command on the remote server and returns the output.
     * 
     * This method opens an exec channel, runs the specified command, captures both
     * standard output and error streams, and returns the complete output as a string.
     * It handles various exceptions including network issues, interruptions, and I/O errors.
     * 
     * @param command The shell command to execute on the remote host
     * @return String containing the command output (stdout + stderr), or an error message
     */
    public String execCommand(String command){
        // Verify that the session is valid before executing commands
        if (session == null || !session.isConnected()) {
            String errorMsg = "Error: session is null or disconnected for " + host;
            logger.warning(errorMsg);
            return errorMsg;
        }
        
        String out = "";  // Accumulator for command output
        Channel channel = null;  // Channel reference for cleanup in finally block
        
        try{
            // Open an exec channel for command execution
            channel = session.openChannel("exec");
            ((ChannelExec) channel).setCommand(command);
            
            // Configure input/output streams
            channel.setInputStream(null);  // No input stream needed
            ((ChannelExec) channel).setErrStream(System.err);  // Redirect errors to stderr
            
            // Get the input stream to read command output
            InputStream in = channel.getInputStream();
            channel.connect();
            
            logger.info("Executing command on " + host + ": " + command);

            // Read command output in chunks
            byte[] tmp = new byte[1024];  // Buffer for reading output
            while (true) {
                // Read available data from the stream
                while (in.available() > 0) {
                    int i = in.read(tmp, 0, 1024);
                    if (i < 0) break;  // End of stream reached
                    
                    // Convert bytes to string and append to output
                    String output = new String(tmp, 0, i);
                    out = out + output;
                    logger.fine("Command output: " + output.trim());
                }
                
                // Check if the command has completed execution
                if (channel.isClosed()) {
                    // Check for non-zero exit status indicating an error
                    if (channel.getExitStatus() != 0){
                        String exitError = "Error exit-status: " + channel.getExitStatus();
                        out = out + exitError;
                        logger.warning("Command failed on " + host + " with exit-status: " + channel.getExitStatus());
                    }
                    break;
                }
                // Wait before checking for more output
                Thread.sleep(1000);
            }
            logger.info("Command executed successfully on " + host);
            
        } catch (JSchException e) {
            // Handle SSH/JSch specific exceptions
            String errorMsg = "Error JSchException: " + e.getMessage();
            logger.log(Level.SEVERE, "JSchException on " + host + ": " + e.getMessage(), e);
            return errorMsg;
        } catch (InterruptedException e) {
            // Handle thread interruption during sleep
            String errorMsg = "Error InterruptedException: " + e.getMessage();
            logger.log(Level.SEVERE, "InterruptedException on " + host + ": " + e.getMessage(), e);
            return errorMsg;
        } catch (java.io.IOException e) {
            // Handle I/O errors when reading command output
            String errorMsg = "Error IOException: " + e.getMessage();
            logger.log(Level.SEVERE, "IOException on " + host + ": " + e.getMessage(), e);
            return errorMsg;
        } finally {
            // Ensure the channel is properly closed to free resources
            if (channel != null && channel.isConnected()) {
                channel.disconnect();
            }
        }
        return out;  // Return the complete command output
    }
}