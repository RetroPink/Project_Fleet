package com.dreadnought.sql;

import java.io.FileWriter;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;

import org.springframework.beans.factory.annotation.Value;

import jakarta.annotation.PostConstruct;

import java.util.Arrays;

/**
 * Service for dumping database contents to CSV files for backup or export purposes.
 * Supports both full database dumps and single-host dumps, organizing data into
 * separate CSV files for each entity type. Uses values from application properties
 * for database connection configuration.
 * 
 * @author Maksim Ivantsov
 * @version 1.0
 */
public class SqlDump {
    /** Database user name injected from application properties. */
    @Value("${sql.user}")
    private String user;
    
    /** Database password injected from application properties. */
    @Value("${sql.password}")
    private String password;
    
    /** JDBC connection URL injected from application properties. */
    @Value("${sql.url}")
    private String url;
    
    /** Database connection manager instance, initialized after dependency injection. */
    private SqlConn db;
    
    /**
     * Initializes the database connection after dependency injection is complete.
     * Creates a new SqlConn instance using the injected configuration values.
     */
    @PostConstruct
    public void init() {
        db = new SqlConn(url, user, password);
    }
        
    /**
     * Dumps all database records related to a specific host to CSV files.
     * Exports hosts, capabilities, configurations, images, packages, vulnerabilities,
     * and their relationships to separate files in the host dump directory.
     * Traverses the full entity hierarchy: host to images to packages to vulnerabilities.
     *
     * @param host the host identifier to dump data for
     */
    public void dumpHost(String host) {
        if (db.connect() == 1) {
            writeFile("/tmp/hostDump/Hosts.cvs", db.getHosts(host)[0]);
            writeFile("/tmp/hostDump/Caps.cvs", String.join("\n", db.getCaps(host)));
            writeFile("/tmp/hostDump/Confs.cvs", String.join("\n", db.getConfs(host)));
            String[] images = db.getHostImages(host);
            writeFile("/tmp/hostDump/HostImages.cvs", String.join("\n", images));
            for (String img : extractFirstIds(images)) {
                writeFile("/tmp/hostDump/Images.cvs", String.join("\n", db.getImages(img)));
                String[] packs = db.getImagePacks(img);
                writeFile("/tmp/hostDump/ImagePacks.cvs", String.join("\n", packs));
                for (String pack : extractFirstIds(packs)) {
                    writeFile("/tmp/hostDump/Packs.cvs", String.join("\n", db.getPacks(pack)));
                    String[] vulns = db.getPackVulns(pack);
                    writeFile("/tmp/hostDump/PackImages.cvs", String.join("\n", vulns));
                    for (String vuln : extractFirstIds(vulns)) {
                        writeFile("/tmp/hostDump/Images.cvs", String.join("\n", db.getVulns(vuln)));
                    }
                }
            }
            db.disconnect();
        }
    }

    /**
     * Dumps all database records to CSV files in the full dump directory.
     * Exports each entity type as a separate file without traversing relationships,
     * providing a complete snapshot of all hosts, capabilities, configurations,
     * images, packages, and vulnerabilities in the database.
     */
    public void dumpFull() {
        if (db.connect() == 1) {
            writeFile("/tmp/fullDump/Hosts.cvs", String.join("\n", db.getHosts("")));
            writeFile("/tmp/fullDump/Caps.cvs", String.join("\n", db.getCaps("")));
            writeFile("/tmp/fullDump/Confs.cvs", String.join("\n", db.getConfs("")));
            writeFile("/tmp/fullDump/HostImages.cvs", String.join("\n", db.getHostImages("")));
            writeFile("/tmp/fullDump/Images.cvs", String.join("\n", db.getImages("")));
            writeFile("/tmp/fullDump/ImagePack.cvs", String.join("\n", db.getImagePacks("")));
            writeFile("/tmp/fullDump/Packs.cvs", String.join("\n", db.getPacks("")));
            writeFile("/tmp/fullDump/PackVulns.cvs", String.join("\n", db.getPackVulns("")));
            writeFile("/tmp/fullDump/Vulns.cvs", String.join("\n", db.getVulns("")));
            db.disconnect();
        }
    }

    /**
     * Recursively deletes all files and subdirectories within the specified path.
     * Walks the directory tree in reverse order to ensure children are deleted
     * before their parent directories.
     *
     * @param path the directory path to reset by deleting all contents
     * @return 1 on success, 0 if an IOException occurs during the walk operation
     */
    public static int resetFolder(Path path) {
        try {
            Files.walk(path)
                .sorted(Comparator.reverseOrder()) 
                .forEach(p -> {
                    try {
                        Files.delete(p);
                    } catch (IOException e) {
                        throw new RuntimeException(e);
                    }
                });
            return 1;
        } catch (IOException e) {
            System.err.println("Error during file write: " + e.getMessage());
        }
        return 0;
    }
    
    /**
     * Extracts the first element from each comma-separated pair string in an array.
     * Useful for extracting IDs from relationship records formatted as "id,value".
     *
     * @param pairs array of strings in "id,value" format
     * @return array containing only the first element (before the comma) of each string
     */
    private static String[] extractFirstIds(String[] pairs) {
        return Arrays.stream(pairs)
                .map(s -> s.split(",")[0])
                .toArray(String[]::new);
    }

    /**
     * Appends text to a file, creating the file if it does not exist.
     * Opens the file in append mode to add new content without overwriting
     * existing data.
     *
     * @param file the path to the file to write to
     * @param text the text content to append to the file
     */
    private static void writeFile(String file, String text) {
        try (FileWriter fw = new FileWriter(file, true);
             PrintWriter pw = new PrintWriter(fw)) {
            
            pw.println(text);
            System.out.println("Text successfully appended to file");
            
        } catch (IOException e) {
            System.err.println("Error during file write: " + e.getMessage());
        }
    }
}