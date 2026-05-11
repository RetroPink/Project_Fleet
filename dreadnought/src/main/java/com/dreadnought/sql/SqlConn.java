package com.dreadnought.sql;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.List;

import org.springframework.beans.factory.annotation.Value;

/**
 * Database connection manager and data access layer for the Dreadnought system.
 * Handles all PostgreSQL database operations including connecting, disconnecting,
 * and CRUD operations for hosts, images, packages, vulnerabilities, capabilities,
 * and configurations. Manages the full entity hierarchy and maintains aggregated
 * statistics through cascading updates.
 * 
 * @author Maksim Ivantsov
 * @version 1.0
 */
public class SqlConn {
    @Value("${imp.cvss}")
    float impCvss;

    @Value("${imp.epss}")
    float impEpss;


    /** JDBC connection URL for the PostgreSQL database. */
    String url;
    /** Database username for authentication. */
    String user;
    /** Database password for authentication. */
    String password;
    /** Active database connection session. */
    Connection session;

    /**
     * Constructs a new SqlConn instance with the specified connection parameters.
     * The connection is not established until connect() is called.
     *
     * @param url the JDBC connection URL
     * @param user the database username
     * @param password the database password
     */
    public SqlConn(String url, String user, String password) {
        this.url = url;
        this.user = user;
        this.password = password;
    }

    /**
     * Establishes a connection to the PostgreSQL database.
     * Loads the PostgreSQL JDBC driver and creates a connection with auto-commit disabled
     * for transactional integrity.
     *
     * @return 1 on successful connection, 0 if the driver is not found or connection fails
     */
    public int connect() {
        try {
            Class.forName("org.postgresql.Driver");
            this.session = DriverManager.getConnection(url, user, password);
            this.session.setAutoCommit(false);
            System.out.println("Connected to PostgreSQL database!");
            return 1;
        } catch (ClassNotFoundException e) {
            System.err.println("PostgreSQL JDBC Driver not found. Add .jar to classpath!");
            return 0;
        } catch (SQLException e) {
            System.err.println("Connection failed: " + e.getMessage());
            return 0;
        }
    }

    /**
     * Closes the active database connection.
     *
     * @return 1 on successful disconnection, 0 if an error occurs
     */
    public int disconnect() {
        try {
            session.close();
            System.out.println("Disconnected from PostgreSQL database!");
            return 1;
        } catch (SQLException e) {
            System.err.println("Disconnection failed: " + e.getMessage());
            return 0;
        }
    }

    /**
     * Determines if a vulnerability is considered important based on its scores.
     * A vulnerability is important if its CVSS score meets the threshold or its
     * EPSS score meets the threshold multiplied by 100 (since EPSS is stored as percentage).
     *
     * @param cvss the CVSS base score
     * @param epss the EPSS probability score (as a fraction, e.g., 0.1 for 10%)
     * @return 1 if the vulnerability is important, 0 otherwise
     */
    public int checkSev(float cvss, float epss) {
        if (cvss >= impCvss || epss >= impEpss) {
            return 1;
        }
        return 0;
    }

    /**
     * Truncates the hosts_images junction table, removing all host-image associations.
     * Typically called before rescanning to rebuild relationships from scratch.
     */
    public void resetHostsImages() {
        String sql = "TRUNCATE TABLE hosts_images";
        try {
            PreparedStatement stmt = session.prepareStatement(sql);
            stmt.execute();
        } catch (SQLException e) {
            System.err.println("resetHostsImages failed: " + e.getMessage());
        }
    }

    /**
     * Truncates the caps table, removing all capability records.
     */
    public void resetCaps() {
        String sqlCaps = "TRUNCATE TABLE caps";
        try {
            PreparedStatement stmt = session.prepareStatement(sqlCaps);
            stmt.execute();
        } catch (SQLException e) {
            System.err.println("resetCaps failed: " + e.getMessage());
        }
    }

    /**
     * Truncates the configs table, removing all configuration records.
     */
    public void resetConfs() {
        String sqlCaps = "TRUNCATE TABLE configs";
        try {
            PreparedStatement stmt = session.prepareStatement(sqlCaps);
            stmt.execute();
        } catch (SQLException e) {
            System.err.println("resetConfs failed: " + e.getMessage());
        }
    }

    /**
     * Adds a vulnerability record to the database or updates existing data if newer.
     * Creates the vulnerability if it does not exist, updates CVSS/EPSS if they differ,
     * and establishes the package-vulnerability relationship. Returns different codes
     * based on the action taken.
     *
     * @param cve the CVE identifier
     * @param pack the affected package name
     * @param cvss the CVSS base score as a string
     * @param epss the EPSS probability score as a string
     * @return 1 if new vulnerability created, 2 if existing vulnerability updated,
     *         3 if only package-vulnerability relationship added, 0 if no changes,
     *         -1 on error
     */
    public int addVuln(String cve, String pack, String cvss, String epss) {
        String selectSql = "SELECT * FROM vuls WHERE cve=?";
        
        try {
            PreparedStatement selectStmt = session.prepareStatement(selectSql);
            selectStmt.setString(1, cve);
            ResultSet rs = selectStmt.executeQuery();
            
            boolean exists = rs.next();
            
            if (!exists) {
                selectStmt.close();
                
                String insertVulsSql = "INSERT INTO vuls (cve, cvss, epss, sev) VALUES (?, ?, ?, ?)";
                PreparedStatement insertVulsStmt = session.prepareStatement(insertVulsSql);
                insertVulsStmt.setString(1, cve);
                insertVulsStmt.setString(2, cvss);
                insertVulsStmt.setString(3, epss);
                insertVulsStmt.setFloat(4, checkSev(Float.parseFloat(cvss), Float.parseFloat(epss)));
                insertVulsStmt.executeUpdate();
                insertVulsStmt.close();
                
                String insertPacksSql = "INSERT INTO packs_vuls (pack, cve) VALUES (?, ?)";
                PreparedStatement insertPacksStmt = session.prepareStatement(insertPacksSql);
                insertPacksStmt.setString(1, pack);
                insertPacksStmt.setString(2, cve);
                insertPacksStmt.executeUpdate();
                insertPacksStmt.close();
                
                session.commit();
                return 1;
                
            } else {
                String existingCvss = rs.getString("cvss");
                String existingEpss = rs.getString("epss");
                int existingSev = rs.getInt("sev");
                rs.close();
                selectStmt.close();
                
                int sev = checkSev(Float.parseFloat(cvss), Float.parseFloat(epss));
                if (!existingCvss.equals(cvss) || !existingEpss.equals(epss) || existingSev != sev) {
                    String updateSql = "UPDATE vuls SET cvss=?, epss=?, sev=? WHERE cve=?";
                    PreparedStatement updateStmt = session.prepareStatement(updateSql);
                    updateStmt.setString(1, cvss);
                    updateStmt.setString(2, epss);
                    updateStmt.setInt(3, sev);
                    updateStmt.setString(4, cve);
                    updateStmt.executeUpdate();
                    updateStmt.close();
                    
                    session.commit();
                    return 2;
                }
                String checkPackSql = "SELECT * FROM packs_vuls WHERE pack=? AND cve=?";
                PreparedStatement checkPackStmt = session.prepareStatement(checkPackSql);
                checkPackStmt.setString(1, pack);
                checkPackStmt.setString(2, cve);
                ResultSet packRs = checkPackStmt.executeQuery();
                
                if (!packRs.next()) {
                    String insertPackSql = "INSERT INTO packs_vuls (pack, cve) VALUES (?, ?)";
                    PreparedStatement insertPackStmt = session.prepareStatement(insertPackSql);
                    insertPackStmt.setString(1, pack);
                    insertPackStmt.setString(2, cve);
                    insertPackStmt.executeUpdate();
                    insertPackStmt.close();
                    
                    session.commit();
                    return 3;
                }
                
                packRs.close();
                checkPackStmt.close();
                return 0;
            }
            
        } catch (SQLException e) {
            System.err.println("addCve failed: " + e.getMessage());
            return -1;
        }
    }

    /**
     * Adds a package record and associates it with an image.
     * Creates the package if it does not exist and always establishes
     * the image-package relationship.
     *
     * @param pack the package name and version identifier
     * @param imageHash the hash of the image containing this package
     * @return 1 if new package created, 3 if only relationship added,
     *         0 if no changes needed, -1 on error
     */
    public int addPack(String pack, String imageHash) {
        String selectSql = "SELECT * FROM packs WHERE pack=?";
        
        try {
            PreparedStatement selectStmt = session.prepareStatement(selectSql);
            selectStmt.setString(1, pack);
            ResultSet rs = selectStmt.executeQuery();
            
            boolean exists = rs.next();
            
            if (!exists) {
                selectStmt.close();
                
                String insertVulsSql = "INSERT INTO packs (pack) VALUES (?)";
                PreparedStatement insertVulsStmt = session.prepareStatement(insertVulsSql);
                insertVulsStmt.setString(1, pack);
                insertVulsStmt.executeUpdate();
                insertVulsStmt.close();
                
                String insertPacksSql = "INSERT INTO images_packs (hash, pack) VALUES (?, ?)";
                PreparedStatement insertPacksStmt = session.prepareStatement(insertPacksSql);
                insertPacksStmt.setString(1, imageHash);
                insertPacksStmt.setString(2, pack);
                insertPacksStmt.executeUpdate();
                insertPacksStmt.close();
                
                session.commit();
                return 1;
                
            } else {
                String checkPackSql = "SELECT * FROM images_packs WHERE pack=? AND hash=?";
                PreparedStatement checkPackStmt = session.prepareStatement(checkPackSql);
                checkPackStmt.setString(1, pack);
                checkPackStmt.setString(2, imageHash);
                ResultSet packRs = checkPackStmt.executeQuery();
                
                if (!packRs.next()) {
                    String insertPackSql = "INSERT INTO images_packs (hash, pack) VALUES (?, ?)";
                    PreparedStatement insertPackStmt = session.prepareStatement(insertPackSql);
                    insertPackStmt.setString(1, imageHash);
                    insertPackStmt.setString(2, pack);
                    insertPackStmt.executeUpdate();
                    insertPackStmt.close();
                    
                    session.commit();
                    return 3;
                }
                
                packRs.close();
                checkPackStmt.close();
                return 0;
            }
            
        } catch (SQLException e) {
            System.err.println("addPack failed: " + e.getMessage());
            return -1;
        }
    }

    /**
     * Adds or updates an image record and establishes its relationship with a host.
     * Always inserts the host-image relationship (reset before each scan).
     * Creates a new image record if it does not exist, otherwise updates the scan timestamp.
     *
     * @param name the image name
     * @param hash the image hash identifier
     * @param host the host identifier associated with this image
     * @return 1 if new image created, 2 if existing image scan_time updated, -1 on error
     */
    public int addImage(String name, String hash, String host) {
        Timestamp currentTime = new Timestamp(System.currentTimeMillis());
        String selectSql = "SELECT * FROM images WHERE hash=?";
        
        try {
            // Always insert the host-image relationship (reset before each scan)
            String insertHostsSql = "INSERT INTO hosts_images (host, hash) VALUES (?, ?)";
            PreparedStatement insertHostsStmt = session.prepareStatement(insertHostsSql);
            insertHostsStmt.setString(1, host);
            insertHostsStmt.setString(2, hash);
            insertHostsStmt.executeUpdate();
            insertHostsStmt.close();

            // Check if the image already exists
            PreparedStatement selectStmt = session.prepareStatement(selectSql);
            selectStmt.setString(1, hash);
            ResultSet rs = selectStmt.executeQuery();
            
            boolean exists = rs.next();
            rs.close();
            selectStmt.close();
            
            if (!exists) {
                // Create new image record with null aggregated fields
                String insertImagesSql = "INSERT INTO images (hosts_count, max_mark, max_epss, name, hash, packs_count, vuln_packs_count, scan_time) VALUES (?, ?, ?, ?, ?, ?, ?, ?)";
                PreparedStatement insertImagesStmt = session.prepareStatement(insertImagesSql);
                insertImagesStmt.setNull(1, java.sql.Types.INTEGER);
                insertImagesStmt.setNull(2, java.sql.Types.DOUBLE);
                insertImagesStmt.setNull(3, java.sql.Types.DOUBLE);
                insertImagesStmt.setString(4, name);
                insertImagesStmt.setString(5, hash);
                insertImagesStmt.setNull(6, java.sql.Types.INTEGER);
                insertImagesStmt.setNull(7, java.sql.Types.INTEGER);
                insertImagesStmt.setTimestamp(8, currentTime);
                insertImagesStmt.executeUpdate();
                insertImagesStmt.close();
                
                session.commit();
                return 1;
                
            } else {
                // Update only the scan timestamp for existing images
                String updateSql = "UPDATE images SET scan_time=? WHERE hash=?";
                PreparedStatement updateStmt = session.prepareStatement(updateSql);
                updateStmt.setTimestamp(1, currentTime);
                updateStmt.setString(2, hash);
                updateStmt.executeUpdate();
                updateStmt.close();
                
                session.commit();
                return 2;
            }
            
        } catch (SQLException e) {
            System.err.println("addImage failed: " + e.getMessage());
            return -1;
        }
    }

    /**
     * Adds a host record to the database.
     * Creates the host if it does not already exist.
     *
     * @param host the host identifier
     * @param ip the IP address of the host
     * @return 1 if new host created, 0 if host already exists, -1 on error
     */
    public int addHost(String host, String ip) {
        String selectSql = "SELECT * FROM hosts WHERE host=?";
        
        try {
            PreparedStatement selectStmt = session.prepareStatement(selectSql);
            selectStmt.setString(1, host);
            ResultSet rs = selectStmt.executeQuery();
            
            boolean exists = rs.next();
            
            if (!exists) {
                selectStmt.close();
                
                String insertVulsSql = "INSERT INTO hosts (host, ip) VALUES (?, ?)";
                PreparedStatement insertVulsStmt = session.prepareStatement(insertVulsSql);
                insertVulsStmt.setString(1, host);
                insertVulsStmt.setString(2, ip);
                insertVulsStmt.executeUpdate();
                insertVulsStmt.close();
                
                session.commit();
                return 1;
                
            }
            return 0;
        } catch (SQLException e) {
            System.err.println("addHost failed: " + e.getMessage());
            return -1;
        }
    }

    /**
     * Adds container capability information for a host.
     * Parses a formatted string containing key-value pairs and inserts them
     * as a new record in the caps table.
     *
     * @param caps a formatted string with capability data, each line in "key: value" format
     * @param host the host identifier associated with these capabilities
     * @return 1 on success, 0 if insufficient values, -1 on error
     */
    public int addCaps(String caps, String host) {
        String insertCapsSql = "INSERT INTO caps (host, privileged, cap_add, user, readonly_rootfs, network, mounts, memory, cpus, pids, log) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        String[] values = caps.lines().map(line -> line.split(":", 2)[1].trim()).toArray(String[]::new);
        if (values.length >= 10) {
            try {
                PreparedStatement stmt = session.prepareStatement(insertCapsSql);
                stmt.setString(1, host);
                for (int i = 1; i <= 10; i++) {
                    stmt.setString(i + 1, values[i - 1]);
                }
                stmt.executeUpdate();
                return 1;
            } catch (SQLException e) {
                System.err.println("addCaps failed: " + e.getMessage());
                return -1;
            }
        }
        return 0;
    }

    /**
     * Adds a configuration finding for a host.
     *
     * @param host the host identifier associated with this finding
     * @param file the configuration file where the issue was found
     * @param str the specific configuration line or setting
     * @param problem the description of the problem found
     * @return 1 on success, -1 on error
     */
    public int addConfs(String host, String file, String str, String problem) {
        String insertConfSql = "INSERT INTO configs (host, file, str, problem) VALUES (?, ?, ?, ?)";
        try {
            PreparedStatement stmt = session.prepareStatement(insertConfSql);
            stmt.setString(1, host);
            stmt.setString(2, file);
            stmt.setString(3, str);
            stmt.setString(4, problem);
            stmt.executeUpdate();
            return 1;
        } catch (SQLException e) {
            System.err.println("addConfs failed: " + e.getMessage());
            return -1;
        }
    }

    /**
     * Updates the package count for all vulnerabilities in the database.
     * Counts how many packages are affected by each CVE and updates the count_packs field.
     */
    public void updateCountPacksVuln() {
        String sql = """
            UPDATE vuls 
            SET count_packs = (
                SELECT COUNT(*) 
                FROM packs_vuls 
                WHERE packs_vuls.cve = vuls.cve
            )
            """;
        try {
            PreparedStatement stmt = session.prepareStatement(sql);
            stmt.executeUpdate();
        } catch (SQLException e) {
            e.printStackTrace();
        }
    }

    /**
     * Updates the image count for a specific package.
     * Counts how many images contain this package and updates the count_images field.
     *
     * @param pack the package identifier to update
     */
    public void updateCountImagesPack(String pack) {
        String sql = """
            UPDATE packs 
            SET count_images = (
                SELECT COUNT(*) 
                FROM images_packs 
                WHERE images_packs.pack = packs.pack
            ) WHERE pack = ?
            """;
        try (PreparedStatement stmt = session.prepareStatement(sql)) {
            stmt.setString(1, pack);
            stmt.executeUpdate();
        } catch (SQLException e) {
            e.printStackTrace();
        }
    }

    /**
     * Updates the host count for a specific image.
     * Counts how many hosts contain this image and updates the count_hosts field.
     *
     * @param image the image hash to update
     */
    public void updateCountHostsImage(String image) {
        String sql = """
            UPDATE images 
            SET count_hosts = (
                SELECT COUNT(*) 
                FROM hosts_images 
                WHERE hosts_images.hash = images.hash
            ) WHERE hash = ?
            """;
        try (PreparedStatement stmt = session.prepareStatement(sql)) {
            stmt.setString(1, image);
            stmt.executeUpdate();
        } catch (SQLException e) {
            e.printStackTrace();
        }
    }

    /**
     * Calculates aggregate statistics for a package.
     * Returns the maximum CVSS, maximum EPSS, total vulnerability count,
     * and important vulnerability count for the given package.
     *
     * @param pack the package identifier
     * @return array of floats: [max_cvss, max_epss, total_count, vuln_count]
     */
    public float[] maxPack(String pack) {
        String sql = """
            SELECT 
                COALESCE(MAX(v.cvss), 0) as max_cvss,
                COALESCE(MAX(v.epss), 0) as max_epss,
                COUNT(v.cve) as total_count,
                COALESCE(SUM(CASE WHEN v.sev != 0 THEN 1 ELSE 0 END), 0) as vuln_count
            FROM vuls v
            INNER JOIN packs_vuls pv ON v.cve = pv.cve
            WHERE pv.pack = ?
            """;
        
        try (PreparedStatement stmt = session.prepareStatement(sql)) {
            stmt.setString(1, pack);
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) {
                    return new float[]{
                        rs.getFloat("max_cvss"),
                        rs.getFloat("max_epss"),
                        (float) rs.getInt("total_count"),
                        (float) rs.getInt("vuln_count")
                    };
                }
            }
        } catch (SQLException e) {
            e.printStackTrace();
        }
        return new float[]{0, 0, 0, 0};
    }

    /**
     * Calculates aggregate statistics for an image based on its packages.
     * Returns the maximum CVSS, maximum EPSS, total package count,
     * and vulnerable package count for the given image.
     *
     * @param image the image hash
     * @return array of floats: [max_cvss, max_epss, total_count, vuln_count]
     */
    public float[] maxImage(String image) {
        String sql = """
            SELECT 
                COALESCE(MAX(p.max_mark), 0) as max_cvss,
                COALESCE(MAX(p.max_epss), 0) as max_epss,
                COUNT(p.pack) as total_count,
                COALESCE(SUM(CASE WHEN p.imp_vulns != 0 THEN 1 ELSE 0 END), 0) as vuln_count
            FROM packs p
            INNER JOIN images_packs ip ON p.pack = ip.pack
            WHERE ip.hash = ?
            """;
        
        try (PreparedStatement stmt = session.prepareStatement(sql)) {
            stmt.setString(1, image);
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) {
                    return new float[]{
                        rs.getFloat("max_cvss"),
                        rs.getFloat("max_epss"),
                        (float) rs.getInt("total_count"),
                        (float) rs.getInt("vuln_count")
                    };
                }
            }
        } catch (SQLException e) {
            e.printStackTrace();
        }
        return new float[]{0, 0, 0, 0};
    }

    /**
     * Calculates aggregate statistics for a host based on its images.
     * Returns the maximum CVSS, maximum EPSS, total image count,
     * and vulnerable image count for the given host.
     *
     * @param host the host identifier
     * @return array of floats: [max_cvss, max_epss, total_count, vuln_count]
     */
    public float[] maxHost(String host) {
        String sql = """
            SELECT 
                COALESCE(MAX(i.max_mark), 0) as max_cvss,
                COALESCE(MAX(i.max_epss), 0) as max_epss,
                COUNT(i.hash) as total_count,
                COALESCE(SUM(CASE WHEN i.vuln_packs_count != 0 THEN 1 ELSE 0 END), 0) as vuln_count
            FROM images i
            INNER JOIN hosts_images hi ON i.hash = hi.hash
            WHERE hi.host = ?
            """;
        
        try (PreparedStatement stmt = session.prepareStatement(sql)) {
            stmt.setString(1, host);
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) {
                    return new float[]{
                        rs.getFloat("max_cvss"),
                        rs.getFloat("max_epss"),
                        (float) rs.getInt("total_count"),
                        (float) rs.getInt("vuln_count")
                    };
                }
            }
        } catch (SQLException e) {
            e.printStackTrace();
        }
        return new float[]{0, 0, 0, 0};
    }

    /**
     * Updates aggregate statistics for all packages in the database.
     * Recalculates vulnerability counts, max CVSS/EPSS, and important vulnerability
     * counts for every package in a single batch transaction.
     */
    public void uploadPacks() {
        updateCountPacksVuln();

        String selectSql = "SELECT pack FROM packs";
        String updateSql = """
            UPDATE packs 
            SET max_mark = ?, 
                max_epss = ?, 
                count_vulns = ?, 
                imp_vulns = ? 
            WHERE pack = ?
            """;
        
        boolean autoCommit = true;
        try {
            autoCommit = session.getAutoCommit();
            session.setAutoCommit(false);
            
            List<String> packs = new ArrayList<>();
            try (PreparedStatement selectStmt = session.prepareStatement(selectSql);
                ResultSet rs = selectStmt.executeQuery()) {
                while (rs.next()) {
                    packs.add(rs.getString("pack"));
                }
            }
            
            try (PreparedStatement updateStmt = session.prepareStatement(updateSql)) {
                for (String pack : packs) {
                    updateCountImagesPack(pack);
                    float[] data = maxPack(pack);
                    
                    updateStmt.setFloat(1, data[0]);
                    updateStmt.setFloat(2, data[1]);
                    updateStmt.setInt(3, (int) data[2]);
                    updateStmt.setInt(4, (int) data[3]);
                    updateStmt.setString(5, pack);
                    updateStmt.addBatch();
                }
                updateStmt.executeBatch();
            }
            
            session.commit();
        } catch (SQLException e) {
            try {
                session.rollback();
            } catch (SQLException ex) {
                ex.printStackTrace();
            }
            e.printStackTrace();
        } finally {
            try {
                session.setAutoCommit(autoCommit);
            } catch (SQLException e) {
                e.printStackTrace();
            }
        }
    }

    /**
     * Updates aggregate statistics for all images in the database.
     * Calls uploadPacks first to ensure package data is current, then
     * recalculates image-level statistics in a batch transaction.
     */
    public void uploadImages() {
        uploadPacks();
        
        String selectSql = "SELECT hash FROM images";
        String updateSql = """
            UPDATE images 
            SET max_mark = ?, 
                max_epss = ?, 
                packs_count = ?, 
                vuln_packs_count = ? 
            WHERE hash = ?
            """;
        
        boolean autoCommit = true;
        try {
            autoCommit = session.getAutoCommit();
            session.setAutoCommit(false);
            
            List<String> images = new ArrayList<>();
            try (PreparedStatement selectStmt = session.prepareStatement(selectSql);
                ResultSet rs = selectStmt.executeQuery()) {
                while (rs.next()) {
                    images.add(rs.getString("hash"));
                }
            }
            
            try (PreparedStatement updateStmt = session.prepareStatement(updateSql)) {
                for (String image : images) {
                    updateCountHostsImage(image);
                    float[] data = maxImage(image);
                    
                    updateStmt.setFloat(1, data[0]);
                    updateStmt.setFloat(2, data[1]);
                    updateStmt.setInt(3, (int) data[2]);
                    updateStmt.setInt(4, (int) data[3]);
                    updateStmt.setString(5, image);
                    updateStmt.addBatch();
                }
                updateStmt.executeBatch();
            }
            
            session.commit();
        } catch (SQLException e) {
            try {
                session.rollback();
            } catch (SQLException ex) {
                ex.printStackTrace();
            }
            e.printStackTrace();
        } finally {
            try {
                session.setAutoCommit(autoCommit);
            } catch (SQLException e) {
                e.printStackTrace();
            }
        }
    }

    /**
     * Updates aggregate statistics for all hosts in the database.
     * Calls uploadImages first to ensure image data is current, then
     * recalculates host-level statistics in a batch transaction.
     */
    public void uploadHosts() {
        uploadImages();
        
        String selectSql = "SELECT host FROM hosts";
        String updateSql = """
            UPDATE hosts 
            SET max_mark = ?, 
                max_epss = ?, 
                images_count = ?, 
                vuln_images_count = ? 
            WHERE host = ?
            """;
        
        boolean autoCommit = true;
        try {
            autoCommit = session.getAutoCommit();
            session.setAutoCommit(false);
            
            List<String> hosts = new ArrayList<>();
            try (PreparedStatement selectStmt = session.prepareStatement(selectSql);
                ResultSet rs = selectStmt.executeQuery()) {
                while (rs.next()) {
                    hosts.add(rs.getString("host"));
                }
            }
            
            try (PreparedStatement updateStmt = session.prepareStatement(updateSql)) {
                for (String host : hosts) {
                    float[] data = maxHost(host);
                    
                    updateStmt.setFloat(1, data[0]);
                    updateStmt.setFloat(2, data[1]);
                    updateStmt.setInt(3, (int) data[2]);
                    updateStmt.setInt(4, (int) data[3]);
                    updateStmt.setString(5, host);
                    updateStmt.addBatch();
                }
                updateStmt.executeBatch();
            }
            
            session.commit();
        } catch (SQLException e) {
            try {
                session.rollback();
            } catch (SQLException ex) {
                ex.printStackTrace();
            }
            e.printStackTrace();
        } finally {
            try {
                session.setAutoCommit(autoCommit);
            } catch (SQLException e) {
                e.printStackTrace();
            }
        }
    }

    /**
     * Updates aggregate statistics for a single host.
     * Cascades updates through the full hierarchy: packages to images to host.
     * Only recalculates data for entities related to the specified host.
     *
     * @param host the host identifier to update
     */
    public void uploadHost(String host) {
        updateImages4Host(host);
        
        String updateSql = """
            UPDATE hosts 
            SET max_mark = ?, 
                max_epss = ?, 
                images_count = ?, 
                vuln_images_count = ? 
            WHERE host = ?
            """;
        
        boolean autoCommit = true;
        try {
            autoCommit = session.getAutoCommit();
            session.setAutoCommit(false);
            
            float[] data = maxHost(host);
            
            try (PreparedStatement updateStmt = session.prepareStatement(updateSql)) {
                updateStmt.setFloat(1, data[0]);
                updateStmt.setFloat(2, data[1]);
                updateStmt.setInt(3, (int) data[2]);
                updateStmt.setInt(4, (int) data[3]);
                updateStmt.setString(5, host);
                updateStmt.executeUpdate();
            }
            
            session.commit();
        } catch (SQLException e) {
            try {
                session.rollback();
            } catch (SQLException ex) {
                ex.printStackTrace();
            }
            e.printStackTrace();
        } finally {
            try {
                session.setAutoCommit(autoCommit);
            } catch (SQLException e) {
                e.printStackTrace();
            }
        }
    }

    /**
     * Updates image statistics for all images belonging to a specific host.
     * Recursively updates packages first, then recalculates image-level aggregates.
     *
     * @param host the host identifier whose images should be updated
     */
    private void updateImages4Host(String host) {
        updateCountPacksVuln();
        
        String selectSql = """
            SELECT hi.hash 
            FROM hosts_images hi 
            WHERE hi.host = ?
            """;
        
        try (PreparedStatement stmt = session.prepareStatement(selectSql)) {
            stmt.setString(1, host);
            try (ResultSet rs = stmt.executeQuery()) {
                while (rs.next()) {
                    String imageHash = rs.getString("hash");
                    updatePacks4Image(imageHash);
                }
            }
        } catch (SQLException e) {
            e.printStackTrace();
        }
        
        String updateImageSql = """
            UPDATE images 
            SET max_mark = ?, 
                max_epss = ?, 
                packs_count = ?, 
                vuln_packs_count = ? 
            WHERE hash = ?
            """;
        
        String selectImagesSql = "SELECT hi.hash FROM hosts_images hi WHERE hi.host = ?";
        
        try (PreparedStatement selectStmt = session.prepareStatement(selectImagesSql)) {
            selectStmt.setString(1, host);
            try (ResultSet rs = selectStmt.executeQuery()) {
                try (PreparedStatement updateStmt = session.prepareStatement(updateImageSql)) {
                    while (rs.next()) {
                        String imageHash = rs.getString("hash");
                        updateCountHostsImage(imageHash);
                        float[] data = maxImage(imageHash);
                        
                        updateStmt.setFloat(1, data[0]);
                        updateStmt.setFloat(2, data[1]);
                        updateStmt.setInt(3, (int) data[2]);
                        updateStmt.setInt(4, (int) data[3]);
                        updateStmt.setString(5, imageHash);
                        updateStmt.addBatch();
                    }
                    updateStmt.executeBatch();
                }
            }
        } catch (SQLException e) {
            e.printStackTrace();
        }
    }

    /**
     * Updates package statistics for all packages belonging to a specific image.
     * Recalculates package-level aggregates including image counts and vulnerability statistics.
     *
     * @param imageHash the image hash whose packages should be updated
     */
    private void updatePacks4Image(String imageHash) {
        String selectSql = "SELECT ip.pack FROM images_packs ip WHERE ip.hash = ?";
        String updateSql = """
            UPDATE packs 
            SET max_mark = ?, 
                max_epss = ?, 
                count_vulns = ?, 
                imp_vulns = ? 
            WHERE pack = ?
            """;
        
        try (PreparedStatement selectStmt = session.prepareStatement(selectSql)) {
            selectStmt.setString(1, imageHash);
            try (ResultSet rs = selectStmt.executeQuery()) {
                try (PreparedStatement updateStmt = session.prepareStatement(updateSql)) {
                    while (rs.next()) {
                        String pack = rs.getString("pack");
                        updateCountImagesPack(pack);
                        float[] data = maxPack(pack);
                        
                        updateStmt.setFloat(1, data[0]);
                        updateStmt.setFloat(2, data[1]);
                        updateStmt.setInt(3, (int) data[2]);
                        updateStmt.setInt(4, (int) data[3]);
                        updateStmt.setString(5, pack);
                        updateStmt.addBatch();
                    }
                    updateStmt.executeBatch();
                }
            }
        } catch (SQLException e) {
            e.printStackTrace();
        }
    }

    /**
     * Executes a SELECT query with an optional parameter and returns the result as a string array.
     * Generic helper method used by the getter methods.
     *
     * @param sql the SQL query to execute
     * @param param the parameter value, or empty string to omit the WHERE clause
     * @return array of result strings from the "host" column, or empty array on error
     */
    private String[] execGet(String sql, String param) {
        try {
            PreparedStatement stmt = session.prepareStatement(sql);
            if (!param.isEmpty()) {
                stmt.setString(1, param);
            }
            ResultSet rs = stmt.executeQuery();
            
            ArrayList<String> hostsList = new ArrayList<>();
            while (rs.next()) {
                hostsList.add(rs.getString("host"));
            }
            
            rs.close();
            stmt.close();
            
            return hostsList.toArray(new String[0]);
            
        } catch (SQLException e) {
            e.printStackTrace();
            return new String[0];
        }
    }

    /**
     * Retrieves host records from the database.
     *
     * @param param specific host identifier to filter by, or empty string for all hosts
     * @return array of host record strings
     */
    public String[] getHosts(String param) {
        String sql = "SELECT * FROM hosts";
        if (!param.isEmpty()) {
            sql += " WHERE host=?";
        }
        return execGet(sql, param);
    }

    /**
     * Retrieves capability records from the database.
     *
     * @param param specific host identifier to filter by, or empty string for all records
     * @return array of capability record strings
     */
    public String[] getCaps(String param) {
        String sql = "SELECT * FROM caps";
        if (!param.isEmpty()) {
            sql += " WHERE host=?";
        }
        return execGet(sql, param);
    }

    /**
     * Retrieves configuration finding records from the database.
     *
     * @param param specific host identifier to filter by, or empty string for all records
     * @return array of configuration record strings
     */
    public String[] getConfs(String param) {
        String sql = "SELECT * FROM configs";
        if (!param.isEmpty()) {
            sql += " WHERE host=?";
        }
        return execGet(sql, param);
    }

    /**
     * Retrieves host-image relationship records from the database.
     *
     * @param param specific host identifier to filter by, or empty string for all records
     * @return array of host-image relationship strings
     */
    public String[] getHostImages(String param) {
        String sql = "SELECT * FROM hosts_images";
        if (!param.isEmpty()) {
            sql += " WHERE host=?";
        }
        return execGet(sql, param);
    }

    /**
     * Retrieves image records from the database.
     *
     * @param param specific image hash to filter by, or empty string for all images
     * @return array of image record strings
     */
    public String[] getImages(String param) {
        String sql = "SELECT * FROM images";
        if (!param.isEmpty()) {
            sql += " WHERE hash=?";
        }
        return execGet(sql, param);
    }

    /**
     * Retrieves image-package relationship records from the database.
     *
     * @param param specific image hash to filter by, or empty string for all records
     * @return array of image-package relationship strings
     */
    public String[] getImagePacks(String param) {
        String sql = "SELECT * FROM images_packs";
        if (!param.isEmpty()) {
            sql += " WHERE hash=?";
        }
        return execGet(sql, param);
    }

    /**
     * Retrieves package records from the database.
     *
     * @param param specific package identifier to filter by, or empty string for all packages
     * @return array of package record strings
     */
    public String[] getPacks(String param) {
        String sql = "SELECT * FROM packs";
        if (!param.isEmpty()) {
            sql += " WHERE pack=?";
        }
        return execGet(sql, param);
    }

    /**
     * Retrieves package-vulnerability relationship records from the database.
     *
     * @param param specific package identifier to filter by, or empty string for all records
     * @return array of package-vulnerability relationship strings
     */
    public String[] getPackVulns(String param) {
        String sql = "SELECT * FROM packs_vuls";
        if (!param.isEmpty()) {
            sql += " WHERE pack=?";
        }
        return execGet(sql, param);
    }

    /**
     * Retrieves vulnerability records from the database.
     *
     * @param param specific CVE identifier to filter by, or empty string for all vulnerabilities
     * @return array of vulnerability record strings
     */
    public String[] getVulns(String param) {
        String sql = "SELECT * FROM vuls";
        if (!param.isEmpty()) {
            sql += " WHERE cve=?";
        }
        return execGet(sql, param);
    }
}