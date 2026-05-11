package com.mothership.sql;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Database connection manager and query service for the Mothership application.
 * 
 * This class handles all PostgreSQL database interactions including connection
 * lifecycle management and data retrieval for hosts, images, packages, vulnerabilities,
 * and configuration entities. All list queries support dynamic filtering, column-based
 * ordering, and pagination.
 * 
 * Features:
 * - Manual connection management with auto-commit disabled for transaction control
 * - Dynamic WHERE clause construction from filter parameter maps
 * - Flexible ORDER BY using positive (ASC) or negative (DESC) column indices
 * - LIMIT/OFFSET pagination with total record count returned as first result element
 * - Relationship traversal through junction tables (hosts_images, images_packs, packs_vuls)
 * - UPSERT operations (INSERT ... ON CONFLICT DO UPDATE) for all entity tables
 * - Full transaction support with manual commit/rollback
 * - Bulk data clearing for database reset operations
 * 
 * Database Schema:
 * - hosts: Container host information with aggregate vulnerability metrics
 * - images: Container image information with package and vulnerability counts
 * - packs: Software package information with vulnerability statistics
 * - vuls: CVE vulnerability records with severity scores
 * - configs: Host configuration details with detected problems
 * - caps: Container capabilities and security context
 * - hosts_images: Many-to-many relationship between hosts and images
 * - images_packs: Many-to-many relationship between images and packages
 * - packs_vuls: Many-to-many relationship between packages and vulnerabilities
 * 
 * Note: This class does not use connection pooling. The caller is responsible for
 * managing transactions via commit/rollback on the underlying Connection object.
 * Each instance maintains a single connection, so it should not be shared across
 * threads without synchronization.
 * 
 * @author Maksim Ivantsov
 * @version 1.0
 */
public class SqlConn {
    
    /** JDBC connection URL pointing to the PostgreSQL database */
    String url;
    
    /** Database user name for authentication */
    String user;
    
    /** Database password for authentication */
    String password;
    
    /** 
     * Active JDBC connection session.
     * Null if not connected. Auto-commit is disabled to allow transaction management.
     */
    Connection session;

    /**
     * Constructs a new SqlConn instance with the specified connection parameters.
     * 
     * The actual connection is not established until {@link #connect()} is called.
     * This allows for lazy initialization and explicit connection lifecycle management.
     * 
     * @param url      JDBC connection URL (e.g., jdbc:postgresql://host:port/dbname)
     * @param user     database user name for authentication
     * @param password database password for authentication
     */
    public SqlConn(String url, String user, String password) {
        this.url = url;
        this.user = user;
        this.password = password;
    }

    /**
     * Establishes a connection to the PostgreSQL database.
     * 
     * Loads the PostgreSQL JDBC driver and creates a new connection using the
     * configured URL, user, and password. Auto-commit is explicitly disabled to
     * allow the caller to manage transactions manually through {@link #commit()}
     * and {@link #rollback()}.
     * 
     * This method should be called before any database operations. It is safe to
     * call multiple times, but each call will override the previous connection.
     * 
     * @return 1 if connection was successfully established,
     *         0 if the PostgreSQL JDBC driver was not found or connection failed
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
     * Any uncommitted transactions will be rolled back by the database when the
     * connection is closed. It is recommended to explicitly commit or rollback
     * before calling this method.
     * 
     * @return 1 if disconnection was successful,
     *         0 if an error occurred during disconnection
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
     * Converts an ordering parameter into an SQL ORDER BY clause for the hosts table.
     * 
     * Maps numeric column indices to actual column names for the hosts table.
     * Negative values produce DESCENDING order, positive values produce ASCENDING order.
     * 
     * Column mapping:
     * 1 - max_mark (maximum vulnerability mark across all images)
     * 2 - max_epss (maximum EPSS score across all images)
     * 3 - seg (network segment)
     * 4 - state (host state/status)
     * 5 - host (host identifier/name)
     * 6 - sys (system type/OS)
     * 7 - admin (administrator name)
     * 8 - scan_time (timestamp of last scan)
     * default - scan_time
     * 
     * @param oo ordering parameter: positive for ASC, negative for DESC on absolute column number
     *           (1-based column indexing, e.g., -5 means "host DESC")
     * @return SQL ORDER BY clause string (e.g., "max_mark ASC" or "scan_time DESC")
     */
    private String getOrderByClauseHosts(int oo) {
        String columnName;
        int colNum = Math.abs(oo);
        
        switch (colNum) {
            case 1:  columnName = "max_mark"; break;
            case 2:  columnName = "max_epss"; break;
            case 3:  columnName = "seg"; break;
            case 4:  columnName = "state"; break;
            case 5:  columnName = "host"; break;
            case 6:  columnName = "sys"; break;
            case 7:  columnName = "admin"; break;
            case 8:  columnName = "scan_time"; break;
            default: columnName = "scan_time";
        }
        
        String direction = (oo > 0) ? "ASC" : "DESC";
        return columnName + " " + direction;
    }

    /**
     * Converts an ordering parameter into an SQL ORDER BY clause for the images table.
     * 
     * Column mapping:
     * 1 - max_mark (maximum vulnerability mark across all packages)
     * 2 - max_epss (maximum EPSS score across all packages)
     * 3 - name (image name)
     * 4 - hash (image hash identifier)
     * 5 - scan_time (timestamp of last scan)
     * default - scan_time
     * 
     * @param oo ordering parameter: positive for ASC, negative for DESC on absolute column number
     * @return SQL ORDER BY clause string (e.g., "name ASC" or "max_mark DESC")
     */
    private String getOrderByClauseImages(int oo) {
        String columnName;
        int colNum = Math.abs(oo);
        
        switch (colNum) {
            case 1:  columnName = "max_mark"; break;
            case 2:  columnName = "max_epss"; break;
            case 3:  columnName = "name"; break;
            case 4:  columnName = "hash"; break;
            case 5:  columnName = "scan_time"; break;
            default: columnName = "scan_time";
        }
        
        String direction = (oo > 0) ? "ASC" : "DESC";
        return columnName + " " + direction;
    }

    /**
     * Converts an ordering parameter into an SQL ORDER BY clause for the packs table.
     * 
     * Column mapping:
     * 1 - max_mark (maximum vulnerability mark across all vulnerabilities)
     * 2 - max_epss (maximum EPSS score across all vulnerabilities)
     * 3 - pack (package name)
     * 4 - images_count (number of images containing this package)
     * 5 - count_vulns (total number of vulnerabilities)
     * 6 - imp_vulns (number of important/critical vulnerabilities)
     * default - max_mark
     * 
     * @param oo ordering parameter: positive for ASC, negative for DESC on absolute column number
     * @return SQL ORDER BY clause string (e.g., "imp_vulns DESC" or "pack ASC")
     */
    private String getOrderByClausePacks(int oo) {
        String columnName;
        int colNum = Math.abs(oo);
        
        switch (colNum) {
            case 1:  columnName = "max_mark"; break;
            case 2:  columnName = "max_epss"; break;
            case 3:  columnName = "pack"; break;
            case 4:  columnName = "images_count"; break;
            case 5:  columnName = "count_vulns"; break;
            case 6:  columnName = "imp_vulns"; break;
            default: columnName = "max_mark";
        }
        
        String direction = (oo > 0) ? "ASC" : "DESC";
        return columnName + " " + direction;
    }

    /**
     * Converts an ordering parameter into an SQL ORDER BY clause for the vuls table.
     * 
     * Column mapping:
     * 1 - mark (vulnerability mark/score)
     * 2 - epss (Exploit Prediction Scoring System score)
     * 3 - cve (CVE identifier)
     * 4 - cvss (Common Vulnerability Scoring System score)
     * 5 - sev (severity level)
     * default - mark
     * 
     * @param oo ordering parameter: positive for ASC, negative for DESC on absolute column number
     * @return SQL ORDER BY clause string (e.g., "epss DESC" or "cve ASC")
     */
    private String getOrderByClauseVulns(int oo) {
        String columnName;
        int colNum = Math.abs(oo);
        
        switch (colNum) {
            case 1:  columnName = "mark"; break;
            case 2:  columnName = "epss"; break;
            case 3:  columnName = "cve"; break;
            case 4:  columnName = "cvss"; break;
            case 5:  columnName = "sev"; break;
            default: columnName = "mark";
        }
        
        String direction = (oo > 0) ? "ASC" : "DESC";
        return columnName + " " + direction;
    }

    /**
     * Retrieves a paginated, filtered, and sorted list of hosts from the database.
     * 
     * Executes two queries: a count query for total matching records (for pagination UI),
     * and a data query with LIMIT/OFFSET for the actual page of results.
     * 
     * Supported filter keys (all optional, combined with AND logic):
     * mc  - minimum max_mark value (DECIMAL comparison, e.g., "5.0")
     * me  - minimum max_epss value (DECIMAL comparison, e.g., "30.0")
     * seg - segment name substring match (LIKE '%value%')
     * st  - state substring match (LIKE '%value%')
     * srv - host name substring match (LIKE '%value%')
     * ss  - system name substring match (LIKE '%value%')
     * adm - admin name substring match (LIKE '%value%')
     * t   - scan_time substring match (cast to VARCHAR, LIKE '%value%')
     * ip  - IP address substring match (LIKE '%value%')
     * 
     * Return format:
     * - First element (index 0): Object[] containing total record count as String
     * - Subsequent elements: Object[] rows with columns in order:
     *   [images_count, vuln_images_count, max_mark, max_epss, seg, state, host, sys, admin, scan_time, ip]
     * 
     * All SQL parameters are properly parameterized using PreparedStatement to prevent
     * SQL injection attacks.
     * 
     * @param filters map of filter key-value pairs (null values and empty strings are ignored)
     * @param oo      ordering parameter: positive for ASC, negative for DESC on absolute column number
     * @param p       page number (1-based, must be >= 1)
     * @param s       page size (number of records per page, must be >= 1)
     * @return list of Object arrays with pagination metadata and data rows.
     *         Returns empty list (not null) on SQL error.
     */
    public List<Object[]> getHosts(Map<String, String> filters, int oo, int p, int s) {
        StringBuilder sql = new StringBuilder("SELECT * FROM hosts WHERE 1=1");
        List<String> whereConditions = new ArrayList<>();
        List<String> paramValues = new ArrayList<>();
        
        // Build WHERE conditions dynamically from provided filters
        if (filters.containsKey("mc") && !filters.get("mc").isEmpty()) {
            whereConditions.add("max_mark >= CAST(? AS DECIMAL(5,2))");
            paramValues.add(filters.get("mc"));
        }
        if (filters.containsKey("me") && !filters.get("me").isEmpty()) {
            whereConditions.add("max_epss >= CAST(? AS DECIMAL(5,2))");
            paramValues.add(filters.get("me"));
        }
        if (filters.containsKey("seg") && !filters.get("seg").isEmpty()) {
            whereConditions.add("seg LIKE CONCAT('%', ?, '%')");
            paramValues.add(filters.get("seg"));
        }
        if (filters.containsKey("st") && !filters.get("st").isEmpty()) {
            whereConditions.add("state LIKE CONCAT('%', ?, '%')");
            paramValues.add(filters.get("st"));
        }
        if (filters.containsKey("srv") && !filters.get("srv").isEmpty()) {
            whereConditions.add("host LIKE CONCAT('%', ?, '%')");
            paramValues.add(filters.get("srv"));
        }
        if (filters.containsKey("ss") && !filters.get("ss").isEmpty()) {
            whereConditions.add("sys LIKE CONCAT('%', ?, '%')");
            paramValues.add(filters.get("ss"));
        }
        if (filters.containsKey("adm") && !filters.get("adm").isEmpty()) {
            whereConditions.add("admin LIKE CONCAT('%', ?, '%')");
            paramValues.add(filters.get("adm"));
        }
        if (filters.containsKey("t") && !filters.get("t").isEmpty()) {
            whereConditions.add("CAST(scan_time AS VARCHAR) LIKE CONCAT('%', ?, '%')");
            paramValues.add(filters.get("t"));
        }
        if (filters.containsKey("ip") && !filters.get("ip").isEmpty()) {
            whereConditions.add("ip LIKE CONCAT('%', ?, '%')");
            paramValues.add(filters.get("ip"));
        }
        
        // Append all conditions to the base query
        for (String condition : whereConditions) {
            sql.append(" AND ").append(condition);
        }
        
        // Add ordering and pagination
        String orderBy = getOrderByClauseHosts(oo);
        sql.append(" ORDER BY ").append(orderBy);
        
        int offset = (p - 1) * s;
        sql.append(" LIMIT ? OFFSET ?");
        
        System.out.println(sql);
        List<Object[]> out = new ArrayList<>();
        
        try {
            // Execute count query to get total matching records (for pagination UI)
            StringBuilder countSql = new StringBuilder("SELECT COUNT(*) AS total FROM hosts WHERE 1=1");
            for (String condition : whereConditions) {
                countSql.append(" AND ").append(condition);
            }
            
            PreparedStatement countStmt = session.prepareStatement(countSql.toString());
            for (int i = 0; i < paramValues.size(); i++) {
                countStmt.setString(i + 1, paramValues.get(i));
            }
            
            ResultSet countRs = countStmt.executeQuery();
            int totalCount = 0;
            if (countRs.next()) {
                totalCount = countRs.getInt("total");
            }
            countRs.close();
            countStmt.close();
            
            // Execute the main data query
            PreparedStatement pstmt = session.prepareStatement(sql.toString());
            
            int paramIndex = 1;
            for (String value : paramValues) {
                pstmt.setString(paramIndex++, value);
            }
            
            pstmt.setInt(paramIndex++, s);
            pstmt.setInt(paramIndex++, offset);
            
            ResultSet rs = pstmt.executeQuery();
            while (rs.next()) {
                out.add(new Object[]{
                    rs.getObject("images_count"),
                    rs.getObject("vuln_images_count"),
                    rs.getObject("max_mark"),
                    rs.getObject("max_epss"),
                    rs.getString("seg"),
                    rs.getString("state"),
                    rs.getString("host"),
                    rs.getString("sys"),
                    rs.getString("admin"),
                    rs.getTimestamp("scan_time"),
                    rs.getString("ip")
                });
            }
            
            // Prepend total count as the first element for pagination support
            out.add(0, new Object[]{String.valueOf(totalCount)});
            
            rs.close();
            pstmt.close();
            
            return out;
            
        } catch (SQLException e) {
            System.err.println("getHosts failed: " + e.getMessage());
            return new ArrayList<>();
        }
    }

    /**
     * Retrieves a paginated, filtered, and sorted list of container images from the database.
     * 
     * Supported filter keys:
     * mc  - minimum max_mark value (DECIMAL comparison)
     * me  - minimum max_epss value (DECIMAL comparison)
     * img - image name substring match (LIKE '%value%')
     * h   - hash substring match (LIKE '%value%')
     * t   - scan_time substring match (cast to VARCHAR, LIKE '%value%')
     * 
     * Return format:
     * - First element (index 0): Object[] containing total record count as String
     * - Data rows: [hosts_count, max_mark, max_epss, name, hash, packs_count, vuln_packs_count, scan_time]
     * 
     * @param filters map of filter key-value pairs (null/empty values are ignored)
     * @param oo      ordering parameter: positive for ASC, negative for DESC
     * @param p       page number (1-based)
     * @param s       page size (records per page)
     * @return list of Object arrays with pagination metadata and image data rows
     */
    public List<Object[]> getImages(Map<String, String> filters, int oo, int p, int s) {
        StringBuilder sql = new StringBuilder("SELECT * FROM images WHERE 1=1");
        List<String> whereConditions = new ArrayList<>();
        List<String> paramValues = new ArrayList<>();
        
        if (filters.containsKey("mc") && !filters.get("mc").isEmpty()) {
            whereConditions.add("max_mark >= CAST(? AS DECIMAL(5,2))");
            paramValues.add(filters.get("mc"));
        }
        if (filters.containsKey("me") && !filters.get("me").isEmpty()) {
            whereConditions.add("max_epss >= CAST(? AS DECIMAL(5,2))");
            paramValues.add(filters.get("me"));
        }
        if (filters.containsKey("img") && !filters.get("img").isEmpty()) {
            whereConditions.add("name LIKE CONCAT('%', ?, '%')");
            paramValues.add(filters.get("img"));
        }
        if (filters.containsKey("h") && !filters.get("h").isEmpty()) {
            whereConditions.add("hash LIKE CONCAT('%', ?, '%')");
            paramValues.add(filters.get("h"));
        }
        if (filters.containsKey("t") && !filters.get("t").isEmpty()) {
            whereConditions.add("CAST(scan_time AS VARCHAR) LIKE CONCAT('%', ?, '%')");
            paramValues.add(filters.get("t"));
        }
        
        for (String condition : whereConditions) {
            sql.append(" AND ").append(condition);
        }
        
        String orderBy = getOrderByClauseImages(oo);
        sql.append(" ORDER BY ").append(orderBy);
        
        int offset = (p - 1) * s;
        sql.append(" LIMIT ? OFFSET ?");
        
        System.out.println(sql);
        List<Object[]> out = new ArrayList<>();
        
        try {
            StringBuilder countSql = new StringBuilder("SELECT COUNT(*) AS total FROM images WHERE 1=1");
            for (String condition : whereConditions) {
                countSql.append(" AND ").append(condition);
            }
            
            PreparedStatement countStmt = session.prepareStatement(countSql.toString());
            for (int i = 0; i < paramValues.size(); i++) {
                countStmt.setString(i + 1, paramValues.get(i));
            }
            
            ResultSet countRs = countStmt.executeQuery();
            int totalCount = 0;
            if (countRs.next()) {
                totalCount = countRs.getInt("total");
            }
            countRs.close();
            countStmt.close();
            
            PreparedStatement pstmt = session.prepareStatement(sql.toString());
            
            int paramIndex = 1;
            for (String value : paramValues) {
                pstmt.setString(paramIndex++, value);
            }
            
            pstmt.setInt(paramIndex++, s);
            pstmt.setInt(paramIndex++, offset);
            
            ResultSet rs = pstmt.executeQuery();
            while (rs.next()) {
                out.add(new Object[]{
                    rs.getObject("hosts_count"),
                    rs.getObject("max_mark"),
                    rs.getObject("max_epss"),
                    rs.getString("name"),
                    rs.getString("hash"),
                    rs.getObject("packs_count"),
                    rs.getObject("vuln_packs_count"),
                    rs.getTimestamp("scan_time")
                });
            }
            
            out.add(0, new Object[]{String.valueOf(totalCount)});
            
            rs.close();
            pstmt.close();
            
            return out;
            
        } catch (SQLException e) {
            System.err.println("getImages failed: " + e.getMessage());
            return new ArrayList<>();
        }
    }

    /**
     * Retrieves a paginated, filtered, and sorted list of software packages from the database.
     * 
     * Supported filter keys:
     * mc  - minimum max_mark value (DECIMAL comparison)
     * me  - minimum max_epss value (DECIMAL comparison)
     * pck - package name substring match (LIKE '%value%')
     * 
     * Return format:
     * - First element: total count as String
     * - Data rows: [images_count, max_mark, max_epss, pack, count_vulns, imp_vulns]
     * 
     * @param filters map of filter key-value pairs
     * @param oo      ordering parameter: positive for ASC, negative for DESC
     * @param p       page number (1-based)
     * @param s       page size
     * @return list of Object arrays with pagination metadata and package data rows
     */
    public List<Object[]> getPacks(Map<String, String> filters, int oo, int p, int s) {
        StringBuilder sql = new StringBuilder("SELECT * FROM packs WHERE 1=1");
        List<String> whereConditions = new ArrayList<>();
        List<String> paramValues = new ArrayList<>();
        
        if (filters.containsKey("mc") && !filters.get("mc").isEmpty()) {
            whereConditions.add("max_mark >= CAST(? AS DECIMAL(5,2))");
            paramValues.add(filters.get("mc"));
        }
        if (filters.containsKey("me") && !filters.get("me").isEmpty()) {
            whereConditions.add("max_epss >= CAST(? AS DECIMAL(5,2))");
            paramValues.add(filters.get("me"));
        }
        if (filters.containsKey("pck") && !filters.get("pck").isEmpty()) {
            whereConditions.add("pack LIKE CONCAT('%', ?, '%')");
            paramValues.add(filters.get("pck"));
        }
        
        for (String condition : whereConditions) {
            sql.append(" AND ").append(condition);
        }
        
        String orderBy = getOrderByClausePacks(oo);
        sql.append(" ORDER BY ").append(orderBy);
        
        int offset = (p - 1) * s;
        sql.append(" LIMIT ? OFFSET ?");
        
        System.out.println(sql);
        List<Object[]> out = new ArrayList<>();
        
        try {
            StringBuilder countSql = new StringBuilder("SELECT COUNT(*) AS total FROM packs WHERE 1=1");
            for (String condition : whereConditions) {
                countSql.append(" AND ").append(condition);
            }
            
            PreparedStatement countStmt = session.prepareStatement(countSql.toString());
            for (int i = 0; i < paramValues.size(); i++) {
                countStmt.setString(i + 1, paramValues.get(i));
            }
            
            ResultSet countRs = countStmt.executeQuery();
            int totalCount = 0;
            if (countRs.next()) {
                totalCount = countRs.getInt("total");
            }
            countRs.close();
            countStmt.close();
            
            PreparedStatement pstmt = session.prepareStatement(sql.toString());
            
            int paramIndex = 1;
            for (String value : paramValues) {
                pstmt.setString(paramIndex++, value);
            }
            
            pstmt.setInt(paramIndex++, s);
            pstmt.setInt(paramIndex++, offset);
            
            ResultSet rs = pstmt.executeQuery();
            while (rs.next()) {
                out.add(new Object[]{
                    rs.getObject("images_count"),
                    rs.getObject("max_mark"),
                    rs.getObject("max_epss"),
                    rs.getString("pack"),
                    rs.getObject("count_vulns"),
                    rs.getObject("imp_vulns")
                });
            }
            
            out.add(0, new Object[]{String.valueOf(totalCount)});
            
            rs.close();
            pstmt.close();
            
            return out;
            
        } catch (SQLException e) {
            System.err.println("getPacks failed: " + e.getMessage());
            return new ArrayList<>();
        }
    }

    /**
     * Retrieves a paginated, filtered, and sorted list of vulnerabilities (CVEs) from the database.
     * 
     * Supported filter keys:
     * mc   - minimum mark value (DECIMAL comparison)
     * me   - minimum epss value (DECIMAL comparison)
     * c    - CVE identifier substring match (LIKE '%value%')
     * sev  - minimum severity value (DECIMAL comparison)
     * 
     * Return format:
     * - First element: total count as String
     * - Data rows: [packs_count, mark, epss, cve, sev]
     * 
     * Note: The cvss parameter in filters is not used in this implementation.
     * Use mc (mark) for numerical comparisons on vulnerability scores.
     * 
     * @param filters map of filter key-value pairs
     * @param oo      ordering parameter: positive for ASC, negative for DESC
     * @param p       page number (1-based)
     * @param s       page size
     * @return list of Object arrays with pagination metadata and vulnerability data rows
     */
    public List<Object[]> getCve(Map<String, String> filters, int oo, int p, int s) {
        StringBuilder sql = new StringBuilder("SELECT * FROM vuls WHERE 1=1");
        List<String> whereConditions = new ArrayList<>();
        List<String> paramValues = new ArrayList<>();
        
        if (filters.containsKey("mc") && !filters.get("mc").isEmpty()) {
            whereConditions.add("mark >= CAST(? AS DECIMAL(5,2))");
            paramValues.add(filters.get("mc"));
        }
        if (filters.containsKey("me") && !filters.get("me").isEmpty()) {
            whereConditions.add("epss >= CAST(? AS DECIMAL(5,2))");
            paramValues.add(filters.get("me"));
        }
        if (filters.containsKey("c") && !filters.get("c").isEmpty()) {
            whereConditions.add("cve LIKE CONCAT('%', ?, '%')");
            paramValues.add(filters.get("c"));
        }
        if (filters.containsKey("sev") && !filters.get("sev").isEmpty()) {
            whereConditions.add("sev >= ?");
            paramValues.add(filters.get("sev"));
        }
        
        for (String condition : whereConditions) {
            sql.append(" AND ").append(condition);
        }
        
        String orderBy = getOrderByClauseVulns(oo);
        sql.append(" ORDER BY ").append(orderBy);
        
        int offset = (p - 1) * s;
        sql.append(" LIMIT ? OFFSET ?");
        
        System.out.println(sql);
        List<Object[]> out = new ArrayList<>();
        
        try {
            StringBuilder countSql = new StringBuilder("SELECT COUNT(*) AS total FROM vuls WHERE 1=1");
            for (String condition : whereConditions) {
                countSql.append(" AND ").append(condition);
            }
            
            PreparedStatement countStmt = session.prepareStatement(countSql.toString());
            for (int i = 0; i < paramValues.size(); i++) {
                countStmt.setString(i + 1, paramValues.get(i));
            }
            
            ResultSet countRs = countStmt.executeQuery();
            int totalCount = 0;
            if (countRs.next()) {
                totalCount = countRs.getInt("total");
            }
            countRs.close();
            countStmt.close();
            
            PreparedStatement pstmt = session.prepareStatement(sql.toString());
            
            int paramIndex = 1;
            for (String value : paramValues) {
                pstmt.setString(paramIndex++, value);
            }
            
            pstmt.setInt(paramIndex++, s);
            pstmt.setInt(paramIndex++, offset);
            
            ResultSet rs = pstmt.executeQuery();
            while (rs.next()) {
                out.add(new Object[]{
                    rs.getObject("packs_count"),
                    rs.getObject("mark"),
                    rs.getObject("epss"),
                    rs.getString("cve"),
                    rs.getObject("sev")
                });
            }
            
            out.add(0, new Object[]{String.valueOf(totalCount)});
            
            rs.close();
            pstmt.close();
            
            return out;
            
        } catch (SQLException e) {
            System.err.println("getCve failed: " + e.getMessage());
            return new ArrayList<>();
        }
    }

    /**
     * Retrieves configuration data for a specific host.
     * 
     * Queries the configs table for the given host identifier and returns
     * the first matching record. The configs table stores configuration file
     * content and detected problems for each host.
     * 
     * Returned fields in order: [host, file, str, problem]
     * - host: host identifier
     * - file: configuration file name/path
     * - str: configuration content string (can be large text)
     * - problem: detected configuration problems or issues
     * 
     * @param host the host identifier to look up (exact match)
     * @return Object array with config data [host, file, str, problem],
     *         or null if no config found for the given host or on SQL error
     */
    public Object[] getConfigsByHost(String host) {
        String sql = "SELECT * FROM configs WHERE host = ?";
        
        try {
            PreparedStatement pstmt = session.prepareStatement(sql);
            pstmt.setString(1, host);
            
            ResultSet rs = pstmt.executeQuery();
            Object[] result = null;
            
            if (rs.next()) {
                result = new Object[]{
                    rs.getString("host"),
                    rs.getString("file"),
                    rs.getObject("str"),
                    rs.getString("problem")
                };
            }
            
            rs.close();
            pstmt.close();
            
            return result;
            
        } catch (SQLException e) {
            System.err.println("getConfigsByHost failed: " + e.getMessage());
            return null;
        }
    }

    /**
     * Retrieves container capabilities and security context data for a specific host.
     * 
     * Queries the caps table and returns comprehensive details about container
     * security settings including privileges, capabilities, user context,
     * filesystem permissions, network configuration, resource limits, and logging.
     * 
     * Returned fields in order: [host, privileged, cap_add, user, readonly_rootfs,
     *                            network, mounts, memory, cpus, pids, log]
     * - host: host identifier
     * - privileged: whether container runs in privileged mode
     * - cap_add: added Linux capabilities
     * - user: user context the container runs as
     * - readonly_rootfs: whether root filesystem is read-only
     * - network: network mode/configuration
     * - mounts: volume mounts configuration
     * - memory: memory limit
     * - cpus: CPU limit
     * - pids: PID limit
     * - log: logging configuration
     * 
     * @param host the host identifier to look up (exact match)
     * @return Object array with capabilities data, or null if not found or on SQL error
     */
    public Object[] getCapsByHost(String host) {
        String sql = "SELECT * FROM caps WHERE host = ?";
        
        try {
            PreparedStatement pstmt = session.prepareStatement(sql);
            pstmt.setString(1, host);
            
            ResultSet rs = pstmt.executeQuery();
            Object[] result = null;
            
            if (rs.next()) {
                result = new Object[]{
                    rs.getString("host"),
                    rs.getObject("privileged"),
                    rs.getString("cap_add"),
                    rs.getString("user"),
                    rs.getObject("readonly_rootfs"),
                    rs.getString("network"),
                    rs.getString("mounts"),
                    rs.getString("memory"),
                    rs.getString("cpus"),
                    rs.getString("pids"),
                    rs.getString("log")
                };
            }
            
            rs.close();
            pstmt.close();
            
            return result;
            
        } catch (SQLException e) {
            System.err.println("getCapsByHost failed: " + e.getMessage());
            return null;
        }
    }

    /**
     * Universal method for retrieving related entities through junction tables.
     * 
     * This method provides a generic way to traverse many-to-many relationships
     * in any direction. It supports all entity relationships:
     * - Hosts ↔ Images (via hosts_images)
     * - Images ↔ Packages (via images_packs)
     * - Packages ↔ Vulnerabilities (via packs_vuls)
     * 
     * The method dynamically constructs JOIN queries based on the relationship type
     * and applies any specified filters to the target table. Results are paginated
     * and sorted according to the provided parameters.
     * 
     * Supported relationship types:
     * - "host_images"    : get all images on a specific host
     * - "image_hosts"    : get all hosts running a specific image
     * - "image_packs"    : get all packages in a specific image
     * - "pack_images"    : get all images containing a specific package
     * - "pack_vuls"      : get all vulnerabilities for a specific package
     * - "vul_packs"      : get all packages affected by a specific vulnerability
     * 
     * Supported filter keys (applied to target table):
     * - mc: minimum max_mark value
     * - me: minimum max_epss value
     * - has_vulns: if "true", only returns records with vulnerabilities
     * 
     * @param relationType relationship direction identifier (e.g., "host_images")
     * @param sourceId     source entity identifier (host name, image hash, package name, or CVE)
     * @param filters      additional filters to apply to the target table (may be null or empty)
     * @param oo           ordering parameter: positive for ASC, negative for DESC
     * @param p            page number (1-based)
     * @param s            page size (records per page)
     * @return list of Object arrays with pagination metadata and related entity data.
     *         Returns empty list for unknown relation types or on SQL error.
     */
    public List<Object[]> getRelated(String relationType, String sourceId, 
                                    Map<String, String> filters, int oo, int p, int s) {
        
        // Look up the table/key configuration for this relationship type
        RelationConfig config = getRelationConfig(relationType);
        if (config == null) {
            System.err.println("Unknown relation type: " + relationType);
            return new ArrayList<>();
        }
        
        // Build the base SQL query with JOIN
        StringBuilder sql = new StringBuilder();
        sql.append("SELECT DISTINCT t.* FROM ").append(config.targetTable).append(" t ");
        sql.append("INNER JOIN ").append(config.joinTable).append(" j ");
        sql.append("ON t.").append(config.targetKey).append(" = j.").append(config.joinTargetKey).append(" ");
        sql.append("WHERE j.").append(config.joinSourceKey).append(" = ? ");
        
        List<String> paramValues = new ArrayList<>();
        paramValues.add(sourceId);
        
        // Append filter conditions for the target table
        if (filters != null) {
            addFilters(sql, filters, config.targetTable, paramValues);
        }
        
        // Append ordering clause
        String orderBy = getOrderByClause(config.targetTable, oo);
        sql.append("ORDER BY t.").append(orderBy).append(" ");
        
        // Append pagination
        int offset = (p - 1) * s;
        sql.append("LIMIT ? OFFSET ?");
        
        System.out.println("Executing: " + sql);
        List<Object[]> out = new ArrayList<>();
        
        try {
            // Build and execute count query for total matching records
            StringBuilder countSql = new StringBuilder();
            countSql.append("SELECT COUNT(DISTINCT t.").append(config.targetKey).append(") AS total ");
            countSql.append("FROM ").append(config.targetTable).append(" t ");
            countSql.append("INNER JOIN ").append(config.joinTable).append(" j ");
            countSql.append("ON t.").append(config.targetKey).append(" = j.").append(config.joinTargetKey).append(" ");
            countSql.append("WHERE j.").append(config.joinSourceKey).append(" = ? ");
            
            // Copy filter conditions into the count query
            String countSqlStr = countSql.toString();
            if (filters != null && !filters.isEmpty()) {
                int fromIndex = sql.indexOf("AND");
                if (fromIndex > 0) {
                    int toIndex = sql.indexOf("ORDER BY");
                    if (toIndex > fromIndex) {
                        countSqlStr += " " + sql.substring(fromIndex, toIndex);
                    }
                }
            }
            
            PreparedStatement countStmt = session.prepareStatement(countSqlStr);
            int paramIdx = 1;
            countStmt.setString(paramIdx++, sourceId);
            for (int i = 1; i < paramValues.size(); i++) {
                countStmt.setString(paramIdx++, paramValues.get(i));
            }
            
            ResultSet countRs = countStmt.executeQuery();
            int totalCount = 0;
            if (countRs.next()) {
                totalCount = countRs.getInt("total");
            }
            countRs.close();
            countStmt.close();
            
            // Execute the main data query
            PreparedStatement pstmt = session.prepareStatement(sql.toString());
            paramIdx = 1;
            pstmt.setString(paramIdx++, sourceId);
            for (int i = 1; i < paramValues.size(); i++) {
                pstmt.setString(paramIdx++, paramValues.get(i));
            }
            pstmt.setInt(paramIdx++, s);
            pstmt.setInt(paramIdx++, offset);
            
            ResultSet rs = pstmt.executeQuery();
            while (rs.next()) {
                out.add(extractRowData(rs, config.targetTable));
            }
            
            // Prepend total count as the first element
            out.add(0, new Object[]{String.valueOf(totalCount)});
            
            rs.close();
            pstmt.close();
            
            return out;
            
        } catch (SQLException e) {
            System.err.println("getRelated failed: " + e.getMessage());
            return new ArrayList<>();
        }
    }

    /**
     * Internal class holding relationship traversal configuration.
     * 
     * Encapsulates the table and column names needed to construct a JOIN query
     * between source and target entities through a junction table. This avoids
     * hardcoding relationship logic in multiple places and enables the generic
     * {@link #getRelated} method.
     */
    private static class RelationConfig {
        /** Table to select data from (target table) */
        String targetTable;
        /** Junction table linking source and target entities */
        String joinTable;
        /** Primary key column in target table */
        String targetKey;
        /** Foreign key in junction table referencing target table */
        String joinTargetKey;
        /** Foreign key in junction table referencing source entity */
        String joinSourceKey;
        
        /**
         * Creates a new relationship configuration.
         * 
         * @param targetTable    table to select data from (e.g., "images")
         * @param joinTable      junction table (e.g., "hosts_images")
         * @param targetKey      primary key in target table (e.g., "hash")
         * @param joinTargetKey  foreign key in junction table to target (e.g., "hash")
         * @param joinSourceKey  foreign key in junction table to source (e.g., "host")
         */
        RelationConfig(String targetTable, String joinTable, String targetKey, 
                    String joinTargetKey, String joinSourceKey) {
            this.targetTable = targetTable;
            this.joinTable = joinTable;
            this.targetKey = targetKey;
            this.joinTargetKey = joinTargetKey;
            this.joinSourceKey = joinSourceKey;
        }
    }

    /**
     * Resolves a relationship type string to its table/key configuration.
     * 
     * Maps human-readable relationship type identifiers to the specific tables
     * and columns required to perform the JOIN traversal. Each relationship type
     * represents a direction through a junction table.
     * 
     * Relationship mappings:
     * - host_images: hosts → images via hosts_images (host → hash)
     * - image_hosts: images → hosts via hosts_images (hash → host)
     * - image_packs: images → packages via images_packs (hash → pack)
     * - pack_images: packages → images via images_packs (pack → hash)
     * - pack_vuls: packages → vulnerabilities via packs_vuls (pack → cve)
     * - vul_packs: vulnerabilities → packages via packs_vuls (cve → pack)
     * 
     * @param relationType relationship type identifier string
     * @return RelationConfig for the given type, or null if unrecognized
     */
    private RelationConfig getRelationConfig(String relationType) {
        switch (relationType) {
            case "host_images":
                return new RelationConfig("images", "hosts_images", "hash", "hash", "host");
            case "image_hosts":
                return new RelationConfig("hosts", "hosts_images", "host", "host", "hash");
            case "image_packs":
                return new RelationConfig("packs", "images_packs", "pack", "pack", "hash");
            case "pack_images":
                return new RelationConfig("images", "images_packs", "hash", "hash", "pack");
            case "pack_vuls":
                return new RelationConfig("vuls", "packs_vuls", "cve", "cve", "pack");
            case "vul_packs":
                return new RelationConfig("packs", "packs_vuls", "pack", "pack", "cve");
            default:
                return null;
        }
    }

    /**
     * Appends WHERE filter conditions to a SQL query being built.
     * 
     * Dynamically adds filter clauses based on the provided filter map.
     * Only applies filters for keys that exist in the map and have non-empty values.
     * All values are properly parameterized using PreparedStatement placeholders
     * to prevent SQL injection.
     * 
     * Supported filter keys:
     * - mc: minimum max_mark threshold (applied to t.max_mark)
     * - me: minimum max_epss threshold (applied to t.max_epss)
     * - mark: minimum mark threshold for vuls table (applied to t.mark)
     * - epss: minimum epss threshold for vuls table (applied to t.epss)
     * - has_vulns: if "true", adds table-specific vulnerability existence checks:
     *   - images: t.vuln_packs_count != 0
     *   - hosts: t.vuln_images_count != 0
     *   - packs: t.imp_vulns != 0
     *   - vuls: t.sev != 0
     * 
     * @param sql         the StringBuilder accumulating the SQL query (modified in-place)
     * @param filters     map of filter key-value pairs
     * @param table       target table name (determines table-specific filter logic)
     * @param paramValues list collecting parameter values for PreparedStatement (modified in-place)
     */
    private void addFilters(StringBuilder sql, Map<String, String> filters, 
                            String table, List<String> paramValues) {
        // Threshold filters applicable to tables with max_mark column
        if (filters.containsKey("mc") && !filters.get("mc").isEmpty()) {
            sql.append("AND t.max_mark >= CAST(? AS DECIMAL(5,2)) ");
            paramValues.add(filters.get("mc"));
        }
        // Threshold filters applicable to tables with max_epss column
        if (filters.containsKey("me") && !filters.get("me").isEmpty()) {
            sql.append("AND t.max_epss >= CAST(? AS DECIMAL(5,2)) ");
            paramValues.add(filters.get("me"));
        }
        // Vuls-specific mark threshold filter
        if (filters.containsKey("mark") && !filters.get("mark").isEmpty()) {
            sql.append("AND t.mark >= CAST(? AS DECIMAL(5,2)) ");
            paramValues.add(filters.get("mark"));
        }
        // Vuls-specific epss threshold filter
        if (filters.containsKey("epss") && !filters.get("epss").isEmpty()) {
            sql.append("AND t.epss >= CAST(? AS DECIMAL(5,2)) ");
            paramValues.add(filters.get("epss"));
        }

        // Special filter: show only records that have vulnerabilities
        if (filters.containsKey("has_vulns") && "true".equalsIgnoreCase(filters.get("has_vulns"))) {
            switch (table) {
                case "images":
                    sql.append("AND t.vuln_packs_count != 0 ");
                    break;
                case "hosts":
                    sql.append("AND t.vuln_images_count != 0 ");
                    break;
                case "packs":
                    sql.append("AND t.imp_vulns != 0 ");
                    break;
                case "vuls":
                    sql.append("AND t.sev != 0 ");
                    break;
            }
        }
    }

    /**
     * Returns the ORDER BY clause for the specified table.
     * 
     * Delegates to the appropriate table-specific ordering method based on table name.
     * This enables the generic {@link #getRelated} method to apply correct ordering
     * regardless of which target table is being queried.
     * 
     * @param table target table name ("images", "hosts", "packs", or "vuls")
     * @param oo    ordering parameter: positive for ASC, negative for DESC
     * @return column name with ASC/DESC direction (e.g., "max_mark ASC")
     */
    private String getOrderByClause(String table, int oo) {
        switch (table) {
            case "images": return getOrderByClauseImages(oo);
            case "hosts":  return getOrderByClauseHosts(oo);
            case "packs":  return getOrderByClausePacks(oo);
            case "vuls":   return getOrderByClauseVulns(oo);
            default:       return "1 ASC";
        }
    }

    /**
     * Extracts a row of data from a ResultSet according to the target table structure.
     * 
     * Returns an Object array with columns in the standardized order expected
     * by the API consumers. Each table has a specific column extract format
     * that matches the SELECT * column order for that table.
     * 
     * Column orders:
     * - images: [hosts_count, max_mark, max_epss, name, hash, packs_count, vuln_packs_count, scan_time]
     * - hosts: [images_count, vuln_images_count, max_mark, max_epss, seg, state, host, sys, admin, scan_time, ip]
     * - packs: [images_count, max_mark, max_epss, pack, count_vulns, imp_vulns]
     * - vuls: [packs_count, mark, epss, cve, sev]
     * 
     * @param rs    ResultSet positioned at a valid row (will not be advanced)
     * @param table target table name determining the column extraction pattern
     * @return Object array containing the row's column values in fixed order
     * @throws SQLException if any column access fails (column not found, type mismatch)
     */
    private Object[] extractRowData(ResultSet rs, String table) throws SQLException {
        switch (table) {
            case "images":
                return new Object[]{
                    rs.getObject("hosts_count"),
                    rs.getObject("max_mark"),
                    rs.getObject("max_epss"),
                    rs.getString("name"),
                    rs.getString("hash"),
                    rs.getObject("packs_count"),
                    rs.getObject("vuln_packs_count"),
                    rs.getTimestamp("scan_time")
                };
            case "hosts":
                return new Object[]{
                    rs.getObject("images_count"),
                    rs.getObject("vuln_images_count"),
                    rs.getObject("max_mark"),
                    rs.getObject("max_epss"),
                    rs.getString("seg"),
                    rs.getString("state"),
                    rs.getString("host"),
                    rs.getString("sys"),
                    rs.getString("admin"),
                    rs.getTimestamp("scan_time"),
                    rs.getString("ip")
                };
            case "packs":
                return new Object[]{
                    rs.getObject("images_count"),
                    rs.getObject("max_mark"),
                    rs.getObject("max_epss"),
                    rs.getString("pack"),
                    rs.getObject("count_vulns"),
                    rs.getObject("imp_vulns")
                };
            case "vuls":
                return new Object[]{
                    rs.getObject("packs_count"),
                    rs.getObject("mark"),
                    rs.getObject("epss"),
                    rs.getString("cve"),
                    rs.getObject("sev")
                };
            default:
                return new Object[]{};
        }
    }

    /**
     * Inserts or updates a host record in the hosts table.
     * 
     * Uses PostgreSQL UPSERT (INSERT ... ON CONFLICT DO UPDATE) to either insert
     * a new host record or update an existing one. The conflict is detected on the
     * "host" column which serves as the unique identifier.
     * 
     * Expected fields array order:
     * [0] host - host identifier/name (unique key)
     * [1] sys - system type/OS
     * [2] admin - administrator name
     * [3] seg - network segment
     * [4] state - host state/status
     * [5] max_mark - maximum vulnerability mark (DECIMAL)
     * [6] max_epss - maximum EPSS score (DECIMAL)
     * [7] images_count - number of images on this host (INTEGER)
     * [8] vuln_images_count - number of images with vulnerabilities (INTEGER)
     * [9] scan_time - timestamp of last scan (TIMESTAMP)
     * [10] ip - IP address
     * 
     * @param fields array of field values in the order specified above
     * @return number of rows affected (1 for insert, 1 for update, 0 on error)
     */
    public int insertHost(String[] fields) {
        String sql = "INSERT INTO hosts (host, sys, admin, seg, state, max_mark, " +
                     "max_epss, images_count, vuln_images_count, scan_time, ip) " +
                     "VALUES (?, ?, ?, ?, ?, CAST(? AS DECIMAL(5,2)), CAST(? AS DECIMAL(5,2)), " +
                     "CAST(? AS INTEGER), CAST(? AS INTEGER), CAST(? AS TIMESTAMP), ?) " +
                     "ON CONFLICT (host) DO UPDATE SET " +
                     "sys = EXCLUDED.sys, admin = EXCLUDED.admin, seg = EXCLUDED.seg, " +
                     "state = EXCLUDED.state, max_mark = EXCLUDED.max_mark, " +
                     "max_epss = EXCLUDED.max_epss, images_count = EXCLUDED.images_count, " +
                     "vuln_images_count = EXCLUDED.vuln_images_count, " +
                     "scan_time = EXCLUDED.scan_time, ip = EXCLUDED.ip";
        
        try (PreparedStatement pstmt = session.prepareStatement(sql)) {
            pstmt.setString(1, fields.length > 0 ? fields[0] : "");
            pstmt.setString(2, fields.length > 1 ? fields[1] : "");
            pstmt.setString(3, fields.length > 2 ? fields[2] : "");
            pstmt.setString(4, fields.length > 3 ? fields[3] : "");
            pstmt.setString(5, fields.length > 4 ? fields[4] : "");
            pstmt.setString(6, fields.length > 5 ? fields[5] : "0");
            pstmt.setString(7, fields.length > 6 ? fields[6] : "0");
            pstmt.setString(8, fields.length > 7 ? fields[7] : "0");
            pstmt.setString(9, fields.length > 8 ? fields[8] : "0");
            pstmt.setString(10, fields.length > 9 ? fields[9] : null);
            pstmt.setString(11, fields.length > 10 ? fields[10] : "");
            
            return pstmt.executeUpdate();
        } catch (SQLException e) {
            System.err.println("insertHost failed: " + e.getMessage());
            return 0;
        }
    }
    
    /**
     * Inserts or updates a container image record in the images table.
     * 
     * Uses UPSERT with conflict on the "hash" column. All fields except hash
     * are updated if the image already exists.
     * 
     * Expected fields array order:
     * [0] name - image name
     * [1] hash - image hash identifier (unique key)
     * [2] max_mark - maximum vulnerability mark (DECIMAL)
     * [3] max_epss - maximum EPSS score (DECIMAL)
     * [4] hosts_count - number of hosts running this image (INTEGER)
     * [5] packs_count - number of packages in this image (INTEGER)
     * [6] vuln_packs_count - number of packages with vulnerabilities (INTEGER)
     * [7] scan_time - timestamp of last scan (TIMESTAMP)
     * 
     * @param fields array of field values in the specified order
     * @return number of rows affected, 0 on error
     */
    public int insertImage(String[] fields) {
        String sql = "INSERT INTO images (name, hash, max_mark, max_epss, " +
                     "hosts_count, packs_count, vuln_packs_count, scan_time) " +
                     "VALUES (?, ?, CAST(? AS DECIMAL(5,2)), CAST(? AS DECIMAL(5,2)), " +
                     "CAST(? AS INTEGER), CAST(? AS INTEGER), CAST(? AS INTEGER), " +
                     "CAST(? AS TIMESTAMP)) " +
                     "ON CONFLICT (hash) DO UPDATE SET " +
                     "name = EXCLUDED.name, max_mark = EXCLUDED.max_mark, " +
                     "max_epss = EXCLUDED.max_epss, hosts_count = EXCLUDED.hosts_count, " +
                     "packs_count = EXCLUDED.packs_count, " +
                     "vuln_packs_count = EXCLUDED.vuln_packs_count, " +
                     "scan_time = EXCLUDED.scan_time";
        
        try (PreparedStatement pstmt = session.prepareStatement(sql)) {
            pstmt.setString(1, fields.length > 0 ? fields[0] : "");
            pstmt.setString(2, fields.length > 1 ? fields[1] : "");
            pstmt.setString(3, fields.length > 2 ? fields[2] : "0");
            pstmt.setString(4, fields.length > 3 ? fields[3] : "0");
            pstmt.setString(5, fields.length > 4 ? fields[4] : "0");
            pstmt.setString(6, fields.length > 5 ? fields[5] : "0");
            pstmt.setString(7, fields.length > 6 ? fields[6] : "0");
            pstmt.setString(8, fields.length > 7 ? fields[7] : null);
            
            return pstmt.executeUpdate();
        } catch (SQLException e) {
            System.err.println("insertImage failed: " + e.getMessage());
            return 0;
        }
    }
    
    /**
     * Inserts or updates a software package record in the packs table.
     * 
     * Uses UPSERT with conflict on the "pack" column. All aggregate metrics
     * are updated if the package already exists.
     * 
     * Expected fields array order:
     * [0] pack - package name (unique key)
     * [1] max_mark - maximum vulnerability mark (DECIMAL)
     * [2] max_epss - maximum EPSS score (DECIMAL)
     * [3] images_count - number of images containing this package (INTEGER)
     * [4] count_vulns - total number of vulnerabilities (INTEGER)
     * [5] imp_vulns - number of important/critical vulnerabilities (INTEGER)
     * 
     * @param fields array of field values in the specified order
     * @return number of rows affected, 0 on error
     */
    public int insertPack(String[] fields) {
        String sql = "INSERT INTO packs (pack, max_mark, max_epss, " +
                     "images_count, count_vulns, imp_vulns) " +
                     "VALUES (?, CAST(? AS DECIMAL(5,2)), CAST(? AS DECIMAL(5,2)), " +
                     "CAST(? AS INTEGER), CAST(? AS INTEGER), CAST(? AS INTEGER)) " +
                     "ON CONFLICT (pack) DO UPDATE SET " +
                     "max_mark = EXCLUDED.max_mark, max_epss = EXCLUDED.max_epss, " +
                     "images_count = EXCLUDED.images_count, " +
                     "count_vulns = EXCLUDED.count_vulns, " +
                     "imp_vulns = EXCLUDED.imp_vulns";
        
        try (PreparedStatement pstmt = session.prepareStatement(sql)) {
            pstmt.setString(1, fields.length > 0 ? fields[0] : "");
            pstmt.setString(2, fields.length > 1 ? fields[1] : "0");
            pstmt.setString(3, fields.length > 2 ? fields[2] : "0");
            pstmt.setString(4, fields.length > 3 ? fields[3] : "0");
            pstmt.setString(5, fields.length > 4 ? fields[4] : "0");
            pstmt.setString(6, fields.length > 5 ? fields[5] : "0");
            
            return pstmt.executeUpdate();
        } catch (SQLException e) {
            System.err.println("insertPack failed: " + e.getMessage());
            return 0;
        }
    }
    
    /**
     * Inserts or updates a vulnerability (CVE) record in the vuls table.
     * 
     * Uses UPSERT with conflict on the "cve" column. All metrics are updated
     * if the CVE already exists in the database.
     * 
     * Expected fields array order:
     * [0] cve - CVE identifier (unique key, e.g., "CVE-2024-1234")
     * [1] mark - vulnerability mark/score (DECIMAL)
     * [2] epss - EPSS score (DECIMAL)
     * [3] sev - severity level (DECIMAL)
     * [4] packs_count - number of packages affected by this CVE (INTEGER)
     * 
     * @param fields array of field values in the specified order
     * @return number of rows affected, 0 on error
     */
    public int insertVuln(String[] fields) {
        String sql = "INSERT INTO vuls (cve, mark, epss, sev, packs_count) " +
                     "VALUES (?, CAST(? AS DECIMAL(5,2)), CAST(? AS DECIMAL(5,2)), " +
                     "CAST(? AS DECIMAL(5,2)), CAST(? AS INTEGER)) " +
                     "ON CONFLICT (cve) DO UPDATE SET " +
                     "mark = EXCLUDED.mark, epss = EXCLUDED.epss, " +
                     "sev = EXCLUDED.sev, packs_count = EXCLUDED.packs_count";
        
        try (PreparedStatement pstmt = session.prepareStatement(sql)) {
            pstmt.setString(1, fields.length > 0 ? fields[0] : "");
            pstmt.setString(2, fields.length > 1 ? fields[1] : "0");
            pstmt.setString(3, fields.length > 2 ? fields[2] : "0");
            pstmt.setString(4, fields.length > 3 ? fields[3] : "0");
            pstmt.setString(5, fields.length > 4 ? fields[4] : "0");
            
            return pstmt.executeUpdate();
        } catch (SQLException e) {
            System.err.println("insertVuln failed: " + e.getMessage());
            return 0;
        }
    }
    
    /**
     * Inserts or updates container capabilities data for a specific host.
     * 
     * Parses a comma-separated capabilities line and stores the extracted
     * fields in the caps table. Uses UPSERT with conflict on the "host" column.
     * 
     * Expected CSV line format:
     * [0] host (provided separately)
     * [1] privileged - whether container runs in privileged mode
     * [2] cap_add - added Linux capabilities
     * [3] user - user context
     * [4] readonly_rootfs - read-only root filesystem flag
     * [5] network - network mode
     * [6] mounts - volume mounts
     * [7] memory - memory limit
     * [8] cpus - CPU limit
     * [9] pids - PID limit
     * [10] log - logging configuration
     * 
     * @param capLine comma-separated string of capability values
     * @param host    host identifier to associate the capabilities with
     * @return number of rows affected, 0 on error
     */
    public int insertCap(String capLine, String host) {
        String sql = "INSERT INTO caps (host, privileged, cap_add, \"user\", " +
                     "readonly_rootfs, network, mounts, memory, cpus, pids, log) " +
                     "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) " +
                     "ON CONFLICT (host) DO UPDATE SET " +
                     "privileged = EXCLUDED.privileged, cap_add = EXCLUDED.cap_add, " +
                     "\"user\" = EXCLUDED.\"user\", readonly_rootfs = EXCLUDED.readonly_rootfs, " +
                     "network = EXCLUDED.network, mounts = EXCLUDED.mounts, " +
                     "memory = EXCLUDED.memory, cpus = EXCLUDED.cpus, " +
                     "pids = EXCLUDED.pids, log = EXCLUDED.log";
        
        try (PreparedStatement pstmt = session.prepareStatement(sql)) {
            String[] parts = capLine.split(",");
            pstmt.setString(1, host);
            pstmt.setString(2, parts.length > 1 ? parts[1] : "");
            pstmt.setString(3, parts.length > 2 ? parts[2] : "");
            pstmt.setString(4, parts.length > 3 ? parts[3] : "");
            pstmt.setString(5, parts.length > 4 ? parts[4] : "");
            pstmt.setString(6, parts.length > 5 ? parts[5] : "");
            pstmt.setString(7, parts.length > 6 ? parts[6] : "");
            pstmt.setString(8, parts.length > 7 ? parts[7] : "");
            pstmt.setString(9, parts.length > 8 ? parts[8] : "");
            pstmt.setString(10, parts.length > 9 ? parts[9] : "");
            pstmt.setString(11, parts.length > 10 ? parts[10] : "");
            
            return pstmt.executeUpdate();
        } catch (SQLException e) {
            System.err.println("insertCap failed: " + e.getMessage());
            return 0;
        }
    }
    
    /**
     * Inserts or updates a configuration record for a specific host.
     * 
     * Parses a comma-separated configuration line and stores the extracted
     * fields in the configs table. Uses UPSERT with conflict on the "host" column.
     * 
     * Expected CSV line format (split into max 4 parts):
     * [0] host (provided separately)
     * [1] file - configuration file name/path
     * [2] str - configuration content string
     * [3] problem - detected configuration problems
     * 
     * @param confLine comma-separated string of configuration values
     * @param host     host identifier to associate the configuration with
     * @return number of rows affected, 0 on error
     */
    public int insertConf(String confLine, String host) {
        String sql = "INSERT INTO configs (host, file, str, problem) " +
                     "VALUES (?, ?, ?, ?) " +
                     "ON CONFLICT (host) DO UPDATE SET " +
                     "file = EXCLUDED.file, str = EXCLUDED.str, problem = EXCLUDED.problem";
        
        try (PreparedStatement pstmt = session.prepareStatement(sql)) {
            String[] parts = confLine.split(",", 4);
            pstmt.setString(1, host);
            pstmt.setString(2, parts.length > 1 ? parts[1] : "");
            pstmt.setString(3, parts.length > 2 ? parts[2] : "");
            pstmt.setString(4, parts.length > 3 ? parts[3] : "");
            
            return pstmt.executeUpdate();
        } catch (SQLException e) {
            System.err.println("insertConf failed: " + e.getMessage());
            return 0;
        }
    }
    
    /**
     * Creates a relationship between a host and a container image.
     * 
     * Inserts a record into the hosts_images junction table establishing
     * that the specified image is present on the specified host.
     * Uses ON CONFLICT DO NOTHING to silently skip duplicate relationships.
     * 
     * @param hostId  host identifier (hostname)
     * @param imageId image identifier (hash)
     * @return number of rows affected (1 for new relationship, 0 for duplicate)
     */
    public int insertHostImage(String hostId, String imageId) {
        String sql = "INSERT INTO hosts_images (host, hash) VALUES (?, ?) " +
                     "ON CONFLICT (host, hash) DO NOTHING";
        
        try (PreparedStatement pstmt = session.prepareStatement(sql)) {
            pstmt.setString(1, hostId);
            pstmt.setString(2, imageId);
            
            return pstmt.executeUpdate();
        } catch (SQLException e) {
            System.err.println("insertHostImage failed: " + e.getMessage());
            return 0;
        }
    }
    
    /**
     * Creates a relationship between a container image and a software package.
     * 
     * Inserts a record into the images_packs junction table establishing
     * that the specified package is present in the specified image.
     * Uses ON CONFLICT DO NOTHING to silently skip duplicate relationships.
     * 
     * @param imageId image identifier (hash)
     * @param packId  package identifier (package name)
     * @return number of rows affected (1 for new relationship, 0 for duplicate)
     */
    public int insertImagePack(String imageId, String packId) {
        String sql = "INSERT INTO images_packs (hash, pack) VALUES (?, ?) " +
                     "ON CONFLICT (hash, pack) DO NOTHING";
        
        try (PreparedStatement pstmt = session.prepareStatement(sql)) {
            pstmt.setString(1, imageId);
            pstmt.setString(2, packId);
            
            return pstmt.executeUpdate();
        } catch (SQLException e) {
            System.err.println("insertImagePack failed: " + e.getMessage());
            return 0;
        }
    }
    
    /**
     * Creates a relationship between a software package and a vulnerability (CVE).
     * 
     * Inserts a record into the packs_vuls junction table establishing
     * that the specified package is affected by the specified vulnerability.
     * Uses ON CONFLICT DO NOTHING to silently skip duplicate relationships.
     * 
     * @param packId package identifier (package name)
     * @param vulnId vulnerability identifier (CVE)
     * @return number of rows affected (1 for new relationship, 0 for duplicate)
     */
    public int insertPackVuln(String packId, String vulnId) {
        String sql = "INSERT INTO packs_vuls (pack, cve) VALUES (?, ?) " +
                     "ON CONFLICT (pack, cve) DO NOTHING";
        
        try (PreparedStatement pstmt = session.prepareStatement(sql)) {
            pstmt.setString(1, packId);
            pstmt.setString(2, vulnId);
            
            return pstmt.executeUpdate();
        } catch (SQLException e) {
            System.err.println("insertPackVuln failed: " + e.getMessage());
            return 0;
        }
    }
    
    /**
     * Commits the current transaction.
     * 
     * Permanently saves all changes made since the last commit/rollback
     * or since the connection was established. Should be called after
     * a batch of related database operations to ensure data consistency.
     * 
     * This method is safe to call even if no connection is active or
     * if the connection is already closed.
     */
    public void commit() {
        try {
            if (session != null && !session.isClosed()) {
                session.commit();
                System.out.println("Transaction committed.");
            }
        } catch (SQLException e) {
            System.err.println("Commit failed: " + e.getMessage());
        }
    }
    
    /**
     * Rolls back the current transaction.
     * 
     * Discards all changes made since the last commit/rollback or since
     * the connection was established. Should be called on error to maintain
     * data consistency.
     * 
     * This method is safe to call even if no connection is active or
     * if the connection is already closed.
     */
    public void rollback() {
        try {
            if (session != null && !session.isClosed()) {
                session.rollback();
                System.out.println("Transaction rolled back.");
            }
        } catch (SQLException e) {
            System.err.println("Rollback failed: " + e.getMessage());
        }
    }
    
    /**
     * Clears all data from all database tables.
     * 
     * Deletes all records from all tables in the correct order to respect
     * foreign key constraints (junction tables first, then leaf tables,
     * then parent tables). This is typically used before importing new scan
     * data to ensure a clean state.
     * 
     * Table clearing order:
     * 1. Junction tables: hosts_images, images_packs, packs_vuls
     * 2. Leaf tables: configs, caps
     * 3. Parent tables: vuls, packs, images, hosts
     * 
     * Note: This operation cannot be rolled back if called after a commit.
     * Use within a transaction for safety.
     */
    public void clearAll() {
        String[] tables = {"hosts_images", "images_packs", "packs_vuls", 
                          "configs", "caps", "vuls", "packs", "images", "hosts"};
        
        try {
            for (String table : tables) {
                String sql = "DELETE FROM " + table;
                try (PreparedStatement pstmt = session.prepareStatement(sql)) {
                    pstmt.executeUpdate();
                }
            }
            System.out.println("All tables cleared.");
        } catch (SQLException e) {
            System.err.println("clearAll failed: " + e.getMessage());
        }
    }
}