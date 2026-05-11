package com.mothership.controller;

import com.mothership.Scheduler;
import com.mothership.Validator;
import com.mothership.sql.SqlConn;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.FileSystemResource;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.core.io.Resource;
import org.springframework.http.*;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;

import jakarta.annotation.PostConstruct;
import jakarta.servlet.http.HttpSession;

/**
 * REST API controller for the Mothership application.
 * 
 * This controller provides endpoints for querying hosts, images, packages,
 * vulnerabilities, and configuration entities from the database, as well as
 * file management operations for administrative configuration files.
 * 
 * All endpoints require authentication. Access is controlled via HTTP session.
 * If a request is made without a valid authenticated session, a 401 Unauthorized
 * response is returned.
 * 
 * All list endpoints support dynamic filtering, column-based ordering, and
 * pagination through the underlying SqlConn service.
 * 
 * Special filters:
 * - tv (true only): works ONLY with r parameter, returns only records with vulnerabilities
 * - r (referrer): filters records by related entity through junction tables
 * 
 * Database connection lifecycle is managed per request using manual connect/disconnect
 * calls on the SqlConn instance.
 * 
 * @author Maksim Ivantsov
 * @version 1.1
 */
@RestController
@RequestMapping("/web/api")
public class ApiWebController {
    
    /** Session attribute name for authentication check */
    private static final String SESSION_ATTR = "authenticated";
    
    /** Scheduler service for managing scan operations */
    @Autowired
    private Scheduler scheduler;

    /** Database user name injected from application properties */
    @Value("${sql.user}")
    private String user;
    
    /** Database password injected from application properties */
    @Value("${sql.password}")
    private String password;
    
    /** JDBC connection URL injected from application properties */
    @Value("${sql.url}")
    private String url;

    /** Base path for storing administrative configuration files */
    @Value("${app.data.path}")
    private String dataPath;

    /** Database connection manager instance, initialized after dependency injection */
    private SqlConn db; 

    /** 
     * Current CVSS severity threshold value.
     * Used to determine which vulnerabilities are considered critical.
     * Default value: 5.0
     */
    private float sev_cvss;

    /** 
     * Current EPSS severity threshold value.
     * Used to determine which vulnerabilities are considered critical.
     * Default value: 50.0
     */
    private float sev_epss;

    /**
     * Checks if the current user is authenticated.
     * 
     * @param session HTTP session to check
     * @return true if authenticated, false otherwise
     */
    private boolean isAuthenticated(HttpSession session) {
        Boolean auth = (Boolean) session.getAttribute(SESSION_ATTR);
        return auth != null && auth;
    }

    /**
     * Initializes the database connection manager and loads severity thresholds
     * after bean construction.
     * 
     * Called automatically by the Spring container after all dependencies are injected.
     * Reads severity thresholds from severity.txt file in the dataPath directory.
     * The file should contain two lines: CVSS threshold on line 1, EPSS threshold on line 2.
     * If the file doesn't exist or contains invalid data, default values are used:
     * - sev_cvss = 5.0
     * - sev_epss = 50.0
     */
    @PostConstruct
    public void init() {
        db = new SqlConn(url, user, password);
        try {
            Path filePath = Paths.get(dataPath + "/severity.txt");
            if (Files.exists(filePath)) {
                String content = Files.readString(filePath);
                String[] lines = content.split("\n");
                if (lines.length >= 2) {
                    try {
                        sev_cvss = Float.parseFloat(lines[0].trim());
                        sev_epss = Float.parseFloat(lines[1].trim());
                    } catch (NumberFormatException e) {
                        e.printStackTrace();
                        // Установка значений по умолчанию при ошибке парсинга
                        sev_cvss = 5.0f;
                        sev_epss = 50.0f;
                    }
                }
            }
        } catch (IOException e) {
            e.printStackTrace();
            // Установка значений по умолчанию при ошибке чтения
            sev_cvss = 5.0f;
            sev_epss = 50.0f;
        }
    }

    /**
     * Adds a key-value pair to the filter map if the value is non-null and non-empty.
     * Empty or null values are ignored to avoid building unnecessary WHERE conditions.
     * 
     * @param map   the filter map to populate
     * @param key   the filter key corresponding to a database column
     * @param value the filter value to add if valid
     */
    private void addIfNotEmpty(Map<String, String> map, String key, String value) {
        if (value != null && !value.trim().isEmpty()) {
            map.put(key, value);
        }
    }

    /**
     * Adds the "has_vulns" filter if both tv and r parameters are provided.
     * The tv filter only works in conjunction with the referrer (r) parameter.
     * When active, this filter restricts results to only records that have
     * associated vulnerabilities through the specified relationship.
     * 
     * @param filters the filter map to populate
     * @param tv      the "true only" parameter value
     * @param r       the referrer parameter value
     */
    private void addVulnerableFilter(Map<String, String> filters, String tv, String r) {
        if ("true".equalsIgnoreCase(tv) && r != null && !r.trim().isEmpty()) {
            filters.put("has_vulns", "true");
        }
    }

    /**
     * Retrieves a paginated, filtered, and sorted list of hosts from the database.
     * Requires authentication.
     * 
     * This endpoint supports two modes of operation:
     * 1. Standard mode: Filter hosts by their own attributes
     * 2. Referrer mode: Filter hosts by their relationships to other entities
     * 
     * Standard mode supported query parameters for filtering:
     * mc  - minimum max_mark value (DECIMAL comparison, e.g., "5.0")
     * me  - minimum max_epss value (DECIMAL comparison, e.g., "30.0")
     * seg - segment name substring match (partial string match)
     * st  - state substring match (partial string match)
     * srv - host name substring match (partial string match)
     * ss  - system name substring match (partial string match)
     * adm - admin name substring match (partial string match)
     * t   - scan_time substring match (cast to VARCHAR for comparison)
     * ip  - IP address substring match (partial string match)
     * 
     * Referrer mode parameters:
     * tv  - true only: works ONLY with r parameter, shows only hosts with vulnerabilities
     * r   - referrer filter: show only hosts related to specific image/package/vulnerability
     *       Accepts image hash, package name, or CVE identifier
     * 
     * @param session HTTP session for authentication check
     * @param mc  minimum max_mark filter value (optional)
     * @param me  minimum max_epss filter value (optional)
     * @param seg segment filter value (optional)
     * @param st  state filter value (optional)
     * @param srv host name filter value (optional)
     * @param ss  system name filter value (optional)
     * @param adm admin name filter value (optional)
     * @param t   scan_time filter value (optional)
     * @param ip  IP address filter value (optional)
     * @param tv  true only filter (optional, requires r parameter)
     * @param r   referrer filter - image hash/package name/CVE (optional)
     * @param oo  ordering parameter, positive for ASC, negative for DESC on absolute column number (default: 1)
     * @param p   page number, 1-based (default: 1)
     * @param s   page size, number of records per page (default: 100)
     * @return ResponseEntity containing list of Object arrays:
     *         First element [0] is total count of matching records (Long),
     *         remaining elements [1..n] are data rows as Object arrays,
     *         or 401 if not authenticated
     */
    @GetMapping("/hosts")
    public ResponseEntity<?> getAllHosts(
            HttpSession session,
            @RequestParam(required = false) String mc,
            @RequestParam(required = false) String me,
            @RequestParam(required = false) String seg,
            @RequestParam(required = false) String st,
            @RequestParam(required = false) String srv,
            @RequestParam(required = false) String ss,
            @RequestParam(required = false) String adm,
            @RequestParam(required = false) String t,
            @RequestParam(required = false) String ip,
            @RequestParam(required = false) String tv,
            @RequestParam(required = false) String r,
            @RequestParam(required = false, defaultValue = "1") int oo,
            @RequestParam(required = false, defaultValue = "1") int p,
            @RequestParam(required = false, defaultValue = "100") int s) {
        
        if (!isAuthenticated(session)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        
        db.connect();
        
        // If referrer filter is provided, use the junction table approach
        if (r != null && !r.trim().isEmpty()) {
            Map<String, String> filters = new HashMap<>();
            addVulnerableFilter(filters, tv, r);  // tv works only with r
            
            List<Object[]> hosts = db.getRelated("image_hosts", r, filters, oo, p, s);
            db.disconnect();
            return ResponseEntity.ok(hosts);
        }
        
        // Standard filtering without referrer
        Map<String, String> filters = new HashMap<>();
        
        // Build filter map from provided query parameters, ignoring empty values
        addIfNotEmpty(filters, "mc", mc);
        addIfNotEmpty(filters, "me", me);
        addIfNotEmpty(filters, "seg", seg);
        addIfNotEmpty(filters, "st", st);
        addIfNotEmpty(filters, "srv", srv);
        addIfNotEmpty(filters, "ss", ss);
        addIfNotEmpty(filters, "adm", adm);
        addIfNotEmpty(filters, "t", t);
        addIfNotEmpty(filters, "ip", ip);
        // tv without r is ignored for standard queries
        
        List<Object[]> hosts = db.getHosts(filters, oo, p, s);
        db.disconnect();
        
        return ResponseEntity.ok(hosts);
    }

    /**
     * Retrieves a paginated, filtered, and sorted list of container images from the database.
     * Requires authentication.
     * 
     * This endpoint supports two modes of operation:
     * 1. Standard mode: Filter images by their own attributes
     * 2. Referrer mode: Filter images by their relationships to hosts or packages
     * 
     * Standard mode supported query parameters for filtering:
     * mc  - minimum max_mark value (DECIMAL comparison)
     * me  - minimum max_epss value (DECIMAL comparison)
     * img - image name substring match (partial string match)
     * h   - hash substring match (partial string match)
     * t   - scan_time substring match (partial string match)
     * 
     * Referrer mode parameters:
     * tv  - true only: works ONLY with r parameter, shows only images with vulnerabilities
     * r   - referrer filter: show only images related to specific host/package
     *       Accepts host name or package name
     * 
     * @param session HTTP session for authentication check
     * @param mc  minimum max_mark filter value (optional)
     * @param me  minimum max_epss filter value (optional)
     * @param img image name filter value (optional)
     * @param h   hash filter value (optional)
     * @param t   scan_time filter value (optional)
     * @param tv  true only filter (optional, requires r parameter)
     * @param r   referrer filter - host name or package name (optional)
     * @param oo  ordering parameter, positive for ASC, negative for DESC (default: 1)
     * @param p   page number, 1-based (default: 1)
     * @param s   page size (default: 100)
     * @return ResponseEntity containing list of Object arrays:
     *         First element [0] is total count of matching records (Long),
     *         remaining elements [1..n] are data rows as Object arrays,
     *         or 401 if not authenticated
     */
    @GetMapping("/images")
    public ResponseEntity<?> getAllImages(
            HttpSession session,
            @RequestParam(required = false) String mc,
            @RequestParam(required = false) String me,
            @RequestParam(required = false) String img,
            @RequestParam(required = false) String h,
            @RequestParam(required = false) String t,
            @RequestParam(required = false) String tv,
            @RequestParam(required = false) String r,
            @RequestParam(required = false, defaultValue = "1") int oo,
            @RequestParam(required = false, defaultValue = "1") int p,
            @RequestParam(required = false, defaultValue = "100") int s) {
        
        if (!isAuthenticated(session)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        
        db.connect();
        
        // If referrer filter is provided, use junction table approach
        if (r != null && !r.trim().isEmpty()) {
            Map<String, String> filters = new HashMap<>();
            addVulnerableFilter(filters, tv, r);  // tv works only with r
            
            // r could be a host name or package name
            List<Object[]> images = db.getRelated("host_images", r, filters, oo, p, s);
            db.disconnect();
            return ResponseEntity.ok(images);
        }
        
        // Standard filtering without referrer
        Map<String, String> filters = new HashMap<>();
        
        addIfNotEmpty(filters, "mc", mc);
        addIfNotEmpty(filters, "me", me);
        addIfNotEmpty(filters, "img", img);
        addIfNotEmpty(filters, "h", h);
        addIfNotEmpty(filters, "t", t);
        // tv without r is ignored for standard queries
        
        List<Object[]> images = db.getImages(filters, oo, p, s);
        db.disconnect();
        
        return ResponseEntity.ok(images);
    }

    /**
     * Retrieves a paginated, filtered, and sorted list of software packages from the database.
     * Requires authentication.
     * 
     * This endpoint supports two modes of operation:
     * 1. Standard mode: Filter packages by their own attributes
     * 2. Referrer mode: Filter packages by their relationships to images or vulnerabilities
     * 
     * Standard mode supported query parameters for filtering:
     * mc  - minimum max_mark value (DECIMAL comparison)
     * me  - minimum max_epss value (DECIMAL comparison)
     * pck - package name substring match (partial string match)
     * 
     * Referrer mode parameters:
     * tv  - true only: works ONLY with r parameter, shows only packages with important vulnerabilities
     * r   - referrer filter: show only packages related to specific image/vulnerability
     *       Accepts image hash or CVE identifier
     * 
     * @param session HTTP session for authentication check
     * @param mc  minimum max_mark filter value (optional)
     * @param me  minimum max_epss filter value (optional)
     * @param pck package name filter value (optional)
     * @param tv  true only filter (optional, requires r parameter)
     * @param r   referrer filter - image hash or CVE (optional)
     * @param oo  ordering parameter, positive for ASC, negative for DESC (default: 1)
     * @param p   page number, 1-based (default: 1)
     * @param s   page size (default: 100)
     * @return ResponseEntity containing list of Object arrays:
     *         First element [0] is total count of matching records (Long),
     *         remaining elements [1..n] are data rows as Object arrays,
     *         or 401 if not authenticated
     */
    @GetMapping("/packs")
    public ResponseEntity<?> getAllPacks(
            HttpSession session,
            @RequestParam(required = false) String mc,
            @RequestParam(required = false) String me,
            @RequestParam(required = false) String pck,
            @RequestParam(required = false) String tv,
            @RequestParam(required = false) String r,
            @RequestParam(required = false, defaultValue = "1") int oo,
            @RequestParam(required = false, defaultValue = "1") int p,
            @RequestParam(required = false, defaultValue = "100") int s) {
        
        if (!isAuthenticated(session)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        
        db.connect();
        
        // If referrer filter is provided, use junction table approach
        if (r != null && !r.trim().isEmpty()) {
            Map<String, String> filters = new HashMap<>();
            addVulnerableFilter(filters, tv, r);  // tv works only with r
            
            // r could be an image hash or CVE
            List<Object[]> packs = db.getRelated("image_packs", r, filters, oo, p, s);
            db.disconnect();
            return ResponseEntity.ok(packs);
        }
        
        // Standard filtering without referrer
        Map<String, String> filters = new HashMap<>();
        
        addIfNotEmpty(filters, "mc", mc);
        addIfNotEmpty(filters, "me", me);
        addIfNotEmpty(filters, "pck", pck);
        // tv without r is ignored for standard queries
        
        List<Object[]> packs = db.getPacks(filters, oo, p, s);
        db.disconnect();
        
        return ResponseEntity.ok(packs);
    }

    /**
     * Retrieves a paginated, filtered, and sorted list of vulnerabilities (CVEs) from the database.
     * Requires authentication.
     * 
     * This endpoint supports two modes of operation:
     * 1. Standard mode: Filter vulnerabilities by their own attributes
     * 2. Referrer mode: Filter vulnerabilities by their relationships to packages
     * 
     * Standard mode supported query parameters for filtering:
     * mc   - minimum mark value (DECIMAL comparison)
     * me   - minimum epss value (DECIMAL comparison)
     * c    - CVE identifier substring match (partial string match, e.g., "CVE-2024")
     * cvss - CVSS score substring match (DEPRECATED, use mc for numerical comparison)
     * sev  - minimum severity value (DECIMAL comparison)
     * 
     * Referrer mode parameters:
     * tv   - true only: works ONLY with r parameter, shows only vulnerabilities with severity > severity threshold
     * r    - referrer filter: show only vulnerabilities related to specific package
     *        Accepts package name
     * 
     * @param session HTTP session for authentication check
     * @param mc   minimum mark filter value (optional)
     * @param me   minimum epss filter value (optional)
     * @param c    CVE identifier filter value (optional)
     * @param sev  minimum severity filter value (optional)
     * @param tv   true only filter (optional, requires r parameter)
     * @param r    referrer filter - package name (optional)
     * @param oo   ordering parameter, positive for ASC, negative for DESC (default: 1)
     * @param p    page number, 1-based (default: 1)
     * @param s    page size (default: 100)
     * @return ResponseEntity containing list of Object arrays:
     *         First element [0] is total count of matching records (Long),
     *         remaining elements [1..n] are data rows as Object arrays,
     *         or 401 if not authenticated
     */
    @GetMapping("/vulns")
    public ResponseEntity<?> getAllVulns(
            HttpSession session,
            @RequestParam(required = false) String mc,
            @RequestParam(required = false) String me,
            @RequestParam(required = false) String c,
            @RequestParam(required = false) String sev,
            @RequestParam(required = false) String tv,
            @RequestParam(required = false) String r,
            @RequestParam(required = false, defaultValue = "1") int oo,
            @RequestParam(required = false, defaultValue = "1") int p,
            @RequestParam(required = false, defaultValue = "100") int s) {
        
        if (!isAuthenticated(session)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        
        db.connect();
        
        // If referrer filter is provided, use junction table approach
        if (r != null && !r.trim().isEmpty()) {
            Map<String, String> filters = new HashMap<>();
            addVulnerableFilter(filters, tv, r);  // tv works only with r
            
            // r is a package name
            List<Object[]> vulns = db.getRelated("pack_vuls", r, filters, oo, p, s);
            db.disconnect();
            return ResponseEntity.ok(vulns);
        }
        
        // Standard filtering without referrer
        Map<String, String> filters = new HashMap<>();
        
        addIfNotEmpty(filters, "mc", mc);
        addIfNotEmpty(filters, "me", me);
        addIfNotEmpty(filters, "c", c);
        addIfNotEmpty(filters, "sev", sev);
        // tv without r is ignored for standard queries
        
        List<Object[]> vulns = db.getCve(filters, oo, p, s);
        db.disconnect();
        
        return ResponseEntity.ok(vulns);
    }

    /**
     * Retrieves configuration data for a specific host.
     * Requires authentication.
     * 
     * Queries the configs table and returns configuration details including
     * the configuration file name, string content, and any detected problems.
     * 
     * Returns 404 Not Found if no configuration exists for the given host or
     * if the host identifier is invalid.
     * Returns 401 Unauthorized if not authenticated.
     * 
     * @param session HTTP session for authentication check
     * @param host the host identifier to look up configuration for
     * @return ResponseEntity with Object array containing [host, file, str, problem],
     *         or 404 if not found, or 401 if not authenticated
     */
    @GetMapping("/hosts/{host}/configs")
    public ResponseEntity<?> getHostConfigs(HttpSession session, @PathVariable String host) {
        if (!isAuthenticated(session)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        
        db.connect();
        Object[] configs = db.getConfigsByHost(host);
        db.disconnect();
        
        if (configs == null) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok(configs);
    }

    /**
     * Retrieves container capabilities and security context data for a specific host.
     * Requires authentication.
     * 
     * Queries the caps table and returns details about container privileges,
     * capabilities, user context, filesystem, network, resource limits, and logging.
     * 
     * Returns 404 Not Found if no capabilities data exists for the given host or
     * if the host identifier is invalid.
     * Returns 401 Unauthorized if not authenticated.
     * 
     * @param session HTTP session for authentication check
     * @param host the host identifier to look up capabilities for
     * @return ResponseEntity with Object array containing [host, privileged, cap_add, user,
     *         readonly_rootfs, network, mounts, memory, cpus, pids, log],
     *         or 404 if not found, or 401 if not authenticated
     */
    @GetMapping("/hosts/{host}/caps")
    public ResponseEntity<?> getHostCaps(HttpSession session, @PathVariable String host) {
        if (!isAuthenticated(session)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        
        db.connect();
        Object[] caps = db.getCapsByHost(host);
        db.disconnect();
        
        if (caps == null) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok(caps);
    }

    /**
     * Downloads an administrative configuration file from the server.
     * Requires authentication.
     * 
     * Only allows downloading of specific configuration files for security reasons.
     * Currently permitted files:
     * - hosts.txt: Host configuration file
     * - routing.txt: Routing configuration file
     * 
     * The file is returned as an attachment with application/octet-stream content type,
     * which triggers a download dialog in most browsers.
     * 
     * @param session HTTP session for authentication check
     * @param f the filename to download (must be "hosts.txt" or "routing.txt")
     * @return ResponseEntity with the file as a downloadable Resource,
     *         or 404 if the file is not permitted or does not exist,
     *         or 401 if not authenticated
     */
    @GetMapping("/admin_file/load")
    public ResponseEntity<?> getFile(HttpSession session, @RequestParam(required = true) String f) {
        if (!isAuthenticated(session)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        
        if ("hosts.txt".equals(f) || "routing.txt".equals(f)) {
            File file = new File(dataPath + f);
            
            if (!file.exists()) {
                return ResponseEntity.notFound().build();
            }

            Resource resource = new FileSystemResource(file);

            HttpHeaders headers = new HttpHeaders();
            headers.add(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + file.getName() + "\"");

            return ResponseEntity.ok()
                    .headers(headers)
                    .contentLength(file.length())
                    .contentType(MediaType.APPLICATION_OCTET_STREAM)
                    .body(resource);
        }
        return ResponseEntity.notFound().build();
    }

    /**
     * Uploads and saves an administrative configuration file to the server.
     * Requires authentication.
     * 
     * Only accepts specific configuration files for security reasons:
     * - hosts.txt: Host configuration file (validates each line with Validator.valHosts())
     * - routing.txt: Routing configuration file (validates each line with Validator.valRout())
     * 
     * The file is saved to the configured dataPath directory, overwriting any existing
     * file with the same name. Each line of the uploaded file is validated according
     * to the expected format before saving.
     * 
     * Response format:
     * - Success: {"status": "success", "message": "File {name} uploaded successfully"}
     * - Validation error: {"status": "error", "message": "Invalid {file} format"}
     * - IO error: {"status": "error", "message": "Error saving file: {error details}"}
     * - Invalid filename: {"status": "error", "message": "Invalid filename..."}
     * - Unauthorized: 401 status
     * 
     * @param session HTTP session for authentication check
     * @param file the multipart file to upload (must be "hosts.txt" or "routing.txt")
     * @return ResponseEntity with JSON body containing status and message,
     *         or 401 if not authenticated
     */
    @PostMapping("/admin_file/save")
    public ResponseEntity<?> saveFile(HttpSession session, @RequestParam("file") MultipartFile file) {
        if (!isAuthenticated(session)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        
        Map<String, String> response = new HashMap<>();
        String fileName = file.getOriginalFilename();
        
        if ("hosts.txt".equals(fileName) || "routing.txt".equals(fileName)) {
            try {
                Path tempFilePath = Paths.get(dataPath + fileName);
                
                String content = new String(file.getBytes(), StandardCharsets.UTF_8);
                
                // Validate each line of the file according to its expected format
                if ("hosts.txt".equals(fileName)) {
                    for (String line : content.split("\n")) {
                        if (!Validator.valHosts(line)) {
                            response.put("status", "error");
                            response.put("message", "Invalid hosts.txt format");
                            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(response);
                        }
                    }
                } else {
                    for (String line : content.split("\n")) {
                        if (!Validator.valRout(line)) {
                            response.put("status", "error");
                            response.put("message", "Invalid routing.txt format");
                            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(response);
                        }
                    }
                }
                
                byte[] bytes = file.getBytes();
                Files.write(tempFilePath, bytes);
                
                response.put("status", "success");
                response.put("message", "File " + fileName + " uploaded successfully");
                return ResponseEntity.ok(response);
                
            } catch (IOException e) {
                System.out.println("Error IOException: " + e);
                response.put("status", "error");
                response.put("message", "Error saving file: " + e.getMessage());
                return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(response);
            }
        } else {
            response.put("status", "error");
            response.put("message", "Invalid filename. Only hosts.txt and routing.txt are allowed");
            return ResponseEntity.badRequest().body(response);
        }
    }

    /**
     * Returns the content of the routing.txt file for the health dashboard.
     * Requires authentication.
     * 
     * Reads the routing.txt configuration file from the dataPath directory
     * and returns its content as plain text. This endpoint is used by the
     * health dashboard to display routing configuration.
     * 
     * If the file cannot be read (e.g., doesn't exist, permission denied),
     * an empty string is returned with a 200 OK status to avoid breaking
     * the dashboard UI.
     * 
     * @param session HTTP session for authentication check
     * @return ResponseEntity with routing.txt content as plain text,
     *         or empty string if file cannot be read,
     *         or 401 if not authenticated
     */
    @GetMapping("/admin/health-dashboard")
    public ResponseEntity<?> healthDashboard(HttpSession session) {
        if (!isAuthenticated(session)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        
        try {
            String content = Files.readString(Paths.get(dataPath + "/routing.txt"));
            return ResponseEntity.ok()
                    .contentType(MediaType.TEXT_PLAIN)
                    .body(content);
        } catch (IOException e) {
            e.printStackTrace();
            return ResponseEntity.ok()
                    .contentType(MediaType.TEXT_PLAIN)
                    .body("");
        }
    }

    /**
     * Persists the current severity thresholds to the configuration file.
     * 
     * Writes the current sev_cvss and sev_epss values to severity.txt in the
     * configured dataPath directory. The file format is:
     * Line 1: CVSS threshold value
     * Line 2: EPSS threshold value
     * 
     * This method is called automatically whenever severity thresholds are updated
     * through the admin endpoints.
     */
    private void saveSeverityToFile() {
        try {
            String content = sev_cvss + "\n" + sev_epss;
            Files.writeString(Paths.get(dataPath + "/severity.txt"), content);
        } catch (IOException e) {
            e.printStackTrace();
        }
    }

    /**
     * Updates the EPSS severity threshold.
     * Requires authentication.
     * 
     * Sets a new value for the EPSS (Exploit Prediction Scoring System) threshold.
     * Vulnerabilities with EPSS scores above this threshold are considered critical.
     * The new value is persisted to the configuration file.
     * 
     * The update is ignored if the provided value is null or identical to the current value.
     * 
     * @param session HTTP session for authentication check
     * @param num the new EPSS threshold value (typically 0-100)
     * @return 200 OK if successful, 401 if not authenticated
     */
    @PostMapping("/admin/set_epss")
    public ResponseEntity<?> setEpss(HttpSession session, @RequestBody Float num) {
        if (!isAuthenticated(session)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        
        if (num != null && sev_epss != num) {
            sev_epss = num;
            saveSeverityToFile();
        }
        return ResponseEntity.ok().build();
    }

    /**
     * Updates the CVSS severity threshold.
     * Requires authentication.
     * 
     * Sets a new value for the CVSS (Common Vulnerability Scoring System) threshold.
     * Vulnerabilities with CVSS scores above this threshold are considered critical.
     * The new value is persisted to the configuration file.
     * 
     * The update is ignored if the provided value is null or identical to the current value.
     * 
     * @param session HTTP session for authentication check
     * @param num the new CVSS threshold value (typically 0.0-10.0)
     * @return 200 OK if successful, 401 if not authenticated
     */
    @PostMapping("/admin/set_cvss")
    public ResponseEntity<?> setCvss(HttpSession session, @RequestBody Float num) {
        if (!isAuthenticated(session)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        
        if (num != null && sev_cvss != num) {
            sev_cvss = num;
            saveSeverityToFile();
        }
        return ResponseEntity.ok().build();
    }

    /**
     * Retrieves the current EPSS severity threshold.
     * Requires authentication.
     * 
     * Returns the currently configured EPSS threshold value used for determining
     * critical vulnerabilities.
     * 
     * @param session HTTP session for authentication check
     * @return ResponseEntity containing the current EPSS threshold as a Float,
     *         or 401 if not authenticated
     */
    @GetMapping("/get_epss")
    public ResponseEntity<?> getEpss(HttpSession session) {
        if (!isAuthenticated(session)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        
        return ResponseEntity.ok()
                    .body(sev_epss);
    }

    /**
     * Retrieves the current CVSS severity threshold.
     * Requires authentication.
     * 
     * Returns the currently configured CVSS threshold value used for determining
     * critical vulnerabilities.
     * 
     * @param session HTTP session for authentication check
     * @return ResponseEntity containing the current CVSS threshold as a Float,
     *         or 401 if not authenticated
     */
    @GetMapping("/get_cvss")
    public ResponseEntity<?> getCvss(HttpSession session) {
        if (!isAuthenticated(session)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        
        return ResponseEntity.ok()
                    .body(sev_cvss);
    }

    /**
     * Initiates a scan operation for a specific host.
     * Requires authentication.
     * 
     * Triggers an asynchronous scan of the specified host through the Dreadnought service.
     * The Dreadnought service name is resolved from the host identifier using the Scheduler.
     * 
     * This endpoint returns immediately with a 200 OK status; the actual scan
     * operation is performed asynchronously by the ApiClient.
     * 
     * @param session HTTP session for authentication check
     * @param h the host identifier to scan (required)
     * @return 200 OK if scan initiated, 401 if not authenticated
     */
    @GetMapping("/scan")
    public ResponseEntity<?> webScan(HttpSession session, @RequestParam(required = true) String h) {
        if (!isAuthenticated(session)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        
        String dreadnoughtSevice = Scheduler.getDreadnoughtName(h);
        ApiClient.scanHost(dreadnoughtSevice, h);
        return ResponseEntity.ok().build();
    }
}