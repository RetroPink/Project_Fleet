package com.mothership.controller;

import jakarta.servlet.http.HttpSession;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

/**
 * Spring MVC controller for serving the Mothership web application views.
 * 
 * This controller handles navigation requests for all main pages of the
 * application including hosts, images, packages, vulnerabilities, and
 * administration pages. It accepts filter parameters that are forwarded
 * to the corresponding Thymeleaf templates for client-side rendering.
 * 
 * All page endpoints accept optional query parameters that are passed
 * through to the view layer to maintain filter state across page loads
 * and allow deep linking with pre-applied filters.
 * 
 * View resolution is handled by Spring's ViewResolver, mapping return
 * strings to Thymeleaf templates under the templates directory.
 * 
 * @author Maksim Ivantsov
 * @version 1.0
 */
@Controller
public class WebController {
    
    private static final String USERNAME = "admin";
    private static final String PASSWORD = "mothership2024"; // Замените на свой пароль
    private static final String SESSION_ATTR = "authenticated";
    
    /**
     * Checks if user is authenticated.
     * 
     * @param session HTTP session
     * @return true if authenticated, false otherwise
     */
    private boolean isAuthenticated(HttpSession session) {
        Boolean auth = (Boolean) session.getAttribute(SESSION_ATTR);
        return auth != null && auth;
    }
    
    /**
     * Serves the login page or redirects to hosts if already authenticated.
     * 
     * @param session HTTP session
     * @param error optional error parameter
     * @param model Spring MVC model
     * @return the login view template name or redirect to hosts
     */
    @GetMapping("/login")
    public String loginPage(HttpSession session, 
                           @RequestParam(required = false) String error,
                           Model model) {
        if (isAuthenticated(session)) {
            return "redirect:/hosts";
        }
        if (error != null) {
            model.addAttribute("error", "Invalid credentials");
        }
        return "login";
    }
    
    /**
     * Processes login form submission.
     * 
     * @param username submitted username
     * @param password submitted password
     * @param session HTTP session
     * @param model Spring MVC model
     * @return redirect to hosts on success, back to login on failure
     */
    @PostMapping("/login")
    public String processLogin(@RequestParam String username,
                              @RequestParam String password,
                              HttpSession session,
                              Model model) {
        if (USERNAME.equals(username) && PASSWORD.equals(password)) {
            session.setAttribute(SESSION_ATTR, true);
            return "redirect:/hosts";
        }
        model.addAttribute("error", "Invalid username or password");
        return "login";
    }
    
    /**
     * Logs out the current user.
     * 
     * @param session HTTP session
     * @return redirect to login page
     */
    @GetMapping("/logout")
    public String logout(HttpSession session) {
        session.invalidate();
        return "redirect:/login";
    }
    
    /**
     * Serves the main application page.
     * 
     * Redirects to the hosts page as the default landing page
     * of the Mothership application. Requires authentication.
     * 
     * @param session HTTP session
     * @return redirect to hosts or login
     */
    @GetMapping("/")
    public String index(HttpSession session) {
        if (!isAuthenticated(session)) {
            return "redirect:/login";
        }
        return "redirect:/hosts";
    }
    
    /**
     * Serves the hosts page with optional filter parameters.
     * Requires authentication.
     * 
     * Accepts all host-related filter parameters that will be
     * applied client-side by the JavaScript data table component.
     * Parameters correspond to the host listing API filters.
     * 
     * Supported query parameters:
     * mc  - minimum max_mark filter
     * me  - minimum max_epss filter
     * seg - segment filter
     * st  - state filter
     * srv - host name filter
     * ss  - system filter
     * adm - admin filter
     * t   - scan_time filter
     * ip  - IP address filter
     * 
     * @param session HTTP session
     * @param mc  minimum max_mark value (optional)
     * @param me  minimum max_epss value (optional)
     * @param seg segment filter value (optional)
     * @param st  state filter value (optional)
     * @param srv host name filter value (optional)
     * @param ss  system filter value (optional)
     * @param adm admin filter value (optional)
     * @param t   scan_time filter value (optional)
     * @param ip  IP address filter value (optional)
     * @param oo  ordering column parameter, positive for ASC, negative for DESC (default: 1)
     * @param p   page number, 1-based (default: 1)
     * @param s   page size (default: 100)
     * @return the hosts view template name
     */
    @GetMapping("/hosts")
    public String hostsPage(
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
            return "redirect:/login";
        }
        return "hosts";
    }
    
    /**
     * Serves the container images page with optional filter parameters.
     * Requires authentication.
     * 
     * Accepts image-related filter parameters that map to the
     * images listing API. Parameters are forwarded to the view
     * for client-side filtering and pagination.
     * 
     * Supported query parameters:
     * mc  - minimum max_mark filter
     * me  - minimum max_epss filter
     * img - image name filter
     * h   - hash filter
     * t   - scan_time filter
     * 
     * @param session HTTP session
     * @param mc  minimum max_mark value (optional)
     * @param me  minimum max_epss value (optional)
     * @param img image name filter value (optional)
     * @param h   hash filter value (optional)
     * @param t   scan_time filter value (optional)
     * @param oo  ordering column parameter, positive for ASC, negative for DESC (default: 1)
     * @param p   page number, 1-based (default: 1)
     * @param s   page size (default: 100)
     * @return the images view template name
     */
    @GetMapping("/images")
    public String imagesPage(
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
            return "redirect:/login";
        }
        return "images";
    }
    
    /**
     * Serves the software packages page with optional filter parameters.
     * Requires authentication.
     * 
     * Accepts package-related filter parameters corresponding to
     * the packages listing API. Parameters are forwarded to the
     * view for client-side processing.
     * 
     * Supported query parameters:
     * mc  - minimum max_mark filter
     * me  - minimum max_epss filter
     * pck - package name filter
     * 
     * @param session HTTP session
     * @param mc  minimum max_mark value (optional)
     * @param me  minimum max_epss value (optional)
     * @param pck package name filter value (optional)
     * @param oo  ordering column parameter, positive for ASC, negative for DESC (default: 1)
     * @param p   page number, 1-based (default: 1)
     * @param s   page size (default: 100)
     * @return the packs view template name
     */
    @GetMapping("/packs")
    public String packsPage(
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
            return "redirect:/login";
        }
        return "packs";
    }
    
    /**
     * Serves the vulnerabilities (CVEs) page with optional filter parameters.
     * Requires authentication.
     * 
     * Accepts vulnerability-related filter parameters that map to the
     * CVE listing API. Parameters are forwarded to the view for
     * client-side filtering and sorting.
     * 
     * Supported query parameters:
     * mc   - minimum mark filter
     * me   - minimum epss filter
     * c    - CVE identifier filter
     * cvss - CVSS score filter
     * sev  - severity filter
     * 
     * @param session HTTP session
     * @param mc   cvss value (optional)
     * @param me   epss value (optional)
     * @param c    CVE identifier filter value (optional)
     * @param sev  severity filter value (optional)
     * @param oo   ordering column parameter, positive for ASC, negative for DESC (default: 1)
     * @param p    page number, 1-based (default: 1)
     * @param s    page size (default: 100)
     * @return the vulns view template name
     */
    @GetMapping("/vulns")
    public String vulnsPage(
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
            return "redirect:/login";
        }
        return "vulns";
    }

    /**
     * Serves the administration page.
     * Requires authentication.
     * 
     * Provides access to administrative functions including
     * file management for hosts.txt and routing.txt configuration
     * files and the health dashboard.
     * 
     * @param session HTTP session
     * @return the admin view template name
     */
    @GetMapping("/admin")
    public String adminPage(HttpSession session) {
        if (!isAuthenticated(session)) {
            return "redirect:/login";
        }
        return "admin";
    }
}