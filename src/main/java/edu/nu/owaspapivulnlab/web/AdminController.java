package edu.nu.owaspapivulnlab.web;

import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.lang.management.ManagementFactory;
import java.lang.management.RuntimeMXBean;
import java.util.*;

@RestController
@RequestMapping("/api/admin")
public class AdminController {

    // Health / Metrics endpoint (for admins)
    @GetMapping("/metrics")
    public ResponseEntity<Map<String, Object>> metrics(Authentication auth) {
        RuntimeMXBean rt = ManagementFactory.getRuntimeMXBean();
        Map<String, Object> metricsMap = new HashMap<>();
        metricsMap.put("uptimeMs", rt.getUptime());
        metricsMap.put("javaVersion", System.getProperty("java.version"));
        metricsMap.put("threads", ManagementFactory.getThreadMXBean().getThreadCount());
        metricsMap.put("requestedBy", auth.getName());
        return ResponseEntity.ok(metricsMap);
    }

    // Simple dashboard endpoint to verify role-based access
    @GetMapping("/dashboard")
    public ResponseEntity<String> dashboard(Authentication auth) {
        return ResponseEntity.ok("Welcome Admin " + auth.getName() + "! You have full access.");
    }

    // Admin-only endpoint (simulated user list)
    @GetMapping("/users")
    public ResponseEntity<List<Map<String, Object>>> getAllUsers(Authentication auth) {
        List<Map<String, Object>> users = new ArrayList<>();

        Map<String, Object> alice = new HashMap<>();
        alice.put("id", 1);
        alice.put("username", "alice");
        alice.put("role", "USER");

        Map<String, Object> bob = new HashMap<>();
        bob.put("id", 2);
        bob.put("username", "bob");
        bob.put("role", "ADMIN");

        users.add(alice);
        users.add(bob);

        return ResponseEntity.ok(users);
    }
}
