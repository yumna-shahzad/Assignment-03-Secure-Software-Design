package edu.nu.owaspapivulnlab.web;

import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;
import edu.nu.owaspapivulnlab.model.AppUser;
import edu.nu.owaspapivulnlab.repo.AppUserRepository;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/users")
public class UserController {
    private final AppUserRepository users;

    public UserController(AppUserRepository users) {
        this.users = users;
    }

    // FIXED: Ownership Enforcement - only owner or admin can view
    @GetMapping("/{id}")
    public ResponseEntity<?> get(@PathVariable Long id, Authentication auth) {
        AppUser target = users.findById(id).orElseThrow(() -> new RuntimeException("User not found"));
        AppUser requester = users.findByUsername(auth.getName()).orElseThrow(() -> new RuntimeException("Requester not found"));

        if (!target.getUsername().equals(requester.getUsername()) && !requester.isAdmin()) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body("Access denied: not your account");
        }

        return ResponseEntity.ok(target);
    }

    // VULNERABILITY(API6: Mass Assignment) – to be fixed by another member
    @PostMapping
    public AppUser create(@Valid @RequestBody AppUser body) {
        return users.save(body);
    }

    // VULNERABILITY(API9: Enumeration) – not part of your assigned fixes
    @GetMapping("/search")
    public List<AppUser> search(@RequestParam String q) {
        return users.search(q);
    }

    // VULNERABILITY(API3: Excessive Data Exposure) – handled by another member
    @GetMapping
    public List<AppUser> list() {
        return users.findAll();
    }

    // FIXED: Ownership Enforcement - only owner or admin can delete
    @DeleteMapping("/{id}")
    public ResponseEntity<?> delete(@PathVariable Long id, Authentication auth) {
        AppUser target = users.findById(id).orElseThrow(() -> new RuntimeException("User not found"));
        AppUser requester = users.findByUsername(auth.getName()).orElseThrow(() -> new RuntimeException("Requester not found"));

        if (!target.getUsername().equals(requester.getUsername()) && !requester.isAdmin()) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body("Access denied: cannot delete another user");
        }

        users.deleteById(id);
        Map<String, String> response = new HashMap<>();
        response.put("status", "deleted");
        return ResponseEntity.ok(response);
    }
}
