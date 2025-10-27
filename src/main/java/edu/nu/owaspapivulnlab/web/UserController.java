package edu.nu.owaspapivulnlab.web;

import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;
import edu.nu.owaspapivulnlab.model.AppUser;
import edu.nu.owaspapivulnlab.repo.AppUserRepository;
import edu.nu.owaspapivulnlab.dto.UserRequestDto;
import edu.nu.owaspapivulnlab.dto.UserResponseDto;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/users")
public class UserController {
    private final AppUserRepository users;
    private final PasswordEncoder passwordEncoder;

    public UserController(AppUserRepository users, PasswordEncoder passwordEncoder) {
        this.users = users;
        this.passwordEncoder = passwordEncoder;
    }

    // FIXED: Ownership Enforcement - only owner or admin can view
    @GetMapping("/{id}")
    public ResponseEntity<?> get(@PathVariable Long id, Authentication auth) {
        AppUser target = users.findById(id).orElseThrow(() -> new RuntimeException("User not found"));
        AppUser requester = users.findByUsername(auth.getName()).orElseThrow(() -> new RuntimeException("Requester not found"));

        if (!target.getUsername().equals(requester.getUsername()) && !requester.isAdmin()) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body("Access denied: not your account");
        }

        // Convert to DTO to prevent data exposure
        UserResponseDto response = new UserResponseDto();
        response.setId(target.getId());
        response.setUsername(target.getUsername());
        response.setEmail(target.getEmail());
        
        return ResponseEntity.ok(response);
    }

    // FIXED: Mass Assignment Prevention - using DTO to prevent role/isAdmin manipulation
    @PostMapping
    public ResponseEntity<UserResponseDto> create(@Valid @RequestBody UserRequestDto request) {
        // Check if username already exists
        if (users.findByUsername(request.getUsername()).isPresent()) {
            throw new RuntimeException("Username already exists");
        }

        // Create user with only allowed fields - role and isAdmin are set to safe defaults
        AppUser user = new AppUser();
        user.setUsername(request.getUsername());
        user.setPassword(passwordEncoder.encode(request.getPassword()));
        user.setEmail(request.getEmail());
        user.setRole("USER");  // Safe default
        user.setAdmin(false);  // Safe default
        
        AppUser savedUser = users.save(user);

        // Convert to response DTO to prevent data exposure
        UserResponseDto response = new UserResponseDto();
        response.setId(savedUser.getId());
        response.setUsername(savedUser.getUsername());
        response.setEmail(savedUser.getEmail());
        
        return ResponseEntity.ok(response);
    }

    // VULNERABILITY(API9: Enumeration) – not part of your assigned fixes
    @GetMapping("/search")
    public List<UserResponseDto> search(@RequestParam String q) {
        List<AppUser> users = this.users.search(q);
        return users.stream()
                .map(user -> {
                    UserResponseDto dto = new UserResponseDto();
                    dto.setId(user.getId());
                    dto.setUsername(user.getUsername());
                    dto.setEmail(user.getEmail());
                    return dto;
                })
                .collect(Collectors.toList());
    }

    // FIXED: Data Exposure Control - return only safe fields via DTOs
    @GetMapping
    public List<UserResponseDto> list() {
        List<AppUser> users = this.users.findAll();
        return users.stream()
                .map(user -> {
                    UserResponseDto dto = new UserResponseDto();
                    dto.setId(user.getId());
                    dto.setUsername(user.getUsername());
                    dto.setEmail(user.getEmail());
                    return dto;
                })
                .collect(Collectors.toList());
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
