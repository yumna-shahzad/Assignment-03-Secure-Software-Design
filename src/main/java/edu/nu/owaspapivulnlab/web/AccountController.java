package edu.nu.owaspapivulnlab.web;

import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;
import edu.nu.owaspapivulnlab.model.Account;
import edu.nu.owaspapivulnlab.model.AppUser;
import edu.nu.owaspapivulnlab.repo.AccountRepository;
import edu.nu.owaspapivulnlab.repo.AppUserRepository;
import edu.nu.owaspapivulnlab.dto.TransferRequestDto;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/accounts")
public class AccountController {

    private final AccountRepository accounts;
    private final AppUserRepository users;

    public AccountController(AccountRepository accounts, AppUserRepository users) {
        this.accounts = accounts;
        this.users = users;
    }

    // FIXED: Ownership Enforcement - only owner can view balance
    @GetMapping("/{id}/balance")
    public ResponseEntity<?> balance(@PathVariable("id") Long id, Authentication auth) {
        Account account = accounts.findById(id)
                .orElseThrow(() -> new RuntimeException("Account not found"));
        AppUser requester = users.findByUsername(auth.getName())
                .orElseThrow(() -> new RuntimeException("Requester not found"));

        if (!account.getOwnerUserId().equals(requester.getId()) && !requester.isAdmin()) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body("Access denied: this is not your account");
        }

        return ResponseEntity.ok(account.getBalance());
    }

    // FIXED + IMPROVED: Ownership Enforcement + Input Validation + Overdraft protection + DTO usage
    @PostMapping("/{id}/transfer")
    public ResponseEntity<?> transfer(@PathVariable("id") Long id,
                                      @Valid @RequestBody TransferRequestDto request,
                                      Authentication auth) {
        Account account = accounts.findById(id)
                .orElseThrow(() -> new RuntimeException("Account not found"));
        AppUser requester = users.findByUsername(auth.getName())
                .orElseThrow(() -> new RuntimeException("Requester not found"));

        if (!account.getOwnerUserId().equals(requester.getId()) && !requester.isAdmin()) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body("Access denied: this is not your account");
        }

        if (request.getAmount() > account.getBalance()) {
            Map<String, String> err = new HashMap<>();
            err.put("error", "insufficient_funds");
            err.put("message", "Insufficient balance");
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(err);
        }

        account.setBalance(account.getBalance() - request.getAmount());
        accounts.save(account);

        Map<String, Object> response = new HashMap<>();
        response.put("status", "ok");
        response.put("remaining", account.getBalance());
        return ResponseEntity.ok(response);
    }

    // List only the logged-in user's accounts
    @GetMapping("/mine")
    public Object mine(Authentication auth) {
        AppUser me = users.findByUsername(auth != null ? auth.getName() : "anonymous").orElse(null);
        return me == null ? Collections.emptyList() : accounts.findByOwnerUserId(me.getId());
    }
}
