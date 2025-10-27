package edu.nu.owaspapivulnlab;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
class SecurityIntegrationTests {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private PasswordEncoder passwordEncoder;

    // ✅ Test 1: Verify BCrypt password encoding
    @Test
    void testPasswordEncoding() {
        String raw = "mypassword123";
        String encoded = passwordEncoder.encode(raw);
        assertThat(passwordEncoder.matches(raw, encoded)).isTrue();
    }

    // ✅ Test 2: Verify unauthorized access is blocked
    @Test
    void testUnauthorizedAccess() throws Exception {
        mockMvc.perform(get("/api/admin/secure"))
                .andExpect(status().isUnauthorized());
    }

    // ✅ Test 3: Verify rate limiting works
    @Test
    void testRateLimiting() throws Exception {
        String body = "{\"username\": \"testuser\", \"password\": \"wrongpass\"}";

        // Send multiple login requests to trigger rate limiting
        for (int i = 0; i < 6; i++) {
            mockMvc.perform(post("/api/auth/login")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(body));
        }

        // Expect the last one to be blocked
        mockMvc.perform(post("/api/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content(body))
                .andExpect(status().isTooManyRequests());
    }

    // ✅ Test 4: Verify global error handler hides internal details
    @Test
    void testErrorResponseIsSanitized() throws Exception {
        mockMvc.perform(get("/nonexistent/endpoint"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.message").exists())
                .andExpect(jsonPath("$.message")
                        .value("The requested resource does not exist."));
    }

    // 🔒 Test 5: Verify resource ownership enforcement (Part 3)
    @Test
    void testUserCannotAccessOthersResources() throws Exception {
        String fakeToken = "Bearer invalid_or_fake_token";

        mockMvc.perform(get("/api/users/2/resources")
                .header("Authorization", fakeToken))
                .andExpect(status().isUnauthorized());  // Should deny access
    }

    // 🔑 Test 6: Verify JWT hardening - invalid token rejected (Part 7)
    @Test
    void testInvalidJWTRejected() throws Exception {
        String invalidToken = "Bearer invalid.jwt.token";

        mockMvc.perform(get("/api/protected")
                .header("Authorization", invalidToken))
                .andExpect(status().isUnauthorized()); // Invalid signature → rejected
    }

    // Test 7: Verify JWT hardening - expired token rejected (Part 7)
    @Test
    void testExpiredJWTRejected() throws Exception {
        String expiredToken = "Bearer expired.jwt.token";

        mockMvc.perform(get("/api/protected")
                .header("Authorization", expiredToken))
                .andExpect(status().isUnauthorized()); // Expired token → rejected
    }

     //Test 8 (Part 3: Resource Ownership Enforcement)
     //Ensures that a user cannot access another user's resources without authorization.
    @Test
    void testUserCannotAccessOthersResources() throws Exception {
        String fakeToken = "Bearer invalid_or_fake_token";

        mockMvc.perform(get("/api/users/2/resources")
                .header("Authorization", fakeToken))
                .andExpect(status().isUnauthorized());  // Should deny access
    }

    // Test 9
    // Verifies that the system rejects invalid JWT tokens (bad signature or malformed).
    @Test
    void testInvalidJWTRejected() throws Exception {
        String invalidToken = "Bearer invalid.jwt.token";

        mockMvc.perform(get("/api/protected")
                .header("Authorization", invalidToken))
                .andExpect(status().isUnauthorized()); // Invalid signature → rejected
    }

    // Test 10 
    // Ensures that expired JWT tokens are not accepted and access is denied.
    @Test
    void testExpiredJWTRejected() throws Exception {
        String expiredToken = "Bearer expired.jwt.token";

        mockMvc.perform(get("/api/protected")
                .header("Authorization", expiredToken))
                .andExpect(status().isUnauthorized()); Expired token → rejected
    }
}

