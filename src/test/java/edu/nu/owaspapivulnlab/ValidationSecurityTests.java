package edu.nu.owaspapivulnlab;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
class ValidationSecurityTests {

    @Autowired MockMvc mvc;
    @Autowired ObjectMapper om;

    String login(String user, String pw) throws Exception {
        String res = mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\""+user+"\",\"password\":\""+pw+"\"}"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        JsonNode n = om.readTree(res);
        return n.get("token").asText();
    }

    @Test
    void testInvalidSignupFailsWithValidationErrors() throws Exception {
        // Test empty username
        String badJson = "{\"username\": \"\", \"password\": \"12345678\", \"email\": \"test@example.com\"}";
        mvc.perform(post("/api/auth/signup")
                .contentType(MediaType.APPLICATION_JSON)
                .content(badJson))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$[0].field", is("username")))
                .andExpect(jsonPath("$[0].message", containsString("Username is required")));
    }

    @Test
    void testPasswordTooShortValidation() throws Exception {
        String badJson = "{\"username\": \"testuser\", \"password\": \"123\", \"email\": \"test@example.com\"}";
        mvc.perform(post("/api/auth/signup")
                .contentType(MediaType.APPLICATION_JSON)
                .content(badJson))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$[0].field", is("password")))
                .andExpect(jsonPath("$[0].message", containsString("at least 8 characters")));
    }

    @Test
    void testInvalidEmailValidation() throws Exception {
        String badJson = "{\"username\": \"testuser\", \"password\": \"12345678\", \"email\": \"invalid-email\"}";
        mvc.perform(post("/api/auth/signup")
                .contentType(MediaType.APPLICATION_JSON)
                .content(badJson))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$[0].field", is("email")))
                .andExpect(jsonPath("$[0].message", containsString("Email must be valid")));
    }

    @Test
    void testUsernameLengthValidation() throws Exception {
        String badJson = "{\"username\": \"ab\", \"password\": \"12345678\", \"email\": \"test@example.com\"}";
        mvc.perform(post("/api/auth/signup")
                .contentType(MediaType.APPLICATION_JSON)
                .content(badJson))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$[0].field", is("username")))
                .andExpect(jsonPath("$[0].message", containsString("between 3 and 50 characters")));
    }

    @Test
    void testMassAssignmentPreventionInUserCreation() throws Exception {
        // Attempt to set role and isAdmin - should be ignored
        String payload = "{\"username\":\"testuser\",\"password\":\"12345678\",\"email\":\"test@example.com\",\"role\":\"ADMIN\",\"isAdmin\":true}";
        mvc.perform(post("/api/users")
                .contentType(MediaType.APPLICATION_JSON)
                .content(payload))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username", is("testuser")))
                .andExpect(jsonPath("$.email", is("test@example.com")))
                .andExpect(jsonPath("$.role").doesNotExist()) // Should not be in response
                .andExpect(jsonPath("$.isAdmin").doesNotExist()) // Should not be in response
                .andExpect(jsonPath("$.password").doesNotExist()); // Should not be in response
    }

    @Test
    void testDataExposurePreventionInUserList() throws Exception {
        String token = login("alice", "alice123");
        mvc.perform(get("/api/users")
                .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].username").exists())
                .andExpect(jsonPath("$[0].email").exists())
                .andExpect(jsonPath("$[0].password").doesNotExist()) // Password should not be exposed
                .andExpect(jsonPath("$[0].role").doesNotExist()) // Role should not be exposed
                .andExpect(jsonPath("$[0].isAdmin").doesNotExist()); // isAdmin should not be exposed
    }

    @Test
    void testDataExposurePreventionInUserGet() throws Exception {
        String token = login("alice", "alice123");
        mvc.perform(get("/api/users/1")
                .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").exists())
                .andExpect(jsonPath("$.email").exists())
                .andExpect(jsonPath("$.password").doesNotExist()) // Password should not be exposed
                .andExpect(jsonPath("$.role").doesNotExist()) // Role should not be exposed
                .andExpect(jsonPath("$.isAdmin").doesNotExist()); // isAdmin should not be exposed
    }

    @Test
    void testTransferAmountValidation() throws Exception {
        String token = login("alice", "alice123");
        
        // Test negative amount
        String negativeAmount = "{\"amount\": -100, \"receiverAccountId\": 2}";
        mvc.perform(post("/api/accounts/1/transfer")
                .header("Authorization", "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON)
                .content(negativeAmount))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$[0].field", is("amount")))
                .andExpect(jsonPath("$[0].message", containsString("positive")));
    }

    @Test
    void testTransferAmountTooLargeValidation() throws Exception {
        String token = login("alice", "alice123");
        
        // Test amount exceeding maximum
        String tooLargeAmount = "{\"amount\": 20000000, \"receiverAccountId\": 2}";
        mvc.perform(post("/api/accounts/1/transfer")
                .header("Authorization", "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON)
                .content(tooLargeAmount))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$[0].field", is("amount")))
                .andExpect(jsonPath("$[0].message", containsString("exceeds maximum")));
    }

    @Test
    void testTransferMissingAmountValidation() throws Exception {
        String token = login("alice", "alice123");
        
        // Test missing amount
        String missingAmount = "{\"receiverAccountId\": 2}";
        mvc.perform(post("/api/accounts/1/transfer")
                .header("Authorization", "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON)
                .content(missingAmount))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$[0].field", is("amount")))
                .andExpect(jsonPath("$[0].message", containsString("Amount is required")));
    }

    @Test
    void testValidSignupSucceeds() throws Exception {
        String validJson = "{\"username\": \"newuser\", \"password\": \"12345678\", \"email\": \"newuser@example.com\"}";
        mvc.perform(post("/api/auth/signup")
                .contentType(MediaType.APPLICATION_JSON)
                .content(validJson))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message", is("User created successfully")))
                .andExpect(jsonPath("$.user.username", is("newuser")))
                .andExpect(jsonPath("$.user.email", is("newuser@example.com")))
                .andExpect(jsonPath("$.user.password").doesNotExist());
    }

    @Test
    void testValidTransferSucceeds() throws Exception {
        String token = login("alice", "alice123");
        
        String validTransfer = "{\"amount\": 100, \"receiverAccountId\": 2}";
        mvc.perform(post("/api/accounts/1/transfer")
                .header("Authorization", "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON)
                .content(validTransfer))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status", is("ok")))
                .andExpect(jsonPath("$.remaining").exists());
    }
}
