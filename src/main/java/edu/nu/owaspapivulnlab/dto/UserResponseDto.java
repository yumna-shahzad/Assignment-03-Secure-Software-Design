package edu.nu.owaspapivulnlab.dto;

public class UserResponseDto {
    private Long id;
    private String username;
    private String email;

    // No password, role, or isAdmin fields to prevent data exposure
    // These sensitive fields are intentionally excluded from responses

    public UserResponseDto() {}

    public UserResponseDto(Long id, String username, String email) {
        this.id = id;
        this.username = username;
        this.email = email;
    }

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public String getUsername() {
        return username;
    }

    public void setUsername(String username) {
        this.username = username;
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }
}
