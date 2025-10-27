package edu.nu.owaspapivulnlab.service;

import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.util.Base64;
import java.util.Date;
import java.util.Map;

@Service
public class JwtService {

    @Value("${app.jwt.secret}")
    private String secret;

    @Value("${app.jwt.ttl-seconds:3600}")
    private long ttlSeconds;

    @Value("${app.jwt.issuer:owasp-api-vuln-lab}")
    private String issuer;

    @Value("${app.jwt.audience:owasp-api-clients}")
    private String audience;

    // ==========================
    // TOKEN CREATION
    // ==========================
    public String issue(String subject, Map<String, Object> claims) {
        long now = System.currentTimeMillis();
        SecretKey key = getSigningKey();

        return Jwts.builder()
                .setSubject(subject)
                .setIssuer(issuer)
                .setAudience(audience)
                .addClaims(claims)
                .setIssuedAt(new Date(now))
                .setExpiration(new Date(now + ttlSeconds * 1000))
                .signWith(key, SignatureAlgorithm.HS256)
                .compact();
    }

    // ==========================
    // TOKEN VALIDATION
    // ==========================
    public Jws<Claims> validateToken(String token) throws JwtException {
        SecretKey key = getSigningKey();

        Jws<Claims> jws = Jwts.parserBuilder()
                .setSigningKey(key)
                .requireIssuer(issuer)
                .requireAudience(audience)
                .build()
                .parseClaimsJws(token); // throws if invalid, expired, or signature mismatch

        // Explicit expiration check (extra safety)
        Date expiry = jws.getBody().getExpiration();
        if (expiry.before(new Date())) {
            throw new ExpiredJwtException(jws.getHeader(), jws.getBody(), "Token has expired");
        }

        return jws;
    }

    // ==========================
    // HELPER
    // ==========================
    private SecretKey getSigningKey() {
        try {
            byte[] keyBytes = Base64.getDecoder().decode(secret);
            return Keys.hmacShaKeyFor(keyBytes);
        } catch (IllegalArgumentException e) {
            throw new RuntimeException("Invalid JWT secret format. Ensure it is Base64 encoded.", e);
        }
    }
}
