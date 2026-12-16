package com.augustopugliano.cypher.service;

import com.augustopugliano.cypher.model.User;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import java.time.Clock;
import java.security.interfaces.RSAPublicKey;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.Resource;
import org.springframework.stereotype.Service;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.json.JsonMapper;

import java.io.InputStream;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Service
public class JwtService {

    private static final int CLOCK_SKEW_SECONDS = 30;
    private static final JsonMapper STRICT_JSON = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build();

    private final PrivateKey privateKey;
    private final PublicKey publicKey;
    private final int expirationSeconds;
    private final String issuer;
    private final String audience;
    private final String keyId;
    private final Clock clock;

    public JwtService(
            @Value("${cypher.jwt.keystore.location}") Resource keystoreLocation,
            @Value("${cypher.jwt.keystore.password}") String keystorePassword,
            @Value("${cypher.jwt.keystore.alias}") String keystoreAlias,
            @Value("${cypher.jwt.expiration-seconds:900}") int expirationSeconds,
            @Value("${cypher.jwt.issuer:http://localhost:8080}") String issuer,
            @Value("${cypher.jwt.audience:keystone-ecosystem}") String audience,
            @Value("${cypher.jwt.key-id:cypher-key}") String keyId,
            Clock clock) throws Exception {
        
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (InputStream is = keystoreLocation.getInputStream()) {
            keyStore.load(is, keystorePassword.toCharArray());
        }

        KeyStore.PrivateKeyEntry privateKeyEntry = (KeyStore.PrivateKeyEntry) keyStore.getEntry(
                keystoreAlias, new KeyStore.PasswordProtection(keystorePassword.toCharArray()));

        if (privateKeyEntry == null || !(privateKeyEntry.getCertificate().getPublicKey() instanceof RSAPublicKey rsa)
                || rsa.getModulus().bitLength() < 2048 || !"RSA".equals(privateKeyEntry.getPrivateKey().getAlgorithm())) {
            throw new IllegalArgumentException("Keystore must contain an RSA private key of at least 2048 bits");
        }
        if (expirationSeconds < 1 || expirationSeconds > 900 || issuer.isBlank() || audience.isBlank() || keyId.isBlank()) {
            throw new IllegalArgumentException("Invalid JWT configuration");
        }
        this.issuer = issuer;
        this.audience = audience;
        this.keyId = keyId;
        this.clock = clock;
        this.privateKey = privateKeyEntry.getPrivateKey();
        this.publicKey = privateKeyEntry.getCertificate().getPublicKey();
        this.expirationSeconds = expirationSeconds;
    }

    public int getExpirationSeconds() {
        return expirationSeconds;
    }

    public String generateToken(User user) {
        if (!allowedRole(user.getRole())) throw new IllegalArgumentException("Unsupported account role");
        Instant now = clock.instant();
        Instant expiration = now.plus(expirationSeconds, ChronoUnit.SECONDS);

        return Jwts.builder()
                .header().keyId(keyId).and()
                .issuer(issuer).audience().add(audience).and()
                .subject(user.getId().toString())
                .claim("email", user.getEmail())
                .claim("role", user.getRole())
                .issuedAt(Date.from(now))
                .expiration(Date.from(expiration))
                .signWith(privateKey, Jwts.SIG.RS256)
                .compact();
    }

    public PublicKey getPublicKey() {
        return publicKey;
    }

    public String getKeyId() { return keyId; }

    private static boolean allowedRole(String role) {
        return "USER".equals(role) || "ANALYST".equals(role);
    }

    /** Returns the claims only if the token meets every rule in docs/security/identity-contract.md. */
    public Claims getClaims(String token) {
        if (token == null || token.length() > 4096) throw new JwtException("Invalid token size");
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3 || parts[0].length() > 2048) throw new JwtException("Invalid JWT format");
        try {
            requireExpectedHeader(decodeJson(parts[0]));
            requireNumericDates(decodeJson(parts[1]));
        } catch (IllegalArgumentException e) {
            throw new JwtException("Invalid JWT header", e);
        }

        var signed = Jwts.parser()
                .verifyWith(publicKey)
                .requireIssuer(issuer).requireAudience(audience)
                .clock(() -> Date.from(clock.instant())).clockSkewSeconds(CLOCK_SKEW_SECONDS)
                .build().parseSignedClaims(token);
        Claims claims = signed.getPayload();
        try {
            if (!keyId.equals(signed.getHeader().getKeyId())) throw new JwtException("Invalid identity claims");
            requireIdentity(claims);
            requireValidity(claims);
        } catch (IllegalArgumentException e) {
            throw new JwtException("Invalid identity claims", e);
        }
        return claims;
    }

    private static Map<?, ?> decodeJson(String part) {
        return STRICT_JSON.readValue(Base64.getUrlDecoder().decode(part), Map.class);
    }

    /** Checked before the parser so it never decompresses a payload or tries another algorithm. */
    private void requireExpectedHeader(Map<?, ?> header) {
        if (!"RS256".equals(header.get("alg")) || !keyId.equals(header.get("kid")) || header.containsKey("zip")) {
            throw new JwtException("Invalid JWT header");
        }
    }

    /** The parser also accepts dates written as strings; the contract does not. Only nbf is optional. */
    private static void requireNumericDates(Map<?, ?> claims) {
        for (String name : List.of("iat", "exp", "nbf")) {
            if ("nbf".equals(name) && !claims.containsKey(name)) continue;
            Object value = claims.get(name);
            if (!(value instanceof Integer || value instanceof Long)) throw new JwtException("Numeric date required");
        }
    }

    private static void requireIdentity(Claims claims) {
        String subject = claims.getSubject();
        String email = claims.get("email", String.class);
        if (subject == null || !UUID.fromString(subject).toString().equals(subject)
                || email == null || email.isBlank() || email.length() > 255
                || !allowedRole(claims.get("role", String.class))) {
            throw new JwtException("Invalid identity claims");
        }
    }

    private void requireValidity(Claims claims) {
        Instant now = clock.instant();
        Instant issuedAt = claims.getIssuedAt().toInstant();
        Instant expiration = claims.getExpiration().toInstant();
        if (issuedAt.isAfter(now.plusSeconds(CLOCK_SKEW_SECONDS)) || !expiration.isAfter(issuedAt)
                || expiration.isAfter(issuedAt.plusSeconds(expirationSeconds))) {
            throw new JwtException("Invalid identity claims");
        }
        // RFC 7519: reject at the exact expiration + allowed skew boundary.
        if (!now.minusSeconds(CLOCK_SKEW_SECONDS).isBefore(expiration)) throw new JwtException("Expired token");
        if (claims.getNotBefore() != null && claims.getNotBefore().toInstant().isAfter(expiration)) {
            throw new JwtException("Invalid nbf");
        }
    }
}
