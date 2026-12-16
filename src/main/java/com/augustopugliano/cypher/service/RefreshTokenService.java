package com.augustopugliano.cypher.service;

import com.augustopugliano.cypher.exception.TokenRefreshException;
import com.augustopugliano.cypher.model.RefreshToken;
import com.augustopugliano.cypher.model.User;
import com.augustopugliano.cypher.repository.RefreshTokenRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;
import java.util.UUID;

@Service
public class RefreshTokenService {

    private static final Logger logger = LoggerFactory.getLogger(RefreshTokenService.class);

    private final RefreshTokenRepository refreshTokenRepository;
    private final SecureRandom secureRandom;
    private final int refreshExpirationDays;
    private final Duration reuseGrace;
    private final JwtService jwtService;
    private final java.time.Clock clock;

    public RefreshTokenService(RefreshTokenRepository refreshTokenRepository, 
            @org.springframework.beans.factory.annotation.Value("${cypher.jwt.refresh.expiration-days:7}") int refreshExpirationDays,
            @org.springframework.beans.factory.annotation.Value("${cypher.jwt.refresh.reuse-grace-seconds:10}") int reuseGraceSeconds,
            JwtService jwtService, java.time.Clock clock) {
        this.jwtService = jwtService; this.clock = clock;
        if (refreshExpirationDays < 1 || refreshExpirationDays > 7) throw new IllegalArgumentException("Invalid refresh lifetime");
        if (reuseGraceSeconds < 0 || reuseGraceSeconds > 60) throw new IllegalArgumentException("Invalid refresh reuse grace");
        this.reuseGrace = Duration.ofSeconds(reuseGraceSeconds);
        this.refreshTokenRepository = refreshTokenRepository;
        this.secureRandom = new SecureRandom();
        this.refreshExpirationDays = refreshExpirationDays;
    }

    public record TokenPair(RefreshToken entity, String rawToken) {}
    public record RotationResult(String accessToken, String newRawToken) {}

    @Transactional
    public TokenPair generateAndSaveRefreshToken(User user) {
        byte[] randomBytes = new byte[32];
        secureRandom.nextBytes(randomBytes);
        String rawToken = Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes);

        String tokenHash = hashToken(rawToken);

        RefreshToken refreshToken = new RefreshToken();
        refreshToken.setUser(user);
        refreshToken.setTokenHash(tokenHash);
        refreshToken.setIssuedAt(clock.instant());
        refreshToken.setExpiresAt(clock.instant().plus(refreshExpirationDays, ChronoUnit.DAYS));
        refreshToken.setRevoked(false);

        refreshTokenRepository.save(refreshToken);

        return new TokenPair(refreshToken, rawToken);
    }

    public String hashToken(String rawToken) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashBytes = digest.digest(rawToken.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hashBytes);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-256 not available", e);
        }
    }

    // Revoking a reused session must survive the rejection that reports it.
    @Transactional(noRollbackFor = TokenRefreshException.class)
    public RotationResult processRefresh(String rawRefreshToken) {
        String tokenHash = hashToken(rawRefreshToken);
        RefreshToken refreshToken = refreshTokenRepository.findWithLockByTokenHash(tokenHash)
                .orElseThrow(() -> new TokenRefreshException("Invalid refresh token"));

        if (!refreshToken.getExpiresAt().isAfter(clock.instant())) {
            throw new TokenRefreshException("Invalid or expired refresh token");
        }
        if (refreshToken.isRevoked()) {
            revokeSessionIfReused(refreshToken);
            throw new TokenRefreshException("Invalid or expired refresh token");
        }

        refreshToken.setRevoked(true);

        User user = refreshToken.getUser();
        TokenPair newPair = generateAndSaveRefreshToken(user);

        newPair.entity().setExpiresAt(refreshToken.getExpiresAt());
        String accessToken = jwtService.generateToken(user);
        refreshToken.setReplacedBy(newPair.entity().getId());
        refreshTokenRepository.save(refreshToken);

        return new RotationResult(accessToken, newPair.rawToken());
    }

    /**
     * A consumed token presented again means two parties hold the same session, so its live token is revoked.
     * Reuse within the grace period is treated as a client retry or parallel request and only rejected.
     */
    private void revokeSessionIfReused(RefreshToken reused) {
        UUID next = reused.getReplacedBy();
        if (next == null) return;
        Instant rotatedAt = refreshTokenRepository.findIssuedAtById(next).orElse(Instant.EPOCH);
        if (!clock.instant().isAfter(rotatedAt.plus(reuseGrace))) return;

        while (next != null) {
            Optional<UUID> liveId = refreshTokenRepository.findLiveTokenInChain(next);
            if (liveId.isEmpty()) return;
            RefreshToken live = refreshTokenRepository.findWithLockById(liveId.get()).orElseThrow();
            if (!live.isRevoked()) {
                live.setRevoked(true);
                logger.warn("Refresh token reuse detected; session revoked for user {}", reused.getUser().getId());
                return;
            }
            // Rotated while waiting for the lock: continue from its successor.
            next = live.getReplacedBy();
        }
    }
}
