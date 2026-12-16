package com.augustopugliano.cypher.repository;

import com.augustopugliano.cypher.model.RefreshToken;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

import jakarta.persistence.LockModeType;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface RefreshTokenRepository extends JpaRepository<RefreshToken, UUID> {
    Optional<RefreshToken> findByTokenHash(String tokenHash);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    Optional<RefreshToken> findWithLockByTokenHash(String tokenHash);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    Optional<RefreshToken> findWithLockById(UUID id);

    @Query("select t.issuedAt from RefreshToken t where t.id = :id")
    Optional<Instant> findIssuedAtById(UUID id);

    /** Follows replaced_by from the given token and returns the only one still usable, if any. */
    @Query(nativeQuery = true, value = """
            WITH RECURSIVE chain AS (
                SELECT id, replaced_by, revoked FROM refresh_tokens WHERE id = :id
                UNION
                SELECT t.id, t.replaced_by, t.revoked FROM refresh_tokens t JOIN chain c ON t.id = c.replaced_by
            )
            SELECT id FROM chain WHERE NOT revoked LIMIT 1
            """)
    Optional<UUID> findLiveTokenInChain(UUID id);
}
