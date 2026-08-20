package com.accesspoint.repo;


import com.accesspoint.entity.RefreshToken;
import com.accesspoint.entity.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

public interface RefreshTokenRepo extends JpaRepository<RefreshToken, UUID> {

    Optional<RefreshToken> findById(UUID id);

    @Modifying
    @Query("update RefreshToken r set r.revoked = true where r.user = :user and r.revoked = false")
    void revokeAllActiveTokensForUser(@Param("user") User user);

    // NEW: supports the scheduled cleanup job — deletes rows that are no longer useful for
    // reuse-detection auditing (already revoked, or past their natural expiry), older than a
    // retention cutoff. Without this the table grows forever.
    @Modifying
    @Query("delete from RefreshToken r where (r.revoked = true or r.expiresAt < :now) and r.createdAt < :cutoff")
    int deleteStaleTokens(@Param("none") Instant now, @Param("cutoff") Instant cutoff);
}
