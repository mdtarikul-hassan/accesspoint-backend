package com.accesspoint.entity;

import jakarta.persistence.*;
import lombok.*;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.UpdateTimestamp;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name ="users")
@Getter
@Setter
@AllArgsConstructor
@NoArgsConstructor
@Builder
public class User {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(unique = true, nullable = false, updatable = false)
    private String userId;

    @Column(nullable = false)
    private String fullName;

    @Column(nullable = false, unique = true)
    private String email;

    @Column
    private String password; // nullable: null for GOOGLE-only accounts

    @Column( unique = true)
    private String phoneNumber; // nullable: not collected on OAuth2 signup

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private Role role;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    @Builder.Default
    private AuthProvider authProvider =  AuthProvider.LOCAL;

    /** Google's `sub` claim. Null for LOCAL accounts. */
    private String providerId;

    // ------ Profile and soft delete -----------
    @Column(length = 500)
    private String profilePictureUrl;

    @Column(name ="deleted_at")
    private Instant deletedAt;

    // ---------- verification --------

    @Column(nullable = false)
//    @Builder.Default
    private Boolean isVerified = false;

    private String verifyOtp;
    private Instant verifyOtpExpiredAt;

    // -------- password reset ----------

    private String resetOtp;
    private Instant resetOtpExpiredAt;

    // ---------- security (lockout) ---------
    @Column(nullable = false)
    private boolean isEnable = true;

    @Column(nullable = false)
    private int failedLoginAttempts = 0;

    private Instant lockUntil;

    // -------- TineStamp ------
    @CreationTimestamp
    @Column(updatable = false)
    private Instant createdAt;

    @UpdateTimestamp
    private Instant updatedAt;

    @PrePersist
    public void generateUserId(){
        if(this.userId == null){
            this.userId = UUID.randomUUID().toString();
        }
    }

    /** True if the account is currently locked out due to failed login attempts. */
    public boolean isCurrentlyLocked(){
        return lockUntil != null && lockUntil.isAfter(Instant.now());
    }
}
