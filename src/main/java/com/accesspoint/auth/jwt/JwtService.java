package com.accesspoint.auth.jwt;

import com.accesspoint.auth.userDetails.CustomUserDetails;
import com.accesspoint.entity.Role;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import io.jsonwebtoken.security.SignatureException;
import lombok.Getter;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.UUID;

@Component
public class JwtService {

    private static final String CLAIMS_TYPE = "typ";
    private static final String CLAIMS_USER_ID = "uid";
    private static final String CLAIMS_ROLE = "role";
    private static final String TYPE_ACCESS = "access";
    private static final String TYPE_REFRESH = "refresh";


    private final SecretKey secret;

    private final String issuer;

    @Getter
    private final long accessTokenTtlSeconds;

    @Getter
    private final long refreshTokenTtlSeconds;

    public JwtService(@Value("${security.jwt.secret}") String secret,
                      @Value("${security.jwt.issuer}") String issuer,
                      @Value("${security.jwt.access-token-ttl-seconds}") long accessTokenTtlSeconds,
                      @Value("${security.jwt.refresh-token-ttl-seconds}") long refreshTokenTtlSeconds) {
        if(secret == null){
            throw new IllegalArgumentException("secret cannot be null");
        }
        this.secret = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
        this.issuer = issuer;
        this.accessTokenTtlSeconds = accessTokenTtlSeconds;
        this.refreshTokenTtlSeconds = refreshTokenTtlSeconds;
    }

    // =================================
    //     GENERATION
    // =================================


//    private SecretKey getSigningKey(){
//        // Converts the Base64 configuration value into cryptographically meaningful bytes.
//        byte[] keyBytes =(String) Decoders.BASE64.decode(secret);
//
//         return Keys.hmacShaKeyFor(keyBytes);
//    }

    public String generateAccessToken(CustomUserDetails userDetails){
        Instant now = Instant.now();
        var user = userDetails.getUser();
        return Jwts.builder()
                .subject(user.getEmail())
                .issuer(issuer)
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusSeconds(accessTokenTtlSeconds)))
                .claim(CLAIMS_TYPE, TYPE_ACCESS)
                .claim(CLAIMS_USER_ID, user.getUserId())
                .claim(CLAIMS_ROLE, user.getRole().name())
                .signWith(secret, Jwts.SIG.HS256)
                .compact();
    }

    public String generateRefreshToken(CustomUserDetails userDetails, UUID jti, Instant expiredAt){
        Instant now = Instant.now();
        var user = userDetails.getUser();
        return Jwts.builder()
                .id(jti.toString())
                .subject(user.getEmail())
                .issuer(issuer)
                .issuedAt(Date.from(now))
                .expiration(Date.from(expiredAt))
                .claim(CLAIMS_TYPE, TYPE_REFRESH)
                .claim(CLAIMS_USER_ID, user.getUserId())
                .claim(CLAIMS_ROLE, user.getRole().name())
                .signWith(secret, Jwts.SIG.HS256)
                .compact();
    }

    // =========================
    //   parsing / validation
    // =======================

    private Claims parseClaims(String token){
        if (token == null || token.isBlank()) {
            throw new JwtException("JWT cannot be blank");
        }
        return Jwts.parser()
                .verifyWith(secret)
                .requireIssuer(issuer)
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    private void requireType(Claims claims, String expectedType){
        String actualType = claims.get(CLAIMS_TYPE, String.class);
        if(!expectedType.equals(actualType)){
            throw new JwtException("Invalid token type. Expected " + expectedType + ", found, but got " + actualType);
        }
    }

    public Claims parseAndValidateAccessToken(String token){
        Claims claims = parseClaims(token);
        requireType(claims, TYPE_ACCESS);
        return claims;
    }

    public Claims parseAndValidateRefreshToken(String token){
        Claims claims = parseClaims(token);
        requireType(claims, TYPE_REFRESH);
        return claims;
    }


    public String extractEmail(Claims claims){
        return claims.getSubject();
    }

    public UUID extractJti(Claims claims){
        return UUID.fromString(claims.getId());
    }

    public String extractUserId(Claims claims){
        return claims.get(CLAIMS_USER_ID, String.class);
    }

    public Role extractRole(Claims claims){
        return Role.valueOf(claims.get(CLAIMS_ROLE, String.class));
    }
    public boolean isRecognizedJwtException(Exception e){
        return e instanceof ExpiredJwtException || e instanceof SignatureException || e instanceof JwtException;
    }

}
