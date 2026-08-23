package com.accesspoint.auth.Service;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;

import java.util.Locale;
import java.util.Optional;
import java.util.Set;

@Component
public class CookieService {

    private final String cookieName;
    private final String cookieDomain;
    private final boolean cookieSecure;
    private final String sameSite;


    public CookieService(
            @Value("${security.cookie.refresh-token-name}") String cookieName,
            @Value("${security.cookie.domain}") String cookieDomain,
            @Value("${security.cookie.secure}") boolean cookieSecure,
            @Value("${security.cookie.same-site}") String sameSite) {

        if (cookieName == null || cookieName.isBlank()) {
            throw new IllegalStateException("REFRESH_COOKIE_NAME is required");
        }
        if (cookieName.startsWith("__Secure-") && !cookieSecure) {
            throw new IllegalStateException("A __Secure- cookie requires COOKIE_SECURE=true");
        }
        String normalizedSameSite = sameSite == null ? "" : sameSite.trim();
        if (!Set.of("strict", "lax", "none").contains(normalizedSameSite.toLowerCase(Locale.ROOT))) {
            throw new IllegalStateException("COOKIE_SAME_SITE must be Strict, Lax, or None");
        }
        if ("none".equalsIgnoreCase(normalizedSameSite) && !cookieSecure) {
            throw new IllegalStateException("SameSite=None requires COOKIE_SECURE=true");
        }

        this.cookieName = cookieName;
        this.cookieDomain = cookieDomain;
        this.cookieSecure = cookieSecure;
        this.sameSite = sameSite;
    }

    public void attachRefreshTokenCookie(HttpServletResponse response, String refreshTokenJwt, long maxAgeSeconds) {
        ResponseCookie.ResponseCookieBuilder builder = ResponseCookie.from(cookieName, refreshTokenJwt)
                .httpOnly(true)
                .secure(cookieSecure)
                .sameSite(sameSite)
                .path("/api/v1/auth") // only sent to auth endpoints (refresh/logout), not every request
                .maxAge(maxAgeSeconds);

        if (cookieDomain != null && !cookieDomain.isBlank()) {
            builder.domain(cookieDomain);
        }

        response.addHeader(HttpHeaders.SET_COOKIE, builder.build().toString());
    }

    public void clearRefreshTokenCookie(HttpServletResponse response) {
        ResponseCookie.ResponseCookieBuilder builder = ResponseCookie.from(cookieName, "")
                .httpOnly(true)
                .secure(cookieSecure)
                .sameSite(sameSite)
                .path("/api/v1/auth")
                .maxAge(0);

        if (cookieDomain != null && !cookieDomain.isBlank()) {
            builder.domain(cookieDomain);
        }

        response.addHeader(HttpHeaders.SET_COOKIE, builder.build().toString());
    }

    public Optional<String> readRefreshTokenCookie(HttpServletRequest request) {
        if (request.getCookies() == null) {
            return Optional.empty();
        }
        for (Cookie cookie : request.getCookies()) {
            if (cookieName.equals(cookie.getName()) && cookie.getValue() != null && !cookie.getValue().isBlank()) {
                return Optional.of(cookie.getValue());
            }
        }
        return Optional.empty();
    }

}
