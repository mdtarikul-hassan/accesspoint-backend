package com.accesspoint.auth.Service;

/**
 * Internal carrier for a freshly issued access+refresh token pair.
 * Not a DTO — never serialized directly to JSON (the controller decides
 * what goes in the response body vs. the cookie).
 */
public record TokenPair(String accessToken, String refreshToken, long refreshTokenTtlSeconds) {
}
