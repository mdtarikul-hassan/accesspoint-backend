package com.accesspoint.exception;

import org.springframework.http.HttpStatus;

public class TokenRefreshException extends ApiException{
    public TokenRefreshException(String message) {
        super(message, HttpStatus.UNAUTHORIZED);
    }
}
