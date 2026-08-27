package com.accesspoint.exception;

import org.springframework.http.HttpStatus;

/**
 * Thrown by {@code AuthService.login()} when credentials are correct but the account's email
 * has not been verified yet. 403 (not 401): the caller IS who they say they are, they're just not
 * yet allowed to proceed — distinct from "wrong credentials".
 */
public class EmailNotVerifiedException extends ApiException {
    public EmailNotVerifiedException(String message) {
        super(message, HttpStatus.FORBIDDEN);
    }
}
