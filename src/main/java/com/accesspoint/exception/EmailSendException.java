package com.accesspoint.exception;

import org.springframework.http.HttpStatus;

/**
 * Thrown when sending a transactional email (OTP, welcome, etc.) fails.
 * FIX: previously these failures were wrapped in a plain RuntimeException, which is not an
 * {@link ApiException} subtype, so it fell through GlobalExceptionHandler's generic catch-all and
 * returned a bare 500 with no clean client-facing message. 502 (Bad Gateway) correctly signals
 * "an upstream dependency (the mail provider) failed", not "our own logic is broken".
 */
public class EmailSendException extends ApiException {
    public EmailSendException(String message, Throwable cause) {
        super(message, HttpStatus.BAD_GATEWAY);
        initCause(cause);
    }
}
