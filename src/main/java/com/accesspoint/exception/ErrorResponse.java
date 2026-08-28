package com.accesspoint.exception;

import lombok.AllArgsConstructor;
import lombok.Getter;

import java.time.Instant;
import java.util.Map;

@Getter
@AllArgsConstructor
public class ErrorResponse {
    private String message;
    private int status;
    private Instant timestamp;
    private Map<String, String> details;

    public ErrorResponse(String message, int status, Instant timestamp) {
        this(message, status, timestamp, null);
    }
}
