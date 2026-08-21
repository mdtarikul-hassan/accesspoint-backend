package com.accesspoint.auth.jwt;

import com.fasterxml.jackson.annotation.JsonFormat;
import lombok.Builder;
import lombok.Getter;

import java.time.Instant;
import java.util.List;

@Getter
@Builder
public class ApiErrorResponse {

    @JsonFormat(shape =  JsonFormat.Shape.STRING)
    @Builder.Default
    private Instant timestamp = Instant.now();

    private int status;
    private String error;
    private String message;
    private String path;

    /** Field-level validation errors, e.g. {"email": "must not be blank"}. Null if not applicable. */
    private List<FieldError> fieldErrors;

    public static class FieldError{
        private String field;
        private String message;
    }

}
