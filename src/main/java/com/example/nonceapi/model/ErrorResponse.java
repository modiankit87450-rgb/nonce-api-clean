package com.example.nonceapi.model;

import lombok.AllArgsConstructor;
import lombok.Data;

@Data
@AllArgsConstructor
public class ErrorResponse {

    private Error error;

    @Data
    @AllArgsConstructor
    public static class Error {
        /** HTTP status code as string, e.g. "400", "422", "500". */
        private String httpStatus;

        /** Machine-readable error code, e.g. "NONCE_REPLAY", "VALIDATION_ERROR". */
        private String code;

        /** Human-readable description safe to return to the client. */
        private String message;
    }
}
