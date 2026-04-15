package com.example.nonceapi.config;

import com.example.nonceapi.exception.EncryptionException;
import com.example.nonceapi.exception.InvalidDateHeaderException;
import com.example.nonceapi.exception.NonceReplayException;
import com.example.nonceapi.model.ErrorResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.MissingRequestHeaderException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/**
 * Centralized exception handler.
 */
@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    /** 400 — @Valid bean validation failures (@NotBlank, @NotNull, etc.) */
    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ErrorResponse> handleValidation(MethodArgumentNotValidException ex) {
        String msg = ex.getBindingResult().getFieldErrors().stream()
                .map(e -> e.getField() + ": " + e.getDefaultMessage())
                .findFirst()
                .orElse("Validation failed");
        log.warn("[400] Validation error: {}", msg);
        return error(HttpStatus.BAD_REQUEST, "VALIDATION_ERROR", msg);
    }

    /** 400 — Missing required headers */
    @ExceptionHandler(MissingRequestHeaderException.class)
    public ResponseEntity<ErrorResponse> handleMissingHeader(MissingRequestHeaderException ex) {
        String msg = "Required header missing: " + ex.getHeaderName();
        log.warn("[400] Missing header: {}", ex.getHeaderName());
        return error(HttpStatus.BAD_REQUEST, "MISSING_HEADER", msg);
    }

    /** 400 — Invalid or out-of-window Date header */
    @ExceptionHandler(InvalidDateHeaderException.class)
    public ResponseEntity<ErrorResponse> handleInvalidDate(InvalidDateHeaderException ex) {
        log.warn("[400] Invalid date header: {}", ex.getMessage());
        return error(HttpStatus.BAD_REQUEST, "INVALID_DATE_HEADER", ex.getMessage());
    }

    /** 422 — Nonce replay attack detected */
    @ExceptionHandler(NonceReplayException.class)
    public ResponseEntity<ErrorResponse> handleReplay(NonceReplayException ex) {
        log.warn("[422] Nonce replay detected: {}", ex.getMessage());
        return error(HttpStatus.UNPROCESSABLE_ENTITY, "NONCE_REPLAY", ex.getMessage());
    }

    /** 500 — Cryptographic / encryption failure */
    @ExceptionHandler(EncryptionException.class)
    public ResponseEntity<ErrorResponse> handleEncryption(EncryptionException ex) {
        log.error("[500] Encryption error: {}", ex.getMessage(), ex);
        return error(HttpStatus.INTERNAL_SERVER_ERROR, "ENCRYPTION_ERROR",
                "An encryption error occurred. Please check the device public key.");
    }

    /** 500 — Catch-all (no internal details exposed to caller) */
    @ExceptionHandler(Exception.class)
    public ResponseEntity<ErrorResponse> handleGeneral(Exception ex) {
        log.error("[500] Unhandled exception: {}", ex.getMessage(), ex);
        return error(HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR",
                "An unexpected error occurred. Please try again later.");
    }


    private ResponseEntity<ErrorResponse> error(HttpStatus status, String code, String message) {
        return ResponseEntity.status(status)
                .body(new ErrorResponse(
                        new ErrorResponse.Error(String.valueOf(status.value()), code, message)
                ));
    }
}
