package com.example.nonceapi.controller;

import com.example.nonceapi.exception.InvalidDateHeaderException;
import com.example.nonceapi.model.NonceRequest;
import com.example.nonceapi.model.NonceResponse;
import com.example.nonceapi.model.ValidateNonceRequest;
import com.example.nonceapi.model.ValidateNonceResponse;
import com.example.nonceapi.ratelimit.RateLimitService;
import com.example.nonceapi.service.NonceService;
import com.example.nonceapi.util.DateHeaderUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import jakarta.validation.Valid;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1")
public class NonceController {

    private static final Logger log = LoggerFactory.getLogger(NonceController.class);

    private final NonceService       nonceService;
    private final DateHeaderUtil     dateHeaderUtil;
    private final RateLimitService   rateLimitService;

    public NonceController(NonceService nonceService,
                           DateHeaderUtil dateHeaderUtil,
                           RateLimitService rateLimitService) {
        this.nonceService      = nonceService;
        this.dateHeaderUtil    = dateHeaderUtil;
        this.rateLimitService  = rateLimitService;
    }

    @PostMapping("/nonce")
    public ResponseEntity<NonceResponse> generateNonce(
            @Valid @RequestBody NonceRequest request,
            @RequestHeader(value = "Date", required = false) String dateHeader,
            @RequestHeader(value = "x-request-id", required = false) String xRequestId) {

        if (dateHeader == null || dateHeader.isBlank()) {
            throw new InvalidDateHeaderException("Date header is required (format: dd-MM-yyyy HH:mm:ss)");
        }
        if (!dateHeaderUtil.isDateValid(dateHeader)) {
            throw new InvalidDateHeaderException(
                    "Date header is outside the ±1 minute window. Server time: "
                            + dateHeaderUtil.generateCurrentDate()
            );
        }

        if (rateLimitService.isRateLimited(request.getId())) {
            log.warn("[generateNonce] rate limit exceeded | deviceId={}", request.getId());
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS).build();
        }

        if (xRequestId == null || xRequestId.isBlank()) {
            xRequestId = UUID.randomUUID().toString();
        }

        NonceResponse response = nonceService.generateNonce(request, xRequestId);

        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    @PostMapping("/nonce/validate")
    public ResponseEntity<ValidateNonceResponse> validateNonce(
            @Valid @RequestBody ValidateNonceRequest request) {

        boolean valid = nonceService.validateAndConsumeNonce(
                request.getDeviceId(),
                request.getRawNonce()
        );
        return ResponseEntity.ok(new ValidateNonceResponse(valid));
    }
}
