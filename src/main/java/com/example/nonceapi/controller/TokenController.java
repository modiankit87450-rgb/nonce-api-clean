package com.example.nonceapi.controller;

import com.example.nonceapi.exception.InvalidDateHeaderException;
import com.example.nonceapi.model.TokenRequest;
import com.example.nonceapi.model.TokenResponse;
import com.example.nonceapi.service.TokenService;
import com.example.nonceapi.util.DateHeaderUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import jakarta.validation.Valid;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1")
public class TokenController {

    private static final Logger log = LoggerFactory.getLogger(TokenController.class);

    private final TokenService   tokenService;
    private final DateHeaderUtil dateHeaderUtil;

    public TokenController(TokenService tokenService, DateHeaderUtil dateHeaderUtil) {
        this.tokenService   = tokenService;
        this.dateHeaderUtil = dateHeaderUtil;
    }

    // POST /api/v1/token
    @PostMapping("/token")
    public ResponseEntity<TokenResponse> generateToken(
            @Valid @RequestBody TokenRequest request,
            @RequestHeader(value = "Date", required = false) String dateHeader,
            @RequestHeader(value = "x-request-id", required = false) String xRequestId) {

        if (dateHeader == null || dateHeader.isBlank()) {
            throw new InvalidDateHeaderException("Date header is required (format: dd-MM-yyyy HH:mm:ss)");
        }
        if (!dateHeaderUtil.isDateValid(dateHeader)) {
            throw new InvalidDateHeaderException(
                    "Date header is outside ±1 minute window. Server time: "
                            + dateHeaderUtil.generateCurrentDate()
            );
        }

        if (xRequestId == null || xRequestId.isBlank()) {
            xRequestId = UUID.randomUUID().toString();
        }

        log.info("[token] request | deviceId={}", request.getHeader().getDeviceId());

        TokenResponse response = tokenService.generateToken(request, xRequestId);
        return ResponseEntity.ok(response);
    }
}