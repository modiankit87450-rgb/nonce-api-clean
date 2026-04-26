package com.example.nonceapi.service;

import com.example.nonceapi.model.TokenRequest;
import com.example.nonceapi.model.TokenResponse;

public interface TokenService {

    // Validates request and generates JWT token
    TokenResponse generateToken(TokenRequest request, String xRequestId);
}