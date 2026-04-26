package com.example.nonceapi.service.impl;

import com.example.nonceapi.model.TokenRequest;
import com.example.nonceapi.model.TokenResponse;
import com.example.nonceapi.security.JwtUtil;
import com.example.nonceapi.service.TokenService;
import com.example.nonceapi.util.CryptoUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.Base64;

@Service
public class TokenServiceImpl implements TokenService {

    private static final Logger log = LoggerFactory.getLogger(TokenServiceImpl.class);

    private final JwtUtil jwtUtil;
    private final CryptoUtil cryptoUtil;

    public TokenServiceImpl(JwtUtil jwtUtil, CryptoUtil cryptoUtil) {
        this.jwtUtil     = jwtUtil;
        this.cryptoUtil  = cryptoUtil;
    }

    @Override
    public TokenResponse generateToken(TokenRequest request, String xRequestId) {

        log.info("[generateToken] START | deviceId={} appId={} xRequestId={}",
                request.getHeader().getDeviceId(),
                request.getHeader().getAppId(),
                xRequestId);

        // Generate JWT token using deviceId as subject
        String token = jwtUtil.generateToken(request.getHeader().getDeviceId());

        // Generate AES key for encrypted response
        var aesKey = cryptoUtil.generateAESKey();
        String aesKeyBase64 = Base64.getEncoder().encodeToString(aesKey.getEncoded());

        // Hash of AES key for integrity check
        String hashOfAESKey = cryptoUtil.hashNonce(aesKeyBase64);

        // Config hash — SHA-256 of appId + deviceId
        String configHash = cryptoUtil.hashNonce(
                request.getHeader().getAppId() + request.getHeader().getDeviceId()
        );

        // Encrypted AES key and IV using AES-GCM
        String encrytedAESKey = cryptoUtil.encryptWithAES(aesKeyBase64, aesKey);
        String encrytedIV     = cryptoUtil.encryptWithAES(
                request.getHeader().getDeviceId(), aesKey
        );

        log.info("[generateToken] SUCCESS | deviceId={} xRequestId={}",
                request.getHeader().getDeviceId(), xRequestId);

        return TokenResponse.builder()
                .token(token)
                .authTokenExpiresIn(jwtUtil.getExpirationSeconds())
                .configHash(configHash)
                .encrytedAESKey(encrytedAESKey)
                .hashofAESKey(hashOfAESKey)
                .encrytedIV(encrytedIV)
                .build();
    }
}