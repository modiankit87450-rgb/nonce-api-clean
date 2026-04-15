package com.example.nonceapi.service;

import com.example.nonceapi.model.NonceRequest;
import com.example.nonceapi.model.NonceResponse;

public interface NonceService {

    /**
     * Generates an encrypted nonce bundle for the given device.
     * The nonce hash is stored in Redis with TTL and is valid for ONE use only.
     *
     * @param request    validated device fingerprint payload
     * @param xRequestId correlation ID for distributed tracing
     * @return encrypted bundle: nonce + AES decryption key + verification key
     */
    NonceResponse generateNonce(NonceRequest request, String xRequestId);

    /**
     * Validates and atomically consumes a previously issued nonce.
     * Throws NonceReplayException if the nonce has already been used.
     *
     * @param deviceId the device identifier
     * @param rawNonce the plaintext nonce received from the device
     * @return true if valid and consumed successfully
     */
    boolean validateAndConsumeNonce(String deviceId, String rawNonce);
}
