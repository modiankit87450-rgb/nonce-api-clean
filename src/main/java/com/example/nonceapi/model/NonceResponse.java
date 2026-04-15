package com.example.nonceapi.model;

import lombok.Builder;
import lombok.Data;

/**
 * Response body for POST /api/v1/nonce (201 Created).
 * Fields:
 *   encryptedNonce           — AES-GCM encrypted raw nonce
 *   encryptedDecryptionKey   — RSA-OAEP encrypted AES key (used to decrypt the nonce)
 *   encryptedVerificationKey — RSA-OAEP encrypted "VERIFY" token (confirms key exchange)
 */
@Data
@Builder
public class NonceResponse {

    /** AES-256-GCM encrypted nonce. Format: Base64(IV[12] || ciphertext || GCM-tag[16]) */
    private String encryptedNonce;

    /** RSA-OAEP encrypted Base64-encoded AES key needed to decrypt encryptedNonce. */
    private String encryptedDecryptionKey;

    /** RSA-OAEP encrypted verification token ("VERIFY") to confirm successful key exchange. */
    private String encryptedVerificationKey;
}
