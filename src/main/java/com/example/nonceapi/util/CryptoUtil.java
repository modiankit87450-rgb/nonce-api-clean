package com.example.nonceapi.util;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.springframework.stereotype.Component;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.MGF1ParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.UUID;

/**
 * Cryptographic utility bean.
 *
 * Fix (Weak Randomness)   : SecureRandom used throughout — not java.util.Random.
 * Fix (Weak Cipher AES)   : AES/ECB  → AES/GCM/NoPadding (authenticated encryption,
 *                           random IV prepended, tamper-proof ciphertext).
 * Fix (Weak Cipher RSA)   : RSA/None → RSA/ECB/OAEPWithSHA-256AndMGF1Padding
 *                           (OAEP padding prevents textbook RSA attacks).
 * Fix (Request Signing)   : generateHmac() provides HMAC-SHA256 for signing
 *                           nonce + timestamp + secret payloads.
 * Fix (Code Quality)      : Every method has Javadoc, clear naming, single responsibility.
 */
@Component
public class CryptoUtil {

    // AES-GCM constants
    private static final int GCM_IV_LENGTH  = 12;   // 96-bit IV — NIST SP 800-38D recommended
    private static final int GCM_TAG_LENGTH = 128;  // 128-bit authentication tag

    static {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Nonce generation
    // ─────────────────────────────────────────────────────────────────────────

    /**
     * Generates a cryptographically secure random nonce.
     * Combines UUID (structural uniqueness) and 32 random bytes (entropy)
     * encoded as URL-safe Base64 — total length ~75 characters.
     *
     * Fix: Uses SecureRandom — cryptographically strong PRNG.
     *
     * @return raw nonce string (NEVER store this — store its SHA-256 hash)
     */
    public String generateRawNonce() {
        byte[] randomBytes = new byte[32];
        new SecureRandom().nextBytes(randomBytes);
        return UUID.randomUUID().toString().replace("-", "")
                + Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes);
    }

    /**
     * Returns a SHA-256 hash of the raw nonce for safe storage in DB/Redis.
     * Only this hash is persisted — the raw nonce is never stored anywhere.
     *
     * @param rawNonce the plaintext nonce to hash
     * @return Base64-encoded SHA-256 digest
     */
    public String hashNonce(String rawNonce) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256", "BC");
            byte[] hash = digest.digest(rawNonce.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(hash);
        } catch (Exception e) {
            throw new RuntimeException("Nonce hashing failed", e);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // AES-256-GCM — symmetric authenticated encryption
    // ─────────────────────────────────────────────────────────────────────────

    /**
     * Generates a 256-bit AES key using SecureRandom internally via KeyGenerator.
     *
     * @return a new AES-256 SecretKey
     */
    public SecretKey generateAESKey() {
        try {
            KeyGenerator keyGen = KeyGenerator.getInstance("AES");
            keyGen.init(256, new SecureRandom());
            return keyGen.generateKey();
        } catch (Exception e) {
            throw new RuntimeException("AES key generation failed", e);
        }
    }

    /**
     * Encrypts data using AES-256-GCM (authenticated encryption).
     *
     * Fix: AES/ECB → AES/GCM/NoPadding:
     *   - ECB is deterministic and has no integrity guarantee.
     *   - GCM uses a random IV so identical plaintexts produce different ciphertexts.
     *   - GCM tag detects any ciphertext tampering.
     *
     * Output format: Base64( IV[12 bytes] || ciphertext || GCM-tag[16 bytes] )
     *
     * @param data plaintext to encrypt
     * @param key  AES-256 SecretKey
     * @return Base64-encoded ciphertext with IV prepended
     */
    public String encryptWithAES(String data, SecretKey key) {
        try {
            byte[] iv = new byte[GCM_IV_LENGTH];
            new SecureRandom().nextBytes(iv);  // Fresh random IV every time

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding", "BC");
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_LENGTH, iv));
            byte[] ciphertext = cipher.doFinal(data.getBytes(StandardCharsets.UTF_8));

            // Prepend IV so decryption side can extract it
            byte[] output = new byte[iv.length + ciphertext.length];
            System.arraycopy(iv, 0, output, 0, iv.length);
            System.arraycopy(ciphertext, 0, output, iv.length, ciphertext.length);

            return Base64.getEncoder().encodeToString(output);
        } catch (Exception e) {
            throw new RuntimeException("AES-GCM encryption failed", e);
        }
    }

    /**
     * Decrypts AES-256-GCM ciphertext produced by {@link #encryptWithAES}.
     * Extracts the IV from the first 12 bytes of the decoded payload.
     *
     * @param encryptedData Base64-encoded IV+ciphertext
     * @param key           AES-256 SecretKey
     * @return original plaintext string
     */
    public String decryptWithAES(String encryptedData, SecretKey key) {
        try {
            byte[] decoded = Base64.getDecoder().decode(encryptedData);

            byte[] iv         = new byte[GCM_IV_LENGTH];
            byte[] ciphertext = new byte[decoded.length - GCM_IV_LENGTH];
            System.arraycopy(decoded, 0, iv, 0, GCM_IV_LENGTH);
            System.arraycopy(decoded, GCM_IV_LENGTH, ciphertext, 0, ciphertext.length);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding", "BC");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_LENGTH, iv));

            return new String(cipher.doFinal(ciphertext), StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new RuntimeException("AES-GCM decryption failed", e);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // RSA — asymmetric encryption with OAEP padding
    // ─────────────────────────────────────────────────────────────────────────

    /**
     * Encrypts data using RSA with OAEP+SHA-256+MGF1 padding.
     *
     * Fix: RSA/None (bare/textbook RSA) → RSA/ECB/OAEPWithSHA-256AndMGF1Padding:
     *   - Bare RSA is deterministic and vulnerable to chosen-plaintext attacks.
     *   - OAEP adds randomness and provable security.
     *
     * @param data         plaintext to encrypt
     * @param publicKeyStr Base64-encoded X.509 DER RSA public key
     * @return Base64-encoded RSA ciphertext
     */
    public String encryptWithPublicKey(String data, String publicKeyStr) {
        try {
            byte[] keyBytes = Base64.getDecoder().decode(publicKeyStr);
            PublicKey publicKey = KeyFactory.getInstance("RSA")
                    .generatePublic(new X509EncodedKeySpec(keyBytes));

            OAEPParameterSpec oaepParams = new OAEPParameterSpec(
                    "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT
            );

            Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "BC");
            cipher.init(Cipher.ENCRYPT_MODE, publicKey, oaepParams);

            return Base64.getEncoder().encodeToString(
                    cipher.doFinal(data.getBytes(StandardCharsets.UTF_8))
            );
        } catch (Exception e) {
            throw new RuntimeException("RSA-OAEP encryption failed: " + e.getMessage(), e);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // HMAC-SHA256 — request signing / integrity
    // ─────────────────────────────────────────────────────────────────────────

    /**
     * Computes an HMAC-SHA256 signature over the given data.
     *
     * Fix (Request Signing): Enables signing of nonce + timestamp + shared-secret
     * payloads to provide integrity and authenticity guarantees.
     *
     * Recommended usage: generateHmac( nonce + ":" + timestamp, sharedSecretBytes )
     *
     * @param data          payload to sign (e.g. nonce + ":" + timestamp)
     * @param secretKeyBytes shared secret bytes
     * @return Base64-encoded HMAC-SHA256 digest
     */
    public String generateHmac(String data, byte[] secretKeyBytes) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256", "BC");
            mac.init(new SecretKeySpec(secretKeyBytes, "HmacSHA256"));
            return Base64.getEncoder().encodeToString(
                    mac.doFinal(data.getBytes(StandardCharsets.UTF_8))
            );
        } catch (Exception e) {
            throw new RuntimeException("HMAC-SHA256 generation failed", e);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Utilities
    // ─────────────────────────────────────────────────────────────────────────

    /** Base64-encodes a UTF-8 string. */
    public String encodeBase64(String input) {
        return Base64.getEncoder().encodeToString(input.getBytes(StandardCharsets.UTF_8));
    }

    /** Decodes a Base64 string to a UTF-8 string. */
    public String decodeBase64(String input) {
        return new String(Base64.getDecoder().decode(input), StandardCharsets.UTF_8);
    }
}
