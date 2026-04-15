package com.example.nonceapi.util;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import javax.crypto.SecretKey;
import java.util.Base64;
import java.util.HashSet;
import java.util.Set;

import static org.assertj.core.api.Assertions.*;

/**
 * Fix (Testing): Unit tests verifying correctness and security properties
 * of all CryptoUtil operations.
 */
class CryptoUtilTest {

    private final CryptoUtil crypto = new CryptoUtil();

    // ─────────────────────────────────────────────────────────────────────────
    // Nonce generation
    // ─────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("generateRawNonce()")
    class GenerateRawNonceTests {

        @Test
        @DisplayName("each call returns a unique value")
        void isUnique() {
            Set<String> nonces = new HashSet<>();
            for (int i = 0; i < 100; i++) {
                nonces.add(crypto.generateRawNonce());
            }
            assertThat(nonces).hasSize(100);
        }

        @Test
        @DisplayName("nonce has sufficient length (> 32 chars)")
        void hasSufficientLength() {
            String nonce = crypto.generateRawNonce();
            assertThat(nonce.length()).isGreaterThan(32);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Hashing
    // ─────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("hashNonce()")
    class HashNonceTests {

        @Test
        @DisplayName("same input always produces same hash (deterministic)")
        void isDeterministic() {
            assertThat(crypto.hashNonce("nonce-xyz"))
                    .isEqualTo(crypto.hashNonce("nonce-xyz"));
        }

        @Test
        @DisplayName("different inputs produce different hashes")
        void isDifferentForDifferentInputs() {
            assertThat(crypto.hashNonce("nonce-A"))
                    .isNotEqualTo(crypto.hashNonce("nonce-B"));
        }

        @Test
        @DisplayName("output is valid Base64")
        void isValidBase64() {
            String hash = crypto.hashNonce("test-nonce");
            assertThatCode(() -> Base64.getDecoder().decode(hash)).doesNotThrowAnyException();
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // AES-GCM
    // ─────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("AES-GCM encrypt/decrypt")
    class AesGcmTests {

        @Test
        @DisplayName("encrypted output is valid Base64")
        void encryptedIsValidBase64() {
            SecretKey key = crypto.generateAESKey();
            String enc = crypto.encryptWithAES("hello-world", key);
            assertThatCode(() -> Base64.getDecoder().decode(enc)).doesNotThrowAnyException();
        }

        @Test
        @DisplayName("same plaintext produces different ciphertext each call (random IV)")
        void randomIvMeansNonDeterministic() {
            SecretKey key = crypto.generateAESKey();
            String enc1 = crypto.encryptWithAES("same-data", key);
            String enc2 = crypto.encryptWithAES("same-data", key);
            assertThat(enc1).isNotEqualTo(enc2);
        }

        @Test
        @DisplayName("encrypt then decrypt returns original plaintext")
        void encryptDecryptRoundTrip() {
            SecretKey key = crypto.generateAESKey();
            String original = "my-secret-nonce-value-1234";
            String encrypted = crypto.encryptWithAES(original, key);
            String decrypted = crypto.decryptWithAES(encrypted, key);
            assertThat(decrypted).isEqualTo(original);
        }

        @Test
        @DisplayName("decryption with wrong key fails")
        void wrongKeyDecryptionFails() {
            SecretKey key1 = crypto.generateAESKey();
            SecretKey key2 = crypto.generateAESKey();
            String encrypted = crypto.encryptWithAES("secret", key1);
            assertThatThrownBy(() -> crypto.decryptWithAES(encrypted, key2))
                    .isInstanceOf(RuntimeException.class);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // HMAC
    // ─────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("generateHmac()")
    class HmacTests {

        @Test
        @DisplayName("same data + key always returns the same HMAC")
        void isDeterministic() {
            byte[] secret = "shared-secret-key".getBytes();
            assertThat(crypto.generateHmac("payload", secret))
                    .isEqualTo(crypto.generateHmac("payload", secret));
        }

        @Test
        @DisplayName("different payloads produce different HMACs")
        void differentPayloads_differentHmac() {
            byte[] secret = "shared-secret-key".getBytes();
            assertThat(crypto.generateHmac("payload-a", secret))
                    .isNotEqualTo(crypto.generateHmac("payload-b", secret));
        }

        @Test
        @DisplayName("different secrets produce different HMACs for the same payload")
        void differentSecrets_differentHmac() {
            assertThat(crypto.generateHmac("payload", "secret-1".getBytes()))
                    .isNotEqualTo(crypto.generateHmac("payload", "secret-2".getBytes()));
        }

        @Test
        @DisplayName("output is valid Base64")
        void outputIsValidBase64() {
            String hmac = crypto.generateHmac("payload", "secret".getBytes());
            assertThatCode(() -> Base64.getDecoder().decode(hmac)).doesNotThrowAnyException();
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Base64 utilities
    // ─────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("Base64 encode/decode")
    class Base64Tests {

        @Test
        @DisplayName("encode then decode returns original string")
        void roundTrip() {
            String original = "hello nonce world";
            assertThat(crypto.decodeBase64(crypto.encodeBase64(original))).isEqualTo(original);
        }
    }
}
