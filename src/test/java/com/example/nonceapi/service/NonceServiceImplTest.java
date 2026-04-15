package com.example.nonceapi.service;

import com.example.nonceapi.entity.NonceEntity;
import com.example.nonceapi.exception.EncryptionException;
import com.example.nonceapi.exception.NonceReplayException;
import com.example.nonceapi.model.NonceRequest;
import com.example.nonceapi.model.NonceResponse;
import com.example.nonceapi.repository.NonceRedisRepository;
import com.example.nonceapi.repository.NonceRepository;
import com.example.nonceapi.service.impl.NonceServiceImpl;
import com.example.nonceapi.util.CryptoUtil;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.util.Optional;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/**
 * Fix (Testing): Full unit test coverage for NonceServiceImpl.
 * All external dependencies are mocked via Mockito — tests are fast and isolated.
 */
@ExtendWith(MockitoExtension.class)
class NonceServiceImplTest {

    @Mock private NonceRepository      nonceRepository;
    @Mock private NonceRedisRepository redisRepository;
    @Mock private CryptoUtil           cryptoUtil;

    @InjectMocks
    private NonceServiceImpl nonceService;

    private static SecretKey testAesKey;

    @BeforeEach
    void setUp() throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256);
        testAesKey = kg.generateKey();
    }

    // ─────────────────────────────────────────────────────────────────────────
    // generateNonce
    // ─────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("generateNonce()")
    class GenerateNonceTests {

        @Test
        @DisplayName("happy path — returns fully populated NonceResponse")
        void happyPath_returnsResponse() {
            // Arrange
            NonceRequest request = buildRequest("device-001");
            stubCryptoSuccess();
            when(nonceRepository.findByDeviceId("device-001")).thenReturn(Optional.empty());
            when(nonceRepository.save(any())).thenReturn(new NonceEntity());

            // Act
            NonceResponse response = nonceService.generateNonce(request, "req-id-001");

            // Assert
            assertThat(response.getEncryptedNonce()).isEqualTo("encrypted-nonce");
            assertThat(response.getEncryptedDecryptionKey()).isEqualTo("encrypted-key");
            assertThat(response.getEncryptedVerificationKey()).isEqualTo("encrypted-verify");
        }

        @Test
        @DisplayName("stores nonce hash in Redis with correct deviceId")
        void storesNonceInRedis() {
            NonceRequest request = buildRequest("device-002");
            stubCryptoSuccess();
            when(nonceRepository.findByDeviceId("device-002")).thenReturn(Optional.empty());
            when(nonceRepository.save(any())).thenReturn(new NonceEntity());

            nonceService.generateNonce(request, "req-x");

            verify(redisRepository).storeNonce("device-002", "hashed-nonce");
        }

        @Test
        @DisplayName("existing device row is updated, not duplicated")
        void existingDevice_updatesRow_notDuplicated() {
            NonceRequest request = buildRequest("device-003");
            stubCryptoSuccess();
            NonceEntity existing = new NonceEntity();
            existing.setDeviceId("device-003");
            when(nonceRepository.findByDeviceId("device-003")).thenReturn(Optional.of(existing));
            when(nonceRepository.save(any())).thenReturn(existing);

            nonceService.generateNonce(request, "req-y");

            // Must save the SAME entity object (update), not create new
            verify(nonceRepository, times(1)).save(existing);
        }

        @Test
        @DisplayName("encryption failure deletes Redis entry and throws EncryptionException")
        void encryptionFailure_cleansUpRedis_throwsEncryptionException() {
            NonceRequest request = buildRequest("device-004");
            when(cryptoUtil.generateRawNonce()).thenReturn("raw-nonce");
            when(cryptoUtil.hashNonce("raw-nonce")).thenReturn("hashed-nonce");
            when(cryptoUtil.generateAESKey()).thenThrow(new RuntimeException("AES error"));
            when(nonceRepository.findByDeviceId("device-004")).thenReturn(Optional.empty());
            when(nonceRepository.save(any())).thenReturn(new NonceEntity());

            assertThatThrownBy(() -> nonceService.generateNonce(request, "req-z"))
                    .isInstanceOf(EncryptionException.class)
                    .hasMessageContaining("Encryption failed");

            // Redis entry must be cleaned up on failure
            verify(redisRepository).deleteActiveNonce("device-004");
        }

        @Test
        @DisplayName("saves all device fingerprint fields correctly")
        void savesAllFingerprintFields() {
            NonceRequest request = buildRequest("device-005");
            stubCryptoSuccess();
            when(nonceRepository.findByDeviceId("device-005")).thenReturn(Optional.empty());

            nonceService.generateNonce(request, "req-a");

            verify(nonceRepository).save(argThat(entity ->
                    "device-005".equals(entity.getDeviceId())     &&
                    "app-001".equals(entity.getAppId())           &&
                    "Pixel 7".equals(entity.getDeviceModel())     &&
                    "Google".equals(entity.getManufacturer())     &&
                    "Android".equals(entity.getDeviceOs())
            ));
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // validateAndConsumeNonce
    // ─────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("validateAndConsumeNonce()")
    class ValidateNonceTests {

        @Test
        @DisplayName("valid first-use nonce returns true")
        void firstUse_returnsTrue() {
            when(cryptoUtil.hashNonce("raw-nonce")).thenReturn("hash-abc");
            when(redisRepository.nonceExists("device-001", "hash-abc")).thenReturn(true);
            when(redisRepository.consumeNonce("device-001", "hash-abc")).thenReturn(true);

            boolean result = nonceService.validateAndConsumeNonce("device-001", "raw-nonce");

            assertThat(result).isTrue();
        }

        @Test
        @DisplayName("expired or unknown nonce returns false without consuming")
        void expiredNonce_returnsFalse() {
            when(cryptoUtil.hashNonce("old-nonce")).thenReturn("old-hash");
            when(redisRepository.nonceExists("device-001", "old-hash")).thenReturn(false);

            boolean result = nonceService.validateAndConsumeNonce("device-001", "old-nonce");

            assertThat(result).isFalse();
            verify(redisRepository, never()).consumeNonce(any(), any());
        }

        @Test
        @DisplayName("replay attack throws NonceReplayException")
        void replayAttack_throwsNonceReplayException() {
            when(cryptoUtil.hashNonce("replayed")).thenReturn("hash-xyz");
            when(redisRepository.nonceExists("device-001", "hash-xyz")).thenReturn(true);
            when(redisRepository.consumeNonce("device-001", "hash-xyz")).thenReturn(false);

            assertThatThrownBy(() ->
                    nonceService.validateAndConsumeNonce("device-001", "replayed"))
                    .isInstanceOf(NonceReplayException.class)
                    .hasMessageContaining("replay attack")
                    .hasMessageContaining("device-001");
        }

        @Test
        @DisplayName("different devices with same raw nonce are treated independently")
        void differentDevices_treatedIndependently() {
            when(cryptoUtil.hashNonce("same-nonce")).thenReturn("same-hash");
            when(redisRepository.nonceExists("device-A", "same-hash")).thenReturn(true);
            when(redisRepository.nonceExists("device-B", "same-hash")).thenReturn(true);
            when(redisRepository.consumeNonce("device-A", "same-hash")).thenReturn(true);
            when(redisRepository.consumeNonce("device-B", "same-hash")).thenReturn(true);

            assertThat(nonceService.validateAndConsumeNonce("device-A", "same-nonce")).isTrue();
            assertThat(nonceService.validateAndConsumeNonce("device-B", "same-nonce")).isTrue();
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Helpers
    // ─────────────────────────────────────────────────────────────────────────

    private void stubCryptoSuccess() {
        when(cryptoUtil.generateRawNonce()).thenReturn("raw-nonce");
        when(cryptoUtil.hashNonce("raw-nonce")).thenReturn("hashed-nonce");
        when(cryptoUtil.generateAESKey()).thenReturn(testAesKey);
        when(cryptoUtil.encryptWithAES(anyString(), any())).thenReturn("encrypted-nonce");
        when(cryptoUtil.encryptWithPublicKey(anyString(), anyString()))
                .thenReturn("encrypted-key")
                .thenReturn("encrypted-verify");
    }

    private NonceRequest buildRequest(String deviceId) {
        NonceRequest req = new NonceRequest();
        req.setId(deviceId);
        req.setAppId("app-001");
        req.setAppVer("1.0.0");
        req.setCameraResolutionFront("12MP");
        req.setCameraResolutionBack("48MP");
        req.setCpuAbi("arm64-v8a");
        req.setDeviceModel("Pixel 7");
        req.setDeviceSDKVer("33");
        req.setDeviceScreenSize(1080);
        req.setManufacturer("Google");
        req.setProcessor("Tensor G2");
        req.setAvailableRam("8GB");
        req.setDeviceOs("Android");
        req.setDeviceOsVer("13");

        NonceRequest.DeviceKey dk = new NonceRequest.DeviceKey();
        // min 100 chars — use a realistic placeholder
        dk.setDevicePublicKey("MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA" +
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        dk.setUserName("testuser");
        dk.setPassword("testpass");
        req.setDeviceKey(dk);
        return req;
    }
}
