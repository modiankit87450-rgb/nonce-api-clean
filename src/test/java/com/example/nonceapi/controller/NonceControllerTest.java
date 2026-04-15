package com.example.nonceapi.controller;

import com.example.nonceapi.exception.NonceReplayException;
import com.example.nonceapi.model.NonceRequest;
import com.example.nonceapi.model.NonceResponse;
import com.example.nonceapi.ratelimit.RateLimitService;
import com.example.nonceapi.service.NonceService;
import com.example.nonceapi.util.DateHeaderUtil;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@WebMvcTest(NonceController.class)
class NonceControllerTest {

    @Autowired private MockMvc       mockMvc;
    @Autowired private ObjectMapper  objectMapper;

    @MockBean private NonceService      nonceService;
    @MockBean private DateHeaderUtil    dateHeaderUtil;
    @MockBean private RateLimitService  rateLimitService;

    private static final String VALID_DATE = "07-04-2026 14:00:00";

    // ─────────────────────────────────────────────────────────────────────────
    // POST /api/v1/nonce
    // ─────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("POST /api/v1/nonce")
    class GenerateNonceEndpointTests {

        @Test
        @DisplayName("valid request returns 201 Created with nonce bundle")
        void validRequest_returns201() throws Exception {
            when(dateHeaderUtil.isDateValid(VALID_DATE)).thenReturn(true);
            when(rateLimitService.isRateLimited(anyString())).thenReturn(false);
            when(nonceService.generateNonce(any(), anyString())).thenReturn(
                    NonceResponse.builder()
                            .encryptedNonce("enc-nonce")
                            .encryptedDecryptionKey("enc-key")
                            .encryptedVerificationKey("enc-verify")
                            .build()
            );

            mockMvc.perform(post("/api/v1/nonce")
                            .header("Date", VALID_DATE)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(buildValidRequest())))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.encryptedNonce").value("enc-nonce"))
                    .andExpect(jsonPath("$.encryptedDecryptionKey").value("enc-key"))
                    .andExpect(jsonPath("$.encryptedVerificationKey").value("enc-verify"));
        }

        @Test
        @DisplayName("missing Date header returns 400")
        void missingDateHeader_returns400() throws Exception {
            mockMvc.perform(post("/api/v1/nonce")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(buildValidRequest())))
                    .andExpect(status().isBadRequest());
        }

        @Test
        @DisplayName("out-of-window Date header returns 400")
        void outdatedDateHeader_returns400() throws Exception {
            when(dateHeaderUtil.isDateValid("01-01-2020 00:00:00")).thenReturn(false);
            when(dateHeaderUtil.generateCurrentDate()).thenReturn(VALID_DATE);

            mockMvc.perform(post("/api/v1/nonce")
                            .header("Date", "01-01-2020 00:00:00")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(buildValidRequest())))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error.code").value("INVALID_DATE_HEADER"));
        }

        @Test
        @DisplayName("rate-limited device returns 429")
        void rateLimited_returns429() throws Exception {
            when(dateHeaderUtil.isDateValid(VALID_DATE)).thenReturn(true);
            when(rateLimitService.isRateLimited(anyString())).thenReturn(true);

            mockMvc.perform(post("/api/v1/nonce")
                            .header("Date", VALID_DATE)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(buildValidRequest())))
                    .andExpect(status().isTooManyRequests());
        }

        @Test
        @DisplayName("missing required field returns 400 with field message")
        void missingRequiredField_returns400() throws Exception {
            NonceRequest req = buildValidRequest();
            req.setId(null);  // Remove required field

            when(dateHeaderUtil.isDateValid(VALID_DATE)).thenReturn(true);
            when(rateLimitService.isRateLimited(any())).thenReturn(false);

            mockMvc.perform(post("/api/v1/nonce")
                            .header("Date", VALID_DATE)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(req)))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error.code").value("VALIDATION_ERROR"));
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // POST /api/v1/nonce/validate
    // ─────────────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("POST /api/v1/nonce/validate")
    class ValidateNonceEndpointTests {

        @Test
        @DisplayName("valid nonce returns 200 with valid=true")
        void validNonce_returns200() throws Exception {
            when(nonceService.validateAndConsumeNonce("device-001", "raw-nonce"))
                    .thenReturn(true);

            mockMvc.perform(post("/api/v1/nonce/validate")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"deviceId\":\"device-001\",\"rawNonce\":\"raw-nonce\"}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.valid").value(true));
        }

        @Test
        @DisplayName("replay attack returns 422 with NONCE_REPLAY code")
        void replayAttack_returns422() throws Exception {
            when(nonceService.validateAndConsumeNonce("device-001", "replayed-nonce"))
                    .thenThrow(new NonceReplayException("Nonce already used — possible replay attack"));

            mockMvc.perform(post("/api/v1/nonce/validate")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"deviceId\":\"device-001\",\"rawNonce\":\"replayed-nonce\"}"))
                    .andExpect(status().isUnprocessableEntity())
                    .andExpect(jsonPath("$.error.code").value("NONCE_REPLAY"));
        }

        @Test
        @DisplayName("expired nonce returns 200 with valid=false")
        void expiredNonce_returns200WithFalse() throws Exception {
            when(nonceService.validateAndConsumeNonce("device-001", "expired-nonce"))
                    .thenReturn(false);

            mockMvc.perform(post("/api/v1/nonce/validate")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"deviceId\":\"device-001\",\"rawNonce\":\"expired-nonce\"}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.valid").value(false));
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Helper
    // ─────────────────────────────────────────────────────────────────────────

    private NonceRequest buildValidRequest() {
        NonceRequest req = new NonceRequest();
        req.setId("device-001");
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
        dk.setDevicePublicKey("MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA" +
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        dk.setUserName("testuser");
        dk.setPassword("testpass");
        req.setDeviceKey(dk);
        return req;
    }
}
