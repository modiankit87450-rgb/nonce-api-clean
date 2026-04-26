package com.example.nonceapi.model;

import lombok.Data;
import lombok.NoArgsConstructor;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import com.fasterxml.jackson.annotation.JsonProperty;

@Data
@NoArgsConstructor
public class TokenRequest {

    @Valid
    @NotNull(message = "header is required")
    private Header header;

    @JsonProperty("sKey")
    @NotNull(message = "sKey is required")
    private SKey sKey;

    @NotBlank(message = "hmac is required")
    private String hmac;

    @NotNull(message = "data is required")
    private TokenData data;

    @Data
    @NoArgsConstructor
    public static class Header {

        @NotBlank(message = "appId is required")
        private String appId;

        @NotBlank(message = "appVer is required")
        private String appVer;

        @NotBlank(message = "deviceId is required")
        private String deviceId;

        @NotBlank(message = "deviceOs is required")
        private String deviceOs;

        private String deviceOsVer;
    }

    @Data
    @NoArgsConstructor
    public static class SKey {

        @NotBlank(message = "ci is required")
        private String ci;

        @NotBlank(message = "value is required")
        private String value;
    }

    @Data
    @NoArgsConstructor
    public static class TokenData {

        @NotBlank(message = "type is required")
        private String type;

        @NotBlank(message = "value is required")
        private String value;
    }
}