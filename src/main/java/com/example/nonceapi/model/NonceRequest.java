package com.example.nonceapi.model;

import lombok.Data;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

@Data
public class NonceRequest {

    @NotBlank(message = "deviceId is required")
    @Size(max = 128, message = "deviceId must not exceed 128 characters")
    private String id;

    @NotBlank(message = "appId is required")
    @Size(max = 64, message = "appId must not exceed 64 characters")
    private String appId;

    @NotBlank(message = "appVer is required")
    private String appVer;

    @NotBlank(message = "cameraResolutionFront is required")
    private String cameraResolutionFront;

    @NotBlank(message = "cameraResolutionBack is required")
    private String cameraResolutionBack;

    @NotBlank(message = "cpuAbi is required")
    private String cpuAbi;

    @NotBlank(message = "deviceModel is required")
    private String deviceModel;

    @NotBlank(message = "deviceSDKVer is required")
    private String deviceSDKVer;

    @NotNull(message = "deviceScreenSize is required")
    private Integer deviceScreenSize;

    @NotBlank(message = "manufacturer is required")
    private String manufacturer;

    @NotBlank(message = "processor is required")
    private String processor;

    @NotBlank(message = "availableRam is required")
    private String availableRam;

    @NotBlank(message = "deviceOs is required")
    private String deviceOs;

    @NotBlank(message = "deviceOsVer is required")
    private String deviceOsVer;

    @Valid
    @NotNull(message = "deviceKey is required")
    private DeviceKey deviceKey;

    @Data
    public static class DeviceKey {

        @NotBlank(message = "devicePublicKey is required")
        @Size(min = 100, message = "devicePublicKey appears too short for a valid RSA public key")
        private String devicePublicKey;

        @NotBlank(message = "userName is required")
        private String userName;

        @NotBlank(message = "password is required")
        private String password;
    }
}
