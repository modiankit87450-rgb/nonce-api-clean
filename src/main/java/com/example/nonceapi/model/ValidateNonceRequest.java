package com.example.nonceapi.model;

import lombok.Data;

import javax.validation.constraints.NotBlank;

@Data
public class ValidateNonceRequest {

    @NotBlank(message = "deviceId is required")
    private String deviceId;

    @NotBlank(message = "rawNonce is required")
    private String rawNonce;
}
