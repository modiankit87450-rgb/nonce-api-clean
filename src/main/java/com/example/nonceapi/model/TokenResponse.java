package com.example.nonceapi.model;

import lombok.Builder;
import lombok.Data;

@Data
@Builder
public class TokenResponse {

    private String token;
    private long authTokenExpiresIn;  // 900 seconds
    private String configHash;
    private String encrytedAESKey;
    private String hashofAESKey;
    private String encrytedIV;
}