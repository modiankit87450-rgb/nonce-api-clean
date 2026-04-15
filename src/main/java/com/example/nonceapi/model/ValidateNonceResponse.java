package com.example.nonceapi.model;

import lombok.AllArgsConstructor;
import lombok.Data;


@Data
@AllArgsConstructor
public class ValidateNonceResponse {

    private boolean valid;
}
