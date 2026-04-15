package com.example.nonceapi.exception;

public class NonceReplayException extends RuntimeException {

    public NonceReplayException(String message) {
        super(message);
    }
}
