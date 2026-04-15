package com.example.nonceapi.exception;

public class InvalidDateHeaderException extends RuntimeException {

    public InvalidDateHeaderException(String message) {
        super(message);
    }
}
