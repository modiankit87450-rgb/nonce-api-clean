package com.example.nonceapi;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

import java.security.Security;

/**
 * Main entry point for the Nonce API application.
 * BouncyCastle is registered as a JCA security provider at startup
 * so it is available across all crypto operations.
 */
@SpringBootApplication
public class NonceApiApplication {

    static {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    public static void main(String[] args) {
        SpringApplication.run(NonceApiApplication.class, args);
    }
}
