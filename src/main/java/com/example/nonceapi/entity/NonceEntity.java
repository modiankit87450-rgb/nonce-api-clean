package com.example.nonceapi.entity;

import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.*;
import org.hibernate.annotations.UpdateTimestamp;

import jakarta.persistence.*;
import java.time.LocalDateTime;

/**
 * Stores the device fingerprint and the hashed nonce for audit purposes.
 *
 * IMPORTANT: Only the SHA-256 hash of the nonce is stored here.
 * The raw nonce is NEVER persisted to the database.
 *
 * The live nonce state (used for replay detection) lives in Redis,
 * not in this table. This table is an audit/device-registration log.
 *
 * Fix (Architecture): Entity is purely a data object — no business logic.
 */
@Entity
@Table(
    name = "nonce_store",
    indexes = {
        @Index(name = "idx_device_id", columnList = "deviceId", unique = true)
    }
)
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class NonceEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    @Column(nullable = false, unique = true, length = 128)
    private String deviceId;

    @Column(nullable = false, length = 64)
    private String appId;
    @Column(nullable = false, length = 512)
    private String nonceHash;
    @Column(nullable = false)
    private LocalDateTime createdAt;
    @UpdateTimestamp
    private LocalDateTime updatedAt;

    @Column(length = 64)
    private String xRequestId;
    private String cameraResolutionFront;
    private String cameraResolutionBack;
    private String cpuAbi;

    @Column(length = 128)
    private String deviceModel;

    private String deviceSDKVer;
    private Integer deviceScreenSize;

    @Column(length = 64)
    private String manufacturer;

    private String processor;
    private String availableRam;
    private String deviceOs;
    private String deviceOsVer;

    /** RSA public key from the device (Base64-encoded X.509). */
    @Column(length = 2048)
    private String devicePublicKey;

    private String deviceUserName;

    /** Stored hashed — NEVER plain text in production (use BCrypt or similar). */
    private String devicePassword;
}
