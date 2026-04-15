package com.example.nonceapi.repository;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Repository;

import java.time.Duration;

/**
 * Redis repository for nonce lifecycle management.
 *
 * Key Schema:
 * ┌─────────────────────────────────┬────────────────────────────────────────┐
 * │ Key                             │ Purpose                                │
 * ├─────────────────────────────────┼────────────────────────────────────────┤
 * │ nonce:active:{deviceId}         │ Stores current nonce hash (SETEX)      │
 * │ nonce:used:{nonceHash}          │ Marks a nonce as consumed (SETNX)      │
 * └─────────────────────────────────┴────────────────────────────────────────┘
 *
 * Fix (Persistence)  : Nonces are now persisted in Redis with TTL.
 * Fix (Expiry)       : SETEX applies TTL atomically at write time.
 * Fix (Concurrency)  : SETNX on "used" key is atomic — only first caller wins.
 * Fix (Distributed)  : All app instances share the same Redis for consistent state.
 */
@Repository
public class NonceRedisRepository {

    private static final Logger log = LoggerFactory.getLogger(NonceRedisRepository.class);

    private static final String PREFIX_ACTIVE = "nonce:active:";
    private static final String PREFIX_USED   = "nonce:used:";

    @Value("${nonce.ttl-seconds:300}")
    private long nonceTtlSeconds;

    private final StringRedisTemplate redis;

    public NonceRedisRepository(StringRedisTemplate redis) {
        this.redis = redis;
    }

    /**
     * Stores nonce hash for a device with TTL (SETEX — atomic set + expiry).
     * One device = one live nonce at a time.
     */
    public void storeNonce(String deviceId, String nonceHash) {
        String key = PREFIX_ACTIVE + deviceId;
        redis.opsForValue().set(key, nonceHash, Duration.ofSeconds(nonceTtlSeconds));
        log.debug("[Redis] stored nonce | key={} ttl={}s", key, nonceTtlSeconds);
    }

    /**
     * Checks whether a valid (non-expired) nonce exists for the device
     * and that it matches the provided hash.
     */
    public boolean nonceExists(String deviceId, String nonceHash) {
        String stored = redis.opsForValue().get(PREFIX_ACTIVE + deviceId);
        boolean exists = nonceHash.equals(stored);
        log.debug("[Redis] nonceExists | deviceId={} result={}", deviceId, exists);
        return exists;
    }

    /**
     * Atomically consumes a nonce using Redis SETNX on the "used" key.
     *
     * Only the FIRST thread/instance to call this returns true.
     * All subsequent calls return false — preventing replay attacks even under
     * concurrent load across multiple application instances.
     *
     * Fix (Concurrency)       : Redis SETNX is atomic at the server level.
     * Fix (Replay Protection) : Once consumed, the nonce can never be reused.
     *
     * @return true  → nonce successfully consumed (first use)
     *         false → nonce was already consumed (replay attempt)
     */
    public boolean consumeNonce(String deviceId, String nonceHash) {
        String usedKey   = PREFIX_USED + nonceHash;
        String activeKey = PREFIX_ACTIVE + deviceId;

        // SETNX: SET if Not eXists — atomic, returns true only on first call
        Boolean set = redis.opsForValue()
                .setIfAbsent(usedKey, "1", Duration.ofSeconds(nonceTtlSeconds));

        if (Boolean.TRUE.equals(set)) {
            redis.delete(activeKey);
            log.debug("[Redis] nonce consumed | deviceId={}", deviceId);
            return true;
        }

        log.warn("[Redis] REPLAY ATTACK — nonce already consumed | deviceId={}", deviceId);
        return false;
    }

    /**
     * Removes the active nonce for a device (used for rollback scenarios).
     */
    public void deleteActiveNonce(String deviceId) {
        redis.delete(PREFIX_ACTIVE + deviceId);
    }
}
