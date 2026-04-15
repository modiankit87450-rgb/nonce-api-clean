package com.example.nonceapi.ratelimit;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.time.Duration;

/**
 * Per-device rate limiter using Redis INCR + EXPIRE.
 *
 * Fix (Rate Limiting): Prevents brute-force and flooding attacks.
 * Fix (Distributed)  : Redis-backed — works correctly across multiple app instances.
 *
 * Algorithm (sliding counter):
 *   Key:   ratelimit:{deviceId}   →  request count (auto-expires after window)
 *   INCR atomically increments the counter.
 *   On first request in the window, EXPIRE sets the TTL.
 *   If counter exceeds max-requests → reject with 429.
 *
 * Configurable via application.yml:
 *   rate.limit.max-requests  (default: 10 per window)
 *   rate.limit.window-seconds (default: 60 seconds)
 */
@Service
public class RateLimitService {

    private static final Logger log = LoggerFactory.getLogger(RateLimitService.class);

    private static final String PREFIX = "ratelimit:";

    @Value("${rate.limit.max-requests:10}")
    private int maxRequests;

    @Value("${rate.limit.window-seconds:60}")
    private long windowSeconds;

    private final StringRedisTemplate redis;

    public RateLimitService(StringRedisTemplate redis) {
        this.redis = redis;
    }

    /**
     * Increments the request counter for a device and checks whether
     * the device has exceeded the configured rate limit.
     *
     * @param deviceId the device identifier
     * @return true  → rate limit exceeded (caller should return 429)
     *         false → request is within limit (proceed normally)
     */
    public boolean isRateLimited(String deviceId) {
        String key = PREFIX + deviceId;

        // INCR is atomic — safe under concurrent requests
        Long count = redis.opsForValue().increment(key);

        if (count != null && count == 1) {
            // First request in this window — set the expiry window
            redis.expire(key, Duration.ofSeconds(windowSeconds));
        }

        boolean limited = count != null && count > maxRequests;
        if (limited) {
            log.warn("[RateLimit] EXCEEDED | deviceId={} count={} maxRequests={}",
                    deviceId, count, maxRequests);
        }
        return limited;
    }

    /**
     * Returns the current request count for a device within the active window.
     * Returns 0 if no requests have been made or the window has expired.
     */
    public long getCurrentCount(String deviceId) {
        String value = redis.opsForValue().get(PREFIX + deviceId);
        if (value == null) return 0;
        try {
            return Long.parseLong(value);
        } catch (NumberFormatException e) {
            return 0;
        }
    }
}
