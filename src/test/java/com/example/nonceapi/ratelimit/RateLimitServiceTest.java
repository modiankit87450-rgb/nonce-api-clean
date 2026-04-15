package com.example.nonceapi.ratelimit;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.test.util.ReflectionTestUtils;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class RateLimitServiceTest {

    @Mock private StringRedisTemplate  redis;
    @Mock private ValueOperations<String, String> valueOps;

    private RateLimitService rateLimitService;

    @BeforeEach
    void setUp() {
        when(redis.opsForValue()).thenReturn(valueOps);
        rateLimitService = new RateLimitService(redis);
        ReflectionTestUtils.setField(rateLimitService, "maxRequests", 5);
        ReflectionTestUtils.setField(rateLimitService, "windowSeconds", 60L);
    }

    @Test
    @DisplayName("first request (count=1) sets TTL and is not rate limited")
    void firstRequest_setsExpiry_notLimited() {
        when(valueOps.increment("ratelimit:dev-001")).thenReturn(1L);

        assertThat(rateLimitService.isRateLimited("dev-001")).isFalse();
        verify(redis).expire(eq("ratelimit:dev-001"), any());
    }

    @Test
    @DisplayName("request within limit is allowed")
    void withinLimit_isAllowed() {
        when(valueOps.increment("ratelimit:dev-001")).thenReturn(4L);

        assertThat(rateLimitService.isRateLimited("dev-001")).isFalse();
    }

    @Test
    @DisplayName("request exactly at limit is allowed")
    void atLimit_isAllowed() {
        when(valueOps.increment("ratelimit:dev-001")).thenReturn(5L);

        assertThat(rateLimitService.isRateLimited("dev-001")).isFalse();
    }

    @Test
    @DisplayName("request exceeding limit is rejected")
    void exceedsLimit_isRejected() {
        when(valueOps.increment("ratelimit:dev-001")).thenReturn(6L);

        assertThat(rateLimitService.isRateLimited("dev-001")).isTrue();
    }
}
