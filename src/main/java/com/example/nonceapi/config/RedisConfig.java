package com.example.nonceapi.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;

/**
 * Redis configuration.
 *
 * Fix (Distributed Support): Redis is an external shared store. All app instances
 * connect to the same Redis, ensuring nonce state is consistent across a
 * horizontally scaled cluster — no in-memory maps that only work on one instance.
 *
 * Connection details are driven by application.yml:
 *   spring.redis.host / spring.redis.port / spring.redis.password
 */
@Configuration
public class RedisConfig {

    @Bean
    public StringRedisTemplate stringRedisTemplate(RedisConnectionFactory connectionFactory) {
        return new StringRedisTemplate(connectionFactory);
    }
}
