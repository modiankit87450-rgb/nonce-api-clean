package com.example.nonceapi.util;

import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;

/**
 * Utility for validating the Date request header.
 *
 * Fix (Timestamp Validation): Rejects requests where the Date header is outside
 * a ±1 minute window of the server time. This prevents request replay attacks
 * where a captured HTTP request is re-submitted later.
 *
 * Expected format: dd-MM-yyyy HH:mm:ss (e.g. 07-04-2026 14:30:00)
 */
@Component
public class DateHeaderUtil {

    private static final DateTimeFormatter FORMATTER =
            DateTimeFormatter.ofPattern("dd-MM-yyyy HH:mm:ss");

    private static final long MAX_SKEW_SECONDS = 60;

    /**
     * Returns true if the provided date string is parseable and within
     * ±60 seconds of the current server time.
     *
     * @param dateHeader raw Date header value
     * @return true if valid and within the time window
     */
    public boolean isDateValid(String dateHeader) {
        try {
            LocalDateTime requestTime = LocalDateTime.parse(dateHeader, FORMATTER);
            long diffSeconds = Math.abs(
                    Duration.between(requestTime, LocalDateTime.now()).getSeconds()
            );
            return diffSeconds <= MAX_SKEW_SECONDS;
        } catch (DateTimeParseException e) {
            return false;
        }
    }

    /**
     * Returns the current server time formatted for use in error messages.
     *
     * @return current time as dd-MM-yyyy HH:mm:ss
     */
    public String generateCurrentDate() {
        return LocalDateTime.now().format(FORMATTER);
    }
}
