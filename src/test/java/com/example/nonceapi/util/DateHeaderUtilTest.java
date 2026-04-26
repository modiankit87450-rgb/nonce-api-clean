package com.example.nonceapi.util;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

import static org.assertj.core.api.Assertions.*;

class DateHeaderUtilTest {

    private final DateHeaderUtil util = new DateHeaderUtil();
    private static final DateTimeFormatter FMT =
            DateTimeFormatter.ofPattern("dd-MM-yyyy HH:mm:ss");

    @Test
    @DisplayName("Current time valid hai")
    void currentTime_isValid() {
        String now = LocalDateTime.now().format(FMT);
        assertThat(util.isDateValid(now)).isTrue();
    }

    @Test
    @DisplayName("30 second purani date valid hai")
    void thirtySecondsAgo_isValid() {
        String past = LocalDateTime.now().minusSeconds(30).format(FMT);
        assertThat(util.isDateValid(past)).isTrue();
    }

    @Test
    @DisplayName("2 minute purani date invalid hai")
    void twoMinutesAgo_isInvalid() {
        String old = LocalDateTime.now().minusMinutes(2).format(FMT);
        assertThat(util.isDateValid(old)).isFalse();
    }

    @Test
    @DisplayName("Galat format invalid hai")
    void wrongFormat_isInvalid() {
        assertThat(util.isDateValid("2026/04/22 10:00:00")).isFalse();
    }

    @Test
    @DisplayName("Blank string invalid hai")
    void blank_isInvalid() {
        assertThat(util.isDateValid("")).isFalse();
    }

    @Test
    @DisplayName("generateCurrentDate format sahi hai")
    void generateCurrentDate_correctFormat() {
        String date = util.generateCurrentDate();
        assertThatCode(() ->
                LocalDateTime.parse(date, FMT)
        ).doesNotThrowAnyException();
    }
}