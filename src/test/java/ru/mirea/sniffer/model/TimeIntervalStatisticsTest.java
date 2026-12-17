package ru.mirea.sniffer.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;

import java.time.Instant;
import org.junit.jupiter.api.Test;

class TimeIntervalStatisticsTest {
    private static final Instant T = Instant.parse("2026-01-01T10:00:00Z");

    @Test
    void newIntervalIsEmptyAndKeepsStart() {
        TimeIntervalStatistics s = new TimeIntervalStatistics(T);
        assertEquals(T, s.getIntervalStart());
        assertEquals(0, s.getPacketCount());
        assertEquals(0, s.getByteCount());
    }

    // ---------- increment ----------
    @Test
    void incrementAccumulatesPacketsAndBytes() {
        TimeIntervalStatistics s = new TimeIntervalStatistics(T);
        s.increment(10);
        s.increment(20);
        assertEquals(2, s.getPacketCount());
        assertEquals(30, s.getByteCount());
    }

    @Test
    void singleIncrementCountsOnePacket() {
        TimeIntervalStatistics s = new TimeIntervalStatistics(T);
        s.increment(99);
        assertEquals(1, s.getPacketCount());
        assertEquals(99, s.getByteCount());
    }

    @Test
    void zeroSizeIsCountedAsPacket() {
        TimeIntervalStatistics s = new TimeIntervalStatistics(T);
        s.increment(0);
        assertEquals(1, s.getPacketCount());
        assertEquals(0, s.getByteCount());
    }

    @Test
    void manyIncrementsKeepExactTotals() {
        TimeIntervalStatistics s = new TimeIntervalStatistics(T);
        for (int i = 0; i < 1000; i++) {
            s.increment(100);
        }
        assertEquals(1000, s.getPacketCount());
        assertEquals(100_000, s.getByteCount());
    }

    @Test
    void incrementDoesNotChangeStart() {
        TimeIntervalStatistics s = new TimeIntervalStatistics(T);
        s.increment(1);
        assertEquals(T, s.getIntervalStart());
    }

    @Test
    void byteCounterDoesNotOverflowInt() {
        TimeIntervalStatistics s = new TimeIntervalStatistics(T);
        s.increment(Integer.MAX_VALUE);
        s.increment(Integer.MAX_VALUE);
        assertEquals(2L * Integer.MAX_VALUE, s.getByteCount());
    }

    // ---------- copy ----------
    @Test
    void copyKeepsDataAndStart() {
        TimeIntervalStatistics s = new TimeIntervalStatistics(T);
        s.increment(5);
        TimeIntervalStatistics c = s.copy();
        assertEquals(T, c.getIntervalStart());
        assertEquals(1, c.getPacketCount());
        assertEquals(5, c.getByteCount());
    }

    @Test
    void copyIsNewObject() {
        TimeIntervalStatistics s = new TimeIntervalStatistics(T);
        assertNotSame(s, s.copy());
    }

    @Test
    void originalChangesDoNotReachCopy() {
        TimeIntervalStatistics s = new TimeIntervalStatistics(T);
        TimeIntervalStatistics c = s.copy();
        s.increment(5);
        assertEquals(0, c.getPacketCount());
    }

    @Test
    void copyChangesDoNotReachOriginal() {
        TimeIntervalStatistics s = new TimeIntervalStatistics(T);
        s.copy().increment(5);
        assertEquals(0, s.getPacketCount());
    }

    @Test
    void copyOfCopyKeepsData() {
        TimeIntervalStatistics s = new TimeIntervalStatistics(T);
        s.increment(3);
        assertEquals(3, s.copy().copy().getByteCount());
    }
}
