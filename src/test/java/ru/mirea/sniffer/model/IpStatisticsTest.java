package ru.mirea.sniffer.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class IpStatisticsTest {

    // ---------- конструктор / геттеры ----------
    @Test
    void newStatisticsStartsFromZero() {
        IpStatistics s = new IpStatistics("10.0.0.1");
        assertEquals("10.0.0.1", s.getIpAddress());
        assertEquals(0, s.getPacketCount());
        assertEquals(0, s.getByteCount());
    }

    // ---------- increment ----------
    @Test
    void incrementAccumulatesPacketsAndBytes() {
        IpStatistics s = new IpStatistics("10.0.0.1");
        s.increment(100);
        s.increment(300);
        assertEquals(2, s.getPacketCount());
        assertEquals(400, s.getByteCount());
    }

    @Test
    void incrementOnceCountsOnePacket() {
        IpStatistics s = new IpStatistics("a");
        s.increment(64);
        assertEquals(1, s.getPacketCount());
        assertEquals(64, s.getByteCount());
    }

    @Test
    void incrementWithZeroSizeStillCountsPacket() {
        IpStatistics s = new IpStatistics("a");
        s.increment(0);
        assertEquals(1, s.getPacketCount());
        assertEquals(0, s.getByteCount());
    }

    @Test
    void incrementManyTimesKeepsExactTotals() {
        IpStatistics s = new IpStatistics("a");
        for (int i = 0; i < 10_000; i++) {
            s.increment(1500);
        }
        assertEquals(10_000, s.getPacketCount());
        assertEquals(15_000_000L, s.getByteCount());
    }

    @Test
    void byteCounterDoesNotOverflowInt() {
        IpStatistics s = new IpStatistics("a");
        s.increment(Integer.MAX_VALUE);
        s.increment(Integer.MAX_VALUE);
        assertEquals(2L * Integer.MAX_VALUE, s.getByteCount());
    }

    @Test
    void incrementDoesNotChangeAddress() {
        IpStatistics s = new IpStatistics("8.8.8.8");
        s.increment(1);
        assertEquals("8.8.8.8", s.getIpAddress());
    }

    // ---------- getAverageSize ----------
    @Test
    void averageSizeIsZeroWithoutPackets() {
        assertEquals(0.0, new IpStatistics("10.0.0.1").getAverageSize());
    }

    @Test
    void averageSizeIsBytesPerPacket() {
        IpStatistics s = new IpStatistics("10.0.0.1");
        s.increment(100);
        s.increment(300);
        assertEquals(200.0, s.getAverageSize());
    }

    @Test
    void averageSizeOfSinglePacketEqualsItsSize() {
        IpStatistics s = new IpStatistics("a");
        s.increment(77);
        assertEquals(77.0, s.getAverageSize());
    }

    @Test
    void averageSizeIsFractionalWhenNotDivisible() {
        IpStatistics s = new IpStatistics("a");
        s.increment(1);
        s.increment(2);
        assertEquals(1.5, s.getAverageSize(), 1e-9);
    }

    @ParameterizedTest
    @CsvSource({"10,10,10.0", "10,20,15.0", "0,0,0.0", "1,2,1.5", "1000,1,500.5"})
    void averageSizeOfTwoPackets(int first, int second, double expected) {
        IpStatistics s = new IpStatistics("a");
        s.increment(first);
        s.increment(second);
        assertEquals(expected, s.getAverageSize(), 1e-9);
    }

    // ---------- copy ----------
    @Test
    void copyIsIndependentOfOriginal() {
        IpStatistics original = new IpStatistics("10.0.0.1");
        original.increment(10);
        IpStatistics copy = original.copy();
        original.increment(10);
        assertNotSame(original, copy);
        assertEquals(1, copy.getPacketCount());
        assertEquals("10.0.0.1", copy.getIpAddress());
    }

    @Test
    void copyKeepsAllCounters() {
        IpStatistics original = new IpStatistics("a");
        original.increment(5);
        original.increment(7);
        IpStatistics copy = original.copy();
        assertEquals(2, copy.getPacketCount());
        assertEquals(12, copy.getByteCount());
    }

    @Test
    void changingCopyDoesNotAffectOriginal() {
        IpStatistics original = new IpStatistics("a");
        original.increment(5);
        IpStatistics copy = original.copy();
        copy.increment(100);
        assertEquals(1, original.getPacketCount());
        assertEquals(5, original.getByteCount());
    }

    @Test
    void copyOfEmptyStatisticsIsEmpty() {
        IpStatistics copy = new IpStatistics("a").copy();
        assertEquals(0, copy.getPacketCount());
        assertEquals(0.0, copy.getAverageSize());
    }

    @Test
    void copyOfCopyIsStillCorrect() {
        IpStatistics s = new IpStatistics("x");
        s.increment(9);
        IpStatistics c2 = s.copy().copy();
        assertEquals("x", c2.getIpAddress());
        assertEquals(9, c2.getByteCount());
    }
}
