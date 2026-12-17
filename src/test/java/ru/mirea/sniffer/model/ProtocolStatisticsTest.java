package ru.mirea.sniffer.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class ProtocolStatisticsTest {

    @Test
    void newStatisticsStartsFromZero() {
        ProtocolStatistics s = new ProtocolStatistics("TCP");
        assertEquals("TCP", s.getProtocol());
        assertEquals(0, s.getPacketCount());
        assertEquals(0, s.getByteCount());
    }

    // ---------- increment ----------
    @Test
    void incrementAccumulatesPacketsAndBytes() {
        ProtocolStatistics s = new ProtocolStatistics("TCP");
        s.increment(10);
        s.increment(15);
        assertEquals(2, s.getPacketCount());
        assertEquals(25, s.getByteCount());
    }

    @Test
    void singleIncrementCountsOnePacket() {
        ProtocolStatistics s = new ProtocolStatistics("UDP");
        s.increment(1500);
        assertEquals(1, s.getPacketCount());
        assertEquals(1500, s.getByteCount());
    }

    @Test
    void zeroSizePacketIsStillCounted() {
        ProtocolStatistics s = new ProtocolStatistics("ICMP");
        s.increment(0);
        assertEquals(1, s.getPacketCount());
        assertEquals(0, s.getByteCount());
    }

    @Test
    void manyIncrementsKeepExactTotals() {
        ProtocolStatistics s = new ProtocolStatistics("DNS");
        for (int i = 0; i < 5000; i++) {
            s.increment(60);
        }
        assertEquals(5000, s.getPacketCount());
        assertEquals(300_000, s.getByteCount());
    }

    @Test
    void byteCounterDoesNotOverflowInt() {
        ProtocolStatistics s = new ProtocolStatistics("HTTP");
        s.increment(Integer.MAX_VALUE);
        s.increment(Integer.MAX_VALUE);
        assertEquals(2L * Integer.MAX_VALUE, s.getByteCount());
    }

    // ---------- getShare ----------
    @Test
    void shareIsFractionOfTotalPackets() {
        ProtocolStatistics s = new ProtocolStatistics("TCP");
        s.increment(10);
        s.increment(10);
        assertEquals(0.5, s.getShare(4));
    }

    @Test
    void shareIsZeroWhenNoPacketsCaptured() {
        assertEquals(0.0, new ProtocolStatistics("TCP").getShare(0));
    }

    @Test
    void shareIsOneWhenProtocolIsTheOnlyOne() {
        ProtocolStatistics s = new ProtocolStatistics("TCP");
        s.increment(1);
        s.increment(1);
        assertEquals(1.0, s.getShare(2));
    }

    @Test
    void shareIsZeroForProtocolWithoutPackets() {
        assertEquals(0.0, new ProtocolStatistics("UDP").getShare(10));
    }

    @ParameterizedTest
    @CsvSource({"1,4,0.25", "1,3,0.3333333333", "3,10,0.3", "7,7,1.0", "1,1000,0.001"})
    void shareForVariousTotals(int packets, long total, double expected) {
        ProtocolStatistics s = new ProtocolStatistics("X");
        for (int i = 0; i < packets; i++) {
            s.increment(1);
        }
        assertEquals(expected, s.getShare(total), 1e-9);
    }

    // ---------- copy ----------
    @Test
    void copyKeepsCountersButIsIndependent() {
        ProtocolStatistics s = new ProtocolStatistics("UDP");
        s.increment(50);
        ProtocolStatistics copy = s.copy();
        s.increment(50);
        assertEquals(1, copy.getPacketCount());
        assertEquals(50, copy.getByteCount());
        assertEquals("UDP", copy.getProtocol());
    }

    @Test
    void copyIsNewObject() {
        ProtocolStatistics s = new ProtocolStatistics("UDP");
        assertNotSame(s, s.copy());
    }

    @Test
    void changingCopyDoesNotAffectOriginal() {
        ProtocolStatistics s = new ProtocolStatistics("UDP");
        s.increment(5);
        s.copy().increment(100);
        assertEquals(1, s.getPacketCount());
        assertEquals(5, s.getByteCount());
    }

    @Test
    void copyOfEmptyIsEmpty() {
        ProtocolStatistics c = new ProtocolStatistics("TCP").copy();
        assertEquals(0, c.getPacketCount());
        assertEquals(0, c.getByteCount());
    }

    @Test
    void copyOfCopyKeepsData() {
        ProtocolStatistics s = new ProtocolStatistics("TCP");
        s.increment(8);
        ProtocolStatistics c = s.copy().copy();
        assertEquals("TCP", c.getProtocol());
        assertEquals(8, c.getByteCount());
    }
}
