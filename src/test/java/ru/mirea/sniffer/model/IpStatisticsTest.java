package ru.mirea.sniffer.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;

import org.junit.jupiter.api.Test;

class IpStatisticsTest {

    @Test
    void incrementAccumulatesPacketsAndBytes() {
        IpStatistics s = new IpStatistics("10.0.0.1");
        s.increment(100);
        s.increment(300);
        assertEquals(2, s.getPacketCount());
        assertEquals(400, s.getByteCount());
    }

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
    void copyIsIndependentOfOriginal() {
        IpStatistics original = new IpStatistics("10.0.0.1");
        original.increment(10);
        IpStatistics copy = original.copy();
        original.increment(10);
        assertNotSame(original, copy);
        assertEquals(1, copy.getPacketCount());
        assertEquals("10.0.0.1", copy.getIpAddress());
    }
}
