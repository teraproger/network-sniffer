package ru.mirea.sniffer.model;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class ProtocolStatisticsTest {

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
    void copyKeepsCountersButIsIndependent() {
        ProtocolStatistics s = new ProtocolStatistics("UDP");
        s.increment(50);
        ProtocolStatistics copy = s.copy();
        s.increment(50);
        assertEquals(1, copy.getPacketCount());
        assertEquals(50, copy.getByteCount());
        assertEquals("UDP", copy.getProtocol());
    }
}
