package ru.mirea.sniffer.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import org.junit.jupiter.api.Test;

class PacketInfoTest {
    private static final Instant T = Instant.parse("2026-01-01T10:00:00Z");

    @Test
    void accessorsReturnConstructorValues() {
        PacketInfo p = new PacketInfo("1.1.1.1", "2.2.2.2", "TCP", 60, T);
        assertEquals("1.1.1.1", p.srcIp());
        assertEquals("2.2.2.2", p.dstIp());
        assertEquals("TCP", p.protocol());
        assertEquals(60, p.size());
        assertEquals(T, p.timestamp());
    }

    @Test
    void equalRecordsAreEqualAndHaveSameHash() {
        PacketInfo a = new PacketInfo("1", "2", "UDP", 1, T);
        PacketInfo b = new PacketInfo("1", "2", "UDP", 1, T);
        assertEquals(a, b);
        assertEquals(a.hashCode(), b.hashCode());
    }

    @Test
    void differentSizeMakesRecordsDifferent() {
        assertNotEquals(new PacketInfo("1", "2", "UDP", 1, T),
                new PacketInfo("1", "2", "UDP", 2, T));
    }

    @Test
    void differentProtocolMakesRecordsDifferent() {
        assertNotEquals(new PacketInfo("1", "2", "UDP", 1, T),
                new PacketInfo("1", "2", "TCP", 1, T));
    }

    @Test
    void toStringContainsFields() {
        String s = new PacketInfo("1.1.1.1", "2.2.2.2", "DNS", 5, T).toString();
        assertTrue(s.contains("1.1.1.1") && s.contains("2.2.2.2") && s.contains("DNS"));
    }
}
