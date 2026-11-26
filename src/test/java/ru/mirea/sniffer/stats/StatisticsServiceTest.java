package ru.mirea.sniffer.stats;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import ru.mirea.sniffer.model.IpStatistics;
import ru.mirea.sniffer.model.PacketInfo;
import ru.mirea.sniffer.model.StatisticsSnapshot;
import ru.mirea.sniffer.model.TopMetric;

class StatisticsServiceTest {
    private static final Instant T0 = Instant.parse("2026-01-01T10:00:00.400Z");

    private static PacketInfo packet(String src, String dst, String proto, int size, Instant t) {
        return new PacketInfo(src, dst, proto, size, t);
    }

    @Test
    void countsPacketOncePerAddress() {
        StatisticsService s = new StatisticsService();
        s.update(packet("1.1.1.1", "2.2.2.2", "TCP", 100, T0));
        s.update(packet("2.2.2.2", "1.1.1.1", "TCP", 50, T0));
        StatisticsSnapshot snap = s.getSnapshot();
        assertEquals(2, snap.ipStats().size());
        for (IpStatistics ip : snap.ipStats()) {
            assertEquals(2, ip.getPacketCount());
            assertEquals(150, ip.getByteCount());
        }
        assertEquals(2, snap.totalPackets());
        assertEquals(150, snap.totalBytes());
    }

    @Test
    void packetToItselfIsCountedOnce() {
        StatisticsService s = new StatisticsService();
        s.update(packet("127.0.0.1", "127.0.0.1", "TCP", 10, T0));
        assertEquals(1, s.getSnapshot().ipStats().get(0).getPacketCount());
    }

    @Test
    void groupsByProtocolAndSecond() {
        StatisticsService s = new StatisticsService();
        s.update(packet("a", "b", "DNS", 10, T0));
        s.update(packet("a", "b", "DNS", 10, T0.plusMillis(300)));   // та же секунда
        s.update(packet("a", "b", "TCP", 10, T0.plusSeconds(2)));
        StatisticsSnapshot snap = s.getSnapshot();
        assertEquals(2, snap.protocolStats().size());
        assertEquals(2, snap.timeStats().size());
        assertEquals(2, snap.timeStats().get(0).getPacketCount());
    }

    @Test
    void snapshotIsIsolatedFromLaterUpdates() {
        StatisticsService s = new StatisticsService();
        s.update(packet("a", "b", "TCP", 10, T0));
        StatisticsSnapshot snap = s.getSnapshot();
        s.update(packet("a", "b", "TCP", 10, T0));
        assertEquals(1, snap.totalPackets());
        assertEquals(1, snap.ipStats().get(0).getPacketCount());
    }

    @Test
    void topNSortsByMetric() {
        StatisticsService s = new StatisticsService();
        s.update(packet("1.1.1.1", "2.2.2.2", "TCP", 1000, T0));
        s.update(packet("3.3.3.3", "2.2.2.2", "UDP", 10, T0));
        s.update(packet("3.3.3.3", "2.2.2.2", "UDP", 10, T0));
        assertEquals("2.2.2.2", s.getTopN(1, TopMetric.PACKETS).get(0).getIpAddress());
        List<String> byBytes = s.getTopN(2, TopMetric.BYTES).stream()
                .map(IpStatistics::getIpAddress).toList();
        assertEquals(List.of("2.2.2.2", "1.1.1.1"), byBytes);
    }

    @Test
    void resetClearsEverything() {
        StatisticsService s = new StatisticsService();
        s.update(packet("a", "b", "TCP", 10, T0));
        s.reset();
        assertEquals(0, s.getSnapshot().totalPackets());
        assertEquals(0, s.getSnapshot().ipStats().size());
    }
}
