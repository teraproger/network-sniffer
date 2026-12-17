package ru.mirea.sniffer.stats;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import ru.mirea.sniffer.model.IpStatistics;
import ru.mirea.sniffer.model.PacketInfo;
import ru.mirea.sniffer.model.ProtocolStatistics;
import ru.mirea.sniffer.model.StatisticsSnapshot;
import ru.mirea.sniffer.model.TopMetric;

class StatisticsServiceTest {
    private static final Instant T0 = Instant.parse("2026-01-01T10:00:00.400Z");

    private static PacketInfo packet(String src, String dst, String proto, int size, Instant t) {
        return new PacketInfo(src, dst, proto, size, t);
    }

    // ---------- update ----------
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
    void sourceAndDestinationBothGetCounters() {
        StatisticsService s = new StatisticsService();
        s.update(packet("1.1.1.1", "2.2.2.2", "TCP", 40, T0));
        assertEquals(2, s.getSnapshot().ipStats().size());
    }

    @Test
    void timeIntervalsAreSortedAscending() {
        StatisticsService s = new StatisticsService();
        s.update(packet("a", "b", "TCP", 1, T0.plusSeconds(5)));
        s.update(packet("a", "b", "TCP", 1, T0));
        s.update(packet("a", "b", "TCP", 1, T0.plusSeconds(2)));
        List<Instant> starts = s.getSnapshot().timeStats().stream()
                .map(t -> t.getIntervalStart()).toList();
        assertTrue(starts.get(0).isBefore(starts.get(1)) && starts.get(1).isBefore(starts.get(2)));
    }

    @Test
    void intervalStartIsTruncatedToSecond() {
        StatisticsService s = new StatisticsService();
        s.update(packet("a", "b", "TCP", 1, T0));
        assertEquals(Instant.parse("2026-01-01T10:00:00Z"),
                s.getSnapshot().timeStats().get(0).getIntervalStart());
    }

    @Test
    void protocolCountersSumBytes() {
        StatisticsService s = new StatisticsService();
        s.update(packet("a", "b", "UDP", 30, T0));
        s.update(packet("c", "d", "UDP", 70, T0));
        ProtocolStatistics udp = s.getSnapshot().protocolStats().get(0);
        assertEquals(2, udp.getPacketCount());
        assertEquals(100, udp.getByteCount());
    }

    // ---------- getSnapshot ----------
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
    void emptySnapshotHasZeroTotals() {
        StatisticsSnapshot snap = new StatisticsService().getSnapshot();
        assertEquals(0, snap.totalPackets());
        assertEquals(0, snap.totalBytes());
        assertTrue(snap.ipStats().isEmpty() && snap.protocolStats().isEmpty()
                && snap.timeStats().isEmpty());
    }

    @Test
    void snapshotHasCreationTime() {
        assertNotNull(new StatisticsService().getSnapshot().createdAt());
    }

    @Test
    void twoSnapshotsAreIndependentObjects() {
        StatisticsService s = new StatisticsService();
        s.update(packet("a", "b", "TCP", 10, T0));
        assertTrue(s.getSnapshot().ipStats().get(0) != s.getSnapshot().ipStats().get(0));
    }

    @Test
    void snapshotTotalsMatchSumOfProtocols() {
        StatisticsService s = new StatisticsService();
        s.update(packet("a", "b", "TCP", 10, T0));
        s.update(packet("a", "b", "UDP", 20, T0));
        StatisticsSnapshot snap = s.getSnapshot();
        assertEquals(snap.totalPackets(),
                snap.protocolStats().stream().mapToLong(ProtocolStatistics::getPacketCount).sum());
        assertEquals(snap.totalBytes(),
                snap.protocolStats().stream().mapToLong(ProtocolStatistics::getByteCount).sum());
    }

    // ---------- getTopN ----------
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
    void topNLimitsResultSize() {
        StatisticsService s = new StatisticsService();
        for (int i = 0; i < 10; i++) {
            s.update(packet("10.0.0." + i, "10.0.1." + i, "TCP", 10, T0));
        }
        assertEquals(3, s.getTopN(3, TopMetric.PACKETS).size());
    }

    @Test
    void topNLargerThanDataReturnsAll() {
        StatisticsService s = new StatisticsService();
        s.update(packet("a", "b", "TCP", 10, T0));
        assertEquals(2, s.getTopN(100, TopMetric.BYTES).size());
    }

    @Test
    void topZeroReturnsEmptyList() {
        StatisticsService s = new StatisticsService();
        s.update(packet("a", "b", "TCP", 10, T0));
        assertTrue(s.getTopN(0, TopMetric.BYTES).isEmpty());
    }

    @Test
    void topNOnEmptyServiceIsEmpty() {
        assertTrue(new StatisticsService().getTopN(5, TopMetric.PACKETS).isEmpty());
    }

    @Test
    void topNReturnsCopies() {
        StatisticsService s = new StatisticsService();
        s.update(packet("a", "b", "TCP", 10, T0));
        s.getTopN(1, TopMetric.BYTES).get(0).increment(1000);
        assertEquals(10, s.getTopN(2, TopMetric.BYTES).get(0).getByteCount());
    }

    @Test
    void topNByBytesIsSortedDescending() {
        StatisticsService s = new StatisticsService();
        s.update(packet("a", "x", "TCP", 10, T0));
        s.update(packet("b", "x", "TCP", 300, T0));
        s.update(packet("c", "x", "TCP", 50, T0));
        List<Long> bytes = s.getTopN(4, TopMetric.BYTES).stream()
                .map(IpStatistics::getByteCount).toList();
        assertEquals(bytes.stream().sorted(Comparator.reverseOrder()).toList(), bytes);
    }

    // ---------- reset ----------
    @Test
    void resetClearsEverything() {
        StatisticsService s = new StatisticsService();
        s.update(packet("a", "b", "TCP", 10, T0));
        s.reset();
        assertEquals(0, s.getSnapshot().totalPackets());
        assertEquals(0, s.getSnapshot().ipStats().size());
    }

    @Test
    void resetClearsProtocolsAndTime() {
        StatisticsService s = new StatisticsService();
        s.update(packet("a", "b", "TCP", 10, T0));
        s.reset();
        assertTrue(s.getSnapshot().protocolStats().isEmpty());
        assertTrue(s.getSnapshot().timeStats().isEmpty());
    }

    @Test
    void resetClearsBytes() {
        StatisticsService s = new StatisticsService();
        s.update(packet("a", "b", "TCP", 10, T0));
        s.reset();
        assertEquals(0, s.getSnapshot().totalBytes());
    }

    @Test
    void canCountAgainAfterReset() {
        StatisticsService s = new StatisticsService();
        s.update(packet("a", "b", "TCP", 10, T0));
        s.reset();
        s.update(packet("a", "b", "TCP", 5, T0));
        assertEquals(1, s.getSnapshot().totalPackets());
        assertEquals(5, s.getSnapshot().totalBytes());
    }

    @Test
    void resetOnEmptyServiceIsHarmless() {
        StatisticsService s = new StatisticsService();
        s.reset();
        assertEquals(0, s.getSnapshot().totalPackets());
    }

    // ---------- потокобезопасность ----------
    @Test
    void concurrentUpdatesDoNotLosePackets() throws Exception {
        StatisticsService s = new StatisticsService();
        ExecutorService pool = Executors.newFixedThreadPool(4);
        for (int t = 0; t < 4; t++) {
            pool.submit(() -> {
                for (int i = 0; i < 2000; i++) {
                    s.update(packet("a", "b", "TCP", 1, T0));
                    s.getSnapshot();
                }
            });
        }
        pool.shutdown();
        assertTrue(pool.awaitTermination(30, TimeUnit.SECONDS));
        assertEquals(8000, s.getSnapshot().totalPackets());
    }
}
