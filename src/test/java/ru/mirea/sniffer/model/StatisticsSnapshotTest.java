package ru.mirea.sniffer.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Instant;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class StatisticsSnapshotTest {
    private static final LocalDateTime NOW = LocalDateTime.of(2026, 1, 1, 10, 0);

    private static StatisticsSnapshot empty() {
        return new StatisticsSnapshot(List.of(), List.of(), List.of(), 0, 0, NOW);
    }

    @Test
    void listsAreUnmodifiable() {
        StatisticsSnapshot snap = empty();
        assertThrows(UnsupportedOperationException.class,
                () -> snap.ipStats().add(new IpStatistics("x")));
    }

    @Test
    void protocolListIsUnmodifiable() {
        assertThrows(UnsupportedOperationException.class,
                () -> empty().protocolStats().add(new ProtocolStatistics("x")));
    }

    @Test
    void timeListIsUnmodifiable() {
        assertThrows(UnsupportedOperationException.class,
                () -> empty().timeStats().add(new TimeIntervalStatistics(Instant.now())));
    }

    @Test
    void snapshotDoesNotSeeChangesOfSourceList() {
        List<IpStatistics> source = new ArrayList<>();
        source.add(new IpStatistics("a"));
        StatisticsSnapshot snap = new StatisticsSnapshot(source, List.of(), List.of(),
                1, 10, NOW);
        source.add(new IpStatistics("b"));
        assertEquals(1, snap.ipStats().size());
    }

    @Test
    void protocolSourceChangesAreNotVisible() {
        List<ProtocolStatistics> source = new ArrayList<>();
        StatisticsSnapshot snap = new StatisticsSnapshot(List.of(), source, List.of(), 0, 0, NOW);
        source.add(new ProtocolStatistics("TCP"));
        assertEquals(0, snap.protocolStats().size());
    }

    @Test
    void timeSourceChangesAreNotVisible() {
        List<TimeIntervalStatistics> source = new ArrayList<>();
        StatisticsSnapshot snap = new StatisticsSnapshot(List.of(), List.of(), source, 0, 0, NOW);
        source.add(new TimeIntervalStatistics(Instant.now()));
        assertEquals(0, snap.timeStats().size());
    }

    @Test
    void totalsAndCreationTimeAreKept() {
        StatisticsSnapshot snap = new StatisticsSnapshot(List.of(), List.of(), List.of(),
                7, 700, NOW);
        assertEquals(7, snap.totalPackets());
        assertEquals(700, snap.totalBytes());
        assertEquals(NOW, snap.createdAt());
    }

    @Test
    void nullListIsRejected() {
        assertThrows(NullPointerException.class,
                () -> new StatisticsSnapshot(null, List.of(), List.of(), 0, 0, NOW));
    }
}
