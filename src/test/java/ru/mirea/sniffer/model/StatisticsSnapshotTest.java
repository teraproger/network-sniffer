package ru.mirea.sniffer.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class StatisticsSnapshotTest {

    @Test
    void listsAreUnmodifiable() {
        StatisticsSnapshot snap = new StatisticsSnapshot(List.of(), List.of(), List.of(),
                0, 0, LocalDateTime.now());
        assertThrows(UnsupportedOperationException.class,
                () -> snap.ipStats().add(new IpStatistics("x")));
    }

    @Test
    void snapshotDoesNotSeeChangesOfSourceList() {
        List<IpStatistics> source = new ArrayList<>();
        source.add(new IpStatistics("a"));
        StatisticsSnapshot snap = new StatisticsSnapshot(source, List.of(), List.of(),
                1, 10, LocalDateTime.now());
        source.add(new IpStatistics("b"));
        assertEquals(1, snap.ipStats().size());
    }
}
