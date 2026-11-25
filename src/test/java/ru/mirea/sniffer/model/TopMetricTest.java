package ru.mirea.sniffer.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class TopMetricTest {

    /** a: много маленьких пакетов, b: один большой. */
    private static List<IpStatistics> sample() {
        IpStatistics a = new IpStatistics("a");
        for (int i = 0; i < 5; i++) {
            a.increment(10);
        }
        IpStatistics b = new IpStatistics("b");
        b.increment(1000);
        return new ArrayList<>(List.of(a, b));
    }

    @Test
    void packetsMetricPutsBusiestHostFirst() {
        List<IpStatistics> list = sample();
        list.sort(TopMetric.PACKETS.comparator().reversed());
        assertEquals("a", list.get(0).getIpAddress());
    }

    @Test
    void bytesMetricPutsLargestVolumeFirst() {
        List<IpStatistics> list = sample();
        list.sort(TopMetric.BYTES.comparator().reversed());
        assertEquals("b", list.get(0).getIpAddress());
    }

    @Test
    void metricsHaveHumanReadableTitles() {
        for (TopMetric m : TopMetric.values()) {
            assertTrue(!m.toString().isBlank());
        }
    }
}
