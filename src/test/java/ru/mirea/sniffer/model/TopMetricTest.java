package ru.mirea.sniffer.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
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

    private static IpStatistics host(String ip, int packets, int size) {
        IpStatistics s = new IpStatistics(ip);
        for (int i = 0; i < packets; i++) {
            s.increment(size);
        }
        return s;
    }

    // ---------- comparator ----------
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
    void ascendingPacketsPutsQuietestFirst() {
        List<IpStatistics> list = sample();
        list.sort(TopMetric.PACKETS.comparator());
        assertEquals("b", list.get(0).getIpAddress());
    }

    @Test
    void equalPacketCountsCompareAsEqual() {
        assertEquals(0, TopMetric.PACKETS.comparator().compare(host("a", 2, 1), host("b", 2, 999)));
    }

    @Test
    void equalByteCountsCompareAsEqual() {
        assertEquals(0, TopMetric.BYTES.comparator().compare(host("a", 1, 100), host("b", 2, 50)));
    }

    @Test
    void sortingThreeHostsByBytesGivesFullOrder() {
        List<IpStatistics> list = new ArrayList<>(List.of(
                host("small", 1, 10), host("big", 1, 500), host("mid", 1, 100)));
        list.sort(TopMetric.BYTES.comparator().reversed());
        assertEquals(List.of("big", "mid", "small"),
                list.stream().map(IpStatistics::getIpAddress).toList());
    }

    @Test
    void comparatorIsAlwaysTheSameInstance() {
        assertSame(TopMetric.BYTES.comparator(), TopMetric.BYTES.comparator());
        assertNotNull(TopMetric.PACKETS.comparator());
    }

    // ---------- toString / values ----------
    @Test
    void metricsHaveHumanReadableTitles() {
        for (TopMetric m : TopMetric.values()) {
            assertTrue(!m.toString().isBlank());
        }
    }

    @Test
    void titlesAreInRussian() {
        assertEquals("По числу пакетов", TopMetric.PACKETS.toString());
        assertEquals("По объёму данных", TopMetric.BYTES.toString());
    }

    @Test
    void valueOfFindsConstants() {
        assertEquals(TopMetric.PACKETS, TopMetric.valueOf("PACKETS"));
        assertEquals(TopMetric.BYTES, TopMetric.valueOf("BYTES"));
        assertEquals(2, TopMetric.values().length);
    }
}
