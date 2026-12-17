package ru.mirea.sniffer.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import javafx.scene.chart.PieChart;
import javafx.scene.chart.XYChart;
import org.junit.jupiter.api.Test;
import ru.mirea.sniffer.model.ProtocolStatistics;
import ru.mirea.sniffer.model.TimeIntervalStatistics;

class ChartDataMapperTest {
    private static final Instant T0 = Instant.parse("2026-01-01T10:00:00Z");

    private static TimeIntervalStatistics interval(Instant start, int packets) {
        TimeIntervalStatistics s = new TimeIntervalStatistics(start);
        for (int i = 0; i < packets; i++) {
            s.increment(10);
        }
        return s;
    }

    private static ProtocolStatistics proto(String name, int packets) {
        ProtocolStatistics s = new ProtocolStatistics(name);
        for (int i = 0; i < packets; i++) {
            s.increment(10);
        }
        return s;
    }

    // ---------- toPieData ----------
    @Test
    void pieDataContainsOneSlicePerProtocol() {
        List<PieChart.Data> data = new ChartDataMapper(60).toPieData(List.of(proto("TCP", 2)));
        assertEquals(1, data.size());
        assertEquals("TCP", data.get(0).getName());
        assertEquals(2.0, data.get(0).getPieValue());
    }

    @Test
    void pieDataOfEmptyListIsEmpty() {
        assertTrue(new ChartDataMapper(60).toPieData(List.of()).isEmpty());
    }

    @Test
    void pieDataKeepsOrderOfProtocols() {
        List<PieChart.Data> data = new ChartDataMapper(60)
                .toPieData(List.of(proto("UDP", 1), proto("TCP", 1), proto("DNS", 1)));
        assertEquals(List.of("UDP", "TCP", "DNS"), data.stream().map(PieChart.Data::getName).toList());
    }

    @Test
    void pieValueIsPacketCountNotBytes() {
        ProtocolStatistics s = new ProtocolStatistics("X");
        s.increment(1000);
        assertEquals(1.0, new ChartDataMapper(60).toPieData(List.of(s)).get(0).getPieValue());
    }

    @Test
    void pieDataHasValueForEachOfManyProtocols() {
        List<ProtocolStatistics> list = new ArrayList<>();
        for (int i = 1; i <= 6; i++) {
            list.add(proto("P" + i, i));
        }
        List<PieChart.Data> data = new ChartDataMapper(60).toPieData(list);
        assertEquals(6, data.size());
        assertEquals(6.0, data.get(5).getPieValue());
    }

    @Test
    void pieDataIsNewListOnEveryCall() {
        ChartDataMapper m = new ChartDataMapper(60);
        List<ProtocolStatistics> src = List.of(proto("TCP", 1));
        assertTrue(m.toPieData(src) != m.toPieData(src));
    }

    // ---------- toTrafficSeries ----------
    @Test
    void trafficSeriesIsLimitedToWindowAndFillsGapsWithZeros() {
        List<TimeIntervalStatistics> intervals = new ArrayList<>();
        intervals.add(interval(T0, 5));
        intervals.add(interval(T0.plusSeconds(3), 7));       // две секунды без трафика
        XYChart.Series<String, Number> series =
                new ChartDataMapper(4).toTrafficSeries(intervals);
        assertEquals(4, series.getData().size());
        assertEquals(5, series.getData().get(0).getYValue().intValue());
        assertEquals(0, series.getData().get(1).getYValue().intValue());
        assertEquals(0, series.getData().get(2).getYValue().intValue());
        assertEquals(7, series.getData().get(3).getYValue().intValue());
    }

    @Test
    void windowDropsOlderIntervals() {
        List<TimeIntervalStatistics> intervals = new ArrayList<>();
        for (int i = 0; i < 100; i++) {
            intervals.add(interval(T0.plusSeconds(i), 1));
        }
        assertEquals(60, new ChartDataMapper(60).toTrafficSeries(intervals).getData().size());
    }

    @Test
    void emptyInputGivesEmptySeries() {
        assertTrue(new ChartDataMapper(60).toTrafficSeries(List.of()).getData().isEmpty());
    }

    @Test
    void seriesHasName() {
        assertEquals("Пакетов в секунду",
                new ChartDataMapper(60).toTrafficSeries(List.of()).getName());
    }

    @Test
    void windowIsAlignedToNewestIntervalEvenIfInputIsUnsorted() {
        List<TimeIntervalStatistics> intervals = List.of(
                interval(T0.plusSeconds(2), 9), interval(T0, 1), interval(T0.plusSeconds(1), 4));
        XYChart.Series<String, Number> series = new ChartDataMapper(3).toTrafficSeries(intervals);
        assertEquals(1, series.getData().get(0).getYValue().intValue());
        assertEquals(4, series.getData().get(1).getYValue().intValue());
        assertEquals(9, series.getData().get(2).getYValue().intValue());
    }

    @Test
    void windowOfOneShowsOnlyNewestInterval() {
        XYChart.Series<String, Number> series = new ChartDataMapper(1).toTrafficSeries(
                List.of(interval(T0, 3), interval(T0.plusSeconds(5), 8)));
        assertEquals(1, series.getData().size());
        assertEquals(8, series.getData().get(0).getYValue().intValue());
    }

    @Test
    void windowLargerThanDataIsPaddedWithZeros() {
        XYChart.Series<String, Number> series =
                new ChartDataMapper(10).toTrafficSeries(List.of(interval(T0, 2)));
        assertEquals(10, series.getData().size());
        assertEquals(0, series.getData().get(0).getYValue().intValue());
        assertEquals(2, series.getData().get(9).getYValue().intValue());
    }

    @Test
    void labelsUseTimeFormatInSystemZone() {
        XYChart.Series<String, Number> series =
                new ChartDataMapper(1).toTrafficSeries(List.of(interval(T0, 1)));
        String expected = DateTimeFormatter.ofPattern("HH:mm:ss")
                .withZone(ZoneId.systemDefault()).format(T0);
        assertEquals(expected, series.getData().get(0).getXValue());
    }

    @Test
    void labelsOfConsecutiveSecondsDiffer() {
        XYChart.Series<String, Number> series =
                new ChartDataMapper(3).toTrafficSeries(List.of(interval(T0, 1)));
        assertEquals(3, series.getData().stream().map(XYChart.Data::getXValue).distinct().count());
    }
}
