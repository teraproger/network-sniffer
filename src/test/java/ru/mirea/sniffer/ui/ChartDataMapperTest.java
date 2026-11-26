package ru.mirea.sniffer.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import javafx.scene.chart.PieChart;
import javafx.scene.chart.XYChart;
import org.junit.jupiter.api.Test;
import ru.mirea.sniffer.model.ProtocolStatistics;
import ru.mirea.sniffer.model.TimeIntervalStatistics;

class ChartDataMapperTest {
    private static TimeIntervalStatistics interval(Instant start, int packets) {
        TimeIntervalStatistics s = new TimeIntervalStatistics(start);
        for (int i = 0; i < packets; i++) {
            s.increment(10);
        }
        return s;
    }

    @Test
    void pieDataContainsOneSlicePerProtocol() {
        ProtocolStatistics tcp = new ProtocolStatistics("TCP");
        tcp.increment(10);
        tcp.increment(10);
        List<PieChart.Data> data =
                new ChartDataMapper(60).toPieData(List.of(tcp));
        assertEquals(1, data.size());
        assertEquals("TCP", data.get(0).getName());
        assertEquals(2.0, data.get(0).getPieValue());
    }

    @Test
    void trafficSeriesIsLimitedToWindowAndFillsGapsWithZeros() {
        Instant t0 = Instant.parse("2026-01-01T10:00:00Z");
        List<TimeIntervalStatistics> intervals = new ArrayList<>();
        intervals.add(interval(t0, 5));
        intervals.add(interval(t0.plusSeconds(3), 7));       // две секунды без трафика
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
        Instant t0 = Instant.parse("2026-01-01T10:00:00Z");
        List<TimeIntervalStatistics> intervals = new ArrayList<>();
        for (int i = 0; i < 100; i++) {
            intervals.add(interval(t0.plusSeconds(i), 1));
        }
        assertEquals(60, new ChartDataMapper(60).toTrafficSeries(intervals).getData().size());
    }

    @Test
    void emptyInputGivesEmptySeries() {
        assertTrue(new ChartDataMapper(60).toTrafficSeries(List.of()).getData().isEmpty());
    }
}
