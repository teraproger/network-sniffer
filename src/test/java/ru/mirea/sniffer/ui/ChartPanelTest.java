package ru.mirea.sniffer.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static ru.mirea.sniffer.testutil.FxTestSupport.call;
import static ru.mirea.sniffer.testutil.FxTestSupport.run;

import java.time.Instant;
import java.util.List;
import javafx.scene.chart.LineChart;
import javafx.scene.chart.PieChart;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import ru.mirea.sniffer.model.ProtocolStatistics;
import ru.mirea.sniffer.model.TimeIntervalStatistics;
import ru.mirea.sniffer.testutil.FxTestSupport;

class ChartPanelTest {

    @BeforeAll
    static void startToolkit() {
        FxTestSupport.init();
    }

    private static PieChart pie(ChartPanel p) {
        return (PieChart) p.getChildren().get(0);
    }

    @SuppressWarnings("unchecked")
    private static LineChart<String, Number> line(ChartPanel p) {
        return (LineChart<String, Number>) p.getChildren().get(1);
    }

    private static ProtocolStatistics proto(String name, int packets) {
        ProtocolStatistics s = new ProtocolStatistics(name);
        for (int i = 0; i < packets; i++) {
            s.increment(10);
        }
        return s;
    }

    private static TimeIntervalStatistics interval(Instant t, int packets) {
        TimeIntervalStatistics s = new TimeIntervalStatistics(t);
        for (int i = 0; i < packets; i++) {
            s.increment(10);
        }
        return s;
    }

    @Test
    void panelContainsPieAndLineChart() {
        ChartPanel p = call(ChartPanel::new);
        assertEquals(2, p.getChildren().size());
        assertTrue(p.getChildren().get(0) instanceof PieChart);
        assertTrue(p.getChildren().get(1) instanceof LineChart);
    }

    @Test
    void chartsStartEmpty() {
        ChartPanel p = call(ChartPanel::new);
        assertTrue(pie(p).getData().isEmpty());
        assertTrue(line(p).getData().isEmpty());
    }

    @Test
    void protocolChartShowsOneSlicePerProtocol() {
        ChartPanel p = call(ChartPanel::new);
        run(() -> p.updateProtocolChart(List.of(proto("TCP", 3), proto("UDP", 1))));
        assertEquals(2, pie(p).getData().size());
    }

    @Test
    void protocolChartReplacesOldData() {
        ChartPanel p = call(ChartPanel::new);
        run(() -> p.updateProtocolChart(List.of(proto("TCP", 3), proto("UDP", 1))));
        run(() -> p.updateProtocolChart(List.of(proto("DNS", 1))));
        assertEquals(1, pie(p).getData().size());
        assertEquals("DNS", pie(p).getData().get(0).getName());
    }

    @Test
    void trafficChartHasOneSeriesWithWindowOf60Points() {
        ChartPanel p = call(ChartPanel::new);
        Instant t = Instant.parse("2026-01-01T10:00:00Z");
        run(() -> p.updateTrafficChart(List.of(interval(t, 5))));
        assertEquals(1, line(p).getData().size());
        assertEquals(60, line(p).getData().get(0).getData().size());
    }

    @Test
    void trafficChartLastPointHoldsLatestInterval() {
        ChartPanel p = call(ChartPanel::new);
        Instant t = Instant.parse("2026-01-01T10:00:00Z");
        run(() -> p.updateTrafficChart(List.of(interval(t, 5), interval(t.plusSeconds(1), 9))));
        var points = line(p).getData().get(0).getData();
        assertEquals(9, points.get(59).getYValue().intValue());
    }

    @Test
    void trafficChartUpdateReplacesSeries() {
        ChartPanel p = call(ChartPanel::new);
        Instant t = Instant.parse("2026-01-01T10:00:00Z");
        run(() -> p.updateTrafficChart(List.of(interval(t, 5))));
        run(() -> p.updateTrafficChart(List.of(interval(t, 6))));
        assertEquals(1, line(p).getData().size());
    }

    @Test
    void emptyTrafficGivesSeriesWithoutPoints() {
        ChartPanel p = call(ChartPanel::new);
        run(() -> p.updateTrafficChart(List.of()));
        assertTrue(line(p).getData().get(0).getData().isEmpty());
    }

    @Test
    void clearRemovesAllData() {
        ChartPanel p = call(ChartPanel::new);
        Instant t = Instant.parse("2026-01-01T10:00:00Z");
        run(() -> {
            p.updateProtocolChart(List.of(proto("TCP", 1)));
            p.updateTrafficChart(List.of(interval(t, 1)));
            p.clear();
        });
        assertTrue(pie(p).getData().isEmpty());
        assertTrue(line(p).getData().isEmpty());
    }

    @Test
    void chartsHaveTitlesAndNoAnimation() {
        ChartPanel p = call(ChartPanel::new);
        assertFalse(pie(p).getTitle().isBlank());
        assertTrue(line(p).getTitle().contains("60"));
        assertFalse(pie(p).getAnimated());
        assertFalse(line(p).getAnimated());
    }
}
