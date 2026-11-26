package ru.mirea.sniffer.ui;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.scene.chart.PieChart;
import javafx.scene.chart.XYChart;
import ru.mirea.sniffer.model.ProtocolStatistics;
import ru.mirea.sniffer.model.TimeIntervalStatistics;

/** Преобразует статистику в данные графиков JavaFX. */
public final class ChartDataMapper {
    private static final DateTimeFormatter LABEL =
            DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    private final int chartWindowSize;

    public ChartDataMapper(int chartWindowSize) {
        this.chartWindowSize = chartWindowSize;
    }

    public ObservableList<PieChart.Data> toPieData(List<ProtocolStatistics> stats) {
        ObservableList<PieChart.Data> data = FXCollections.observableArrayList();
        for (ProtocolStatistics s : stats) {
            data.add(new PieChart.Data(s.getProtocol(), s.getPacketCount()));
        }
        return data;
    }

    /** Последние {@code chartWindowSize} секунд; секунды без трафика — нули. */
    public XYChart.Series<String, Number> toTrafficSeries(
            List<TimeIntervalStatistics> intervals) {
        XYChart.Series<String, Number> series = new XYChart.Series<>();
        series.setName("Пакетов в секунду");
        if (intervals.isEmpty()) {
            return series;
        }
        Map<Instant, Long> byStart = new HashMap<>();
        Instant last = intervals.get(0).getIntervalStart();
        for (TimeIntervalStatistics s : intervals) {
            byStart.put(s.getIntervalStart(), s.getPacketCount());
            if (s.getIntervalStart().isAfter(last)) {
                last = s.getIntervalStart();
            }
        }
        for (int i = chartWindowSize - 1; i >= 0; i--) {
            Instant t = last.minusSeconds(i);
            series.getData().add(new XYChart.Data<>(LABEL.format(t),
                    byStart.getOrDefault(t, 0L)));
        }
        return series;
    }
}
