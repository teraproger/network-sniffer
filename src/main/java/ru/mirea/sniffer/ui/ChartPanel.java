package ru.mirea.sniffer.ui;

import java.util.List;
import javafx.geometry.Insets;
import javafx.scene.chart.CategoryAxis;
import javafx.scene.chart.LineChart;
import javafx.scene.chart.NumberAxis;
import javafx.scene.chart.PieChart;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;
import ru.mirea.sniffer.model.ProtocolStatistics;
import ru.mirea.sniffer.model.TimeIntervalStatistics;

/** Диаграмма распределения по протоколам и график трафика по времени. */
public final class ChartPanel extends VBox {
    private static final int WINDOW = 60;

    private final PieChart protocolPieChart = new PieChart();
    private final LineChart<String, Number> trafficLineChart;
    private final ChartDataMapper chartDataMapper = new ChartDataMapper(WINDOW);

    public ChartPanel() {
        super(12);
        setPadding(new Insets(10));

        protocolPieChart.setTitle("Распределение пакетов по протоколам");
        protocolPieChart.setAnimated(false);
        protocolPieChart.setLabelsVisible(true);

        CategoryAxis x = new CategoryAxis();
        x.setLabel("Время");
        x.setTickLabelRotation(60);
        NumberAxis y = new NumberAxis();
        y.setLabel("Пакетов в секунду");
        y.setForceZeroInRange(true);
        trafficLineChart = new LineChart<>(x, y);
        trafficLineChart.setTitle("Трафик за последние " + WINDOW + " с");
        trafficLineChart.setAnimated(false);
        trafficLineChart.setCreateSymbols(false);
        trafficLineChart.setLegendVisible(false);

        VBox.setVgrow(protocolPieChart, Priority.ALWAYS);
        VBox.setVgrow(trafficLineChart, Priority.ALWAYS);
        getChildren().addAll(protocolPieChart, trafficLineChart);
    }

    public void updateProtocolChart(List<ProtocolStatistics> stats) {
        protocolPieChart.setData(chartDataMapper.toPieData(stats));
    }

    public void updateTrafficChart(List<TimeIntervalStatistics> intervals) {
        trafficLineChart.getData().setAll(chartDataMapper.toTrafficSeries(intervals));
    }

    public void clear() {
        protocolPieChart.getData().clear();
        trafficLineChart.getData().clear();
    }
}
