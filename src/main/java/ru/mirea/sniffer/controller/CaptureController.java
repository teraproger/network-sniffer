package ru.mirea.sniffer.controller;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import javafx.application.Platform;
import ru.mirea.sniffer.capture.CaptureException;
import ru.mirea.sniffer.capture.CaptureState;
import ru.mirea.sniffer.capture.PacketCaptureService;
import ru.mirea.sniffer.export.CsvExporter;
import ru.mirea.sniffer.model.IpStatistics;
import ru.mirea.sniffer.model.PacketInfo;
import ru.mirea.sniffer.model.StatisticsSnapshot;
import ru.mirea.sniffer.model.TimeIntervalStatistics;
import ru.mirea.sniffer.model.TopMetric;
import ru.mirea.sniffer.stats.FilterService;
import ru.mirea.sniffer.stats.StatisticsService;

/**
 * Контроллер: связывает представление с сервисами. Состояние захвата
 * (паттерн «Состояние») и обращения к представлению — только в UI-потоке.
 */
public final class CaptureController {
    private static final int MAX_TIME_ROWS = 300;

    private final PacketCaptureService captureService;
    private final StatisticsService statisticsService;
    private final FilterService filterService;
    private final CsvExporter csvExporter;
    private final CaptureView view;

    private CaptureState state = CaptureState.IDLE;
    private String selectedInterface;
    private boolean legalAcknowledged;
    private TopMetric topMetric = TopMetric.BYTES;
    private int topN = 20;

    public CaptureController(PacketCaptureService captureService,
                             StatisticsService statisticsService,
                             FilterService filterService,
                             CsvExporter csvExporter,
                             CaptureView view) {
        this.captureService = captureService;
        this.statisticsService = statisticsService;
        this.filterService = filterService;
        this.csvExporter = csvExporter;
        this.view = view;
        captureService.addObserver(this::onPacketCaptured);          // подписка
        captureService.onError(e -> Platform.runLater(() -> fail(e)));
    }

    public List<String> availableInterfaces() {
        try {
            return PacketCaptureService.listInterfaces();
        } catch (CaptureException e) {
            view.showError(e.getMessage());
            return List.of();
        }
    }

    public void selectInterface(String name) {
        if (name == null || name.isBlank()) {
            return;
        }
        if (!state.canSelectInterface()) {
            view.showError("Остановите захват перед сменой интерфейса");
            return;
        }
        try {
            captureService.open(name);
            selectedInterface = name;
            state = state.onInterfaceSelected();
        } catch (CaptureException e) {
            state = state.onFailure();                 // ресурсы уже закрыты
            view.showError(e.getMessage());
        }
        view.showState(state);
    }

    public void startCapture() {
        if (!state.canStart()) {
            view.showError("Сначала выберите сетевой интерфейс");
            return;
        }
        if (!legalAcknowledged) {
            if (!view.confirmLegalWarning()) {
                return;
            }
            legalAcknowledged = true;
        }
        captureService.start();
        state = state.onStart();
        view.showState(state);
    }

    public void stopCapture() {
        if (!state.canStop()) {
            return;
        }
        try {
            captureService.stop();
        } catch (CaptureException e) {
            view.showError(e.getMessage());
        }
        state = state.onStop();
        view.showState(state);
    }

    /** Вызывается в потоке захвата: обращаться к JavaFX здесь нельзя. */
    public void onPacketCaptured(PacketInfo info) {
        statisticsService.update(info);
    }

    /** Вызывается таймером раз в секунду в UI-потоке. */
    public void refreshUi() {
        StatisticsSnapshot snapshot = statisticsService.getSnapshot();

        List<IpStatistics> sorted = new ArrayList<>(snapshot.ipStats());
        sorted.sort(topMetric.comparator().reversed());
        List<IpStatistics> ips = filterService.filterIp(sorted).stream()
                .limit(topN).toList();

        List<TimeIntervalStatistics> intervals = new ArrayList<>(snapshot.timeStats());
        Collections.reverse(intervals);                       // новые сверху
        if (intervals.size() > MAX_TIME_ROWS) {
            intervals = intervals.subList(0, MAX_TIME_ROWS);
        }

        view.updateTables(ips, filterService.filterProtocol(snapshot.protocolStats()),
                intervals);
        view.updateCharts(snapshot);          // диаграммы — по всему сеансу
        view.updateCounters(snapshot.totalPackets(), snapshot.totalBytes());
    }

    public void applyFilter(String ip, String protocol) {
        filterService.setIpFilter(ip);
        filterService.setProtocolFilter(protocol);
        refreshUi();
    }

    public void clearFilter() {
        filterService.clear();
        refreshUi();
    }

    public void setTop(TopMetric metric, int n) {
        this.topMetric = metric;
        this.topN = Math.max(1, n);
        refreshUi();
    }

    public void resetStatistics() {
        statisticsService.reset();
        refreshUi();
    }

    /** Экспортирует всю накопленную статистику (фильтр не учитывается, FR-08). */
    public void exportCsv(Path file) {
        StatisticsSnapshot snapshot = statisticsService.getSnapshot();
        List<IpStatistics> ips = new ArrayList<>(snapshot.ipStats());
        ips.sort(TopMetric.BYTES.comparator().reversed());
        try {
            csvExporter.export(file, ips, snapshot.protocolStats(), snapshot.createdAt());
        } catch (IOException e) {
            view.showError("Не удалось сохранить CSV: " + e.getMessage());
        }
    }

    public CaptureState getState() {
        return state;
    }

    public String getSelectedInterface() {
        return selectedInterface;
    }

    private void fail(CaptureException e) {
        captureService.close();
        state = state.onFailure();
        view.showError(e.getMessage());
        view.showState(state);
    }
}
