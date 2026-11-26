package ru.mirea.sniffer.controller;

import java.util.List;
import ru.mirea.sniffer.capture.CaptureState;
import ru.mirea.sniffer.model.IpStatistics;
import ru.mirea.sniffer.model.ProtocolStatistics;
import ru.mirea.sniffer.model.StatisticsSnapshot;
import ru.mirea.sniffer.model.TimeIntervalStatistics;

/** Что контроллеру нужно от представления; все методы вызываются в UI-потоке. */
public interface CaptureView {
    void showError(String message);

    void showState(CaptureState state);

    void updateTables(List<IpStatistics> ips,
                      List<ProtocolStatistics> protocols,
                      List<TimeIntervalStatistics> intervals);

    void updateCharts(StatisticsSnapshot snapshot);

    void updateCounters(long packets, long bytes);

    /** Показывает предупреждение о законности мониторинга; true — пользователь согласен. */
    boolean confirmLegalWarning();
}
