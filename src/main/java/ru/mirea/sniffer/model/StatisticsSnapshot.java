package ru.mirea.sniffer.model;

import java.time.LocalDateTime;
import java.util.List;

/**
 * Неизменяемый снимок статистики сеанса. Содержит копии счётчиков, поэтому
 * его безопасно передавать из потока захвата в UI-поток.
 */
public record StatisticsSnapshot(List<IpStatistics> ipStats,
                                 List<ProtocolStatistics> protocolStats,
                                 List<TimeIntervalStatistics> timeStats,
                                 long totalPackets, long totalBytes,
                                 LocalDateTime createdAt) {

    public StatisticsSnapshot {
        ipStats = List.copyOf(ipStats);
        protocolStats = List.copyOf(protocolStats);
        timeStats = List.copyOf(timeStats);
    }
}
