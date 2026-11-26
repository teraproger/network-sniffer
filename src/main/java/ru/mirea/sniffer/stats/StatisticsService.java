package ru.mirea.sniffer.stats;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import ru.mirea.sniffer.model.IpStatistics;
import ru.mirea.sniffer.model.PacketInfo;
import ru.mirea.sniffer.model.ProtocolStatistics;
import ru.mirea.sniffer.model.StatisticsSnapshot;
import ru.mirea.sniffer.model.TimeIntervalStatistics;
import ru.mirea.sniffer.model.TopMetric;

/**
 * Накопление статистики сеанса. Методы синхронизированы: {@link #update}
 * вызывается из потока захвата, а снимок читается из UI-потока.
 */
public class StatisticsService {
    private final Map<String, IpStatistics> ipStats = new HashMap<>();
    private final Map<String, ProtocolStatistics> protocolStats = new HashMap<>();
    private final Map<Instant, TimeIntervalStatistics> timeStats = new TreeMap<>();
    private long totalPackets;
    private long totalBytes;

    public synchronized void update(PacketInfo p) {
        ipStats.computeIfAbsent(p.srcIp(), IpStatistics::new).increment(p.size());
        if (!p.dstIp().equals(p.srcIp())) {       // один пакет — один раз на адрес
            ipStats.computeIfAbsent(p.dstIp(), IpStatistics::new).increment(p.size());
        }
        protocolStats.computeIfAbsent(p.protocol(), ProtocolStatistics::new)
                .increment(p.size());
        Instant second = p.timestamp().truncatedTo(ChronoUnit.SECONDS);
        timeStats.computeIfAbsent(second, TimeIntervalStatistics::new)
                .increment(p.size());
        totalPackets++;
        totalBytes += p.size();
    }

    /** Неизменяемый снимок (копии счётчиков) для передачи в UI-поток. */
    public synchronized StatisticsSnapshot getSnapshot() {
        return new StatisticsSnapshot(
                copyAll(ipStats.values(), IpStatistics::copy),
                copyAll(protocolStats.values(), ProtocolStatistics::copy),
                copyAll(timeStats.values(), TimeIntervalStatistics::copy),
                totalPackets, totalBytes, LocalDateTime.now());
    }

    /** Топ-N адресов по выбранной метрике (копии, по убыванию). */
    public synchronized List<IpStatistics> getTopN(int n, TopMetric metric) {
        return ipStats.values().stream()
                .sorted(metric.comparator().reversed())
                .limit(n)
                .map(IpStatistics::copy)
                .toList();
    }

    public synchronized void reset() {
        ipStats.clear();
        protocolStats.clear();
        timeStats.clear();
        totalPackets = 0;
        totalBytes = 0;
    }

    private static <T> List<T> copyAll(Iterable<T> source,
                                       java.util.function.UnaryOperator<T> copier) {
        List<T> out = new ArrayList<>();
        for (T t : source) {
            out.add(copier.apply(t));
        }
        return out;
    }
}
