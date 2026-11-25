package ru.mirea.sniffer.model;

import java.util.Comparator;

/** Стратегия сортировки для топ-N: по числу пакетов или по объёму. */
public enum TopMetric {
    PACKETS("По числу пакетов",
            Comparator.comparingLong(IpStatistics::getPacketCount)),
    BYTES("По объёму данных",
          Comparator.comparingLong(IpStatistics::getByteCount));

    private final String title;
    private final Comparator<IpStatistics> comparator;

    TopMetric(String title, Comparator<IpStatistics> comparator) {
        this.title = title;
        this.comparator = comparator;
    }

    public Comparator<IpStatistics> comparator() {
        return comparator;
    }

    @Override
    public String toString() {
        return title;
    }
}
