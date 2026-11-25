package ru.mirea.sniffer.model;

import java.time.Instant;

/** Счётчики пакетов и байт за один временной интервал (шаг 1 с). */
public class TimeIntervalStatistics {
    private final Instant intervalStart;
    private long packetCount;
    private long byteCount;

    public TimeIntervalStatistics(Instant intervalStart) {
        this.intervalStart = intervalStart;
    }

    private TimeIntervalStatistics(TimeIntervalStatistics other) {
        this.intervalStart = other.intervalStart;
        this.packetCount = other.packetCount;
        this.byteCount = other.byteCount;
    }

    public void increment(int size) {
        packetCount++;
        byteCount += size;
    }

    public TimeIntervalStatistics copy() {
        return new TimeIntervalStatistics(this);
    }

    public Instant getIntervalStart() { return intervalStart; }
    public long getPacketCount()      { return packetCount; }
    public long getByteCount()        { return byteCount; }
}
