package ru.mirea.sniffer.model;

/** Счётчики пакетов и байт для одного протокола. */
public class ProtocolStatistics {
    private final String protocol;
    private long packetCount;
    private long byteCount;

    public ProtocolStatistics(String protocol) {
        this.protocol = protocol;
    }

    private ProtocolStatistics(ProtocolStatistics other) {
        this.protocol = other.protocol;
        this.packetCount = other.packetCount;
        this.byteCount = other.byteCount;
    }

    public void increment(int size) {
        packetCount++;
        byteCount += size;
    }

    /** Доля пакетов протокола от общего числа пакетов, 0..1. */
    public double getShare(long totalPackets) {
        return totalPackets == 0 ? 0 : (double) packetCount / totalPackets;
    }

    public ProtocolStatistics copy() {
        return new ProtocolStatistics(this);
    }

    public String getProtocol()  { return protocol; }
    public long getPacketCount() { return packetCount; }
    public long getByteCount()   { return byteCount; }
}
