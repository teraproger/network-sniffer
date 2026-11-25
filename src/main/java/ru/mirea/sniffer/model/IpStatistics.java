package ru.mirea.sniffer.model;

/** Счётчики пакетов и байт для одного IPv4-адреса. */
public class IpStatistics {
    private final String ipAddress;
    private long packetCount;
    private long byteCount;

    public IpStatistics(String ipAddress) {
        this.ipAddress = ipAddress;
    }

    private IpStatistics(IpStatistics other) {
        this.ipAddress = other.ipAddress;
        this.packetCount = other.packetCount;
        this.byteCount = other.byteCount;
    }

    public void increment(int size) {
        packetCount++;
        byteCount += size;
    }

    public double getAverageSize() {
        return packetCount == 0 ? 0 : (double) byteCount / packetCount;
    }

    public IpStatistics copy() {
        return new IpStatistics(this);
    }

    public String getIpAddress() { return ipAddress; }
    public long getPacketCount() { return packetCount; }
    public long getByteCount()   { return byteCount; }
}
