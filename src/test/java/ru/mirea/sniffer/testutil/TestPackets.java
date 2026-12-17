package ru.mirea.sniffer.testutil;

import org.pcap4j.packet.IllegalRawDataException;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.Packet;

/** Фабрика синтетических IPv4-пакетов для тестов (10.0.0.1 → 10.0.0.2). */
public final class TestPackets {

    private TestPackets() { }

    /**
     * @param proto   номер IP-протокола (1 — ICMP, 6 — TCP, 17 — UDP)
     * @param l4len   длина данных транспортного уровня (UDP — 8, TCP — 20)
     */
    public static Packet ipv4(int proto, int srcPort, int dstPort, int l4len) {
        int total = 20 + l4len;
        byte[] b = new byte[total];
        b[0] = 0x45;
        b[2] = (byte) (total >> 8);
        b[3] = (byte) total;
        b[8] = 64;
        b[9] = (byte) proto;
        b[12] = 10; b[15] = 1;
        b[16] = 10; b[19] = 2;
        b[20] = (byte) (srcPort >> 8);
        b[21] = (byte) srcPort;
        b[22] = (byte) (dstPort >> 8);
        b[23] = (byte) dstPort;
        if (proto == 17) {
            b[25] = (byte) l4len;
        }
        if (proto == 6) {
            b[32] = 0x50;
        }
        try {
            return IpV4Packet.newPacket(b, 0, b.length);
        } catch (IllegalRawDataException e) {
            throw new IllegalStateException(e);
        }
    }

    public static Packet udp(int srcPort, int dstPort) {
        return ipv4(17, srcPort, dstPort, 8);
    }

    public static Packet tcp(int srcPort, int dstPort) {
        return ipv4(6, srcPort, dstPort, 20);
    }

    public static Packet icmp() {
        return ipv4(1, 0, 0, 8);
    }

    /** Пакет с произвольным номером IP-протокола (например, 47 — GRE). */
    public static Packet other(int proto) {
        return ipv4(proto, 0, 0, 8);
    }

    /** Пакет без IPv4-заголовка. */
    public static Packet junk() {
        return org.pcap4j.packet.UnknownPacket.newPacket(new byte[] {1, 2, 3}, 0, 3);
    }
}
