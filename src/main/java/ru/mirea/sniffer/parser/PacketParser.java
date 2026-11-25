package ru.mirea.sniffer.parser;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.namednumber.IpNumber;
import ru.mirea.sniffer.model.PacketInfo;

/** Преобразует пакет pcap4j в {@link PacketInfo}; контекст стратегий. */
public final class PacketParser {
    public static final String UNKNOWN = "Неизвестный";

    private final List<ProtocolDetector> detectors;   // порядок = приоритет

    public PacketParser(List<ProtocolDetector> detectors) {
        this.detectors = List.copyOf(detectors);
    }

    /** Пакет без IPv4-заголовка не вызывает ошибки (FR-03). */
    public Optional<PacketInfo> parse(Packet packet) {
        IpV4Packet ip = packet.get(IpV4Packet.class);
        if (ip == null) {
            return Optional.empty();
        }
        IpV4Packet.IpV4Header h = ip.getHeader();
        return Optional.of(new PacketInfo(
                h.getSrcAddr().getHostAddress(),
                h.getDstAddr().getHostAddress(),
                extractProtocol(packet, h.getProtocol()),
                ip.length(),
                Instant.now()));
    }

    private String extractProtocol(Packet packet, IpNumber transport) {
        return detectors.stream()
                .map(d -> d.detect(packet))
                .flatMap(Optional::stream)
                .findFirst()                       // первый подошедший детектор
                .orElseGet(() -> transportName(transport));
    }

    private static String transportName(IpNumber n) {
        if (IpNumber.TCP.equals(n))    return "TCP";
        if (IpNumber.UDP.equals(n))    return "UDP";
        if (IpNumber.ICMPV4.equals(n)) return "ICMP";
        return UNKNOWN;
    }
}
