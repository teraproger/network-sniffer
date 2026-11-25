package ru.mirea.sniffer.parser;

import java.util.Optional;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.UdpPacket;

/** DNS: UDP-пакет, у которого один из портов равен 53. */
public final class DnsDetector implements ProtocolDetector {
    private static final int DNS_PORT = 53;

    @Override
    public Optional<String> detect(Packet packet) {
        UdpPacket udp = packet.get(UdpPacket.class);
        if (udp == null) {
            return Optional.empty();
        }
        UdpPacket.UdpHeader h = udp.getHeader();
        boolean dns = h.getSrcPort().valueAsInt() == DNS_PORT
                   || h.getDstPort().valueAsInt() == DNS_PORT;
        return dns ? Optional.of("DNS") : Optional.empty();
    }
}
