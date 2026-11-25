package ru.mirea.sniffer.parser;

import java.util.Optional;
import java.util.Set;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;

/** HTTP: TCP-пакет, у которого один из портов равен 80 или 8080. */
public final class HttpDetector implements ProtocolDetector {
    private static final Set<Integer> HTTP_PORTS = Set.of(80, 8080);

    @Override
    public Optional<String> detect(Packet packet) {
        TcpPacket tcp = packet.get(TcpPacket.class);
        if (tcp == null) {
            return Optional.empty();
        }
        TcpPacket.TcpHeader h = tcp.getHeader();
        boolean http = HTTP_PORTS.contains(h.getSrcPort().valueAsInt())
                    || HTTP_PORTS.contains(h.getDstPort().valueAsInt());
        return http ? Optional.of("HTTP") : Optional.empty();
    }
}
