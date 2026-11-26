package ru.mirea.sniffer.capture;

import java.util.function.Consumer;
import org.pcap4j.core.PacketListener;
import org.pcap4j.packet.Packet;
import ru.mirea.sniffer.model.PacketInfo;
import ru.mirea.sniffer.parser.PacketParser;

/** Адаптирует интерфейс pcap4j PacketListener к доменной модели приложения. */
final class PcapListenerAdapter implements PacketListener {
    private final PacketParser parser;
    private final Consumer<PacketInfo> sink;

    PcapListenerAdapter(PacketParser parser, Consumer<PacketInfo> sink) {
        this.parser = parser;
        this.sink = sink;
    }

    @Override
    public void gotPacket(Packet packet) {        // вызывает поток pcap4j
        parser.parse(packet).ifPresent(sink);
    }
}
