package ru.mirea.sniffer.parser;

import java.util.Optional;
import org.pcap4j.packet.Packet;

/** Стратегия распознавания одного прикладного протокола. */
public interface ProtocolDetector {
    /** Имя протокола или Optional.empty(), если признаков недостаточно. */
    Optional<String> detect(Packet packet);
}
