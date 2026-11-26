package ru.mirea.sniffer.capture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static ru.mirea.sniffer.testutil.TestPackets.tcp;
import static ru.mirea.sniffer.testutil.TestPackets.udp;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.UnknownPacket;
import ru.mirea.sniffer.model.PacketInfo;
import ru.mirea.sniffer.parser.DnsDetector;
import ru.mirea.sniffer.parser.HttpDetector;
import ru.mirea.sniffer.parser.PacketParser;

class PcapListenerAdapterTest {
    private final List<PacketInfo> received = new ArrayList<>();
    private final PcapListenerAdapter adapter = new PcapListenerAdapter(
            new PacketParser(List.of(new DnsDetector(), new HttpDetector())),
            received::add);

    @Test
    void forwardsParsedIpv4PacketToSink() {
        adapter.gotPacket(udp(40000, 53));
        assertEquals(1, received.size());
        assertEquals("DNS", received.get(0).protocol());
        assertEquals("10.0.0.1", received.get(0).srcIp());
    }

    @Test
    void dropsPacketsWithoutIpv4Header() throws Exception {
        Packet junk = UnknownPacket.newPacket(new byte[] {1, 2, 3}, 0, 3);
        adapter.gotPacket(junk);
        assertTrue(received.isEmpty());
    }

    @Test
    void preservesOrderOfPackets() {
        adapter.gotPacket(tcp(50000, 80));
        adapter.gotPacket(tcp(50000, 443));
        assertEquals(List.of("HTTP", "TCP"),
                received.stream().map(PacketInfo::protocol).toList());
    }
}
