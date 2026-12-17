package ru.mirea.sniffer.capture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static ru.mirea.sniffer.testutil.TestPackets.icmp;
import static ru.mirea.sniffer.testutil.TestPackets.junk;
import static ru.mirea.sniffer.testutil.TestPackets.other;
import static ru.mirea.sniffer.testutil.TestPackets.tcp;
import static ru.mirea.sniffer.testutil.TestPackets.udp;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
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
    void dropsPacketsWithoutIpv4Header() {
        adapter.gotPacket(junk());
        assertTrue(received.isEmpty());
    }

    @Test
    void preservesOrderOfPackets() {
        adapter.gotPacket(tcp(50000, 80));
        adapter.gotPacket(tcp(50000, 443));
        assertEquals(List.of("HTTP", "TCP"),
                received.stream().map(PacketInfo::protocol).toList());
    }

    @Test
    void forwardsIcmp() {
        adapter.gotPacket(icmp());
        assertEquals("ICMP", received.get(0).protocol());
    }

    @Test
    void unknownIpProtocolIsForwardedAsUnknown() {
        adapter.gotPacket(other(47));
        assertEquals(PacketParser.UNKNOWN, received.get(0).protocol());
    }

    @Test
    void junkBetweenValidPacketsIsSkipped() {
        adapter.gotPacket(tcp(1, 80));
        adapter.gotPacket(junk());
        adapter.gotPacket(udp(1, 53));
        assertEquals(2, received.size());
    }

    @Test
    void sinkReceivesSizeOfPacket() {
        adapter.gotPacket(udp(1, 2));
        assertEquals(28, received.get(0).size());
    }

    @Test
    void emptySinkDoesNotBreakAdapter() {
        PcapListenerAdapter a = new PcapListenerAdapter(new PacketParser(List.of()), p -> { });
        a.gotPacket(tcp(1, 2));          // не должно бросать исключений
    }
}
