package ru.mirea.sniffer.parser;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static ru.mirea.sniffer.testutil.TestPackets.icmp;
import static ru.mirea.sniffer.testutil.TestPackets.ipv4;
import static ru.mirea.sniffer.testutil.TestPackets.junk;
import static ru.mirea.sniffer.testutil.TestPackets.other;
import static ru.mirea.sniffer.testutil.TestPackets.tcp;
import static ru.mirea.sniffer.testutil.TestPackets.udp;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.pcap4j.packet.Packet;
import ru.mirea.sniffer.model.PacketInfo;

class PacketParserTest {
    private final PacketParser parser =
            new PacketParser(List.of(new DnsDetector(), new HttpDetector()));

    private String protocolOf(Packet p) {
        return parser.parse(p).map(PacketInfo::protocol).orElse("-");
    }

    // ---------- parse: протоколы ----------
    @Test
    void recognizesDnsOverUdp() {
        assertEquals("DNS", protocolOf(udp(40000, 53)));
    }

    @Test
    void recognizesHttpOverTcp() {
        assertEquals("HTTP", protocolOf(tcp(51000, 80)));
        assertEquals("HTTP", protocolOf(tcp(51000, 8080)));
    }

    @Test
    void fallsBackToTransportProtocol() {
        assertEquals("TCP", protocolOf(tcp(51000, 443)));
        assertEquals("UDP", protocolOf(udp(40000, 5000)));
        assertEquals("ICMP", protocolOf(icmp()));
    }

    @Test
    void unknownIpProtocolIsMarkedUnknown() {
        assertEquals(PacketParser.UNKNOWN, protocolOf(other(47)));
    }

    @ParameterizedTest
    @CsvSource({"6,51000,443,TCP", "6,51000,80,HTTP", "17,1,53,DNS", "17,1,9999,UDP",
            "1,0,0,ICMP", "47,0,0,Неизвестный", "50,0,0,Неизвестный"})
    void protocolTable(int proto, int src, int dst, String expected) {
        int l4 = proto == 6 ? 20 : 8;
        assertEquals(expected, protocolOf(ipv4(proto, src, dst, l4)));
    }

    // ---------- parse: поля ----------
    @Test
    void extractsAddressesAndSize() {
        PacketInfo info = parser.parse(udp(40000, 53)).orElseThrow();
        assertEquals("10.0.0.1", info.srcIp());
        assertEquals("10.0.0.2", info.dstIp());
        assertEquals(28, info.size());
    }

    @Test
    void sizeIncludesTcpHeader() {
        assertEquals(40, parser.parse(tcp(1, 2)).orElseThrow().size());
    }

    @Test
    void timestampIsCloseToNow() {
        Instant before = Instant.now();
        Instant ts = parser.parse(tcp(1, 2)).orElseThrow().timestamp();
        assertNotNull(ts);
        assertTrue(Duration.between(before, ts).abs().getSeconds() < 5);
    }

    // ---------- parse: ошибки ----------
    @Test
    void nonIpv4PacketIsIgnoredWithoutException() {
        assertEquals(Optional.empty(), parser.parse(junk()));
    }

    @Test
    void parserWithoutDetectorsUsesTransportNames() {
        PacketParser plain = new PacketParser(List.of());
        assertEquals("UDP", plain.parse(udp(1, 53)).orElseThrow().protocol());
        assertEquals("TCP", plain.parse(tcp(1, 80)).orElseThrow().protocol());
    }

    // ---------- приоритет детекторов ----------
    @Test
    void detectorOrderSetsPriority() {
        ProtocolDetector always = p -> Optional.of("FIRST");
        PacketParser custom = new PacketParser(List.of(always, new DnsDetector()));
        assertEquals("FIRST", custom.parse(udp(1, 53)).orElseThrow().protocol());
    }

    @Test
    void laterDetectorIsUsedWhenEarlierDoesNotMatch() {
        ProtocolDetector never = p -> Optional.empty();
        PacketParser custom = new PacketParser(List.of(never, new DnsDetector()));
        assertEquals("DNS", custom.parse(udp(1, 53)).orElseThrow().protocol());
    }

    @Test
    void detectorListIsCopiedAtConstruction() {
        List<ProtocolDetector> list = new ArrayList<>();
        PacketParser p = new PacketParser(list);
        list.add(x -> Optional.of("LATE"));
        assertEquals("UDP", p.parse(udp(1, 2)).orElseThrow().protocol());
    }

    @Test
    void unknownConstantIsHumanReadable() {
        assertEquals("Неизвестный", PacketParser.UNKNOWN);
    }
}
