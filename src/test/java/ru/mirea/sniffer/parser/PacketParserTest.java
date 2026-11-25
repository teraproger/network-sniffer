package ru.mirea.sniffer.parser;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.UnknownPacket;
import ru.mirea.sniffer.model.PacketInfo;

class PacketParserTest {
    private final PacketParser parser =
            new PacketParser(List.of(new DnsDetector(), new HttpDetector()));

    /** Собирает «сырой» IPv4-пакет с минимальным заголовком транспортного уровня. */
    private static Packet ipv4(int proto, int srcPort, int dstPort, int l4len) throws Exception {
        int total = 20 + l4len;
        byte[] b = new byte[total];
        b[0] = 0x45;
        b[2] = (byte) (total >> 8);
        b[3] = (byte) total;
        b[8] = 64;
        b[9] = (byte) proto;
        b[12] = 10; b[15] = 1;                 // 10.0.0.1
        b[16] = 10; b[19] = 2;                 // 10.0.0.2
        b[20] = (byte) (srcPort >> 8);
        b[21] = (byte) srcPort;
        b[22] = (byte) (dstPort >> 8);
        b[23] = (byte) dstPort;
        if (proto == 17) {
            b[25] = (byte) l4len;              // длина UDP
        }
        if (proto == 6) {
            b[32] = 0x50;                      // смещение данных TCP = 5
        }
        return IpV4Packet.newPacket(b, 0, b.length);
    }

    private String protocolOf(Packet p) {
        return parser.parse(p).map(PacketInfo::protocol).orElse("-");
    }

    @Test
    void recognizesDnsOverUdp() throws Exception {
        assertEquals("DNS", protocolOf(ipv4(17, 40000, 53, 8)));
    }

    @Test
    void recognizesHttpOverTcp() throws Exception {
        assertEquals("HTTP", protocolOf(ipv4(6, 51000, 80, 20)));
        assertEquals("HTTP", protocolOf(ipv4(6, 51000, 8080, 20)));
    }

    @Test
    void fallsBackToTransportProtocol() throws Exception {
        assertEquals("TCP", protocolOf(ipv4(6, 51000, 443, 20)));
        assertEquals("UDP", protocolOf(ipv4(17, 40000, 5000, 8)));
        assertEquals("ICMP", protocolOf(ipv4(1, 0, 0, 8)));
    }

    @Test
    void unknownIpProtocolIsMarkedUnknown() throws Exception {
        assertEquals(PacketParser.UNKNOWN, protocolOf(ipv4(47, 0, 0, 8)));
    }

    @Test
    void extractsAddressesAndSize() throws Exception {
        PacketInfo info = parser.parse(ipv4(17, 40000, 53, 8)).orElseThrow();
        assertEquals("10.0.0.1", info.srcIp());
        assertEquals("10.0.0.2", info.dstIp());
        assertEquals(28, info.size());
    }

    @Test
    void nonIpv4PacketIsIgnoredWithoutException() throws Exception {
        Packet junk = UnknownPacket.newPacket(new byte[] {1, 2, 3}, 0, 3);
        assertEquals(Optional.empty(), parser.parse(junk));
    }

    @Test
    void detectorOrderSetsPriority() throws Exception {
        ProtocolDetector always = p -> Optional.of("FIRST");
        PacketParser custom = new PacketParser(List.of(always, new DnsDetector()));
        assertTrue(custom.parse(ipv4(17, 1, 53, 8)).isPresent());
        assertEquals("FIRST", custom.parse(ipv4(17, 1, 53, 8)).orElseThrow().protocol());
    }
}
