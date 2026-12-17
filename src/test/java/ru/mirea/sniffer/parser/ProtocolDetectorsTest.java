package ru.mirea.sniffer.parser;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static ru.mirea.sniffer.testutil.TestPackets.icmp;
import static ru.mirea.sniffer.testutil.TestPackets.junk;
import static ru.mirea.sniffer.testutil.TestPackets.tcp;
import static ru.mirea.sniffer.testutil.TestPackets.udp;

import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class ProtocolDetectorsTest {
    private final DnsDetector dns = new DnsDetector();
    private final HttpDetector http = new HttpDetector();

    // ---------- DnsDetector.detect ----------
    @Test
    void dnsMatchesEitherPortOfUdp() {
        assertEquals(Optional.of("DNS"), dns.detect(udp(53, 40000)));   // ответ сервера
        assertEquals(Optional.of("DNS"), dns.detect(udp(40000, 53)));   // запрос клиента
    }

    @Test
    void dnsIgnoresOtherUdpPortsAndTcp() {
        assertTrue(dns.detect(udp(1234, 5678)).isEmpty());
        assertTrue(dns.detect(tcp(40000, 53)).isEmpty());
    }

    @Test
    void dnsMatchesWhenBothPortsAre53() {
        assertEquals(Optional.of("DNS"), dns.detect(udp(53, 53)));
    }

    @Test
    void dnsIgnoresIcmp() {
        assertTrue(dns.detect(icmp()).isEmpty());
    }

    @Test
    void dnsIgnoresNonIpPacket() {
        assertTrue(dns.detect(junk()).isEmpty());
    }

    @ParameterizedTest
    @ValueSource(ints = {52, 54, 5353, 0, 530})
    void dnsIgnoresNeighbouringPorts(int port) {
        assertTrue(dns.detect(udp(port, port)).isEmpty());
    }

    // ---------- HttpDetector.detect ----------
    @Test
    void httpMatchesPorts80And8080OfTcp() {
        assertEquals(Optional.of("HTTP"), http.detect(tcp(50000, 80)));
        assertEquals(Optional.of("HTTP"), http.detect(tcp(8080, 50000)));
    }

    @Test
    void httpIgnoresOtherTcpPortsAndUdp() {
        assertTrue(http.detect(tcp(50000, 443)).isEmpty());
        assertTrue(http.detect(udp(50000, 80)).isEmpty());
    }

    @Test
    void httpMatchesSourcePort80() {
        assertEquals(Optional.of("HTTP"), http.detect(tcp(80, 51234)));
    }

    @Test
    void httpMatchesDestinationPort8080() {
        assertEquals(Optional.of("HTTP"), http.detect(tcp(51234, 8080)));
    }

    @Test
    void httpIgnoresIcmp() {
        assertTrue(http.detect(icmp()).isEmpty());
    }

    @Test
    void httpIgnoresNonIpPacket() {
        assertTrue(http.detect(junk()).isEmpty());
    }

    @ParameterizedTest
    @ValueSource(ints = {81, 443, 8000, 8081, 0})
    void httpIgnoresOtherPorts(int port) {
        assertTrue(http.detect(tcp(port, port)).isEmpty());
    }
}
