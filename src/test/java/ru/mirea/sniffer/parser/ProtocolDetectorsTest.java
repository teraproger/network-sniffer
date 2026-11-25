package ru.mirea.sniffer.parser;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static ru.mirea.sniffer.testutil.TestPackets.tcp;
import static ru.mirea.sniffer.testutil.TestPackets.udp;

import java.util.Optional;
import org.junit.jupiter.api.Test;

class ProtocolDetectorsTest {
    private final DnsDetector dns = new DnsDetector();
    private final HttpDetector http = new HttpDetector();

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
    void httpMatchesPorts80And8080OfTcp() {
        assertEquals(Optional.of("HTTP"), http.detect(tcp(50000, 80)));
        assertEquals(Optional.of("HTTP"), http.detect(tcp(8080, 50000)));
    }

    @Test
    void httpIgnoresOtherTcpPortsAndUdp() {
        assertTrue(http.detect(tcp(50000, 443)).isEmpty());
        assertTrue(http.detect(udp(50000, 80)).isEmpty());
    }
}
