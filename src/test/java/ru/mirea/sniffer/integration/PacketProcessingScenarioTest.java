package ru.mirea.sniffer.integration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static ru.mirea.sniffer.testutil.TestPackets.icmp;
import static ru.mirea.sniffer.testutil.TestPackets.junk;
import static ru.mirea.sniffer.testutil.TestPackets.other;
import static ru.mirea.sniffer.testutil.TestPackets.tcp;
import static ru.mirea.sniffer.testutil.TestPackets.udp;

import java.lang.reflect.Method;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.pcap4j.packet.Packet;
import ru.mirea.sniffer.model.ProtocolStatistics;
import ru.mirea.sniffer.model.PacketInfo;

/**
 * Сценарии TC-INT-01..03: путь пакета от адаптера pcap4j через парсер, сервис
 * захвата (наблюдатели) и контроллер до таблиц представления.
 */
class PacketProcessingScenarioTest {
    private final ScenarioSupport app = new ScenarioSupport();

    /** Имитирует поток захвата: пакет pcap4j → адаптер → publish() сервиса. */
    private void capture(Packet packet) throws Exception {
        app.parser.parse(packet).ifPresent(info -> {
            try {
                Method m = ru.mirea.sniffer.capture.PacketCaptureService.class
                        .getDeclaredMethod("publish", PacketInfo.class);
                m.setAccessible(true);
                m.invoke(app.service, info);
            } catch (ReflectiveOperationException e) {
                throw new IllegalStateException(e);
            }
        });
    }

    private long packetsOf(String protocol) {
        return app.view.protocols.stream().filter(p -> p.getProtocol().equals(protocol))
                .mapToLong(ProtocolStatistics::getPacketCount).sum();
    }

    @Test
    void tcInt01_mixedTrafficIsClassifiedAndCounted() throws Exception {
        capture(tcp(50000, 80));       // HTTP
        capture(tcp(50000, 443));      // TCP
        capture(udp(50000, 53));       // DNS
        capture(udp(50000, 5000));     // UDP
        capture(icmp());               // ICMP
        capture(other(47));            // Неизвестный
        app.controller.refreshUi();

        assertEquals(6, app.view.packets);
        assertEquals(1, packetsOf("HTTP"));
        assertEquals(1, packetsOf("TCP"));
        assertEquals(1, packetsOf("DNS"));
        assertEquals(1, packetsOf("UDP"));
        assertEquals(1, packetsOf("ICMP"));
        assertEquals(1, packetsOf("Неизвестный"));
        assertEquals(6, app.view.protocols.size());
    }

    @Test
    void tcInt02_nonIpv4PacketsAreIgnored() throws Exception {
        capture(junk());
        capture(tcp(1, 80));
        capture(junk());
        app.controller.refreshUi();
        assertEquals(1, app.view.packets);
        assertEquals(2, app.view.ips.size());          // 10.0.0.1 и 10.0.0.2
    }

    @Test
    void tcInt03_addressesAndBytesAreAccumulatedPerHost() throws Exception {
        capture(tcp(1, 80));           // 40 байт
        capture(udp(1, 53));           // 28 байт
        app.controller.refreshUi();
        assertEquals(68, app.view.bytes);
        assertTrue(app.view.ips.stream().allMatch(ip -> ip.getPacketCount() == 2));
        assertTrue(app.view.ips.stream().allMatch(ip -> ip.getByteCount() == 68));
    }

    @Test
    void tcInt03b_packetsFromCaptureThreadAreVisibleToUiRefresh() throws Exception {
        CountDownLatch done = new CountDownLatch(1);
        Thread producer = new Thread(() -> {
            try {
                for (int i = 0; i < 500; i++) {
                    capture(tcp(1000 + i, 80));
                }
            } catch (Exception e) {
                throw new IllegalStateException(e);
            } finally {
                done.countDown();
            }
        });
        producer.start();
        for (int i = 0; i < 50; i++) {
            app.controller.refreshUi();                 // UI читает во время захвата
        }
        assertTrue(done.await(20, TimeUnit.SECONDS));
        app.controller.refreshUi();
        assertEquals(500, app.view.packets);
        assertEquals(List.of(), app.view.errors);
    }
}
