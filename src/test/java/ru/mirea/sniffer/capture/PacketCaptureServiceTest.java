package ru.mirea.sniffer.capture;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.lang.reflect.Method;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import ru.mirea.sniffer.model.PacketInfo;
import ru.mirea.sniffer.parser.PacketParser;

/**
 * Тесты фасада захвата. Часть тестов обращается к настоящей libpcap/Npcap и
 * пропускается (Assumptions), если библиотека или сетевые интерфейсы недоступны.
 */
class PacketCaptureServiceTest {
    private static List<String> interfaces = List.of();
    private static boolean pcapAvailable;

    private final PacketCaptureService service =
            new PacketCaptureService(new PacketParser(List.of()));

    @BeforeAll
    static void detectPcap() {
        try {
            interfaces = PacketCaptureService.listInterfaces();
            pcapAvailable = true;
        } catch (Throwable t) {                 // нет libpcap/Npcap
            pcapAvailable = false;
        }
    }

    @AfterEach
    void tearDown() {
        service.close();
    }

    private static PacketInfo packet(String src) {
        return new PacketInfo(src, "2.2.2.2", "TCP", 10, Instant.now());
    }

    /** publish() приватный и вызывается потоком захвата; вызываем его напрямую. */
    private void publish(PacketInfo info) throws Exception {
        Method m = PacketCaptureService.class.getDeclaredMethod("publish", PacketInfo.class);
        m.setAccessible(true);
        m.invoke(service, info);
    }

    private String firstInterface() {
        assumeTrue(pcapAvailable, "libpcap/Npcap недоступна");
        assumeTrue(!interfaces.isEmpty(), "нет сетевых интерфейсов");
        return interfaces.get(0);
    }

    // ---------- Наблюдатель: addObserver / removeObserver ----------
    @Test
    void observerReceivesPublishedPacket() throws Exception {
        List<PacketInfo> got = new ArrayList<>();
        service.addObserver(got::add);
        PacketInfo p = packet("1.1.1.1");
        publish(p);
        assertEquals(List.of(p), got);
    }

    @Test
    void allObserversReceivePacket() throws Exception {
        List<String> log = new ArrayList<>();
        service.addObserver(p -> log.add("a"));
        service.addObserver(p -> log.add("b"));
        publish(packet("1.1.1.1"));
        assertEquals(List.of("a", "b"), log);
    }

    @Test
    void removedObserverGetsNothing() throws Exception {
        List<PacketInfo> got = new ArrayList<>();
        PacketObserver o = got::add;
        service.addObserver(o);
        service.removeObserver(o);
        publish(packet("1.1.1.1"));
        assertTrue(got.isEmpty());
    }

    @Test
    void removingUnknownObserverIsHarmless() {
        assertDoesNotThrow(() -> service.removeObserver(p -> { }));
    }

    @Test
    void nullObserverIsRejected() {
        assertThrows(NullPointerException.class, () -> service.addObserver(null));
    }

    @Test
    void failingObserverDoesNotStopOthers() throws Exception {
        List<PacketInfo> got = new ArrayList<>();
        service.addObserver(p -> { throw new IllegalStateException("сбой подписчика"); });
        service.addObserver(got::add);
        publish(packet("1.1.1.1"));
        assertEquals(1, got.size());
    }

    @Test
    void packetsAreDeliveredInPublishOrder() throws Exception {
        List<String> got = new ArrayList<>();
        service.addObserver(p -> got.add(p.srcIp()));
        publish(packet("1.1.1.1"));
        publish(packet("2.2.2.2"));
        publish(packet("3.3.3.3"));
        assertEquals(List.of("1.1.1.1", "2.2.2.2", "3.3.3.3"), got);
    }

    @Test
    void publishWithoutObserversIsHarmless() {
        assertDoesNotThrow(() -> publish(packet("1.1.1.1")));
    }

    // ---------- onError ----------
    @Test
    void errorHandlerCanBeSetAndReplaced() {
        assertDoesNotThrow(() -> {
            service.onError(e -> { });
            service.onError(e -> { });
        });
    }

    // ---------- listInterfaces ----------
    @Test
    void listInterfacesReturnsNonNullList() throws Exception {
        assumeTrue(pcapAvailable, "libpcap/Npcap недоступна");
        assertNotNull(PacketCaptureService.listInterfaces());
    }

    @Test
    void interfaceNamesAreNotBlank() {
        assumeTrue(pcapAvailable, "libpcap/Npcap недоступна");
        for (String n : interfaces) {
            assertFalse(n == null || n.isBlank());
        }
    }

    @Test
    void interfaceNamesAreUnique() {
        assumeTrue(pcapAvailable, "libpcap/Npcap недоступна");
        assertEquals(interfaces.size(), interfaces.stream().distinct().count());
    }

    @Test
    void repeatedListingGivesSameInterfaces() throws Exception {
        assumeTrue(pcapAvailable, "libpcap/Npcap недоступна");
        assertEquals(interfaces, PacketCaptureService.listInterfaces());
    }

    @Test
    void listIsImmutableCopy() throws Exception {
        assumeTrue(pcapAvailable, "libpcap/Npcap недоступна");
        assertThrows(UnsupportedOperationException.class,
                () -> PacketCaptureService.listInterfaces().add("x"));
    }

    // ---------- open ----------
    @Test
    void openUnknownInterfaceThrowsCaptureException() {
        assumeTrue(pcapAvailable, "libpcap/Npcap недоступна");
        assertThrows(CaptureException.class, () -> service.open("no-such-interface-0"));
    }

    @Test
    void openErrorMessageNamesInterface() {
        assumeTrue(pcapAvailable, "libpcap/Npcap недоступна");
        CaptureException e = assertThrows(CaptureException.class,
                () -> service.open("no-such-interface-1"));
        assertTrue(e.getMessage().contains("no-such-interface-1"));
    }

    @Test
    void openErrorKeepsCause() {
        assumeTrue(pcapAvailable, "libpcap/Npcap недоступна");
        CaptureException e = assertThrows(CaptureException.class,
                () -> service.open("no-such-interface-2"));
        assertNotNull(e.getCause());
    }

    @Test
    void openExistingInterfaceSucceeds() {
        String name = firstInterface();
        assertDoesNotThrow(() -> service.open(name));
    }

    @Test
    void reopeningSameInterfaceIsAllowed() {
        String name = firstInterface();
        assertDoesNotThrow(() -> {
            service.open(name);
            service.open(name);
        });
    }

    @Test
    void openAfterFailureStillWorks() {
        String name = firstInterface();
        assertThrows(CaptureException.class, () -> service.open("no-such-interface-3"));
        assertDoesNotThrow(() -> service.open(name));
    }

    // ---------- start / stop / close ----------
    @Test
    void startAndStopCapture() {
        String name = firstInterface();
        assertDoesNotThrow(() -> {
            service.open(name);
            service.start();
            service.stop();
        });
    }

    @Test
    void stopWithoutOpenIsHarmless() {
        assertDoesNotThrow(service::stop);
    }

    @Test
    void stopTwiceIsHarmless() {
        String name = firstInterface();
        assertDoesNotThrow(() -> {
            service.open(name);
            service.start();
            service.stop();
            service.stop();
        });
    }

    @Test
    void closeWithoutOpenIsHarmless() {
        assertDoesNotThrow(service::close);
    }

    @Test
    void closeIsIdempotent() {
        String name = firstInterface();
        assertDoesNotThrow(() -> {
            service.open(name);
            service.close();
            service.close();
        });
    }

    @Test
    void stopAfterCloseIsHarmless() {
        String name = firstInterface();
        assertDoesNotThrow(() -> {
            service.open(name);
            service.close();
            service.stop();
        });
    }

    @Test
    void restartAfterStopWorks() {
        String name = firstInterface();
        assertDoesNotThrow(() -> {
            service.open(name);
            service.start();
            service.stop();
            service.start();
            service.stop();
        });
    }
}
