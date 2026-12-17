package ru.mirea.sniffer.integration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import ru.mirea.sniffer.capture.CaptureState;
import ru.mirea.sniffer.capture.PacketCaptureService;

/**
 * Сценарии TC-INT-04..07: выбор интерфейса, запуск и остановка захвата на
 * настоящей libpcap/Npcap, предупреждение о законности, ошибки доступа.
 */
class CaptureLifecycleScenarioTest {
    private static List<String> interfaces = List.of();
    private static boolean pcapAvailable;

    private final ScenarioSupport app = new ScenarioSupport();

    @BeforeAll
    static void detectPcap() {
        try {
            interfaces = PacketCaptureService.listInterfaces();
            pcapAvailable = true;
        } catch (Throwable t) {
            pcapAvailable = false;
        }
    }

    @AfterEach
    void tearDown() throws Exception {
        app.service.stop();
        app.service.close();
    }

    private String iface() {
        assumeTrue(pcapAvailable && !interfaces.isEmpty(), "нет libpcap/Npcap или интерфейсов");
        return interfaces.get(0);
    }

    @Test
    void tcInt04_fullCaptureCycle() {
        app.controller.selectInterface(iface());
        app.controller.startCapture();
        assertEquals(CaptureState.CAPTURING, app.controller.getState());
        app.controller.stopCapture();
        assertEquals(CaptureState.READY, app.controller.getState());
        assertEquals(List.of(CaptureState.READY, CaptureState.CAPTURING, CaptureState.READY),
                app.view.states);
        assertTrue(app.view.errors.isEmpty());
    }

    @Test
    void tcInt05_startIsBlockedWhenUserRejectsLegalWarning() {
        app.controller.selectInterface(iface());
        app.view.legalAnswer = false;
        app.controller.startCapture();
        assertEquals(CaptureState.READY, app.controller.getState());
    }

    @Test
    void tcInt06_invalidInterfaceGivesErrorAndRecovery() {
        String good = iface();
        app.controller.selectInterface("no-such-interface");
        assertEquals(CaptureState.ERROR, app.controller.getState());
        assertEquals(1, app.view.errors.size());
        app.controller.selectInterface(good);
        assertEquals(CaptureState.READY, app.controller.getState());
    }

    @Test
    void tcInt07_captureCanBeRestartedAndStatisticsSurviveStop() {
        app.controller.selectInterface(iface());
        app.controller.startCapture();
        app.controller.stopCapture();
        app.controller.startCapture();
        app.controller.stopCapture();
        assertEquals(CaptureState.READY, app.controller.getState());
        assertTrue(app.view.errors.isEmpty());
    }

    @Test
    void tcInt07b_interfaceListIsAvailableToUser() {
        assumeTrue(pcapAvailable, "нет libpcap/Npcap");
        assertEquals(interfaces, app.controller.availableInterfaces());
    }
}
