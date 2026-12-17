package ru.mirea.sniffer.controller;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import ru.mirea.sniffer.capture.CaptureState;
import ru.mirea.sniffer.capture.PacketCaptureService;
import ru.mirea.sniffer.export.CsvExporter;
import ru.mirea.sniffer.model.IpStatistics;
import ru.mirea.sniffer.model.PacketInfo;
import ru.mirea.sniffer.model.ProtocolStatistics;
import ru.mirea.sniffer.model.StatisticsSnapshot;
import ru.mirea.sniffer.model.TimeIntervalStatistics;
import ru.mirea.sniffer.model.TopMetric;
import ru.mirea.sniffer.parser.PacketParser;
import ru.mirea.sniffer.stats.FilterService;
import ru.mirea.sniffer.stats.StatisticsService;

/** Контроллер проверяется на фиктивном представлении: JavaFX-тулкит не нужен. */
class CaptureControllerTest {

    static final class FakeView implements CaptureView {
        final List<String> errors = new ArrayList<>();
        final List<CaptureState> states = new ArrayList<>();
        List<IpStatistics> ips = List.of();
        List<ProtocolStatistics> protocols = List.of();
        List<TimeIntervalStatistics> intervals = List.of();
        long packets;
        long bytes;
        int chartUpdates;
        int legalAsked;
        boolean legalAnswer = true;
        CaptureState state;

        @Override public void showError(String message) { errors.add(message); }
        @Override public void showState(CaptureState s) { state = s; states.add(s); }
        @Override public void updateTables(List<IpStatistics> i, List<ProtocolStatistics> p,
                                           List<TimeIntervalStatistics> t) {
            ips = i;
            protocols = p;
            intervals = t;
        }
        @Override public void updateCharts(StatisticsSnapshot snapshot) { chartUpdates++; }
        @Override public void updateCounters(long p, long b) { packets = p; bytes = b; }
        @Override public boolean confirmLegalWarning() {
            legalAsked++;
            return legalAnswer;
        }
    }

    private static List<String> interfaces = List.of();
    private static boolean pcapAvailable;

    private FakeView view;
    private PacketCaptureService service;
    private CaptureController controller;

    @BeforeAll
    static void detectPcap() {
        try {
            interfaces = PacketCaptureService.listInterfaces();
            pcapAvailable = true;
        } catch (Throwable t) {
            pcapAvailable = false;
        }
    }

    @BeforeEach
    void setUp() {
        view = new FakeView();
        service = new PacketCaptureService(new PacketParser(List.of()));
        controller = new CaptureController(service,
                new StatisticsService(), new FilterService(), new CsvExporter(), view);
        Instant now = Instant.now();
        controller.onPacketCaptured(new PacketInfo("1.1.1.1", "2.2.2.2", "TCP", 100, now));
        controller.onPacketCaptured(new PacketInfo("3.3.3.3", "2.2.2.2", "DNS", 40, now));
    }

    @AfterEach
    void tearDown() throws Exception {
        service.stop();
        service.close();
    }

    private String realInterface() {
        assumeTrue(pcapAvailable, "libpcap/Npcap недоступна");
        assumeTrue(!interfaces.isEmpty(), "нет сетевых интерфейсов");
        return interfaces.get(0);
    }

    // ---------- selectInterface ----------
    @Test
    void selectNullIsIgnored() {
        controller.selectInterface(null);
        assertEquals(CaptureState.IDLE, controller.getState());
        assertTrue(view.errors.isEmpty());
    }

    @Test
    void selectBlankIsIgnored() {
        controller.selectInterface("   ");
        assertEquals(CaptureState.IDLE, controller.getState());
        assertNull(controller.getSelectedInterface());
    }

    @Test
    void selectValidInterfaceMakesStateReady() {
        String name = realInterface();
        controller.selectInterface(name);
        assertEquals(CaptureState.READY, controller.getState());
        assertEquals(name, controller.getSelectedInterface());
        assertEquals(CaptureState.READY, view.state);
    }

    @Test
    void selectUnknownInterfaceLeadsToErrorState() {
        assumeTrue(pcapAvailable, "libpcap/Npcap недоступна");
        controller.selectInterface("no-such-interface");
        assertEquals(CaptureState.ERROR, controller.getState());
        assertEquals(1, view.errors.size());
        assertEquals(CaptureState.ERROR, view.state);
    }

    @Test
    void afterErrorInterfaceCanBeSelectedAgain() {
        String name = realInterface();
        controller.selectInterface("no-such-interface");
        controller.selectInterface(name);
        assertEquals(CaptureState.READY, controller.getState());
    }

    @Test
    void interfaceCannotBeChangedWhileCapturing() {
        String name = realInterface();
        controller.selectInterface(name);
        controller.startCapture();
        controller.selectInterface(name);
        assertEquals(CaptureState.CAPTURING, controller.getState());
        assertEquals(1, view.errors.size());
    }

    @Test
    void reselectingInterfaceKeepsStateReady() {
        String name = realInterface();
        controller.selectInterface(name);
        controller.selectInterface(name);
        assertEquals(CaptureState.READY, controller.getState());
    }

    // ---------- startCapture ----------
    @Test
    void startWithoutInterfaceShowsErrorAndKeepsState() {
        controller.startCapture();
        assertEquals(1, view.errors.size());
        assertEquals(CaptureState.IDLE, controller.getState());
    }

    @Test
    void startAsksLegalWarningAndStartsCapture() {
        controller.selectInterface(realInterface());
        controller.startCapture();
        assertEquals(1, view.legalAsked);
        assertEquals(CaptureState.CAPTURING, controller.getState());
    }

    @Test
    void declinedLegalWarningDoesNotStartCapture() {
        controller.selectInterface(realInterface());
        view.legalAnswer = false;
        controller.startCapture();
        assertEquals(CaptureState.READY, controller.getState());
    }

    @Test
    void legalWarningIsAskedAgainAfterDecline() {
        controller.selectInterface(realInterface());
        view.legalAnswer = false;
        controller.startCapture();
        view.legalAnswer = true;
        controller.startCapture();
        assertEquals(2, view.legalAsked);
        assertEquals(CaptureState.CAPTURING, controller.getState());
    }

    @Test
    void legalWarningIsNotRepeatedAfterAcknowledgement() {
        controller.selectInterface(realInterface());
        controller.startCapture();
        controller.stopCapture();
        controller.startCapture();
        assertEquals(1, view.legalAsked);
    }

    @Test
    void startWhileCapturingShowsError() {
        controller.selectInterface(realInterface());
        controller.startCapture();
        controller.startCapture();
        assertEquals(1, view.errors.size());
    }

    // ---------- stopCapture ----------
    @Test
    void stopWithoutCaptureDoesNothing() {
        controller.stopCapture();
        assertEquals(CaptureState.IDLE, controller.getState());
        assertTrue(view.states.isEmpty());
    }

    @Test
    void stopReturnsToReady() {
        controller.selectInterface(realInterface());
        controller.startCapture();
        controller.stopCapture();
        assertEquals(CaptureState.READY, controller.getState());
        assertEquals(CaptureState.READY, view.state);
    }

    @Test
    void stopKeepsAccumulatedStatistics() {
        controller.selectInterface(realInterface());
        controller.startCapture();
        controller.stopCapture();
        controller.refreshUi();
        assertEquals(2, view.packets);
    }

    @Test
    void stopTwiceIsHarmless() {
        controller.selectInterface(realInterface());
        controller.startCapture();
        controller.stopCapture();
        controller.stopCapture();
        assertEquals(CaptureState.READY, controller.getState());
    }

    @Test
    void viewIsNotifiedOnEveryStateChange() {
        controller.selectInterface(realInterface());
        controller.startCapture();
        controller.stopCapture();
        assertEquals(List.of(CaptureState.READY, CaptureState.CAPTURING, CaptureState.READY),
                view.states);
    }

    // ---------- onPacketCaptured / refreshUi ----------
    @Test
    void refreshShowsCountersAndAllRows() {
        controller.refreshUi();
        assertEquals(2, view.packets);
        assertEquals(140, view.bytes);
        assertEquals(3, view.ips.size());
        assertEquals(2, view.protocols.size());
    }

    @Test
    void refreshUpdatesCharts() {
        controller.refreshUi();
        controller.refreshUi();
        assertEquals(2, view.chartUpdates);
    }

    @Test
    void newPacketAppearsAfterNextRefresh() {
        controller.refreshUi();
        controller.onPacketCaptured(
                new PacketInfo("4.4.4.4", "2.2.2.2", "UDP", 10, Instant.now()));
        controller.refreshUi();
        assertEquals(3, view.packets);
        assertEquals(4, view.ips.size());
    }

    @Test
    void refreshOnEmptyStatisticsGivesZeroes() {
        CaptureController fresh = new CaptureController(service, new StatisticsService(),
                new FilterService(), new CsvExporter(), view);
        fresh.refreshUi();
        assertEquals(0, view.packets);
        assertTrue(view.ips.isEmpty());
        assertTrue(view.intervals.isEmpty());
    }

    @Test
    void ipsAreSortedByBytesByDefault() {
        controller.refreshUi();
        assertEquals("2.2.2.2", view.ips.get(0).getIpAddress());   // 140 байт
        assertEquals("1.1.1.1", view.ips.get(1).getIpAddress());   // 100 байт
    }

    @Test
    void newestIntervalIsFirst() {
        Instant later = Instant.now().plusSeconds(30);
        controller.onPacketCaptured(new PacketInfo("5.5.5.5", "6.6.6.6", "TCP", 1, later));
        controller.refreshUi();
        assertTrue(view.intervals.get(0).getIntervalStart()
                .isAfter(view.intervals.get(1).getIntervalStart()));
    }

    @Test
    void timeRowsAreLimitedTo300() {
        Instant base = Instant.now();
        for (int i = 0; i < 400; i++) {
            controller.onPacketCaptured(
                    new PacketInfo("7.7.7.7", "8.8.8.8", "TCP", 1, base.plusSeconds(i + 10)));
        }
        controller.refreshUi();
        assertEquals(300, view.intervals.size());
    }

    // ---------- applyFilter / clearFilter ----------
    @Test
    void filterAffectsOnlyDisplayNotCounters() {
        controller.applyFilter("1.1.1.1", "DNS");
        assertEquals(1, view.ips.size());
        assertEquals("1.1.1.1", view.ips.get(0).getIpAddress());
        assertEquals(1, view.protocols.size());
        assertEquals(2, view.packets);                      // счётчики прежние
        controller.clearFilter();
        assertEquals(3, view.ips.size());
    }

    @Test
    void ipOnlyFilterKeepsAllProtocols() {
        controller.applyFilter("3.3.3.3", "");
        assertEquals(1, view.ips.size());
        assertEquals(2, view.protocols.size());
    }

    @Test
    void protocolOnlyFilterKeepsAllIps() {
        controller.applyFilter("", "TCP");
        assertEquals(3, view.ips.size());
        assertEquals(1, view.protocols.size());
    }

    @Test
    void filterWithUnknownIpGivesEmptyTable() {
        controller.applyFilter("9.9.9.9", "");
        assertTrue(view.ips.isEmpty());
    }

    @Test
    void nullFilterValuesMeanNoFilter() {
        controller.applyFilter(null, null);
        assertEquals(3, view.ips.size());
    }

    @Test
    void clearFilterRestoresProtocols() {
        controller.applyFilter("", "TCP");
        controller.clearFilter();
        assertEquals(2, view.protocols.size());
    }

    // ---------- setTop ----------
    @Test
    void topByPacketsPutsBusiestIpFirst() {
        controller.setTop(TopMetric.PACKETS, 10);
        assertEquals("2.2.2.2", view.ips.get(0).getIpAddress());
    }

    @Test
    void topNLimitsIpRows() {
        controller.setTop(TopMetric.BYTES, 2);
        assertEquals(2, view.ips.size());
    }

    @Test
    void topNBelowOneIsRaisedToOne() {
        controller.setTop(TopMetric.BYTES, 0);
        assertEquals(1, view.ips.size());
    }

    @Test
    void negativeTopNIsRaisedToOne() {
        controller.setTop(TopMetric.BYTES, -5);
        assertEquals(1, view.ips.size());
    }

    @Test
    void topNLargerThanDataShowsAll() {
        controller.setTop(TopMetric.PACKETS, 1000);
        assertEquals(3, view.ips.size());
    }

    @Test
    void topByBytesWithOneRowShowsLargestVolume() {
        controller.setTop(TopMetric.BYTES, 1);
        assertEquals("2.2.2.2", view.ips.get(0).getIpAddress());
    }

    // ---------- resetStatistics ----------
    @Test
    void resetClearsCountersAndTables() {
        controller.resetStatistics();
        assertEquals(0, view.packets);
        assertEquals(0, view.bytes);
        assertTrue(view.ips.isEmpty());
        assertTrue(view.protocols.isEmpty());
    }

    @Test
    void statisticsCanBeCollectedAgainAfterReset() {
        controller.resetStatistics();
        controller.onPacketCaptured(
                new PacketInfo("1.1.1.1", "2.2.2.2", "TCP", 5, Instant.now()));
        controller.refreshUi();
        assertEquals(1, view.packets);
    }

    @Test
    void resetDoesNotChangeCaptureState() {
        controller.selectInterface(realInterface());
        controller.resetStatistics();
        assertEquals(CaptureState.READY, controller.getState());
    }

    @Test
    void resetKeepsFilterActive() {
        controller.applyFilter("1.1.1.1", "");
        controller.resetStatistics();
        controller.onPacketCaptured(
                new PacketInfo("3.3.3.3", "4.4.4.4", "TCP", 5, Instant.now()));
        controller.refreshUi();
        assertTrue(view.ips.isEmpty());
    }

    @Test
    void resetTwiceIsHarmless() {
        controller.resetStatistics();
        controller.resetStatistics();
        assertEquals(0, view.packets);
    }

    // ---------- exportCsv ----------
    @Test
    void exportIgnoresActiveFilter(@TempDir Path dir) throws IOException {
        controller.applyFilter("1.1.1.1", "TCP");
        Path file = dir.resolve("r.csv");
        controller.exportCsv(file);
        List<String> lines = Files.readAllLines(file);
        assertEquals(1 + 3 + 2, lines.size());              // заголовок + 3 IP + 2 протокола
        assertTrue(view.errors.isEmpty());
    }

    @Test
    void exportErrorIsReportedNotThrown(@TempDir Path dir) {
        controller.exportCsv(dir.resolve("no-such-dir").resolve("r.csv"));
        assertEquals(1, view.errors.size());
    }

    @Test
    void exportErrorMessageMentionsCsv(@TempDir Path dir) {
        controller.exportCsv(dir.resolve("no-such-dir").resolve("r.csv"));
        assertTrue(view.errors.get(0).contains("CSV"));
    }

    @Test
    void exportSortsIpsByBytesDescending(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("r.csv");
        controller.exportCsv(file);
        List<String> lines = Files.readAllLines(file);
        assertTrue(lines.get(1).startsWith("ip,2.2.2.2,"));
    }

    @Test
    void exportOfEmptyStatisticsHasOnlyHeader(@TempDir Path dir) throws IOException {
        controller.resetStatistics();
        Path file = dir.resolve("r.csv");
        controller.exportCsv(file);
        assertEquals(1, Files.readAllLines(file).size());
    }

    // ---------- availableInterfaces / getters ----------
    @Test
    void availableInterfacesMatchesService() throws Exception {
        assumeTrue(pcapAvailable, "libpcap/Npcap недоступна");
        assertEquals(PacketCaptureService.listInterfaces(), controller.availableInterfaces());
    }

    @Test
    void availableInterfacesNeverReturnsNull() {
        assumeTrue(pcapAvailable, "libpcap/Npcap недоступна");
        assertNotNull(controller.availableInterfaces());
    }

    @Test
    void initialStateIsIdleWithoutInterface() {
        assertEquals(CaptureState.IDLE, controller.getState());
        assertNull(controller.getSelectedInterface());
        assertFalse(view.states.contains(CaptureState.CAPTURING));
    }
}
