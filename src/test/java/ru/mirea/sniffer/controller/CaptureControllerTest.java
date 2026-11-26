package ru.mirea.sniffer.controller;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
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
import ru.mirea.sniffer.parser.PacketParser;
import ru.mirea.sniffer.stats.FilterService;
import ru.mirea.sniffer.stats.StatisticsService;

/** Контроллер проверяется на фиктивном представлении: JavaFX-тулкит не нужен. */
class CaptureControllerTest {

    static final class FakeView implements CaptureView {
        final List<String> errors = new ArrayList<>();
        List<IpStatistics> ips = List.of();
        List<ProtocolStatistics> protocols = List.of();
        long packets;
        long bytes;
        CaptureState state;

        @Override public void showError(String message) { errors.add(message); }
        @Override public void showState(CaptureState s) { state = s; }
        @Override public void updateTables(List<IpStatistics> i, List<ProtocolStatistics> p,
                                           List<TimeIntervalStatistics> t) {
            ips = i;
            protocols = p;
        }
        @Override public void updateCharts(StatisticsSnapshot snapshot) { }
        @Override public void updateCounters(long p, long b) { packets = p; bytes = b; }
        @Override public boolean confirmLegalWarning() { return true; }
    }

    private FakeView view;
    private CaptureController controller;

    @BeforeEach
    void setUp() {
        view = new FakeView();
        controller = new CaptureController(
                new PacketCaptureService(new PacketParser(List.of())),
                new StatisticsService(), new FilterService(), new CsvExporter(), view);
        Instant now = Instant.now();
        controller.onPacketCaptured(new PacketInfo("1.1.1.1", "2.2.2.2", "TCP", 100, now));
        controller.onPacketCaptured(new PacketInfo("3.3.3.3", "2.2.2.2", "DNS", 40, now));
    }

    @Test
    void startWithoutInterfaceShowsErrorAndKeepsState() {
        controller.startCapture();
        assertEquals(1, view.errors.size());
        assertEquals(CaptureState.IDLE, controller.getState());
    }

    @Test
    void refreshShowsCountersAndAllRows() {
        controller.refreshUi();
        assertEquals(2, view.packets);
        assertEquals(140, view.bytes);
        assertEquals(3, view.ips.size());
        assertEquals(2, view.protocols.size());
    }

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
}
