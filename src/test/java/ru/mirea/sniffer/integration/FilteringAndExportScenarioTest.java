package ru.mirea.sniffer.integration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import ru.mirea.sniffer.model.PacketInfo;
import ru.mirea.sniffer.model.TopMetric;

/**
 * Сценарии TC-INT-08..12: топ-N, фильтрация без изменения счётчиков,
 * сброс статистики и экспорт в CSV.
 */
class FilteringAndExportScenarioTest {
    private final ScenarioSupport app = new ScenarioSupport();

    @BeforeEach
    void feed() {
        Instant now = Instant.now();
        app.controller.onPacketCaptured(new PacketInfo("10.0.0.1", "8.8.8.8", "DNS", 80, now));
        app.controller.onPacketCaptured(new PacketInfo("10.0.0.1", "8.8.8.8", "DNS", 80, now));
        app.controller.onPacketCaptured(new PacketInfo("10.0.0.2", "1.1.1.1", "TCP", 1500, now));
        app.controller.onPacketCaptured(new PacketInfo("10.0.0.3", "1.1.1.1", "HTTP", 500, now));
    }

    @Test
    void tcInt08_topNByPacketsAndByBytes() {
        app.controller.onPacketCaptured(
                new PacketInfo("10.0.0.1", "9.9.9.9", "DNS", 10, Instant.now()));
        app.controller.setTop(TopMetric.PACKETS, 1);
        assertEquals("10.0.0.1", app.view.ips.get(0).getIpAddress());     // 3 пакета
        app.controller.setTop(TopMetric.BYTES, 1);
        assertEquals("1.1.1.1", app.view.ips.get(0).getIpAddress());   // 2000 байт
    }

    @Test
    void tcInt09_filterByIpAndProtocolKeepsCounters() {
        app.controller.applyFilter("10.0.0.2", "TCP");
        assertEquals(1, app.view.ips.size());
        assertEquals(1, app.view.protocols.size());
        assertEquals(4, app.view.packets);
        assertEquals(2160, app.view.bytes);
        app.controller.clearFilter();
        assertEquals(5, app.view.ips.size());
        assertEquals(3, app.view.protocols.size());
    }

    @Test
    void tcInt10_resetStatisticsClearsEverything() {
        app.controller.resetStatistics();
        assertEquals(0, app.view.packets);
        assertTrue(app.view.ips.isEmpty());
        assertTrue(app.view.protocols.isEmpty());
        assertTrue(app.view.intervals.isEmpty());
    }

    @Test
    void tcInt11_exportContainsAllStatisticsRegardlessOfFilter(@TempDir Path dir)
            throws IOException {
        app.controller.applyFilter("10.0.0.2", "TCP");
        Path file = dir.resolve("report.csv");
        app.controller.exportCsv(file);

        List<String> lines = Files.readAllLines(file);
        assertEquals("type,name,packets,bytes,report_time", lines.get(0));
        assertEquals(1 + 5 + 3, lines.size());
        assertTrue(lines.stream().anyMatch(l -> l.startsWith("ip,1.1.1.1,2,2000,")));
        assertTrue(lines.stream().anyMatch(l -> l.startsWith("protocol,DNS,2,160,")));
        String time = lines.get(1).substring(lines.get(1).lastIndexOf(',') + 1);
        assertTrue(lines.stream().skip(1).allMatch(l -> l.endsWith(time)));
    }

    @Test
    void tcInt12_exportToUnwritablePathReportsErrorAndKeepsApplicationWorking(@TempDir Path dir) {
        app.controller.exportCsv(dir.resolve("missing").resolve("r.csv"));
        assertEquals(1, app.view.errors.size());
        app.controller.refreshUi();
        assertEquals(4, app.view.packets);
    }
}
