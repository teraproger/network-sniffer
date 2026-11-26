package ru.mirea.sniffer.export;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import ru.mirea.sniffer.model.IpStatistics;
import ru.mirea.sniffer.model.ProtocolStatistics;

class CsvExporterTest {

    @Test
    void writesHeaderRowsAndReportTime(@TempDir Path dir) throws IOException {
        IpStatistics ip = new IpStatistics("10.0.0.1");
        ip.increment(100);
        ip.increment(50);
        ProtocolStatistics tcp = new ProtocolStatistics("TCP");
        tcp.increment(100);

        Path file = dir.resolve("report.csv");
        new CsvExporter().export(file, List.of(ip), List.of(tcp),
                LocalDateTime.of(2026, 1, 2, 3, 4, 5));

        List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
        assertEquals("type,name,packets,bytes,report_time", lines.get(0));
        assertEquals("ip,10.0.0.1,2,150,2026-01-02 03:04:05", lines.get(1));
        assertEquals("protocol,TCP,1,100,2026-01-02 03:04:05", lines.get(2));
    }

    @Test
    void writesOnlyHeaderForEmptyStatistics(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("empty.csv");
        new CsvExporter().export(file, List.of(), List.of(), LocalDateTime.now());
        assertEquals(1, Files.readAllLines(file).size());
    }
}
