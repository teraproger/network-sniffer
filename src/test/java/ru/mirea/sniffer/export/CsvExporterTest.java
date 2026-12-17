package ru.mirea.sniffer.export;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import ru.mirea.sniffer.model.IpStatistics;
import ru.mirea.sniffer.model.ProtocolStatistics;

class CsvExporterTest {
    private static final LocalDateTime T = LocalDateTime.of(2026, 1, 2, 3, 4, 5);

    private static IpStatistics ip(String addr, int... sizes) {
        IpStatistics s = new IpStatistics(addr);
        for (int size : sizes) {
            s.increment(size);
        }
        return s;
    }

    private static ProtocolStatistics proto(String name, int... sizes) {
        ProtocolStatistics s = new ProtocolStatistics(name);
        for (int size : sizes) {
            s.increment(size);
        }
        return s;
    }

    private List<String> export(Path dir, List<IpStatistics> ips,
                                List<ProtocolStatistics> protocols) throws IOException {
        Path file = dir.resolve("r.csv");
        new CsvExporter().export(file, ips, protocols, T);
        return Files.readAllLines(file, StandardCharsets.UTF_8);
    }

    @Test
    void writesHeaderRowsAndReportTime(@TempDir Path dir) throws IOException {
        List<String> lines = export(dir, List.of(ip("10.0.0.1", 100, 50)),
                List.of(proto("TCP", 100)));
        assertEquals("type,name,packets,bytes,report_time", lines.get(0));
        assertEquals("ip,10.0.0.1,2,150,2026-01-02 03:04:05", lines.get(1));
        assertEquals("protocol,TCP,1,100,2026-01-02 03:04:05", lines.get(2));
    }

    @Test
    void writesOnlyHeaderForEmptyStatistics(@TempDir Path dir) throws IOException {
        assertEquals(1, export(dir, List.of(), List.of()).size());
    }

    @Test
    void ipRowsComeBeforeProtocolRows(@TempDir Path dir) throws IOException {
        List<String> lines = export(dir, List.of(ip("a", 1)), List.of(proto("TCP", 1)));
        assertTrue(lines.get(1).startsWith("ip,"));
        assertTrue(lines.get(2).startsWith("protocol,"));
    }

    @Test
    void oneRowPerEntry(@TempDir Path dir) throws IOException {
        List<String> lines = export(dir,
                List.of(ip("a", 1), ip("b", 1), ip("c", 1)),
                List.of(proto("TCP", 1), proto("UDP", 1)));
        assertEquals(1 + 3 + 2, lines.size());
    }

    @Test
    void preservesOrderOfInputRows(@TempDir Path dir) throws IOException {
        List<String> lines = export(dir, List.of(ip("z", 1), ip("a", 1)), List.of());
        assertTrue(lines.get(1).startsWith("ip,z,"));
        assertTrue(lines.get(2).startsWith("ip,a,"));
    }

    @Test
    void quotesValuesWithComma(@TempDir Path dir) throws IOException {
        List<String> lines = export(dir, List.of(), List.of(proto("A,B", 1)));
        assertTrue(lines.get(1).startsWith("protocol,\"A,B\",1,1,"));
    }

    @Test
    void escapesQuotesInsideValues(@TempDir Path dir) throws IOException {
        List<String> lines = export(dir, List.of(), List.of(proto("a\"b", 1)));
        assertTrue(lines.get(1).startsWith("protocol,\"a\"\"b\","));
    }

    @Test
    void writesCyrillicInUtf8(@TempDir Path dir) throws IOException {
        List<String> lines = export(dir, List.of(), List.of(proto("Неизвестный", 7)));
        assertTrue(lines.get(1).startsWith("protocol,Неизвестный,1,7,"));
    }

    @Test
    void reportTimeFormatIsSecondsPrecision(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("t.csv");
        new CsvExporter().export(file, List.of(ip("a", 1)), List.of(),
                LocalDateTime.of(2026, 12, 31, 23, 59, 59, 999_000_000));
        assertTrue(Files.readAllLines(file).get(1).endsWith(",2026-12-31 23:59:59"));
    }

    @Test
    void overwritesExistingFile(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("r.csv");
        Files.writeString(file, "old content\nold\nold\nold\n");
        new CsvExporter().export(file, List.of(), List.of(), T);
        assertEquals(1, Files.readAllLines(file).size());
    }

    @Test
    void missingDirectoryCausesIoException(@TempDir Path dir) {
        Path file = dir.resolve("no-such-dir").resolve("r.csv");
        assertThrows(IOException.class,
                () -> new CsvExporter().export(file, List.of(), List.of(), T));
    }

    @Test
    void largeReportIsWrittenCompletely(@TempDir Path dir) throws IOException {
        List<IpStatistics> many = new ArrayList<>();
        for (int i = 0; i < 1000; i++) {
            many.add(ip("10.0." + (i / 256) + "." + (i % 256), 10));
        }
        assertEquals(1001, export(dir, many, List.of()).size());
    }
}
