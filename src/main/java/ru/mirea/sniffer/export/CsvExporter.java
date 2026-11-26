package ru.mirea.sniffer.export;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import ru.mirea.sniffer.model.IpStatistics;
import ru.mirea.sniffer.model.ProtocolStatistics;

/** Экспорт накопленной статистики сеанса в CSV (FR-08). */
public class CsvExporter {
    private static final String HEADER = "type,name,packets,bytes,report_time";
    private static final DateTimeFormatter TIME =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    public void export(Path file, List<IpStatistics> ips,
                       List<ProtocolStatistics> protocols,
                       LocalDateTime reportTime) throws IOException {
        String time = reportTime.format(TIME);
        try (BufferedWriter w = Files.newBufferedWriter(file, StandardCharsets.UTF_8)) {
            w.write(HEADER);
            w.newLine();
            for (IpStatistics s : ips) {
                writeRow(w, "ip", s.getIpAddress(), s.getPacketCount(), s.getByteCount(), time);
            }
            for (ProtocolStatistics s : protocols) {
                writeRow(w, "protocol", s.getProtocol(), s.getPacketCount(),
                        s.getByteCount(), time);
            }
        }
    }

    private static void writeRow(BufferedWriter w, String type, String name,
                                 long packets, long bytes, String time) throws IOException {
        w.write(String.join(",", type, quote(name),
                Long.toString(packets), Long.toString(bytes), quote(time)));
        w.newLine();
    }

    private static String quote(String value) {
        if (value.contains(",") || value.contains("\"") || value.contains("\n")) {
            return "\"" + value.replace("\"", "\"\"") + "\"";
        }
        return value;
    }
}
