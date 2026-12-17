package ru.mirea.sniffer.integration;

import java.util.ArrayList;
import java.util.List;
import ru.mirea.sniffer.capture.CaptureState;
import ru.mirea.sniffer.capture.PacketCaptureService;
import ru.mirea.sniffer.capture.PacketObserver;
import ru.mirea.sniffer.controller.CaptureController;
import ru.mirea.sniffer.controller.CaptureView;
import ru.mirea.sniffer.export.CsvExporter;
import ru.mirea.sniffer.model.IpStatistics;
import ru.mirea.sniffer.model.ProtocolStatistics;
import ru.mirea.sniffer.model.StatisticsSnapshot;
import ru.mirea.sniffer.model.TimeIntervalStatistics;
import ru.mirea.sniffer.parser.DnsDetector;
import ru.mirea.sniffer.parser.HttpDetector;
import ru.mirea.sniffer.parser.PacketParser;
import ru.mirea.sniffer.stats.FilterService;
import ru.mirea.sniffer.stats.StatisticsService;

/** Собирает приложение так же, как MainApp, но с фиктивным представлением. */
final class ScenarioSupport {

    static final class RecordingView implements CaptureView {
        final List<String> errors = new ArrayList<>();
        final List<CaptureState> states = new ArrayList<>();
        List<IpStatistics> ips = List.of();
        List<ProtocolStatistics> protocols = List.of();
        List<TimeIntervalStatistics> intervals = List.of();
        StatisticsSnapshot lastSnapshot;
        long packets;
        long bytes;
        boolean legalAnswer = true;

        @Override public void showError(String message) { errors.add(message); }
        @Override public void showState(CaptureState s) { states.add(s); }
        @Override public void updateTables(List<IpStatistics> i, List<ProtocolStatistics> p,
                                           List<TimeIntervalStatistics> t) {
            ips = i;
            protocols = p;
            intervals = t;
        }
        @Override public void updateCharts(StatisticsSnapshot s) { lastSnapshot = s; }
        @Override public void updateCounters(long p, long b) { packets = p; bytes = b; }
        @Override public boolean confirmLegalWarning() { return legalAnswer; }
    }

    final RecordingView view = new RecordingView();
    final PacketParser parser = new PacketParser(List.of(new DnsDetector(), new HttpDetector()));
    final PacketCaptureService service = new PacketCaptureService(parser);
    final StatisticsService statistics = new StatisticsService();
    final FilterService filter = new FilterService();
    final CaptureController controller =
            new CaptureController(service, statistics, filter, new CsvExporter(), view);

    /** Доставляет пакет по цепочке «адаптер pcap4j → парсер → контроллер». */
    PacketObserver sink() {
        return controller::onPacketCaptured;
    }
}
