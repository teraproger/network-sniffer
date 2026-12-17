package ru.mirea.sniffer.integration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static ru.mirea.sniffer.testutil.FxTestSupport.call;
import static ru.mirea.sniffer.testutil.FxTestSupport.closeAllDialogs;
import static ru.mirea.sniffer.testutil.FxTestSupport.findAll;
import static ru.mirea.sniffer.testutil.FxTestSupport.run;

import java.time.Instant;
import java.util.List;
import javafx.scene.Scene;
import javafx.scene.chart.PieChart;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.stage.Stage;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import ru.mirea.sniffer.capture.PacketCaptureService;
import ru.mirea.sniffer.controller.CaptureController;
import ru.mirea.sniffer.export.CsvExporter;
import ru.mirea.sniffer.model.PacketInfo;
import ru.mirea.sniffer.parser.DnsDetector;
import ru.mirea.sniffer.parser.HttpDetector;
import ru.mirea.sniffer.parser.PacketParser;
import ru.mirea.sniffer.stats.FilterService;
import ru.mirea.sniffer.stats.StatisticsService;
import ru.mirea.sniffer.testutil.FxTestSupport;
import ru.mirea.sniffer.ui.MainView;

/** Сценарии TC-INT-13..15: работа пользователя с окном приложения. */
class GuiScenarioTest {
    private PacketCaptureService service;
    private CaptureController controller;
    private Scene scene;

    @BeforeAll
    static void startToolkit() {
        FxTestSupport.init();
    }

    @BeforeEach
    void setUp() {
        service = new PacketCaptureService(
                new PacketParser(List.of(new DnsDetector(), new HttpDetector())));
        scene = call(() -> {
            MainView view = new MainView(new Stage());
            controller = new CaptureController(service, new StatisticsService(),
                    new FilterService(), new CsvExporter(), view);
            return view.render(controller);
        });
        Instant now = Instant.now();
        controller.onPacketCaptured(new PacketInfo("1.1.1.1", "2.2.2.2", "TCP", 100, now));
        controller.onPacketCaptured(new PacketInfo("3.3.3.3", "2.2.2.2", "DNS", 40, now));
    }

    @AfterEach
    void tearDown() {
        closeAllDialogs();
        service.close();
    }

    private Button button(String text) {
        return findAll(scene.getRoot(), Button.class).stream()
                .filter(b -> text.equals(b.getText())).findFirst().orElseThrow();
    }

    @SuppressWarnings("rawtypes")
    private List<TableView> tables() {
        return findAll(scene.getRoot(), TableView.class);
    }

    @Test
    void tcInt13_periodicRefreshShowsStatisticsInTablesCountersAndCharts() {
        run(controller::refreshUi);
        assertEquals(3, tables().get(0).getItems().size());
        assertEquals(2, tables().get(1).getItems().size());
        assertEquals(1, tables().get(2).getItems().size());
        Label counters = findAll(scene.getRoot(), Label.class).stream()
                .filter(l -> l.getText() != null && l.getText().startsWith("Пакетов:"))
                .findFirst().orElseThrow();
        assertTrue(counters.getText().contains("2") && counters.getText().contains("140"));
        assertEquals(2, findAll(scene.getRoot(), PieChart.class).get(0).getData().size());
    }

    @Test
    void tcInt14_userFiltersAndThenResetsFilter() {
        TextField field = findAll(scene.getRoot(), TextField.class).get(0);
        run(() -> {
            controller.refreshUi();
            field.setText("3.3.3.3");
            button("Применить фильтр").fire();
        });
        assertEquals(1, tables().get(0).getItems().size());
        run(() -> button("Сбросить фильтр").fire());
        assertEquals(3, tables().get(0).getItems().size());
        assertEquals("", field.getText());
    }

    @Test
    void tcInt15_userResetsStatistics() {
        run(() -> {
            controller.refreshUi();
            button("Сбросить статистику").fire();
        });
        assertTrue(tables().get(0).getItems().isEmpty());
        assertTrue(tables().get(1).getItems().isEmpty());
    }
}
