package ru.mirea.sniffer.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static ru.mirea.sniffer.testutil.FxTestSupport.answerNextDialog;
import static ru.mirea.sniffer.testutil.FxTestSupport.call;
import static ru.mirea.sniffer.testutil.FxTestSupport.closeAllDialogs;
import static ru.mirea.sniffer.testutil.FxTestSupport.findAll;
import static ru.mirea.sniffer.testutil.FxTestSupport.openDialogCount;
import static ru.mirea.sniffer.testutil.FxTestSupport.run;

import java.time.Instant;
import java.util.List;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.TabPane;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.stage.Stage;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import ru.mirea.sniffer.capture.CaptureState;
import ru.mirea.sniffer.capture.PacketCaptureService;
import ru.mirea.sniffer.controller.CaptureController;
import ru.mirea.sniffer.export.CsvExporter;
import ru.mirea.sniffer.model.IpStatistics;
import ru.mirea.sniffer.model.PacketInfo;
import ru.mirea.sniffer.model.ProtocolStatistics;
import ru.mirea.sniffer.model.StatisticsSnapshot;
import ru.mirea.sniffer.model.TimeIntervalStatistics;
import ru.mirea.sniffer.parser.PacketParser;
import ru.mirea.sniffer.stats.FilterService;
import ru.mirea.sniffer.stats.StatisticsService;
import ru.mirea.sniffer.testutil.FxTestSupport;

/** Тесты главного окна на настоящем JavaFX-тулките (без показа окна на экране). */
class MainViewTest {
    private MainView view;
    private CaptureController controller;
    private PacketCaptureService service;
    private Scene scene;

    @BeforeAll
    static void startToolkit() {
        FxTestSupport.init();
    }

    @BeforeEach
    void setUp() {
        service = new PacketCaptureService(new PacketParser(List.of()));
        scene = call(() -> {
            view = new MainView(new Stage());
            controller = new CaptureController(service, new StatisticsService(),
                    new FilterService(), new CsvExporter(), view);
            return view.render(controller);
        });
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

    private Label label(String startsWith) {
        return findAll(scene.getRoot(), Label.class).stream()
                .filter(l -> l.getText() != null && l.getText().startsWith(startsWith))
                .findFirst().orElseThrow();
    }

    private List<TableView> tables() {
        return findAll(scene.getRoot(), TableView.class);
    }

    private static IpStatistics ip(String addr, int packets) {
        IpStatistics s = new IpStatistics(addr);
        for (int i = 0; i < packets; i++) {
            s.increment(10);
        }
        return s;
    }

    private void feed() {
        Instant now = Instant.now();
        controller.onPacketCaptured(new PacketInfo("1.1.1.1", "2.2.2.2", "TCP", 100, now));
        controller.onPacketCaptured(new PacketInfo("3.3.3.3", "2.2.2.2", "DNS", 40, now));
        run(controller::refreshUi);
    }

    // ---------- render ----------
    @Test
    void renderCreatesSceneOfExpectedSize() {
        assertEquals(1100, scene.getWidth());
        assertEquals(720, scene.getHeight());
    }

    @Test
    void renderCreatesFourTabs() {
        TabPane tabs = findAll(scene.getRoot(), TabPane.class).get(0);
        assertEquals(List.of("IP-адреса", "Протоколы", "Время", "Графики"),
                tabs.getTabs().stream().map(t -> t.getText()).toList());
    }

    @Test
    void tabsAreNotClosable() {
        TabPane tabs = findAll(scene.getRoot(), TabPane.class).get(0);
        assertTrue(tabs.getTabs().stream().noneMatch(t -> t.isClosable()));
    }

    @Test
    void renderCreatesThreeTables() {
        assertEquals(3, tables().size());
    }

    @Test
    void tablesHaveExpectedColumns() {
        assertEquals(4, tables().get(0).getColumns().size());
        assertEquals(3, tables().get(1).getColumns().size());
        assertEquals(3, tables().get(2).getColumns().size());
    }

    @Test
    void sceneHasStylesheet() {
        assertEquals(1, scene.getStylesheets().size());
    }

    @Test
    void protocolFilterListsAllProtocols() {
        @SuppressWarnings("unchecked")
        ComboBox<String> box = findAll(scene.getRoot(), ComboBox.class).stream()
                .filter(c -> c.getItems().contains("DNS")).findFirst().orElseThrow();
        assertEquals(List.of("Все", "TCP", "UDP", "ICMP", "DNS", "HTTP", "Неизвестный"),
                box.getItems());
        assertEquals("Все", box.getValue());
    }

    // ---------- showState ----------
    @Test
    void initialStateIsIdle() {
        assertEquals(CaptureState.IDLE.getTitle(), label("Интерфейс").getText());
        assertTrue(button("Запустить").isDisabled());
        assertTrue(button("Остановить").isDisabled());
    }

    @Test
    void readyStateEnablesStartOnly() {
        run(() -> view.showState(CaptureState.READY));
        assertFalse(button("Запустить").isDisabled());
        assertTrue(button("Остановить").isDisabled());
        assertEquals(CaptureState.READY.getTitle(), label("Готов").getText());
    }

    @Test
    void capturingStateEnablesStopOnly() {
        run(() -> view.showState(CaptureState.CAPTURING));
        assertTrue(button("Запустить").isDisabled());
        assertFalse(button("Остановить").isDisabled());
    }

    @Test
    void capturingStateLocksInterfaceSelection() {
        run(() -> view.showState(CaptureState.CAPTURING));
        assertTrue(button("Обновить список").isDisabled());
    }

    @Test
    void errorStateAllowsReselectingInterface() {
        run(() -> view.showState(CaptureState.ERROR));
        assertFalse(button("Обновить список").isDisabled());
        assertTrue(button("Запустить").isDisabled());
    }

    // ---------- updateCounters ----------
    @Test
    void countersAreFormattedWithGroupSeparators() {
        run(() -> view.updateCounters(1234, 5678901));
        String text = findAll(scene.getRoot(), Label.class).stream()
                .map(Label::getText).filter(t -> t != null && t.startsWith("Пакетов:"))
                .findFirst().orElseThrow();
        assertTrue(text.contains("1") && text.contains("234") && text.contains("678"));
        assertTrue(text.contains("Байт"));
    }

    @Test
    void initialCountersAreZero() {
        assertTrue(label("Пакетов:").getText().contains("0"));
    }

    @Test
    void countersTextChangesAfterUpdate() {
        String before = label("Пакетов:").getText();
        run(() -> view.updateCounters(5, 50));
        assertTrue(!before.equals(label("Пакетов:").getText()));
    }

    // ---------- updateTables ----------
    @Test
    void updateTablesFillsAllTables() {
        run(() -> view.updateTables(List.of(ip("1.1.1.1", 1), ip("2.2.2.2", 2)),
                List.of(new ProtocolStatistics("TCP")),
                List.of(new TimeIntervalStatistics(Instant.now()))));
        assertEquals(2, tables().get(0).getItems().size());
        assertEquals(1, tables().get(1).getItems().size());
        assertEquals(1, tables().get(2).getItems().size());
    }

    @Test
    void updateTablesReplacesOldRows() {
        run(() -> view.updateTables(List.of(ip("1.1.1.1", 1)), List.of(), List.of()));
        run(() -> view.updateTables(List.of(), List.of(), List.of()));
        assertTrue(tables().get(0).getItems().isEmpty());
    }

    @Test
    void ipTableShowsAverageSizeRounded() {
        run(() -> view.updateTables(List.of(ip("1.1.1.1", 3)), List.of(), List.of()));
        Object cell = tables().get(0).getColumns().get(3);
        @SuppressWarnings("unchecked")
        javafx.scene.control.TableColumn<IpStatistics, Object> c =
                (javafx.scene.control.TableColumn<IpStatistics, Object>) cell;
        Object value = call(() -> c.getCellData(0));
        assertEquals(10L, value);
    }

    @Test
    void ipColumnShowsAddress() {
        run(() -> view.updateTables(List.of(ip("9.9.9.9", 1)), List.of(), List.of()));
        @SuppressWarnings("unchecked")
        javafx.scene.control.TableColumn<IpStatistics, Object> c =
                (javafx.scene.control.TableColumn<IpStatistics, Object>) tables().get(0).getColumns().get(0);
        assertEquals("9.9.9.9", call(() -> c.getCellData(0)));
    }

    // ---------- updateCharts ----------
    @Test
    void updateChartsDoesNotFail() {
        StatisticsSnapshot snap = new StatisticsService().getSnapshot();
        run(() -> view.updateCharts(snap));
    }

    @Test
    void chartsShowProtocolsAfterRefresh() {
        feed();
        var pie = findAll(scene.getRoot(), javafx.scene.chart.PieChart.class).get(0);
        assertEquals(2, pie.getData().size());
    }

    // ---------- showError ----------
    @Test
    void showErrorOpensErrorDialog() {
        run(() -> view.showError("Тестовая ошибка"));
        assertEquals(1, openDialogCount());
    }

    @Test
    void severalErrorsOpenSeveralDialogs() {
        run(() -> {
            view.showError("one");
            view.showError("two");
        });
        assertEquals(2, openDialogCount());
    }

    // ---------- confirmLegalWarning ----------
    @Test
    void confirmLegalWarningReturnsTrueOnOk() {
        boolean ok = call(() -> {
            answerNextDialog(ButtonType.OK);
            return view.confirmLegalWarning();
        });
        assertTrue(ok);
    }

    @Test
    void confirmLegalWarningReturnsFalseOnCancel() {
        boolean ok = call(() -> {
            answerNextDialog(ButtonType.CANCEL);
            return view.confirmLegalWarning();
        });
        assertFalse(ok);
    }

    @Test
    void legalWarningIsNotShownAgainAfterOk() {
        call(() -> {
            answerNextDialog(ButtonType.OK);
            return view.confirmLegalWarning();
        });
        assertTrue(call(() -> view.confirmLegalWarning()));     // диалога нет — иначе зависнет
    }

    // ---------- кнопки, связанные с контроллером ----------
    @Test
    void applyFilterButtonFiltersIpTable() {
        feed();
        TextField field = findAll(scene.getRoot(), TextField.class).get(0);
        run(() -> {
            field.setText("1.1.1.1");
            button("Применить фильтр").fire();
        });
        assertEquals(1, tables().get(0).getItems().size());
    }

    @Test
    void clearFilterButtonRestoresRowsAndClearsField() {
        feed();
        TextField field = findAll(scene.getRoot(), TextField.class).get(0);
        run(() -> {
            field.setText("1.1.1.1");
            button("Применить фильтр").fire();
            button("Сбросить фильтр").fire();
        });
        assertEquals(3, tables().get(0).getItems().size());
        assertEquals("", field.getText());
    }

    @Test
    void resetButtonClearsStatistics() {
        feed();
        run(() -> button("Сбросить статистику").fire());
        assertTrue(tables().get(0).getItems().isEmpty());
        assertTrue(label("Пакетов:").getText().contains("0"));
    }

    @Test
    void protocolFilterFromComboFiltersProtocolTable() {
        feed();
        @SuppressWarnings("unchecked")
        ComboBox<String> box = findAll(scene.getRoot(), ComboBox.class).stream()
                .filter(c -> c.getItems().contains("DNS")).findFirst().orElseThrow();
        run(() -> {
            box.setValue("DNS");
            button("Применить фильтр").fire();
        });
        assertEquals(1, tables().get(1).getItems().size());
    }

    @Test
    void startButtonWithoutInterfaceShowsError() {
        run(() -> {
            view.showState(CaptureState.READY);   // кнопка включена, но интерфейс не выбран
            button("Запустить").fire();
        });
        assertEquals(1, openDialogCount());
        assertNotNull(controller);
    }
}
