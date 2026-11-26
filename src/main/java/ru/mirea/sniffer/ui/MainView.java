package ru.mirea.sniffer.ui;

import java.io.File;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.function.Function;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.beans.property.ReadOnlyObjectWrapper;
import javafx.scene.Scene;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.Spinner;
import javafx.scene.control.Tab;
import javafx.scene.control.TabPane;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;
import javafx.stage.Stage;
import ru.mirea.sniffer.capture.CaptureState;
import ru.mirea.sniffer.controller.CaptureController;
import ru.mirea.sniffer.controller.CaptureView;
import ru.mirea.sniffer.model.IpStatistics;
import ru.mirea.sniffer.model.ProtocolStatistics;
import ru.mirea.sniffer.model.StatisticsSnapshot;
import ru.mirea.sniffer.model.TimeIntervalStatistics;
import ru.mirea.sniffer.model.TopMetric;

/** Главное окно: управление захватом, фильтры, таблицы, графики. */
public final class MainView implements CaptureView {
    private static final String ALL = "Все";
    private static final DateTimeFormatter TIME =
            DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    private final Stage stage;
    private final LegalWarning legalWarning = new LegalWarning();
    private CaptureController controller;

    private final ComboBox<String> interfaceBox = new ComboBox<>();
    private final Button refreshBtn = new Button("Обновить список");
    private final Button startBtn = new Button("Запустить");
    private final Button stopBtn = new Button("Остановить");
    private final Button exportBtn = new Button("Экспорт в CSV");
    private final Button resetBtn = new Button("Сбросить статистику");
    private final Label statusLabel = new Label();
    private final Label countersLabel = new Label();

    private final TextField ipFilterField = new TextField();
    private final ComboBox<String> protocolFilterBox = new ComboBox<>();
    private final ComboBox<TopMetric> metricBox = new ComboBox<>();
    private final Spinner<Integer> topNSpinner = new Spinner<>(1, 1000, 20);

    private final TableView<IpStatistics> ipTable = new TableView<>();
    private final TableView<ProtocolStatistics> protocolTable = new TableView<>();
    private final TableView<TimeIntervalStatistics> timeTable = new TableView<>();
    private final ChartPanel chartPanel = new ChartPanel();

    public MainView(Stage stage) {
        this.stage = stage;
        configureTables();
    }

    /** Связывает представление с контроллером и строит сцену. */
    public Scene render(CaptureController controller) {
        this.controller = controller;

        refreshInterfaces();
        interfaceBox.setPromptText("Сетевой интерфейс");
        interfaceBox.setOnAction(e -> controller.selectInterface(interfaceBox.getValue()));
        refreshBtn.setOnAction(e -> refreshInterfaces());
        startBtn.setOnAction(e -> controller.startCapture());
        stopBtn.setOnAction(e -> controller.stopCapture());
        exportBtn.setOnAction(e -> chooseFileAndExport());
        resetBtn.setOnAction(e -> controller.resetStatistics());

        HBox controls = new HBox(8, interfaceBox, refreshBtn, startBtn, stopBtn,
                exportBtn, resetBtn);
        controls.setAlignment(Pos.CENTER_LEFT);

        protocolFilterBox.getItems().addAll(ALL, "TCP", "UDP", "ICMP", "DNS", "HTTP",
                "Неизвестный");
        protocolFilterBox.setValue(ALL);
        ipFilterField.setPromptText("IPv4-адрес");
        Button applyBtn = new Button("Применить фильтр");
        Button clearBtn = new Button("Сбросить фильтр");
        applyBtn.setOnAction(e -> controller.applyFilter(ipFilterField.getText(),
                ALL.equals(protocolFilterBox.getValue()) ? "" : protocolFilterBox.getValue()));
        clearBtn.setOnAction(e -> {
            ipFilterField.clear();
            protocolFilterBox.setValue(ALL);
            controller.clearFilter();
        });
        HBox filters = new HBox(8, new Label("Фильтр:"), ipFilterField,
                protocolFilterBox, applyBtn, clearBtn);
        filters.setAlignment(Pos.CENTER_LEFT);

        metricBox.getItems().addAll(TopMetric.values());
        metricBox.setValue(TopMetric.BYTES);
        topNSpinner.setEditable(true);
        topNSpinner.setPrefWidth(90);
        metricBox.setOnAction(e -> applyTop());
        topNSpinner.valueProperty().addListener((o, a, b) -> applyTop());
        HBox topBar = new HBox(8, new Label("Топ:"), topNSpinner, metricBox);
        topBar.setAlignment(Pos.CENTER_LEFT);
        topBar.setPadding(new Insets(6, 0, 6, 0));

        VBox ipBox = new VBox(topBar, ipTable);
        VBox.setVgrow(ipTable, Priority.ALWAYS);

        TabPane tabs = new TabPane(
                tab("IP-адреса", ipBox),
                tab("Протоколы", protocolTable),
                tab("Время", timeTable),
                tab("Графики", chartPanel));

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);
        HBox statusBar = new HBox(12, new Label("Состояние:"), statusLabel, spacer,
                countersLabel);
        statusBar.setPadding(new Insets(6, 0, 0, 0));

        VBox top = new VBox(8, controls, filters);
        top.setPadding(new Insets(0, 0, 8, 0));
        BorderPane root = new BorderPane();
        root.setPadding(new Insets(10));
        root.setTop(top);
        root.setCenter(tabs);
        root.setBottom(statusBar);

        showState(CaptureState.IDLE);
        updateCounters(0, 0);

        Scene scene = new Scene(root, 1100, 720);
        var css = getClass().getResource("/styles.css");
        if (css != null) {
            scene.getStylesheets().add(css.toExternalForm());
        }
        return scene;
    }

    private static Tab tab(String title, javafx.scene.Node content) {
        Tab t = new Tab(title, content);
        t.setClosable(false);
        return t;
    }

    private void applyTop() {
        if (controller != null && metricBox.getValue() != null
                && topNSpinner.getValue() != null) {
            controller.setTop(metricBox.getValue(), topNSpinner.getValue());
        }
    }

    private void refreshInterfaces() {
        String current = interfaceBox.getValue();
        interfaceBox.getItems().setAll(controller.availableInterfaces());
        if (current != null && interfaceBox.getItems().contains(current)) {
            interfaceBox.setValue(current);
        }
    }

    private void chooseFileAndExport() {
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Экспорт статистики в CSV");
        chooser.getExtensionFilters().add(
                new FileChooser.ExtensionFilter("CSV-файлы", "*.csv"));
        chooser.setInitialFileName("sniffer-report-"
                + LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss"))
                + ".csv");
        File file = chooser.showSaveDialog(stage);
        if (file != null) {
            Path path = file.toPath();
            controller.exportCsv(path);
        }
    }

    // ---------- таблицы ----------
    private void configureTables() {
        ipTable.getColumns().add(column("IP-адрес", IpStatistics::getIpAddress, 200));
        ipTable.getColumns().add(column("Пакетов", IpStatistics::getPacketCount, 120));
        ipTable.getColumns().add(column("Байт", IpStatistics::getByteCount, 140));
        ipTable.getColumns().add(column("Средний размер, байт",
                s -> Math.round(s.getAverageSize()), 170));

        protocolTable.getColumns().add(column("Протокол", ProtocolStatistics::getProtocol, 200));
        protocolTable.getColumns().add(column("Пакетов", ProtocolStatistics::getPacketCount, 120));
        protocolTable.getColumns().add(column("Байт", ProtocolStatistics::getByteCount, 140));

        timeTable.getColumns().add(column("Интервал (начало)",
                s -> TIME.format(s.getIntervalStart()), 200));
        timeTable.getColumns().add(column("Пакетов", TimeIntervalStatistics::getPacketCount, 120));
        timeTable.getColumns().add(column("Байт", TimeIntervalStatistics::getByteCount, 140));

        ipTable.setPlaceholder(new Label("Данных пока нет"));
        protocolTable.setPlaceholder(new Label("Данных пока нет"));
        timeTable.setPlaceholder(new Label("Данных пока нет"));
    }

    private static <T> TableColumn<T, Object> column(String title,
                                                     Function<T, Object> getter,
                                                     double width) {
        TableColumn<T, Object> c = new TableColumn<>(title);
        c.setCellValueFactory(cell -> new ReadOnlyObjectWrapper<>(getter.apply(cell.getValue())));
        c.setPrefWidth(width);
        return c;
    }

    // ---------- CaptureView ----------
    @Override
    public void showError(String message) {
        Alert alert = new Alert(Alert.AlertType.ERROR, message);
        alert.setHeaderText("Ошибка");
        alert.show();
    }

    @Override
    public void showState(CaptureState state) {
        statusLabel.setText(state.getTitle());
        startBtn.setDisable(!state.canStart());
        stopBtn.setDisable(!state.canStop());
        interfaceBox.setDisable(!state.canSelectInterface());
        refreshBtn.setDisable(!state.canSelectInterface());
    }

    @Override
    public void updateTables(List<IpStatistics> ips, List<ProtocolStatistics> protocols,
                             List<TimeIntervalStatistics> intervals) {
        ipTable.getItems().setAll(ips);
        protocolTable.getItems().setAll(protocols);
        timeTable.getItems().setAll(intervals);
    }

    @Override
    public void updateCharts(StatisticsSnapshot snapshot) {
        chartPanel.updateProtocolChart(snapshot.protocolStats());
        chartPanel.updateTrafficChart(snapshot.timeStats());
    }

    @Override
    public void updateCounters(long packets, long bytes) {
        countersLabel.setText(String.format("Пакетов: %,d    Байт: %,d", packets, bytes));
    }

    @Override
    public boolean confirmLegalWarning() {
        return legalWarning.isAcknowledged() || legalWarning.show();
    }
}
