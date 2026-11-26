package ru.mirea.sniffer.ui;

import java.util.List;
import javafx.animation.Animation;
import javafx.animation.KeyFrame;
import javafx.animation.Timeline;
import javafx.application.Application;
import javafx.stage.Stage;
import javafx.util.Duration;
import ru.mirea.sniffer.capture.PacketCaptureService;
import ru.mirea.sniffer.controller.CaptureController;
import ru.mirea.sniffer.export.CsvExporter;
import ru.mirea.sniffer.parser.DnsDetector;
import ru.mirea.sniffer.parser.HttpDetector;
import ru.mirea.sniffer.parser.PacketParser;
import ru.mirea.sniffer.stats.FilterService;
import ru.mirea.sniffer.stats.StatisticsService;

/** Приложение JavaFX и корень композиции: здесь создаются и связываются все объекты. */
public class MainApp extends Application {
    private PacketCaptureService captureService;

    public static void main(String[] args) {
        launch(args);
    }

    @Override
    public void start(Stage stage) {
        PacketParser parser = new PacketParser(List.of(new DnsDetector(), new HttpDetector()));
        captureService = new PacketCaptureService(parser);

        MainView view = new MainView(stage);
        CaptureController controller = new CaptureController(captureService,
                new StatisticsService(), new FilterService(), new CsvExporter(), view);

        stage.setTitle("Сетевой сниффер пакетов");
        stage.setScene(view.render(controller));
        stage.show();

        Timeline refresh = new Timeline(
                new KeyFrame(Duration.seconds(1), e -> controller.refreshUi()));
        refresh.setCycleCount(Animation.INDEFINITE);
        refresh.play();
    }

    @Override
    public void stop() {
        if (captureService != null) {
            captureService.close();            // освободить handle при выходе
        }
    }
}
