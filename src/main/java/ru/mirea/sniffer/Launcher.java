package ru.mirea.sniffer;

import ru.mirea.sniffer.ui.MainApp;

/**
 * Точка входа приложения.
 *
 * <p>Отдельный класс без наследования от {@code javafx.application.Application}
 * нужен для запуска из fat JAR: иначе JavaFX отказывается стартовать с classpath.
 */
public final class Launcher {

    private Launcher() { }

    public static void main(String[] args) {
        MainApp.main(args);
    }
}
