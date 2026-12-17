package ru.mirea.sniffer.testutil;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import javafx.scene.control.DialogPane;
import javafx.stage.Window;

/** Запуск JavaFX-тулкита и выполнение кода в потоке JavaFX для тестов UI. */
public final class FxTestSupport {
    private static boolean started;

    private FxTestSupport() { }

    public static synchronized void init() {
        if (started) {
            return;
        }
        try {
            Platform.startup(() -> { });
        } catch (IllegalStateException alreadyRunning) {
            // тулкит уже запущен другим тестом
        }
        Platform.setImplicitExit(false);
        started = true;
    }

    /** Выполняет задачу в потоке JavaFX и возвращает результат (или пробрасывает ошибку). */
    public static <T> T call(Callable<T> task) {
        init();
        CompletableFuture<T> result = new CompletableFuture<>();
        Platform.runLater(() -> {
            try {
                result.complete(task.call());
            } catch (Throwable t) {
                result.completeExceptionally(t);
            }
        });
        try {
            return result.get(20, TimeUnit.SECONDS);
        } catch (java.util.concurrent.ExecutionException e) {
            Throwable c = e.getCause();
            if (c instanceof RuntimeException re) {
                throw re;
            }
            if (c instanceof Error err) {
                throw err;
            }
            throw new IllegalStateException(c);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public static void run(Runnable task) {
        call(() -> {
            task.run();
            return null;
        });
    }

    /**
     * Вызывать в потоке JavaFX перед показом диалога: нажимает указанную кнопку
     * в первом появившемся диалоге {@link Alert}/{@link Dialog}.
     */
    public static void answerNextDialog(ButtonType type) {
        answerAttempt(type, 200);
    }

    private static void answerAttempt(ButtonType type, int attemptsLeft) {
        Platform.runLater(() -> {
            for (Window w : List.copyOf(Window.getWindows())) {
                if (w.isShowing() && w.getScene() != null
                        && w.getScene().getRoot() instanceof DialogPane pane) {
                    Node button = pane.lookupButton(type);
                    ((Button) button).fire();
                    return;
                }
            }
            if (attemptsLeft > 0) {
                answerAttempt(type, attemptsLeft - 1);
            }
        });
    }

    /** Закрывает все открытые диалоги (для немодальных Alert.show()). */
    public static void closeAllDialogs() {
        run(() -> {
            for (Window w : List.copyOf(Window.getWindows())) {
                if (w.getScene() != null && w.getScene().getRoot() instanceof DialogPane) {
                    w.hide();
                }
            }
        });
    }

    public static int openDialogCount() {
        return call(() -> (int) Window.getWindows().stream()
                .filter(w -> w.isShowing() && w.getScene() != null
                        && w.getScene().getRoot() instanceof DialogPane)
                .count());
    }

    /** Все узлы заданного типа в дереве сцены. */
    public static <T extends Node> List<T> findAll(Node root, Class<T> type) {
        List<T> out = new ArrayList<>();
        collect(root, type, out);
        return out;
    }

    private static <T extends Node> void collect(Node n, Class<T> type, List<T> out) {
        if (type.isInstance(n)) {
            out.add(type.cast(n));
        }
        if (n instanceof javafx.scene.control.TabPane tp) {
            for (javafx.scene.control.Tab t : tp.getTabs()) {
                if (t.getContent() != null) {
                    collect(t.getContent(), type, out);
                }
            }
        }
        if (n instanceof javafx.scene.Parent p) {
            for (Node c : p.getChildrenUnmodifiable()) {
                collect(c, type, out);
            }
        }
    }
}
