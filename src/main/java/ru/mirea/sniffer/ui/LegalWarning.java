package ru.mirea.sniffer.ui;

import javafx.scene.control.Alert;
import javafx.scene.control.ButtonType;

/** Предупреждение о необходимости разрешения на мониторинг сети (NFR-04). */
public final class LegalWarning {
    private final String message =
            "Перехват сетевого трафика допускается только в сетях, на мониторинг "
            + "которых у вас есть разрешение.\nПродолжая, вы подтверждаете, что "
            + "имеете такое разрешение.";
    private boolean acknowledged;

    public boolean show() {
        Alert alert = new Alert(Alert.AlertType.CONFIRMATION, message,
                ButtonType.OK, ButtonType.CANCEL);
        alert.setTitle("Предупреждение о законности");
        alert.setHeaderText("Мониторинг сети");
        acknowledged = alert.showAndWait().filter(b -> b == ButtonType.OK).isPresent();
        return acknowledged;
    }

    public boolean isAcknowledged() {
        return acknowledged;
    }
}
