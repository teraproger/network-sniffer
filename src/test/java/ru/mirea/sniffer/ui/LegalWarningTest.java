package ru.mirea.sniffer.ui;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static ru.mirea.sniffer.testutil.FxTestSupport.answerNextDialog;
import static ru.mirea.sniffer.testutil.FxTestSupport.call;

import javafx.scene.control.ButtonType;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import ru.mirea.sniffer.testutil.FxTestSupport;

class LegalWarningTest {

    @BeforeAll
    static void startToolkit() {
        FxTestSupport.init();
    }

    private static boolean showAnswering(LegalWarning w, ButtonType answer) {
        return call(() -> {
            answerNextDialog(answer);
            return w.show();
        });
    }

    @Test
    void notAcknowledgedInitially() {
        assertFalse(new LegalWarning().isAcknowledged());
    }

    @Test
    void okReturnsTrueAndAcknowledges() {
        LegalWarning w = new LegalWarning();
        assertTrue(showAnswering(w, ButtonType.OK));
        assertTrue(w.isAcknowledged());
    }

    @Test
    void cancelReturnsFalseAndDoesNotAcknowledge() {
        LegalWarning w = new LegalWarning();
        assertFalse(showAnswering(w, ButtonType.CANCEL));
        assertFalse(w.isAcknowledged());
    }

    @Test
    void cancelAfterOkRevokesAcknowledgement() {
        LegalWarning w = new LegalWarning();
        showAnswering(w, ButtonType.OK);
        showAnswering(w, ButtonType.CANCEL);
        assertFalse(w.isAcknowledged());
    }

    @Test
    void okAfterCancelAcknowledges() {
        LegalWarning w = new LegalWarning();
        showAnswering(w, ButtonType.CANCEL);
        assertTrue(showAnswering(w, ButtonType.OK));
        assertTrue(w.isAcknowledged());
    }

    @Test
    void instancesAreIndependent() {
        LegalWarning a = new LegalWarning();
        LegalWarning b = new LegalWarning();
        showAnswering(a, ButtonType.OK);
        assertFalse(b.isAcknowledged());
    }

    @Test
    void dialogCanBeShownRepeatedly() {
        LegalWarning w = new LegalWarning();
        for (int i = 0; i < 3; i++) {
            assertTrue(showAnswering(w, ButtonType.OK));
        }
    }
}
