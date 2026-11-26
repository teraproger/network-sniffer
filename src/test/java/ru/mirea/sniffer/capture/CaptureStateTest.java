package ru.mirea.sniffer.capture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class CaptureStateTest {

    @Test
    void normalLifecycle() {
        CaptureState s = CaptureState.IDLE;
        assertFalse(s.canStart());
        s = s.onInterfaceSelected();
        assertEquals(CaptureState.READY, s);
        assertTrue(s.canStart());
        s = s.onStart();
        assertEquals(CaptureState.CAPTURING, s);
        assertTrue(s.canStop());
        assertFalse(s.canSelectInterface());
        assertEquals(CaptureState.READY, s.onStop());
    }

    @Test
    void failureLeadsToErrorAndAllowsReselect() {
        assertEquals(CaptureState.ERROR, CaptureState.CAPTURING.onFailure());
        assertEquals(CaptureState.ERROR, CaptureState.READY.onFailure());
        assertTrue(CaptureState.ERROR.canSelectInterface());
        assertEquals(CaptureState.READY, CaptureState.ERROR.onInterfaceSelected());
    }

    @Test
    void illegalTransitionsThrow() {
        assertThrows(IllegalStateException.class, CaptureState.IDLE::onStart);
        assertThrows(IllegalStateException.class, CaptureState.READY::onStop);
        assertThrows(IllegalStateException.class, CaptureState.CAPTURING::onStart);
        assertThrows(IllegalStateException.class, CaptureState.CAPTURING::onInterfaceSelected);
    }
}
