package ru.mirea.sniffer.capture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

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

    // ---------- onInterfaceSelected ----------
    @Test
    void idleSelectsInterfaceToReady() {
        assertEquals(CaptureState.READY, CaptureState.IDLE.onInterfaceSelected());
    }

    @Test
    void readyReselectsInterfaceStayingReady() {
        assertEquals(CaptureState.READY, CaptureState.READY.onInterfaceSelected());
    }

    @Test
    void errorAllowsReselectToReady() {
        assertEquals(CaptureState.READY, CaptureState.ERROR.onInterfaceSelected());
    }

    @Test
    void capturingForbidsInterfaceSelection() {
        assertThrows(IllegalStateException.class, CaptureState.CAPTURING::onInterfaceSelected);
    }

    // ---------- onStart ----------
    @Test
    void readyStartsToCapturing() {
        assertEquals(CaptureState.CAPTURING, CaptureState.READY.onStart());
    }

    @Test
    void idleCannotStart() {
        assertThrows(IllegalStateException.class, CaptureState.IDLE::onStart);
    }

    @Test
    void capturingCannotStartTwice() {
        assertThrows(IllegalStateException.class, CaptureState.CAPTURING::onStart);
    }

    @Test
    void errorCannotStart() {
        assertThrows(IllegalStateException.class, CaptureState.ERROR::onStart);
    }

    // ---------- onStop ----------
    @Test
    void capturingStopsToReady() {
        assertEquals(CaptureState.READY, CaptureState.CAPTURING.onStop());
    }

    @Test
    void idleCannotStop() {
        assertThrows(IllegalStateException.class, CaptureState.IDLE::onStop);
    }

    @Test
    void readyCannotStop() {
        assertThrows(IllegalStateException.class, CaptureState.READY::onStop);
    }

    @Test
    void errorCannotStop() {
        assertThrows(IllegalStateException.class, CaptureState.ERROR::onStop);
    }

    // ---------- onFailure ----------
    @ParameterizedTest
    @EnumSource(CaptureState.class)
    void failureFromAnyStateLeadsToError(CaptureState s) {
        assertEquals(CaptureState.ERROR, s.onFailure());
    }

    @Test
    void failureLeadsToErrorAndAllowsReselect() {
        assertEquals(CaptureState.ERROR, CaptureState.CAPTURING.onFailure());
        assertTrue(CaptureState.ERROR.canSelectInterface());
        assertEquals(CaptureState.READY, CaptureState.ERROR.onInterfaceSelected());
    }

    // ---------- can* ----------
    @Test
    void canSelectInterfaceTable() {
        assertTrue(CaptureState.IDLE.canSelectInterface());
        assertTrue(CaptureState.READY.canSelectInterface());
        assertFalse(CaptureState.CAPTURING.canSelectInterface());
        assertTrue(CaptureState.ERROR.canSelectInterface());
    }

    @Test
    void canStartOnlyWhenReady() {
        for (CaptureState s : CaptureState.values()) {
            assertEquals(s == CaptureState.READY, s.canStart(), s.name());
        }
    }

    @Test
    void canStopOnlyWhileCapturing() {
        for (CaptureState s : CaptureState.values()) {
            assertEquals(s == CaptureState.CAPTURING, s.canStop(), s.name());
        }
    }

    // ---------- getTitle ----------
    @ParameterizedTest
    @EnumSource(CaptureState.class)
    void everyStateHasTitle(CaptureState s) {
        assertFalse(s.getTitle().isBlank());
    }

    @Test
    void titlesAreDistinct() {
        long distinct = java.util.Arrays.stream(CaptureState.values())
                .map(CaptureState::getTitle).distinct().count();
        assertEquals(CaptureState.values().length, distinct);
    }

    @Test
    void illegalTransitionMessageNamesState() {
        IllegalStateException e =
                assertThrows(IllegalStateException.class, CaptureState.IDLE::onStart);
        assertTrue(e.getMessage().contains("IDLE"));
    }
}
