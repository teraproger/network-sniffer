package ru.mirea.sniffer.capture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class CaptureExceptionTest {

    @Test
    void keepsMessage() {
        assertEquals("boom", new CaptureException("boom", null).getMessage());
    }

    @Test
    void keepsCause() {
        Exception cause = new RuntimeException("x");
        assertSame(cause, new CaptureException("m", cause).getCause());
    }

    @Test
    void nullCauseIsAllowed() {
        assertNull(new CaptureException("m", null).getCause());
    }

    @Test
    void isCheckedException() {
        assertTrue(Exception.class.isAssignableFrom(CaptureException.class));
        assertTrue(!RuntimeException.class.isAssignableFrom(CaptureException.class));
    }

    @Test
    void canBeThrownAndCaught() {
        CaptureException e = assertThrows(CaptureException.class, () -> {
            throw new CaptureException("fail", new IllegalStateException());
        });
        assertEquals("fail", e.getMessage());
    }
}
