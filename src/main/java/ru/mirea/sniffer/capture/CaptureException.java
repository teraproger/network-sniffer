package ru.mirea.sniffer.capture;

/** Единый тип ошибки открытия, захвата и остановки. */
public class CaptureException extends Exception {
    private static final long serialVersionUID = 1L;

    public CaptureException(String message, Throwable cause) {
        super(message, cause);
    }
}
