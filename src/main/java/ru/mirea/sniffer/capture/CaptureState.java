package ru.mirea.sniffer.capture;

/** Состояния жизненного цикла захвата (паттерн «Состояние»). */
public enum CaptureState {
    IDLE("Интерфейс не выбран") {
        @Override public CaptureState onInterfaceSelected() { return READY; }
        @Override public boolean canSelectInterface() { return true; }
    },
    READY("Готов к захвату") {
        @Override public CaptureState onInterfaceSelected() { return READY; }
        @Override public CaptureState onStart()             { return CAPTURING; }
        @Override public boolean canSelectInterface() { return true; }
        @Override public boolean canStart()           { return true; }
    },
    CAPTURING("Идёт захват") {
        @Override public CaptureState onStop() { return READY; }
        @Override public boolean canStop()     { return true; }
    },
    ERROR("Ошибка захвата") {
        @Override public CaptureState onInterfaceSelected() { return READY; }
        @Override public boolean canSelectInterface() { return true; }
    };

    private final String title;

    CaptureState(String title) {
        this.title = title;
    }

    public CaptureState onInterfaceSelected() {
        throw illegal("выбор интерфейса");
    }

    public CaptureState onStart() {
        throw illegal("запуск захвата");
    }

    public CaptureState onStop() {
        throw illegal("остановка захвата");
    }

    public CaptureState onFailure() {
        return ERROR;
    }

    public boolean canSelectInterface() { return false; }
    public boolean canStart() { return false; }
    public boolean canStop()  { return false; }

    public String getTitle() { return title; }

    private IllegalStateException illegal(String action) {
        return new IllegalStateException(
                "Действие «" + action + "» недопустимо в состоянии " + this);
    }
}
