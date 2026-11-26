package ru.mirea.sniffer.capture;

import java.util.List;
import java.util.Objects;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import org.pcap4j.core.BpfProgram.BpfCompileMode;
import org.pcap4j.core.NotOpenException;
import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.PcapNativeException;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.PcapNetworkInterface.PromiscuousMode;
import org.pcap4j.core.Pcaps;
import ru.mirea.sniffer.model.PacketInfo;
import ru.mirea.sniffer.parser.PacketParser;

/** Фасад над pcap4j и субъект (Subject) паттерна «Наблюдатель». */
public final class PacketCaptureService implements AutoCloseable {
    private static final System.Logger LOG =
            System.getLogger(PacketCaptureService.class.getName());

    private final PacketParser parser;
    private final List<PacketObserver> observers = new CopyOnWriteArrayList<>();
    private volatile Consumer<CaptureException> errorHandler = e -> { };
    private PcapHandle handle;
    private Thread worker;

    public PacketCaptureService(PacketParser parser) {
        this.parser = parser;
    }

    // ---------- Наблюдатель ----------
    public void addObserver(PacketObserver o) {
        observers.add(Objects.requireNonNull(o));
    }

    public void removeObserver(PacketObserver o) {
        observers.remove(o);
    }

    public void onError(Consumer<CaptureException> handler) {
        errorHandler = handler;
    }

    private void publish(PacketInfo info) {
        for (PacketObserver o : observers) {
            try {
                o.onPacket(info);
            } catch (RuntimeException e) {           // сбой одного подписчика
                LOG.log(System.Logger.Level.ERROR, "Observer failed", e);
            }                                  // не должен прервать захват
        }
    }

    // ---------- Фасад: простой API вместо работы с pcap4j ----------
    public static List<String> listInterfaces() throws CaptureException {
        try {
            return Pcaps.findAllDevs().stream()
                    .map(PcapNetworkInterface::getName).toList();
        } catch (PcapNativeException e) {
            throw new CaptureException("Не удалось получить интерфейсы", e);
        }
    }

    public void open(String interfaceName) throws CaptureException {
        close();                                // освободить прежний handle
        try {
            handle = new PcapHandle.Builder(interfaceName)
                    .snaplen(65536)
                    .promiscuousMode(PromiscuousMode.PROMISCUOUS)
                    .timeoutMillis(100)
                    .build();
            handle.setFilter("ip", BpfCompileMode.OPTIMIZE);   // только IPv4
        } catch (PcapNativeException | NotOpenException e) {
            close();
            throw new CaptureException("Нет доступа к интерфейсу "
                    + interfaceName + " (проверьте права на /dev/bpf*)", e);
        }
    }

    public void start() {
        PcapListenerAdapter listener =
                new PcapListenerAdapter(parser, this::publish);
        worker = new Thread(() -> {
            try {
                handle.loop(-1, listener);     // блокируется до breakLoop()
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } catch (PcapNativeException | NotOpenException e) {
                errorHandler.accept(new CaptureException("Ошибка захвата", e));
            }
        }, "packet-capture");
        worker.setDaemon(true);
        worker.start();
    }

    public void stop() throws CaptureException {
        try {
            if (handle != null && handle.isOpen()) {
                handle.breakLoop();
            }
            if (worker != null) {
                worker.join(2_000);
            }
        } catch (NotOpenException | InterruptedException e) {
            throw new CaptureException("Ошибка при остановке захвата", e);
        }
    }

    @Override
    public void close() {
        if (handle != null && handle.isOpen()) {
            handle.close();                     // освобождение ресурсов (FR-10)
        }
    }
}
