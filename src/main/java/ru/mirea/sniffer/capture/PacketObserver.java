package ru.mirea.sniffer.capture;

import ru.mirea.sniffer.model.PacketInfo;

/** Подписчик на события захвата (роль Observer в паттерне «Наблюдатель»). */
@FunctionalInterface
public interface PacketObserver {
    void onPacket(PacketInfo info);
}
