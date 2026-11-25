package ru.mirea.sniffer.model;

import java.time.Instant;

/** Неизменяемое описание одного захваченного IPv4-пакета. */
public record PacketInfo(String srcIp, String dstIp, String protocol,
                         int size, Instant timestamp) { }
