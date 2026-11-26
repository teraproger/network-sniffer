package ru.mirea.sniffer.stats;

import java.util.List;
import java.util.function.Predicate;
import ru.mirea.sniffer.model.IpStatistics;
import ru.mirea.sniffer.model.ProtocolStatistics;

/**
 * Фильтр отображаемых строк по точному IP-адресу и протоколу.
 * Накопленные счётчики не изменяет (FR-07).
 */
public class FilterService {
    private String ipFilter = "";
    private String protocolFilter = "";

    public void setIpFilter(String ip) {
        this.ipFilter = ip == null ? "" : ip.trim();
    }

    public void setProtocolFilter(String protocol) {
        this.protocolFilter = protocol == null ? "" : protocol.trim();
    }

    public List<IpStatistics> filterIp(List<IpStatistics> source) {
        Predicate<IpStatistics> p =
                s -> ipFilter.isEmpty() || s.getIpAddress().equals(ipFilter);
        return source.stream().filter(p).toList();
    }

    public List<ProtocolStatistics> filterProtocol(List<ProtocolStatistics> source) {
        Predicate<ProtocolStatistics> p =
                s -> protocolFilter.isEmpty()
                        || s.getProtocol().equalsIgnoreCase(protocolFilter);
        return source.stream().filter(p).toList();
    }

    public boolean isActive() {
        return !ipFilter.isEmpty() || !protocolFilter.isEmpty();
    }

    public void clear() {
        ipFilter = "";
        protocolFilter = "";
    }
}
