package ru.mirea.sniffer.stats;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;
import ru.mirea.sniffer.model.IpStatistics;
import ru.mirea.sniffer.model.ProtocolStatistics;

class FilterServiceTest {
    private final List<IpStatistics> ips =
            List.of(new IpStatistics("10.0.0.1"), new IpStatistics("10.0.0.11"));
    private final List<ProtocolStatistics> protocols =
            List.of(new ProtocolStatistics("TCP"), new ProtocolStatistics("DNS"));

    @Test
    void emptyFilterKeepsEverything() {
        FilterService f = new FilterService();
        assertEquals(2, f.filterIp(ips).size());
        assertEquals(2, f.filterProtocol(protocols).size());
        assertFalse(f.isActive());
    }

    @Test
    void ipFilterIsExactMatch() {
        FilterService f = new FilterService();
        f.setIpFilter(" 10.0.0.1 ");
        List<IpStatistics> result = f.filterIp(ips);
        assertEquals(1, result.size());
        assertEquals("10.0.0.1", result.get(0).getIpAddress());
    }

    @Test
    void protocolFilterIgnoresCase() {
        FilterService f = new FilterService();
        f.setProtocolFilter("dns");
        assertEquals("DNS", f.filterProtocol(protocols).get(0).getProtocol());
    }

    @Test
    void clearResetsFilters() {
        FilterService f = new FilterService();
        f.setIpFilter("10.0.0.1");
        f.setProtocolFilter("TCP");
        assertTrue(f.isActive());
        f.clear();
        assertFalse(f.isActive());
        assertEquals(2, f.filterIp(ips).size());
    }
}
