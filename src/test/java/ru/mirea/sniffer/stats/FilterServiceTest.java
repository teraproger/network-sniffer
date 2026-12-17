package ru.mirea.sniffer.stats;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import ru.mirea.sniffer.model.IpStatistics;
import ru.mirea.sniffer.model.ProtocolStatistics;

class FilterServiceTest {
    private final List<IpStatistics> ips =
            List.of(new IpStatistics("10.0.0.1"), new IpStatistics("10.0.0.11"));
    private final List<ProtocolStatistics> protocols =
            List.of(new ProtocolStatistics("TCP"), new ProtocolStatistics("DNS"));

    // ---------- filterIp ----------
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
    void ipFilterDoesNotMatchPrefix() {
        FilterService f = new FilterService();
        f.setIpFilter("10.0.0");
        assertTrue(f.filterIp(ips).isEmpty());
    }

    @Test
    void ipFilterWithUnknownAddressGivesEmptyList() {
        FilterService f = new FilterService();
        f.setIpFilter("8.8.8.8");
        assertTrue(f.filterIp(ips).isEmpty());
    }

    @Test
    void ipFilterOnEmptySourceGivesEmptyList() {
        FilterService f = new FilterService();
        f.setIpFilter("10.0.0.1");
        assertTrue(f.filterIp(List.of()).isEmpty());
    }

    @Test
    void ipFilterDoesNotModifySource() {
        FilterService f = new FilterService();
        f.setIpFilter("10.0.0.1");
        f.filterIp(ips);
        assertEquals(2, ips.size());
    }

    @Test
    void ipFilterKeepsOrder() {
        FilterService f = new FilterService();
        assertEquals("10.0.0.1", f.filterIp(ips).get(0).getIpAddress());
        assertEquals("10.0.0.11", f.filterIp(ips).get(1).getIpAddress());
    }

    // ---------- filterProtocol ----------
    @Test
    void protocolFilterIgnoresCase() {
        FilterService f = new FilterService();
        f.setProtocolFilter("dns");
        assertEquals("DNS", f.filterProtocol(protocols).get(0).getProtocol());
    }

    @Test
    void protocolFilterIsExactNotSubstring() {
        FilterService f = new FilterService();
        f.setProtocolFilter("D");
        assertTrue(f.filterProtocol(protocols).isEmpty());
    }

    @Test
    void protocolFilterTrimsSpaces() {
        FilterService f = new FilterService();
        f.setProtocolFilter("  TCP ");
        assertEquals(1, f.filterProtocol(protocols).size());
    }

    @Test
    void protocolFilterWithUnknownNameGivesEmptyList() {
        FilterService f = new FilterService();
        f.setProtocolFilter("QUIC");
        assertTrue(f.filterProtocol(protocols).isEmpty());
    }

    @Test
    void protocolFilterOnEmptySourceGivesEmptyList() {
        FilterService f = new FilterService();
        f.setProtocolFilter("TCP");
        assertTrue(f.filterProtocol(List.of()).isEmpty());
    }

    @Test
    void ipFilterDoesNotAffectProtocols() {
        FilterService f = new FilterService();
        f.setIpFilter("8.8.8.8");
        assertEquals(2, f.filterProtocol(protocols).size());
    }

    @Test
    void protocolFilterDoesNotAffectIps() {
        FilterService f = new FilterService();
        f.setProtocolFilter("QUIC");
        assertEquals(2, f.filterIp(ips).size());
    }

    // ---------- setIpFilter / setProtocolFilter с null и пробелами ----------
    @Test
    void nullIpFilterMeansNoFilter() {
        FilterService f = new FilterService();
        f.setIpFilter("10.0.0.1");
        f.setIpFilter(null);
        assertFalse(f.isActive());
    }

    @Test
    void nullProtocolFilterMeansNoFilter() {
        FilterService f = new FilterService();
        f.setProtocolFilter("TCP");
        f.setProtocolFilter(null);
        assertFalse(f.isActive());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "   ", "\t"})
    void blankFiltersAreInactive(String blank) {
        FilterService f = new FilterService();
        f.setIpFilter(blank);
        f.setProtocolFilter(blank);
        assertFalse(f.isActive());
    }

    // ---------- isActive ----------
    @Test
    void isActiveWithIpOnly() {
        FilterService f = new FilterService();
        f.setIpFilter("1.1.1.1");
        assertTrue(f.isActive());
    }

    @Test
    void isActiveWithProtocolOnly() {
        FilterService f = new FilterService();
        f.setProtocolFilter("TCP");
        assertTrue(f.isActive());
    }

    // ---------- clear ----------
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

    @Test
    void clearRestoresProtocolRows() {
        FilterService f = new FilterService();
        f.setProtocolFilter("TCP");
        f.clear();
        assertEquals(2, f.filterProtocol(protocols).size());
    }

    @Test
    void clearOnFreshServiceIsHarmless() {
        FilterService f = new FilterService();
        f.clear();
        assertFalse(f.isActive());
    }

    @Test
    void filterCanBeSetAgainAfterClear() {
        FilterService f = new FilterService();
        f.setIpFilter("10.0.0.1");
        f.clear();
        f.setIpFilter("10.0.0.11");
        assertEquals("10.0.0.11", f.filterIp(ips).get(0).getIpAddress());
    }
}
