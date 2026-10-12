package mx.nexus.diagnosis.data;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

// VERIFICA CONSOLIDACIÓN DE BSSID, SEÑAL RSSI Y OCUPACIÓN ESTIMADA POR EMISOR WI-FI.
class WifiStateTest {
    @Test
    void overlapMapDeduplicatesEmittersAcrossAdjacentChannelsAndSeparatesBands() {
        WifiState state = state(
                ap("main", "AA:10:20:30:40:01", -50, 1, "2.4 GHz"),
                ap("alias", "CC:10:20:30:40:02", -50, 3, "2.4 GHz"),
                ap("other", "E4:82:10:D4:7A:48", -60, 6, "2.4 GHz"),
                ap("high", "E4:82:10:D4:7A:48", -60, 1, "6 GHz"),
                ap("unknown", "E4:82:10:D4:7A:49", -60, 0, "2.4 GHz"));
        assertEquals(Map.of(1, 1, 3, 2, 6, 2), state.channelOverlap("2.4 GHz"));
        assertEquals(Map.of(1, 1), state.channelOverlap("6 GHz"));
        assertEquals(Map.of(), state.channelOverlap("5 GHz"));
        for (String band: List.of("2.4 GHz", "5 GHz", "6 GHz")) {
            state.channelOverlap(band).forEach((channel, count) ->
                    assertEquals(count.intValue(), state.channelOverlap(band, channel)));
        }
    }

    @Test
    void physicalPatternKeepsTheFourMiddleOctetsOfAUnicastBssid() {
        assertEquals("10:20:30:40", WifiState.physicalId(Mac.parse(" aa:10:20:30:40:01 ")));
        assertEquals("BSSID:", WifiState.physicalId(null));
    }

    @Test
    void physicalEmitterCombinesBandsOnlyWhenTheSsidMatches() {
        WifiState state = state(
                ap("red", "AA:10:20:30:40:01", -50, 1, "2.4 GHz"),
                ap("red", "AA:10:20:30:40:01", -70, 6, "2.4 GHz"),
                ap("red", "CC:10:20:30:40:02", -80, 36, "5 GHz"),
                ap("invitados", "0E:10:20:30:40:03", -65, 40, "5 GHz"),
                ap("otro", "E4:82:10:D4:7A:48", -40, 11, "2.4 GHz"));

        assertEquals(3, state.accessPoints().size());
        WifiState.AccessPoint combined = state.accessPoint(Mac.parse("CC:10:20:30:40:02"));
        assertEquals(-70, combined.rssiDbm());
        assertEquals(List.of("red"), combined.ssids());
        assertEquals(List.of(Mac.parse("AA:10:20:30:40:01"), Mac.parse("CC:10:20:30:40:02")), combined.bssids());
        assertEquals(List.of(
                new WifiState.BandSignal("2.4 GHz", -60, List.of(1, 6)),
                new WifiState.BandSignal("5 GHz", -80, List.of(36))), combined.bands());
        assertEquals(-60, state.rssi(Mac.parse("AA:10:20:30:40:01")));
        assertEquals(List.of("invitados"), state.accessPoint(Mac.parse("0E:10:20:30:40:03")).ssids());
    }

    @Test
    void physicalPatternIgnoresOnlyFirstAndLastBssidBytes() {
        assertEquals(WifiState.physicalId(Mac.parse("BC:07:1D:BD:9E:B6")),
                WifiState.physicalId(Mac.parse("0E:07:1D:BD:9E:B7")));
        assertEquals(WifiState.physicalId(Mac.parse("CC:05:77:40:2D:6C")),
                WifiState.physicalId(Mac.parse("CC:05:77:40:2D:71")));
        assertNotEquals(WifiState.physicalId(Mac.parse("CC:05:77:40:2D:6C")),
                WifiState.physicalId(Mac.parse("28:6E:DA:AC:A8:40")));
    }

    @Test
    void groupAndEmptyBssidsDoNotShareThePhysicalPattern() {
        assertNotEquals(WifiState.physicalId(Mac.parse("01:10:20:30:40:01")),
                WifiState.physicalId(Mac.parse("03:10:20:30:40:02")));
        assertNotEquals(WifiState.physicalId(Mac.parse("00:00:00:00:00:00")),
                WifiState.physicalId(Mac.parse("FF:FF:FF:FF:FF:FF")));
    }

    @Test
    void channelOccupationDeduplicatesAliasesWithinEveryBandAndChannel() {
        WifiState state = state(
                ap("jrap", "BC:07:1D:BD:9E:B6", -35, 2, "2.4 GHz"),
                ap("jrap-mlo", "0E:07:1D:BD:9E:B6", -36, 2, "2.4 GHz"),
                ap("jrap", "BC:07:1D:BD:9E:B7", -40, 36, "5 GHz"),
                ap("oculta", "CC:05:77:40:2D:6E", -45, 8, "2.4 GHz"),
                ap("club", "CC:05:77:40:2D:6F", -44, 8, "2.4 GHz"),
                ap("ont", "CC:05:77:40:2D:71", -60, 149, "5 GHz"),
                ap("infinitum", "E4:82:10:D4:7A:48", -65, 11, "2.4 GHz"),
                ap("infinitum", "E4:82:10:D4:7A:4C", -68, 149, "5 GHz"),
                ap("otro", "AC:51:AB:E7:09:00", -80, 149, "5 GHz"));

        assertEquals(1, state.channelLoad("2.4 GHz").get(2));
        assertEquals(1, state.channelLoad("2.4 GHz").get(8));
        assertEquals(3, state.emitterCount("2.4 GHz"));
        assertEquals(2, state.channelOverlap("2.4 GHz", 8));
        assertEquals(4, state.emitterCount("5 GHz"));
        assertEquals(3, state.channelLoad("5 GHz").get(149));
        assertEquals(3, state.channelOverlap("5 GHz", 149));
    }

    @Test
    void currentContentionExcludesEveryAliasOfTheAssociatedEmitter() {
        WifiLink link = new WifiLink("red", Mac.parse("BC:07:1D:BD:9E:B6"), "802.11ax", 100,
                1_000_000, 1_000_000, "WPA3-SAE", "CCMP (AES)", 2, "2.4 GHz");
        WifiState state = new WifiState(true, true, link, List.of(
                ap("red", "BC:07:1D:BD:9E:B6", -35, 2, "2.4 GHz"),
                ap("mlo", "0E:07:1D:BD:9E:B6", -36, 2, "2.4 GHz"),
                ap("vecino", "CC:05:77:40:2D:6C", -60, 3, "2.4 GHz")));

        assertEquals(1, state.currentContention());
    }

    @Test
    void signalPercentageUsesTheFullMinus120ToMinus30Range() {
        assertEquals(0, WifiState.signalPercent(-130));
        assertEquals(0, WifiState.signalPercent(-120));
        assertEquals(33, WifiState.signalPercent(-90));
        assertEquals(50, WifiState.signalPercent(-75));
        assertEquals(59, WifiState.signalPercent(-67));
        assertEquals(78, WifiState.signalPercent(-50));
        assertEquals(100, WifiState.signalPercent(-30));
        assertEquals(100, WifiState.signalPercent(-10));
    }

    private static WifiState state(WifiScan... scan) {
        return new WifiState(true, false, null, List.of(scan));
    }

    private static WifiScan ap(String ssid, String bssid, int rssi, int channel, String band) {
        return new WifiScan(ssid, Mac.parse(bssid), rssi, channel, band);
    }
}
