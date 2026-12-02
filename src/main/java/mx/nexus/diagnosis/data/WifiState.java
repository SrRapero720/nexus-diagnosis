package mx.nexus.diagnosis.data;

import java.util.*;

/** Estado Wi-Fi con la conexión y los BSS visibles, que reúne los alias de BSSID que comparten SSID y huella central. */
public record WifiState(boolean present, boolean connected, WifiLink link, List<WifiScan> scan) {
    /** Señal promedio y canales observados de una banda dentro de un BSSID consolidado. */
    public record BandSignal(String band, int rssiDbm, List<Integer> channels) {
        /** Copia defensivamente los canales. */
        public BandSignal {
            channels = List.copyOf(channels);
        }
    }

    /** Emisor estimado consolidado con todos sus SSID y BSSID y el promedio equitativo de sus bandas. */
    public record AccessPoint(String id, List<String> ssids, List<Mac> bssids, int rssiDbm,
                              List<BandSignal> bands) {
        /** Copia defensivamente los SSID, BSSID y bandas. */
        public AccessPoint {
            ssids = List.copyOf(ssids);
            bssids = List.copyOf(bssids);
            bands = List.copyOf(bands);
        }

        /** Indica si el emisor estimado contiene exactamente ese BSSID. */
        public boolean containsBssid(Mac bssid) {
            return bssid != null && bssids.contains(bssid);
        }
    }

    /** Copia defensivamente el escaneo. */
    public WifiState {
        scan = scan == null ? List.of() : List.copyOf(scan);
    }

    /** Devuelve los emisores estimados, reuniendo BSSID alias solo si anuncian el mismo SSID y pesando cada banda una vez. */
    public List<AccessPoint> accessPoints() {
        Map<String, List<WifiScan>> groups = new LinkedHashMap<>();
        for (WifiScan ap: scan) {
            String id = physicalId(ap.bssid()) + "|SSID:" + (ap.ssid() == null ? "" : ap.ssid().trim().toUpperCase(Locale.ROOT));
            groups.computeIfAbsent(id, ignored -> new ArrayList<>()).add(ap);
        }

        List<AccessPoint> points = new ArrayList<>(groups.size());
        for (var group: groups.entrySet()) {
            List<WifiScan> entries = group.getValue();
            Map<String, List<WifiScan>> byBand = new TreeMap<>(Comparator.comparingInt((String band) -> switch (band) {
                case "2.4 GHz" -> 0;
                case "5 GHz" -> 1;
                case "6 GHz" -> 2;
                default -> 3;
            }));
            for (WifiScan entry: entries)
                byBand.computeIfAbsent(entry.band(), ignored -> new ArrayList<>()).add(entry);

            List<BandSignal> bands = new ArrayList<>(byBand.size());
            int bandRssiTotal = 0;
            for (var bandEntry: byBand.entrySet()) {
                List<WifiScan> radios = bandEntry.getValue();
                int bandRssi = (int) Math.round(radios.stream().mapToInt(WifiScan::rssiDbm).average().orElse(-120));
                Set<Integer> channels = new TreeSet<>();
                for (WifiScan radio: radios) if (radio.channel() > 0) channels.add(radio.channel());
                bands.add(new BandSignal(bandEntry.getKey(), bandRssi, List.copyOf(channels)));
                bandRssiTotal += bandRssi;
            }

            Set<String> ssids = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
            Set<Mac> bssids = new TreeSet<>();
            for (WifiScan entry: entries) {
                if (entry.ssid() != null && !entry.ssid().isBlank()) ssids.add(entry.ssid());
                if (entry.bssid() != null) bssids.add(entry.bssid());
            }
            int average = bands.isEmpty() ? entries.getFirst().rssiDbm()
                    : (int) Math.round((double) bandRssiTotal / bands.size());
            points.add(new AccessPoint(group.getKey(), List.copyOf(ssids), List.copyOf(bssids), average, bands));
        }
        points.sort(Comparator.comparingInt(AccessPoint::rssiDbm).reversed()
                .thenComparing(ap -> String.join(" / ", ap.ssids()), String.CASE_INSENSITIVE_ORDER)
                .thenComparing(AccessPoint::id));
        return List.copyOf(points);
    }

    /** Devuelve el emisor consolidado que contiene ese BSSID, null si dejó de estar visible. */
    public AccessPoint accessPoint(Mac bssid) {
        if (bssid == null) return null;
        for (AccessPoint point: accessPoints()) if (point.containsBssid(bssid)) return point;
        return null;
    }

    /** Devuelve el RSSI promedio de las filas de ese BSSID exacto, null si no está visible. */
    public Integer rssi(Mac bssid) {
        if (bssid == null) return null;
        int total = 0, count = 0;
        for (WifiScan ap: scan) {
            if (!bssid.equals(ap.bssid())) continue;
            total += ap.rssiDbm();
            count++;
        }
        return count == 0 ? null : (int) Math.round((double) total / count);
    }

    /** Devuelve los emisores estimados por canal, contando una sola vez los SSID y BSSID del mismo patrón. */
    public Map<Integer, Integer> channelLoad(String band) {
        Map<Integer, Integer> load = new TreeMap<>();
        for (var entry: channelIdentities(band).entrySet()) load.put(entry.getKey(), entry.getValue().size());
        return load;
    }

    private TreeMap<Integer, Set<String>> channelIdentities(String band) {
        TreeMap<Integer, Set<String>> identities = new TreeMap<>();
        for (WifiScan ap: scan) {
            if (ap.channel() <= 0 || !ap.band().equals(band)) continue;
            identities.computeIfAbsent(ap.channel(), ignored -> new LinkedHashSet<>()).add(physicalId(ap.bssid()));
        }
        return identities;
    }

    /** Devuelve cuántos emisores estimados únicos hay en una banda, aunque aparezcan en varios canales. */
    public int emitterCount(String band) {
        Set<String> identities = new LinkedHashSet<>();
        for (WifiScan ap: scan) if (ap.channel() > 0 && ap.band().equals(band)) identities.add(physicalId(ap.bssid()));
        return identities.size();
    }

    /** Devuelve cuántos emisores comparten ese canal, sin contar SSID invitados, ocultos o MLO como radios distintos. */
    public int coChannel(String band, int channel) {
        return affectingIdentities(band, channel, false).size();
    }

    /** Devuelve cuántos emisores afectan a ese canal, con solape de canales a menos de cinco posiciones en 2.4 GHz. */
    public int channelOverlap(String band, int channel) {
        return affectingIdentities(band, channel, "2.4 GHz".equals(band)).size();
    }

    private Set<String> affectingIdentities(String band, int channel, boolean adjacent) {
        Set<String> identities = new LinkedHashSet<>();
        for (WifiScan ap: scan) {
            if (!ap.band().equals(band) || ap.channel() <= 0) continue;
            boolean affects = adjacent ? Math.abs((long) ap.channel() - channel) < 5 : ap.channel() == channel;
            if (affects) identities.add(physicalId(ap.bssid()));
        }
        return identities;
    }

    /** Devuelve la ocupación estimada por canal, deduplicada por el patrón de BSSID. */
    public Map<Integer, Integer> channelOverlap(String band) {
        if (!"2.4 GHz".equals(band)) return channelLoad(band);
        TreeMap<Integer, Set<String>> identities = channelIdentities(band);
        Map<Integer, Integer> overlap = new TreeMap<>();
        for (int channel: identities.keySet()) {
            Set<String> affected = new LinkedHashSet<>();
            for (Set<String> emitters: identities.subMap(Math.max(1, channel - 4), true,
                    (int) Math.min(Integer.MAX_VALUE, (long) channel + 4), true).values())
                affected.addAll(emitters);
            overlap.put(channel, affected.size());
        }
        return overlap;
    }

    /** Devuelve cuántos emisores estimados afectan al canal asociado, sin el propio punto de acceso. */
    public int currentContention() {
        if (!connected || link == null || link.channel() <= 0) return 0;
        Set<String> identities = affectingIdentities(link.band(), link.channel(), "2.4 GHz".equals(link.band()));
        identities.remove(physicalId(link.bssid()));
        return identities.size();
    }

    /** Devuelve la huella heurística de un BSSID, ignorando el primer y el último octeto, y conserva los cuatro centrales. */
    public static String physicalId(Mac bssid) {
        // UNA MAC DE GRUPO O NULA NO IDENTIFICA UN RADIO: CONSERVA SU TEXTO PARA NO FUSIONARSE CON OTRA
        if (bssid == null || !bssid.unicast()) return "BSSID:" + (bssid == null ? "" : bssid.text());
        return bssid.text().substring(3, 14);
    }

    /** Convierte el RSSI en dBm a porcentaje, de 0 % en -120 a 100 % en -30 o más. */
    public static int signalPercent(int rssiDbm) {
        return Math.max(0, Math.min(100, (int) Math.round((rssiDbm + 120) * 100.0 / 90.0)));
    }
}
