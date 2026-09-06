package com.nexus.diagnosis.data;

import java.util.*;

/**
 * Estado del radio Wi-Fi: conexión actual y BSS visibles. Consolida por SSID los alias que comparten la huella
 * central del BSSID para reunir sus bandas, mientras la ocupación deduplica todos los SSID del mismo emisor estimado.
 */
public record WifiState(boolean present, boolean connected, WifiLink link, List<WifiScan> scan) {
    /**
     * Señal promedio y canales observados de una banda dentro de un BSSID consolidado.
     */
    public record BandSignal(String band, int rssiDbm, List<Integer> channels) {
        public BandSignal {
            channels = List.copyOf(channels);
        }
    }

    /**
     * Un emisor estimado consolidado, con todos sus SSID/BSSID y promedio equitativo de bandas.
     */
    public record AccessPoint(String id, List<String> ssids, List<String> bssids, int rssiDbm,
                              List<BandSignal> bands) {
        public AccessPoint {
            ssids = List.copyOf(ssids);
            bssids = List.copyOf(bssids);
            bands = List.copyOf(bands);
        }

        /**
         * Indica si el emisor estimado contiene el BSSID exacto solicitado.
         */
        public boolean containsBssid(String bssid) {
            if (bssid == null) return false;
            for (String candidate: bssids) if (candidate.equalsIgnoreCase(bssid)) return true;
            return false;
        }
    }

    public WifiState {
        scan = scan == null ? List.of() : List.copyOf(scan);
    }

    // LA LISTA REUNE BSSID ALIAS SOLO SI ANUNCIAN EL MISMO SSID; CADA BANDA PESA UNA VEZ EN EL PROMEDIO FINAL
    public List<AccessPoint> accessPoints() {
        Map<String, List<WifiScan>> groups = new LinkedHashMap<>();
        for (WifiScan ap: scan) {
            String id = physicalId(ap.bssid()) + "|SSID:" + normalizeSsid(ap.ssid());
            groups.computeIfAbsent(id, ignored -> new ArrayList<>()).add(ap);
        }

        List<AccessPoint> points = new ArrayList<>(groups.size());
        for (var group: groups.entrySet()) {
            List<WifiScan> entries = group.getValue();
            Map<String, List<WifiScan>> byBand = new TreeMap<>(Comparator.comparingInt(WifiState::bandOrder));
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
            Set<String> bssids = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
            for (WifiScan entry: entries) {
                if (entry.ssid() != null && !entry.ssid().isBlank()) ssids.add(entry.ssid());
                bssids.add(normalizeBssid(entry.bssid()));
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

    /**
     * Devuelve el BSSID consolidado solicitado, o null si dejó de estar visible.
     */
    public AccessPoint accessPoint(String bssid) {
        if (bssid == null) return null;
        for (AccessPoint point: accessPoints()) if (point.containsBssid(bssid)) return point;
        return null;
    }

    /**
     * RSSI promedio de las filas que pertenecen al BSSID exacto, o null si no está visible.
     */
    public Integer rssi(String bssid) {
        if (bssid == null) return null;
        int total = 0, count = 0;
        for (WifiScan ap: scan) {
            if (!ap.bssid().equalsIgnoreCase(bssid)) continue;
            total += ap.rssiDbm();
            count++;
        }
        return count == 0 ? null : (int) Math.round((double) total / count);
    }

    // CANAL -> EMISORES ESTIMADOS: VARIOS SSID/BSSID DEL MISMO PATRON CUENTAN UNA SOLA VEZ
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

    /**
     * Número de emisores estimados únicos observados en una banda, aunque aparezcan en varios canales.
     */
    public int emitterCount(String band) {
        Set<String> identities = new LinkedHashSet<>();
        for (WifiScan ap: scan) if (ap.channel() > 0 && ap.band().equals(band)) identities.add(physicalId(ap.bssid()));
        return identities.size();
    }

    // EMISORES QUE COMPARTEN CANAL; LA HUELLA EVITA CONTAR SSID INVITADOS, OCULTOS O MLO COMO RADIOS DISTINTOS
    public int coChannel(String band, int channel) {
        return affectingIdentities(band, channel, false).size();
    }

    // EN 2.4 GHz LOS CANALES A MENOS DE CINCO POSICIONES SE SOLAPAN; EN 5/6 GHz SOLO SE AFIRMA CO-CANAL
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

    /**
     * Mapa de ocupación estimada por canal, ya deduplicado mediante el patrón BSSID.
     */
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

    /**
     * Emisores estimados que afectan al canal asociado; excluye el patrón del propio punto de acceso.
     */
    public int currentContention() {
        if (!connected || link == null || link.channel() <= 0) return 0;
        Set<String> identities = affectingIdentities(link.band(), link.channel(), "2.4 GHz".equals(link.band()));
        identities.remove(physicalId(link.bssid()));
        return identities.size();
    }

    /**
     * Huella heurística tolerante a alias: ignora el primer y último octeto, que suelen variar entre MLO,
     * bandas y SSID virtuales, y conserva los cuatro octetos centrales. Un BSSID inválido nunca se fusiona.
     */
    public static String physicalId(String bssid) {
        String normalized = normalizeBssid(bssid);
        if (normalized.length() != 17) return "BSSID:" + normalized;
        for (int i = 0; i < normalized.length(); i++) {
            char c = normalized.charAt(i);
            if (i % 3 == 2 ? c != ':' : !(c >= '0' && c <= '9' || c >= 'A' && c <= 'F'))
                return "BSSID:" + normalized;
        }
        if (normalized.equals("00:00:00:00:00:00") || normalized.equals("FF:FF:FF:FF:FF:FF")
                || (Character.digit(normalized.charAt(1), 16) & 1) != 0) return "BSSID:" + normalized;
        return normalized.substring(3, 14);
    }

    /**
     * Convierte RSSI linealmente: −120 dBm es 0 %, −30 dBm o más es 100 %.
     */
    public static int signalPercent(int rssiDbm) {
        return Math.max(0, Math.min(100, (int) Math.round((rssiDbm + 120) * 100.0 / 90.0)));
    }

    private static String normalizeBssid(String bssid) {
        return bssid == null ? "" : bssid.trim().toUpperCase(Locale.ROOT);
    }

    private static String normalizeSsid(String ssid) {
        return ssid == null ? "" : ssid.trim().toUpperCase(Locale.ROOT);
    }

    private static int bandOrder(String band) {
        return switch (band) {
            case "2.4 GHz" -> 0;
            case "5 GHz" -> 1;
            case "6 GHz" -> 2;
            default -> 3;
        };
    }
}
