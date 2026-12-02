package mx.nexus.diagnosis.data;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;

/**
 * Dirección IP de cualquier familia: IPv4 o IPv6 con zona numérica opcional.
 * Solo se crea desde texto literal, bytes o {@link InetAddress}; nunca consulta DNS. {@link #text()} es la forma canónica.
 *
 * @param high 64 bits altos de una IPv6; cero en IPv4
 * @param low 64 bits bajos de una IPv6, o los 32 bits de una IPv4
 * @param v6 verdadero si la familia es IPv6
 * @param zone índice de interfaz de una IPv6 con ámbito ({@code %n}); cero si no tiene
 */
public record Ip(long high, long low, boolean v6, int zone) implements Comparable<Ip>, Anchor {
    /** Difusión limitada IPv4 (255.255.255.255): todos los equipos del enlace, nunca un destino unicast. */
    public static final Ip BROADCAST = v4(0xFFFF_FFFFL);
    /** Loopback IPv4 (127.0.0.1): el propio equipo; un servicio atado a ella no es alcanzable desde la red. */
    public static final Ip LOOPBACK = v4(0x7F00_0001L);
    /** Dirección sin especificar IPv4 (0.0.0.0). */
    public static final Ip ANY_V4 = v4(0);
    /** Grupo IPv6 de todos los nodos del enlace (ff02::1): un eco a él hace que cada vecino responda y se anuncie. */
    public static final Ip ALL_NODES = new Ip(0xFF02_0000_0000_0000L, 1, true, 0);

    /** Alcance de una dirección: dónde es válida y si puede representar una salida pública. */
    public enum Scope {
        // 0.0.0.0 Y :: SIGNIFICAN "NINGUNA DIRECCION"; SOLO SIRVEN COMO COMODIN AL ESCUCHAR O ANTES DE TENER IP
        UNSPECIFIED,
        // 127/8 Y ::1: EL PROPIO EQUIPO; EL TRAFICO NUNCA SALE A LA RED
        LOOPBACK,
        // 224/4 Y ff00::/8: GRUPOS; UN PAQUETE LLEGA A VARIOS EQUIPOS, NUNCA ES ORIGEN NI PUERTA DE ENLACE
        MULTICAST,
        // 169.254/16 (APIPA) Y fe80::/10: VALIDAS SOLO EN EL ENLACE; NINGUN ROUTER LAS REENVIA
        LINK,
        // 100.64/10 (RFC 6598): ESPACIO COMPARTIDO DEL OPERADOR PARA CGNAT; NO ES LA LAN DEL CLIENTE NI INTERNET
        SHARED,
        // RFC 1918 (10/8, 172.16/12, 192.168/16) Y ULA fc00::/7: REDES INTERNAS QUE INTERNET NO ENRUTA
        PRIVATE,
        // DOCUMENTACION, PRUEBAS, BENCHMARK Y RESERVADAS (0/8, 192.0.0/24, TEST-NET, 198.18/15, 240/4, 2001:db8::/32,
        // 2001:2::/48, 3fff::/20 Y CASI TODO IPV6 FUERA DE 2000::/3); INTERNET NO LAS ENRUTA COMO DESTINO PUBLICO
        RESERVED,
        // ENRUTABLE EN INTERNET (IPV6 2000::/3 Y NAT64 64:ff9b::/96): LA UNICA CLASE QUE PUEDE SER UNA IP PUBLICA
        GLOBAL;

        /** Alcance de un texto literal, o null si el texto no es una dirección IP. */
        public static Scope of(String text) {
            Ip ip = parse(text);
            return ip == null ? null : ip.scope();
        }

        /**
         * Verdadero en las redes internas que nunca son una salida pública: las privadas (RFC 1918, ULA) y el espacio
         * compartido del operador (CGNAT), que sigue detrás de un NAT aunque ya no sea la LAN del cliente.
         */
        public boolean internal() {
            return this == PRIVATE || this == SHARED;
        }
    }

    /** Valida que una IPv4 no use bits altos ni zona y que la zona no sea negativa. */
    public Ip {
        if (!v6 && (high != 0 || low >>> 32 != 0 || zone != 0) || zone < 0)
            throw new IllegalArgumentException("Invalid IP value");
    }

    /** IPv4 a partir de sus 32 bits sin signo. */
    public static Ip v4(long bits) {
        return new Ip(0, bits & 0xFFFF_FFFFL, false, 0);
    }

    /**
     * Interpreta un literal IPv4 punteado estricto (cuatro octetos decimales sin ceros a la izquierda) o IPv6 con zona
     * numérica opcional.
     *
     * @return la dirección, o null si el texto no es un literal válido
     */
    public static Ip parse(String text) {
        if (text == null) return null;
        String value = text.strip();
        if (value.indexOf(':') < 0) {
            long bits = parseV4(value);
            return bits < 0 ? null : v4(bits);
        }
        int zone = 0, percent = value.indexOf('%');
        if (percent >= 0) {
            // LA ZONA DE UNA IPV6 CON AMBITO ES EL INDICE NUMERICO DE LA INTERFAZ (fe80::1%12)
            String index = value.substring(percent + 1);
            if (index.isEmpty() || index.length() > 10 || !index.chars().allMatch(c -> c >= '0' && c <= '9')) return null;
            long parsed = Long.parseLong(index);
            if (parsed < 1 || parsed > Integer.MAX_VALUE) return null;
            zone = (int) parsed;
            value = value.substring(0, percent);
        }
        long[] words = new long[8];
        int count = 0, gap = -1, i = 0, length = value.length();
        // "::" COMPRIME UNO O MAS GRUPOS DE CEROS Y SOLO PUEDE APARECER UNA VEZ
        if (value.startsWith("::")) {
            gap = 0;
            i = 2;
        } else if (value.startsWith(":")) return null;
        while (i < length) {
            int start = i, word = 0;
            while (i < length && i - start < 5 && Character.digit(value.charAt(i), 16) >= 0 && value.charAt(i) < 128)
                word = word << 4 | Character.digit(value.charAt(i++), 16);
            if (i < length && value.charAt(i) == '.') {
                // LOS ULTIMOS 32 BITS PUEDEN ESCRIBIRSE COMO IPV4 (::ffff:192.0.2.1)
                long embedded = parseV4(value.substring(start));
                if (embedded < 0 || count > 6) return null;
                words[count++] = embedded >>> 16;
                words[count++] = embedded & 0xFFFF;
                i = length;
                break;
            }
            if (i == start || i - start > 4 || count == 8) return null;
            words[count++] = word;
            if (i == length) break;
            if (value.charAt(i++) != ':' || i == length) return null;
            if (value.charAt(i) == ':') {
                if (gap >= 0) return null;
                gap = count;
                i++;
            }
        }
        if (gap < 0 ? count != 8 : count > 7) return null;
        long high = 0, low = 0;
        for (int index = 0; index < 8; index++) {
            int source = gap < 0 || index < gap ? index : index - (8 - count);
            long word = gap >= 0 && index >= gap && index < gap + 8 - count ? 0 : words[source];
            if (index < 4) high = high << 16 | word;
            else low = low << 16 | word;
        }
        return new Ip(high, low, true, zone);
    }

    /**
     * Dirección a partir de 4 o 16 bytes en orden de red; una IPv6 mapeada a IPv4 conserva su familia.
     *
     * @return la dirección, o null si la longitud no corresponde a ninguna familia
     */
    public static Ip of(byte[] bytes) {
        if (bytes == null || bytes.length != 4 && bytes.length != 16) return null;
        long high = 0, low = 0;
        for (int i = 0; i < bytes.length; i++) {
            if (bytes.length == 16 && i < 8) high = high << 8 | bytes[i] & 0xFF;
            else low = low << 8 | bytes[i] & 0xFF;
        }
        return new Ip(high, low, bytes.length == 16, 0);
    }

    /** Dirección equivalente a un {@link InetAddress}, conservando el índice de ámbito IPv6; null si es null. */
    public static Ip of(InetAddress address) {
        if (address == null) return null;
        Ip ip = of(address.getAddress());
        return address instanceof Inet6Address v6 && v6.getScopeId() > 0 ? ip.zoned(v6.getScopeId()) : ip;
    }

    /** Bytes en orden de red: 4 en IPv4 y 16 en IPv6. */
    public byte[] bytes() {
        byte[] out = new byte[v6 ? 16 : 4];
        for (int i = out.length - 1, shift = 0; i >= 0; i--, shift += 8)
            out[i] = (byte) ((v6 && i < 8 ? high >>> shift - 64 : low >>> shift) & 0xFF);
        return out;
    }

    /** Dirección de socket equivalente; una IPv6 mapeada sigue siendo IPv6 y la zona pasa a ser su ámbito. */
    public InetAddress inet() {
        try {
            return v6 ? Inet6Address.getByAddress(null, bytes(), zone > 0 ? zone : -1) : InetAddress.getByAddress(bytes());
        } catch (UnknownHostException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    /** Número de bits de la familia: 32 o 128. */
    public int bits() {
        return v6 ? 128 : 32;
    }

    /**
     * Copia con la zona de la interfaz {@code zone} si la dirección solo vale dentro de un enlace (fe80::/10 o multicast
     * IPv6) y aún no tiene zona; cualquier otra dirección, o una zona no positiva, se devuelve igual.
     */
    public Ip zoned(int zone) {
        // SOLO EL ENLACE NECESITA SABER POR QUE INTERFAZ SALE; UNA GLOBAL CON sin6_scope_id NO LA NECESITA
        boolean link = v6 && (high >>> 54 == 0x3FA || high >>> 56 == 0xFF);
        return link && zone > 0 && this.zone == 0 ? new Ip(high, low, true, zone) : this;
    }

    /** La misma dirección sin zona, para comparar direcciones observadas en distintas interfaces. */
    public Ip unzoned() {
        return zone == 0 ? this : new Ip(high, low, v6, 0);
    }

    /** La IPv4 expresada como IPv6 mapeada (::ffff:a.b.c.d); una IPv6 se devuelve igual. */
    public Ip mapped() {
        return v6 ? this : new Ip(0, 0xFFFF_0000_0000L | low, true, 0);
    }

    /** Verdadero si es una IPv6 mapeada (::ffff:a.b.c.d): la forma en que una pila IPv6 representa a una IPv4. */
    public boolean v4Mapped() {
        return v6 && high == 0 && low >>> 32 == 0xFFFF;
    }

    /**
     * Forma con la que se compara la identidad: sin zona y, si es una IPv6 mapeada, su IPv4. Dos direcciones con la
     * misma identidad son el mismo destino, así que es la clave de conjuntos, cachés y consultas externas.
     */
    public Ip identity() {
        return v4Mapped() ? v4(low) : unzoned();
    }

    /** Verdadero si ambas son la misma dirección aunque una tenga zona o sea la IPv6 mapeada de la otra. */
    public boolean same(Ip other) {
        return other != null && identity().equals(other.identity());
    }

    /** Verdadero si ambos textos son literales de la misma dirección, sin importar notación ni zona. */
    public static boolean same(String first, String second) {
        Ip parsed = parse(first);
        return parsed != null && parsed.same(parse(second));
    }

    /**
     * Texto canónico de un literal IP; cualquier otro texto se devuelve sin espacios en los extremos para que su
     * validación lo rechace, y null sigue siendo null.
     */
    public static String canonical(String text) {
        Ip ip = parse(text);
        return ip != null ? ip.text() : text == null ? null : text.strip();
    }

    /** Verdadero si la dirección es enrutable en Internet, es decir, una IP pública. */
    public boolean global() {
        return scope() == Scope.GLOBAL;
    }

    /**
     * Verdadero si una interfaz puede tenerla asignada como origen unicast. Excluye la nula, loopback, multicast, las
     * IPv6 mapeadas y, en IPv4, 0/8, 240/4 y la difusión; APIPA, privadas, CGNAT, públicas y las reservadas que usan
     * los túneles TUN (198.18/15) o CLAT (192.0.0/24) sí pueden serlo.
     */
    public boolean assignable() {
        Scope scope = scope();
        if (scope == Scope.UNSPECIFIED || scope == Scope.LOOPBACK || scope == Scope.MULTICAST || v4Mapped()) return false;
        // 0/8 SOLO SIGNIFICA "ESTA RED" Y 240/4 (CON 255.255.255.255) NUNCA SE ASIGNA A UNA INTERFAZ
        return v6 || low >>> 24 != 0 && low >>> 24 < 240;
    }

    /** Clasificación de alcance única para todo el programa. */
    public Scope scope() {
        // UNA IPV6 MAPEADA (::ffff:0:0/96) REPRESENTA A SU IPV4 Y SE CLASIFICA COMO ELLA
        if (!v6 || v4Mapped()) {
            long a = low & 0xFFFF_FFFFL;
            int first = (int) (a >>> 24), second = (int) (a >>> 16 & 0xFF), third = (int) (a >>> 8 & 0xFF);
            if (a == 0) return Scope.UNSPECIFIED;
            if (first == 127) return Scope.LOOPBACK;
            if (first >= 224 && first <= 239) return Scope.MULTICAST;
            if (first == 169 && second == 254) return Scope.LINK;
            if (first == 100 && (second & 0xC0) == 64) return Scope.SHARED;
            if (first == 10 || first == 172 && (second & 0xF0) == 16 || first == 192 && second == 168) return Scope.PRIVATE;
            // 192.0.0.9 Y 192.0.0.10 SON ANYCAST PUBLICOS (PCP Y TURN) DENTRO DEL BLOQUE IETF 192.0.0/24
            if (a == 0xC000_0009L || a == 0xC000_000AL) return Scope.GLOBAL;
            // 0/8, 240/4 (INCLUYE 255.255.255.255), 192.0.0/24, TEST-NET-1/2/3 Y 198.18/15 DE BENCHMARK
            if (first == 0 || first >= 240 || first == 192 && second == 0 && (third == 0 || third == 2)
                    || first == 198 && (second & 0xFE) == 18 || first == 198 && second == 51 && third == 100
                    || first == 203 && second == 0 && third == 113) return Scope.RESERVED;
            return Scope.GLOBAL;
        }
        if (high == 0 && low == 0) return Scope.UNSPECIFIED;
        if (high == 0 && low == 1) return Scope.LOOPBACK;
        if (high >>> 56 == 0xFF) return Scope.MULTICAST;
        if (high >>> 54 == 0x3FA) return Scope.LINK;
        // ULA fc00::/7 Y EL ANTIGUO SITE-LOCAL fec0::/10 SON REDES INTERNAS COMO RFC 1918
        if (high >>> 57 == 0x7E || high >>> 54 == 0x3FB) return Scope.PRIVATE;
        // NAT64 64:ff9b::/96 (RFC 6052) LLEVA DENTRO UNA IPV4 PUBLICA: SE ALCANZA EN INTERNET AUNQUE ESTE FUERA DE 2000::/3
        if (high == 0x0064_FF9B_0000_0000L && low >>> 32 == 0) return Scope.GLOBAL;
        // DOCUMENTACION 2001:db8::/32 Y 3fff::/20, BENCHMARK 2001:2::/48; FUERA DE 2000::/3 NADA MAS ES UNICAST GLOBAL
        if (high >>> 32 == 0x2001_0DB8L || high >>> 44 == 0x3_FFF0L || high >>> 16 == 0x2001_0002_0000L) return Scope.RESERVED;
        return high >>> 61 == 1 ? Scope.GLOBAL : Scope.RESERVED;
    }

    /**
     * Texto canónico: IPv4 punteada; IPv6 según RFC 5952 (minúsculas, sin ceros a la izquierda, "::" en la racha
     * de ceros más larga) y la zona como {@code %n}.
     */
    public String text() {
        if (!v6) return v4Text(low);
        StringBuilder out = new StringBuilder(45);
        if (v4Mapped()) out.append("::ffff:").append(v4Text(low & 0xFFFF_FFFFL));
        else {
            int[] words = new int[8];
            for (int i = 0; i < 8; i++) words[i] = (int) ((i < 4 ? high >>> 48 - i * 16 : low >>> 48 - (i - 4) * 16) & 0xFFFF);
            // RFC 5952: SOLO SE COMPRIME LA RACHA MAS LARGA DE DOS O MAS GRUPOS CERO; EN EMPATE, LA PRIMERA
            int best = -1, bestLength = 1;
            for (int i = 0; i < 8; ) {
                int end = i;
                while (end < 8 && words[end] == 0) end++;
                if (end - i > bestLength) {
                    best = i;
                    bestLength = end - i;
                }
                i = Math.max(end, i + 1);
            }
            for (int i = 0; i < 8; i++) {
                if (i == best) {
                    out.append(i == 0 ? "::" : ":");
                    i += bestLength - 1;
                    continue;
                }
                out.append(Integer.toHexString(words[i]));
                if (i < 7) out.append(':');
            }
        }
        if (zone > 0) out.append('%').append(zone);
        return out.toString();
    }

    @Override
    public String toString() {
        return text();
    }

    /** Orden estable: IPv4 antes que IPv6, después por valor numérico y por zona. */
    @Override
    public int compareTo(Ip other) {
        if (v6 != other.v6) return v6 ? 1 : -1;
        int order = Long.compareUnsigned(high, other.high);
        if (order == 0) order = Long.compareUnsigned(low, other.low);
        return order != 0 ? order : Integer.compare(zone, other.zone);
    }

    // CUATRO OCTETOS DECIMALES DE 1 A 3 DIGITOS SEPARADOS POR PUNTOS; -1 SI NO ES ASI. SE RECHAZA EL CERO A LA
    // IZQUIERDA: inet_addr Y OTROS PARSERS DE WINDOWS LEEN "010" COMO OCTAL (8) Y CONFIGURARIAN OTRA DIRECCION
    private static long parseV4(String text) {
        long value = 0;
        int i = 0, length = text.length();
        for (int part = 0; part < 4; part++) {
            int start = i, octet = 0;
            while (i < length && i - start < 3 && text.charAt(i) >= '0' && text.charAt(i) <= '9')
                octet = octet * 10 + text.charAt(i++) - '0';
            if (i == start || octet > 255 || i - start > 1 && text.charAt(start) == '0') return -1;
            value = value << 8 | octet;
            if (part < 3 && (i == length || text.charAt(i++) != '.')) return -1;
        }
        return i == length ? value : -1;
    }

    private static String v4Text(long bits) {
        return (bits >>> 24 & 0xFF) + "." + (bits >>> 16 & 0xFF) + "." + (bits >>> 8 & 0xFF) + "." + (bits & 0xFF);
    }
}
