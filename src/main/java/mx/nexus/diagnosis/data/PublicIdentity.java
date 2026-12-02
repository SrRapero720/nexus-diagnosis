package mx.nexus.diagnosis.data;

/**
 * Identidad pública de la salida a internet: lo que ve un servidor externo y lo que pide una mesa de soporte.
 *
 * @param publicV4 IPv4 pública; null si no se obtuvo
 * @param publicV6 IPv6 pública; null si no se obtuvo
 * @param asnV4 sistema autónomo de la IPv4 pública; null si no se resolvió
 * @param asnV6 sistema autónomo de la IPv6 pública; null si no se resolvió
 * @param isp organización de RDAP o, si no hay, el nombre del AS; vacío sin dato
 * @param source fuentes que respondieron ("dns", "cymru", "+rdap")
 */
public record PublicIdentity(Ip publicV4, Ip publicV6, Asn asnV4, Asn asnV6, String isp, String source) {
    /** Normaliza el proveedor y la fuente nulos a vacío. */
    public PublicIdentity {
        isp = isp == null ? "" : isp;
        source = source == null ? "" : source;
    }
}
