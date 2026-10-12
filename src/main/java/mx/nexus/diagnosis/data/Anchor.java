package mx.nexus.diagnosis.data;

/** Dirección visible de un tramo de red: su red (CIDR) o, sin máscara conocida, una dirección. */
public sealed interface Anchor permits Ip, Prefix {
    /** Texto canónico. */
    String text();
}
