package mx.nexus.diagnosis.data;

/** Pool DHCP secundario detectado, con su bloque /24, la IP del router y su MAC. */
public record SecondaryPool(Prefix prefix, Ip routerIp, Mac routerMac) {}
