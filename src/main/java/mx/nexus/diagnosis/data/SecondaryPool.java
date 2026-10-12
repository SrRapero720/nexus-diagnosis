package mx.nexus.diagnosis.data;

// UN POOL DHCP SECUNDARIO DETECTADO (ROUTER PROPIO DENTRO DE LA LAN): SU BLOQUE /24, LA IP DEL ROUTER Y SU MAC.
public record SecondaryPool(Prefix prefix, Ip routerIp, Mac routerMac) {}
