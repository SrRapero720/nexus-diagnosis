package mx.nexus.diagnosis.backend.result;

// UN POOL DHCP SECUNDARIO DETECTADO (ROUTER PROPIO DENTRO DE LA LAN): PREFIJO, ROUTER Y SU MAC.
public record SecondaryPool(String prefix, int prefixLen, String routerIp, String routerMac) {}
