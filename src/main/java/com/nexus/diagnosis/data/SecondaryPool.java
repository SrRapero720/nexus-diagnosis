package com.nexus.diagnosis.data;

/**
 * Un pool DHCP secundario detectado (router propio dentro de la LAN): prefijo, router y su MAC.
 */
public record SecondaryPool(String prefix, int prefixLen, String routerIp, String routerMac) {
}
