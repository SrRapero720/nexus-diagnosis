package mx.nexus.diagnosis.data;

/** Perfil de conexión de Windows: nombre de la red, interfaz, categoría de privacidad y conectividad por familia. */
public record NetProfile(String name, int ifIndex, String alias, Category category, Connectivity ipv4, Connectivity ipv6) {
    /** Categoría NetworkCategory del perfil. */
    public enum Category {PUBLIC, PRIVATE, DOMAIN}

    /** Conectividad NLM_CONNECTIVITY reducida a una familia. */
    public enum Connectivity {DISCONNECTED, NO_TRAFFIC, SUBNET, LOCAL_NETWORK, INTERNET}

    /** Categoría correspondiente al valor CIM de NetworkCategory. */
    public static Category category(long code) {
        return code == 1 ? Category.PRIVATE : code == 2 ? Category.DOMAIN : Category.PUBLIC;
    }

    /** Conectividad correspondiente al valor CIM de IPv4Connectivity o IPv6Connectivity. */
    public static Connectivity connectivity(long code) {
        return code >= 0 && code < Connectivity.values().length ? Connectivity.values()[(int) code] : Connectivity.DISCONNECTED;
    }
}
