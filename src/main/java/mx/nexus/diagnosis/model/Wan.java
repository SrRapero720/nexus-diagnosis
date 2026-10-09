package mx.nexus.diagnosis.model;

// SALIDA PÚBLICA OBSERVADA; LA RAMA PRIVADA PUEDE SER DESCONOCIDA SIN INVENTAR UN DISPOSITIVO.
public record Wan(String id, String adapterId, String connectionSource, String branchId, String localIp,
                  String publicIp, Knowledge knowledge, Freshness freshness, int flows, int observations,
                  long firstObservedAt, long lastObservedAt, long lastConfirmedAt) {
    public enum Knowledge { CORRELATED, UNKNOWN }
    public enum Freshness { RECENT, HISTORICAL }

    public Wan {
        branchId = branchId == null ? "" : branchId;
        localIp = localIp == null ? "" : localIp;
        knowledge = knowledge == null ? Knowledge.UNKNOWN : knowledge;
        freshness = freshness == null ? Freshness.RECENT : freshness;
    }

    public boolean confirmed() { return lastConfirmedAt > 0; }
}
