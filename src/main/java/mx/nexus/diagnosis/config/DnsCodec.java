package mx.nexus.diagnosis.config;

import me.srrapero720.waterconfig.api.ICodec;
import mx.nexus.diagnosis.data.Dns;
import mx.nexus.diagnosis.data.Ip;

import java.util.ArrayList;
import java.util.List;

/**
 * Forma persistida en {@code settings.toml} de un resolutor DNS de comprobación: {@code "Nombre; IP"}, con varias IP
 * separadas por comas. waterconfig lo descubre como servicio {@link ICodec}.
 */
public final class DnsCodec implements ICodec<Dns> {
    @Override
    public String encode(Dns dns) {
        return dns.name() + "; " + String.join(", ", dns.servers().stream().map(Ip::text).toList());
    }

    /** Resolutor del texto, o null si el nombre falta o alguna dirección no es una IP literal. */
    @Override
    public Dns decode(String value) {
        // EL NOMBRE NUNCA LLEVA ';' (LO PROHIBEN LAS REGLAS), ASI QUE EL ULTIMO ';' SEPARA NOMBRE Y SERVIDORES
        int split = value == null ? -1 : value.lastIndexOf(';');
        if (split <= 0) return null;
        String name = value.substring(0, split).strip();
        List<Ip> servers = new ArrayList<>();
        for (String text: value.substring(split + 1).split(",")) {
            Ip server = Ip.parse(text);
            if (server == null) return null;
            servers.add(server);
        }
        if (name.isEmpty()) return null;
        return Dns.of(name, servers);
    }

    @Override
    public Class<Dns> type() {
        return Dns.class;
    }
}
