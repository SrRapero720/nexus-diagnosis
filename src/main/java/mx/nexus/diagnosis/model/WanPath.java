package mx.nexus.diagnosis.model;

import mx.nexus.diagnosis.backend.MultiWan;
import java.util.List;

public record WanPath(int interfaceIndex, String source, String gateway, List<Wan> exits,
                      int attempted, int answered, int destinations) {
    public WanPath { exits = List.copyOf(exits); }
    public int observedCount() { return exits.size(); }
    public int revalidatedCount() { return (int) exits.stream().filter(exit -> exit.freshness() == Wan.Freshness.RECENT).count(); }
    public int confirmedCount() { return (int) exits.stream().filter(Wan::confirmed).count(); }
    public int provisionalCount() { return (int) exits.stream().filter(exit -> !exit.confirmed()).count(); }

    public static WanPath from(MultiWan.Path path, List<Wan> exits) {
        return new WanPath(path.candidate().ifIndex(), path.candidate().localIp(), path.candidate().gateway(),
                exits, path.attempted(), path.answered(), path.destinations());
    }
}
