package mx.nexus.diagnosis.model;

import mx.nexus.diagnosis.backend.Topology;
import java.util.List;

public record Network(String id, String parentId, int interfaceIndex, String label, String cidr,
                      String glyph, Topology.Kind kind, Topology.Layout layout, int order,
                      List<NetworkDevice> devices, List<Wan> wans, String coverage, String detail) {
    public Network { devices = List.copyOf(devices); wans = List.copyOf(wans); }
    public boolean local() { return kind.local(); }
}
