package mx.nexus.diagnosis.model;

import java.util.List;

public record PathMtu(int minimum, int maximum, int destinations, boolean exactSource, List<String> targets) {
    public PathMtu { targets = List.copyOf(targets); }
}
