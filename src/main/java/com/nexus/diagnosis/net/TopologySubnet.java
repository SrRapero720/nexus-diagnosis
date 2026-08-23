package com.nexus.diagnosis.net;

import com.nexus.diagnosis.data.TopologyHost;

import java.util.List;

public record TopologySubnet(String cidr, String label, Topology.Kind kind, boolean cgnat, List<TopologyHost> hosts) {
}
