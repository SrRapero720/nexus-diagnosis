package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.AssignedIp;
import mx.nexus.diagnosis.data.Device;
import mx.nexus.diagnosis.data.HostEvidence;
import mx.nexus.diagnosis.data.Ip;
import mx.nexus.diagnosis.data.Mac;
import mx.nexus.diagnosis.support.BoundedCache;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.xbill.DNS.ARecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.PTRRecord;
import org.xbill.DNS.SRVRecord;
import org.xbill.DNS.Section;
import org.xbill.DNS.TXTRecord;
import org.xbill.DNS.Type;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MobileDiscoveryTest {
    @Test
    void correlatesAdbPtrSrvTxtAndAddressAcrossPackets() throws Exception {
        Name service = Name.fromString("_adb-tls-connect._tcp.local.");
        Name instance = Name.fromString("adb-serial._adb-tls-connect._tcp.local.");
        Name host = Name.fromString("pixel.local.");
        MobileDiscovery.Collector collector = new MobileDiscovery.Collector();

        Message browse = new Message();
        browse.addRecord(new PTRRecord(service, DClass.IN, 120, instance), Section.ANSWER);
        browse.addRecord(new SRVRecord(instance, DClass.IN, 120, 0, 0, 37123, host), Section.ADDITIONAL);
        browse.addRecord(new TXTRecord(instance, DClass.IN, 120,
                List.of("product_model=Pixel 8", "given_name=Jorge's Pixel")), Section.ADDITIONAL);
        collector.accept(browse, InetAddress.getByName("192.168.1.42"), null);

        Message address = new Message();
        address.addRecord(new ARecord(host, DClass.IN, 120, InetAddress.getByName("192.168.1.42")), Section.ANSWER);
        collector.accept(address, InetAddress.getByName("192.168.1.42"), null);

        List<MobileDiscovery.Evidence> found = collector.evidence();
        assertEquals(1, found.size());
        MobileDiscovery.Evidence evidence = found.getFirst();
        assertEquals(List.of(Ip.parse("192.168.1.42")), evidence.addresses());
        assertEquals("Pixel 8", evidence.model());
        assertEquals("Jorge's Pixel", evidence.name());
        assertTrue(evidence.connect());
        assertTrue(evidence.adb());
        assertTrue(evidence.mobile());
        assertFalse(evidence.pairing());
        assertFalse(evidence.legacy());
        assertFalse(evidence.quickShare());
        assertFalse(evidence.apple());
    }

    @Test
    void mergesServicesForOneResolvedHostAndUsesSourceOnlyAsFallback() throws Exception {
        Name pairing = Name.fromString("adb-pair._adb-tls-pairing._tcp.local.");
        Name legacy = Name.fromString("adb-old._adb._tcp.local.");
        Name host = Name.fromString("android.local.");
        MobileDiscovery.Collector collector = new MobileDiscovery.Collector();

        Message first = new Message();
        first.addRecord(new PTRRecord(Name.fromString("_adb-tls-pairing._tcp.local."), DClass.IN, 1, pairing),
                Section.ANSWER);
        first.addRecord(new SRVRecord(pairing, DClass.IN, 1, 0, 0, 37124, host), Section.ANSWER);
        first.addRecord(new TXTRecord(pairing, DClass.IN, 1, List.of("model=Phone\nInjected")), Section.ADDITIONAL);
        collector.accept(first, InetAddress.getByName("192.168.1.50"), null);
        Message second = new Message();
        second.addRecord(new PTRRecord(Name.fromString("_adb._tcp.local."), DClass.IN, 1, legacy), Section.ANSWER);
        second.addRecord(new SRVRecord(legacy, DClass.IN, 1, 0, 0, 5555, host), Section.ANSWER);
        collector.accept(second, InetAddress.getByName("192.168.1.50"), null);

        MobileDiscovery.Evidence evidence = collector.evidence().getFirst();
        assertEquals(List.of(Ip.parse("192.168.1.50")), evidence.addresses());
        assertEquals("Phone Injected", evidence.model());
        assertTrue(evidence.pairing());
        assertTrue(evidence.legacy());
    }

    @Test
    void quickShareDeclaresTheFormAndTheVisibleName() throws Exception {
        // INFORMACION DE EXTREMO: TIPO TELEFONO (BITS 1-3 = 1), 16 BYTES, LONGITUD Y NOMBRE UTF-8
        byte[] name = "Pixel de Jesús".getBytes(StandardCharsets.UTF_8);
        byte[] info = new byte[18 + name.length];
        info[0] = (byte) (1 << 1);
        info[17] = (byte) name.length;
        System.arraycopy(name, 0, info, 18, name.length);
        String encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(info);
        Name service = Name.fromString("_FC9F5ED42C8A._tcp.local.");
        Name instance = Name.fromString("I0ZvbzEyM0FC._FC9F5ED42C8A._tcp.local.");
        Name host = Name.fromString("Android.local.");
        MobileDiscovery.Collector collector = new MobileDiscovery.Collector();
        Message browse = new Message();
        browse.addRecord(new PTRRecord(service, DClass.IN, 120, instance), Section.ANSWER);
        browse.addRecord(new SRVRecord(instance, DClass.IN, 120, 0, 0, 44155, host), Section.ADDITIONAL);
        browse.addRecord(new TXTRecord(instance, DClass.IN, 120, List.of("n=" + encoded)), Section.ADDITIONAL);
        browse.addRecord(new ARecord(host, DClass.IN, 120, InetAddress.getByName("192.168.1.60")), Section.ADDITIONAL);
        collector.accept(browse, InetAddress.getByName("192.168.1.60"), null);

        MobileDiscovery.Evidence evidence = collector.evidence().getFirst();
        assertTrue(evidence.quickShare());
        assertFalse(evidence.adb());
        assertTrue(evidence.mobile());
        assertEquals(HostEvidence.Form.PHONE, evidence.form());
        assertEquals("Pixel de Jesús", evidence.name());
        assertEquals(List.of(Ip.parse("192.168.1.60")), evidence.addresses());
        // UN PORTATIL CON QUICK SHARE DE WINDOWS DECLARA TIPO 3
        info[0] = (byte) (3 << 1);
        Object[] laptop = MobileDiscovery.quickShareInfo(Base64.getUrlEncoder().encodeToString(info).getBytes(StandardCharsets.US_ASCII));
        assertEquals(HostEvidence.Form.LAPTOP, laptop[0]);
        assertEquals(null, MobileDiscovery.quickShareInfo("***".getBytes(StandardCharsets.US_ASCII)));
    }

    @Test
    void appleContinuityNamesTheDeviceAndAsksMacsForTheirModel() throws Exception {
        Name service = Name.fromString("_companion-link._tcp.local.");
        Name iphone = Name.fromString("iPhone\\032de\\032Ana._companion-link._tcp.local.");
        Name iphoneHost = Name.fromString("iPhone-de-Ana.local.");
        Name mac = Name.fromString("MacBook\\032de\\032Ana._companion-link._tcp.local.");
        Name macHost = Name.fromString("MacBook-de-Ana.local.");
        MobileDiscovery.Collector collector = new MobileDiscovery.Collector();
        List<Message> asked = new ArrayList<>();

        Message browse = new Message();
        browse.addRecord(new PTRRecord(service, DClass.IN, 120, iphone), Section.ANSWER);
        browse.addRecord(new SRVRecord(iphone, DClass.IN, 120, 0, 0, 49152, iphoneHost), Section.ADDITIONAL);
        browse.addRecord(new ARecord(iphoneHost, DClass.IN, 120, InetAddress.getByName("192.168.1.70")), Section.ADDITIONAL);
        browse.addRecord(new PTRRecord(service, DClass.IN, 120, mac), Section.ANSWER);
        browse.addRecord(new SRVRecord(mac, DClass.IN, 120, 0, 0, 49153, macHost), Section.ADDITIONAL);
        browse.addRecord(new ARecord(macHost, DClass.IN, 120, InetAddress.getByName("192.168.1.71")), Section.ADDITIONAL);
        collector.accept(browse, InetAddress.getByName("192.168.1.70"), asked::add);
        // EL COLECTOR PIDE EL TXT <host>._device-info._tcp DE CADA HOST APPLE; SOLO EL MAC RESPONDE
        assertEquals(List.of("iphone-de-ana._device-info._tcp.local.", "macbook-de-ana._device-info._tcp.local."),
                asked.stream().map(query -> query.getQuestion().getName().toString().toLowerCase()).toList());
        assertEquals(Type.TXT, asked.getFirst().getQuestion().getType());
        Message info = new Message();
        info.addRecord(new TXTRecord(Name.fromString("MacBook-de-Ana._device-info._tcp.local."), DClass.IN, 120,
                List.of("model=MacBookPro18,3", "osxvers=23")), Section.ANSWER);
        collector.accept(info, InetAddress.getByName("192.168.1.71"), asked::add);

        List<MobileDiscovery.Evidence> found = collector.evidence();
        assertEquals(2, found.size());
        MobileDiscovery.Evidence phone = found.stream().filter(e -> e.addresses().contains(Ip.parse("192.168.1.70"))).findFirst().orElseThrow();
        MobileDiscovery.Evidence laptop = found.stream().filter(e -> e.addresses().contains(Ip.parse("192.168.1.71"))).findFirst().orElseThrow();
        assertTrue(phone.apple());
        assertEquals("iPhone de Ana", phone.name());
        assertEquals("", phone.model());
        assertEquals(HostEvidence.Form.UNKNOWN, phone.form());
        assertEquals("MacBookPro18,3", laptop.model());
        assertEquals(HostEvidence.Form.LAPTOP, laptop.form());
        assertEquals("MacBook de Ana", laptop.name());
    }

    @Test
    void deviceInfoIsAskedOncePerHostAndRememberedAcrossRounds() throws Exception {
        BoundedCache<String, MobileDiscovery.Model> models = new BoundedCache<>(16);
        Name service = Name.fromString("_companion-link._tcp.local.");
        Name mac = Name.fromString("MacBook\\032de\\032Ana._companion-link._tcp.local.");
        Name macHost = Name.fromString("MacBook-de-Ana.local.");
        Message browse = new Message();
        browse.addRecord(new PTRRecord(service, DClass.IN, 120, mac), Section.ANSWER);
        browse.addRecord(new SRVRecord(mac, DClass.IN, 120, 0, 0, 49153, macHost), Section.ADDITIONAL);
        browse.addRecord(new ARecord(macHost, DClass.IN, 120, InetAddress.getByName("192.168.1.71")), Section.ADDITIONAL);
        Message info = new Message();
        info.addRecord(new TXTRecord(Name.fromString("MacBook-de-Ana._device-info._tcp.local."), DClass.IN, 120,
                List.of("model=MacBookPro18,3")), Section.ANSWER);
        List<Message> asked = new ArrayList<>();
        MobileDiscovery.Collector first = new MobileDiscovery.Collector(models);
        first.accept(browse, InetAddress.getByName("192.168.1.71"), asked::add);
        first.accept(info, InetAddress.getByName("192.168.1.71"), asked::add);
        assertEquals(1, asked.size());
        // LA RONDA SIGUIENTE NO VUELVE A PREGUNTAR Y TOMA EL MODELO DE LA MEMORIA COMPARTIDA
        MobileDiscovery.Collector second = new MobileDiscovery.Collector(models);
        second.accept(browse, InetAddress.getByName("192.168.1.71"), asked::add);
        assertEquals(1, asked.size(), "a host asked minutes ago is not asked again");
        assertEquals("MacBookPro18,3", second.evidence().getFirst().model());
    }

    @Test
    void deviceServicesCarrySignalsModelAndName() throws Exception {
        MobileDiscovery.Collector collector = new MobileDiscovery.Collector();
        Name cast = Name.fromString("Chromecast-4f1a._googlecast._tcp.local."), castHost = Name.fromString("4f1a.local.");
        Message browse = new Message();
        browse.addRecord(new PTRRecord(Name.fromString("_googlecast._tcp.local."), DClass.IN, 120, cast), Section.ANSWER);
        browse.addRecord(new SRVRecord(cast, DClass.IN, 120, 0, 0, 8009, castHost), Section.ADDITIONAL);
        browse.addRecord(new TXTRecord(cast, DClass.IN, 120, List.of("md=Chromecast", "fn=Sala", "ca=4101")), Section.ADDITIONAL);
        browse.addRecord(new ARecord(castHost, DClass.IN, 120, InetAddress.getByName("192.168.1.80")), Section.ADDITIONAL);
        Name tv = Name.fromString("Living\\032Room._airplay._tcp.local."), tvHost = Name.fromString("Apple-TV.local.");
        browse.addRecord(new PTRRecord(Name.fromString("_airplay._tcp.local."), DClass.IN, 120, tv), Section.ANSWER);
        browse.addRecord(new SRVRecord(tv, DClass.IN, 120, 0, 0, 7000, tvHost), Section.ADDITIONAL);
        browse.addRecord(new TXTRecord(tv, DClass.IN, 120, List.of("model=AppleTV6,2", "deviceid=AA:BB:CC:DD:EE:FF")), Section.ADDITIONAL);
        browse.addRecord(new ARecord(tvHost, DClass.IN, 120, InetAddress.getByName("192.168.1.81")), Section.ADDITIONAL);
        Name camera = Name.fromString("Camara\\032Patio._hap._tcp.local.");
        browse.addRecord(new PTRRecord(Name.fromString("_hap._tcp.local."), DClass.IN, 120, camera), Section.ANSWER);
        browse.addRecord(new TXTRecord(camera, DClass.IN, 120, List.of("md=Circle View", "ci=17")), Section.ADDITIONAL);
        List<Message> asked = new ArrayList<>();
        collector.accept(browse, InetAddress.getByName("192.168.1.82"), asked::add);

        List<MobileDiscovery.Evidence> found = collector.evidence();
        MobileDiscovery.Evidence chromecast = found.stream().filter(e -> e.addresses().contains(Ip.parse("192.168.1.80"))).findFirst().orElseThrow();
        assertEquals(Set.of(HostEvidence.Signal.CAST), chromecast.signals());
        assertEquals("Chromecast", chromecast.model());
        assertEquals("Sala", chromecast.name(), "Cast names come from fn, never from the instance id");
        assertFalse(chromecast.mobile());
        assertTrue(chromecast.announced());
        MobileDiscovery.Evidence appleTv = found.stream().filter(e -> e.addresses().contains(Ip.parse("192.168.1.81"))).findFirst().orElseThrow();
        assertEquals(Set.of(HostEvidence.Signal.AIRPLAY), appleTv.signals());
        assertEquals("AppleTV6,2", appleTv.model());
        assertEquals("Living Room", appleTv.name());
        MobileDiscovery.Evidence patio = found.stream().filter(e -> e.name().equals("Camara Patio")).findFirst().orElseThrow();
        assertEquals(Set.of(HostEvidence.Signal.HOMEKIT, HostEvidence.Signal.HOMEKIT_CAMERA), patio.signals());
        assertEquals(List.of(Ip.parse("192.168.1.82")), patio.addresses(), "without A records the packet source is the fallback");
        // AIRPLAY TAMBIEN PIDE EL MODELO DEL HOST POR _device-info
        assertEquals(List.of("apple-tv._device-info._tcp.local."),
                asked.stream().map(query -> query.getQuestion().getName().toString().toLowerCase()).toList());
    }

    @Test
    void upnpDescriptionsBecomeSignals() {
        Ssdp.Reply root = new Ssdp.Reply(Ip.parse("192.168.1.1"), Map.of("st", "upnp:rootdevice",
                "usn", "uuid:1::upnp:rootdevice", "server", "Linux/5.4 UPnP/1.0 miniupnpd/2.2", "location", "http://192.168.1.1:5000/rootDesc.xml"));
        Ssdp.Description wan = new Ssdp.Description("urn:schemas-upnp-org:device:WANDevice:1", "", "", "", "", "", "",
                List.of(new Ssdp.Service("urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1", "", "", "")), List.of());
        Ssdp.Description gateway = new Ssdp.Description("urn:schemas-upnp-org:device:InternetGatewayDevice:1", "Router de casa",
                "TP-Link", "Archer AX55", "1.0", "", "", List.of(), List.of(wan));
        MobileDiscovery.Evidence router = MobileDiscovery.upnpEvidence(root, gateway);
        assertEquals(Set.of(HostEvidence.Signal.UPNP_GATEWAY), router.signals());
        assertEquals("TP-Link Archer AX55", router.model());
        assertEquals("Router de casa", router.name());
        Ssdp.Description roku = new Ssdp.Description("urn:roku-com:device:player:1-0", "Sala", "Roku", "Roku Ultra", "4800X", "", "",
                List.of(new Ssdp.Service("urn:dial-multiscreen-org:service:dial:1", "", "", "")), List.of());
        MobileDiscovery.Evidence player = MobileDiscovery.upnpEvidence(new Ssdp.Reply(Ip.parse("192.168.1.90"), Map.of()), roku);
        assertEquals(Set.of(HostEvidence.Signal.ROKU, HostEvidence.Signal.DIAL), player.signals());
        assertEquals("Roku Ultra", player.model(), "a model that already names its maker is not repeated");
        assertFalse(MobileDiscovery.upnpEvidence(root, null).announced(), "a bare root device says nothing");
    }

    @Test
    void announcementsWithoutMobileFlagsStillReachTheirHost() {
        MobileDiscovery.Evidence cast = new MobileDiscovery.Evidence(List.of(Ip.parse("192.168.1.80")), "Chromecast", "Sala",
                false, false, false, false, false, HostEvidence.Form.UNKNOWN, Set.of(HostEvidence.Signal.CAST));
        List<Device> hosts = List.of(new Device(Ip.parse("192.168.1.80"), null, false, null, null),
                new Device(Ip.parse("192.168.1.81"), null, false, null, null));
        List<Device> enriched = Topology.applyMobile(hosts, List.of(cast), adapter(), List.of());
        assertEquals(Set.of(HostEvidence.Signal.CAST), enriched.getFirst().evidence().signals());
        assertEquals("Chromecast", enriched.getFirst().evidence().model());
        assertEquals("Sala", enriched.getFirst().evidence().announcedName());
        assertFalse(enriched.get(1).evidence().announced());
    }

    @Test
    void sanitizesUntrustedMetadataAndDefensivelyCopiesAddresses() {
        String longValue = "x".repeat(90) + "\u0000";
        List<Ip> mutable = new ArrayList<>(List.of(Ip.parse("2001:db8::5"), Ip.parse("ff02::fb"), Ip.parse("2001:db8::5%7")));
        mutable.add(null);
        MobileDiscovery.Evidence evidence = new MobileDiscovery.Evidence(mutable, longValue, "  A\tB\r\nC  ", false, false, true,
                false, false, null, null);
        mutable.clear();
        assertEquals(List.of(Ip.parse("2001:db8::5")), evidence.addresses());
        assertEquals(80, evidence.model().length());
        assertEquals("A B C", evidence.name());
        assertEquals(HostEvidence.Form.UNKNOWN, evidence.form());
        assertThrows(UnsupportedOperationException.class, () -> evidence.addresses().add(Ip.parse("192.168.1.9")));
    }

    @Test
    void rejectsAnUnsafeDiscoveryWindow() {
        assertThrows(IllegalArgumentException.class, () -> MobileDiscovery.discover(null, 99));
        assertThrows(IllegalArgumentException.class, () -> MobileDiscovery.discover(null, 2001));
    }

    @Test
    void mdnsQueryUsesZeroIdNoRecursionAndTheUnicastResponseBit() {
        Message query = MobileDiscovery.query("_adb-tls-connect._tcp.local.", Type.PTR);
        assertEquals(0, query.getHeader().getID());
        assertFalse(query.getHeader().getFlag(Flags.RD));
        assertEquals(1, query.getSection(Section.QUESTION).size());
        assertEquals(DClass.IN | 0x8000, query.getSection(Section.QUESTION).getFirst().getDClass());
    }

    @Test
    void acceptsOnlySourcesInsideTheAdapterOnLinkPrefixes() throws Exception {
        Adapter adapter = adapter();
        assertTrue(MobileDiscovery.onLink(adapter, InetAddress.getByName("192.168.1.42")));
        assertTrue(MobileDiscovery.onLink(adapter, InetAddress.getByName("fe80::42")));
        assertTrue(MobileDiscovery.onLink(adapter, InetAddress.getByName("2806:2f0:71c0:f527::42")));
        assertFalse(MobileDiscovery.onLink(adapter, InetAddress.getByName("192.168.2.42")));
        assertFalse(MobileDiscovery.onLink(adapter, InetAddress.getByName("2001:db8::42")));
    }

    private static Adapter adapter() {
        return new Adapter("Ethernet", "Ethernet", Mac.parse("02:AA:BB:CC:DD:EE"), "{nic}", Adapter.Category.ETHERNET, true, 6, 7, 7,
                1_000_000_000L, 1_000_000_000L, 1500, 1500, 10, 10, true, Ip.parse("192.168.1.1"), "lan",
                List.of(new AssignedIp(Ip.parse("192.168.1.20"), 24, 4, 3, 3)),
                List.of(new AssignedIp(Ip.parse("fe80::20"), 64, 4, 3, 3), new AssignedIp(Ip.parse("2806:2f0:71c0:f527::20"), 64, 4, 3, 3)),
                List.of(Ip.parse("1.1.1.1")), List.of(), Ip.parse("192.168.1.1"), null, false, false);
    }
}
