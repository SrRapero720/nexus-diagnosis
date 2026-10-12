package mx.nexus.diagnosis.component;

import org.junit.jupiter.api.Test;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.PTRRecord;
import org.xbill.DNS.Section;
import static org.junit.jupiter.api.Assertions.*;

class LanNameReplyTest {
    @Test
    void unrelatedMdnsAnnouncementsCannotRenameTheQueriedDevice() throws Exception {
        Name requested = Name.fromString("20.1.168.192.in-addr.arpa.");
        Message answer = new Message();
        answer.getHeader().setFlag(Flags.QR);
        answer.addRecord(new PTRRecord(Name.fromString("21.1.168.192.in-addr.arpa."), DClass.IN, 120,
                Name.fromString("unrelated.local.")), Section.ANSWER);
        assertEquals("", LanName.parseMdns(answer.toWire(), requested));
        answer.addRecord(new PTRRecord(requested, DClass.IN, 120, Name.fromString("printer.local.")), Section.ANSWER);
        assertEquals("printer.local", LanName.parseMdns(answer.toWire(), requested));
        answer.getHeader().unsetFlag(Flags.QR);
        assertEquals("", LanName.parseMdns(answer.toWire(), requested));
    }
}
