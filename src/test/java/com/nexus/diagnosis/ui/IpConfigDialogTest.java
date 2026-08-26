package com.nexus.diagnosis.ui;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class IpConfigDialogTest {

    @Test
    void suffixGroupingFollowsTheActualPrefixBoundary() {
        assertEquals("0000:ffff:0000:ffff", IpConfigDialog.formatSuffix("0000ffff0000ffff", 64));
        assertEquals("ff:0000:ffff:0000", IpConfigDialog.formatSuffix("ff0000ffff0000", 72));
    }
}
