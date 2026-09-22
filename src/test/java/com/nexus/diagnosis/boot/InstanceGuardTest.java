package com.nexus.diagnosis.boot;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class InstanceGuardTest {
    @Test
    void onlyTargetsPackagedExecutable() {
        assertTrue(InstanceGuard.targetImage("C:\\Apps\\NexusDiagnosis.exe"));
        assertTrue(InstanceGuard.targetImage("c:/apps/NEXUSDIAGNOSIS.EXE"));
        assertFalse(InstanceGuard.targetImage("C:\\Apps\\java.exe"));
        assertFalse(InstanceGuard.targetImage(null));
    }

    @Test
    void executableIdentityUsesFullCaseInsensitiveWindowsPath() {
        assertTrue(InstanceGuard.sameImage("C:\\Apps\\NexusDiagnosis.exe", "c:/apps/NEXUSDIAGNOSIS.EXE"));
        assertTrue(InstanceGuard.sameImage("\\\\?\\C:\\Apps\\NexusDiagnosis.exe", "C:\\Apps\\NexusDiagnosis.exe"));
        assertTrue(InstanceGuard.sameImage("\\\\?\\UNC\\server\\apps\\NexusDiagnosis.exe",
                "\\\\server\\apps\\NexusDiagnosis.exe"));
        assertFalse(InstanceGuard.sameImage("C:\\Apps\\NexusDiagnosis.exe", "D:\\Apps\\NexusDiagnosis.exe"));
        assertFalse(InstanceGuard.sameImage(null, "C:\\Apps\\NexusDiagnosis.exe"));
    }

    @Test
    void mutexIdentityIsStablePerExecutablePath() {
        String first = InstanceGuard.mutexName("C:\\Apps\\NexusDiagnosis.exe");
        assertEquals(first, InstanceGuard.mutexName("c:/apps/NEXUSDIAGNOSIS.EXE"));
        assertNotEquals(first, InstanceGuard.mutexName("C:\\Portable\\NexusDiagnosis.exe"));
        assertEquals("Local\\NexusDiagnosis-".length() + 64, first.length());
    }

    @Test
    void elevatedHelperBypassesGuiExclusivityEvenWhenMalformed() {
        assertTrue(InstanceGuard.helper(new String[]{"--helper=abc", "--parent=1"}));
        assertFalse(InstanceGuard.helper(new String[]{"--parent=1"}));
        assertFalse(InstanceGuard.helper(null));
    }
}
