package com.nexus.diagnosis.data;

import com.nexus.diagnosis.net.DualStack;
import com.nexus.diagnosis.net.Eyeballs;

// RESULTADO CON EL VEREDICTO, LAS SEÑALES QUE LO SOSTIENEN Y EL VEREDICTO DE HAPPY EYEBALLS QUE LO ALIMENTA.
public record Assessment(DualStack.Verdict verdict, boolean hasGlobalV6, boolean hasV6Gateway, boolean hasV6Dns,
                         boolean v6Egress, Eyeballs.Verdict eye) {}
