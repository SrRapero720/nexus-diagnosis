package mx.nexus.diagnosis.backend.result;

import mx.nexus.diagnosis.backend.DualStack;
import mx.nexus.diagnosis.backend.Eyeballs;

// RESULTADO CON EL VEREDICTO, LAS SEÑALES QUE LO SOSTIENEN Y EL VEREDICTO DE HAPPY EYEBALLS QUE LO ALIMENTA.
public record Assessment(DualStack.Verdict verdict, boolean hasGlobalV6, boolean hasV6Gateway, boolean hasV6Dns,
                         boolean v6Egress, Eyeballs.Verdict eye) {}
