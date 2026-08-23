package com.nexus.diagnosis.data;

import com.nexus.diagnosis.net.DualStack;
import com.nexus.diagnosis.net.Eyeballs;

/**
 * Resultado con el veredicto, las señales que lo sostienen y el veredicto de Happy Eyeballs que lo alimenta.
 */
public record Assessment(DualStack.Verdict verdict, boolean hasGlobalV6, boolean hasV6Gateway, boolean hasV6Dns,
                         boolean v6Egress, Eyeballs.Verdict eye) {
}
