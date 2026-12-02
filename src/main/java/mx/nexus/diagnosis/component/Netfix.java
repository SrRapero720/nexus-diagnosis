package mx.nexus.diagnosis.component;

import mx.nexus.diagnosis.data.Adapter;
import mx.nexus.diagnosis.data.NetfixResult;
import mx.nexus.diagnosis.nativebridge.Iphlp;
import mx.nexus.diagnosis.nativebridge.NetFlush;
import mx.nexus.diagnosis.nativebridge.Privilege;
import mx.nexus.diagnosis.nativebridge.UserFolders;
import mx.nexus.diagnosis.nativebridge.Win32Exception;
import mx.nexus.diagnosis.nativebridge.WinTools;
import org.apache.logging.log4j.Marker;
import org.apache.logging.log4j.MarkerManager;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static mx.nexus.diagnosis.NexusDiagnosis.LOGGER;

/**
 * Reparaciones de red de Windows: vaciar la caché DNS, vaciar los vecinos ARP/NDP y restablecer el catálogo de Winsock.
 * Cada paso informa su resultado y el restablecimiento de Winsock solo surte efecto al reiniciar el equipo.
 */
public final class Netfix {
    private static final Marker IT = MarkerManager.getMarker(Netfix.class.getSimpleName());
    // netsh winsock reset TARDA UNOS SEGUNDOS. EL PLAZO SOLO CUBRE UN PROCESO COLGADO
    private static final long WINSOCK_TIMEOUT_MS = 30_000;
    private static final String ADMIN = "Este paso necesita permisos de administrador.";

    private Netfix() {}

    /**
     * Ejecuta en orden los pasos pedidos: caché DNS, vecinos ARP/NDP de ifIndex (0 recorre cada adaptador activo) y
     * catálogo de Winsock. Es el único camino del proyecto que lanza un proceso: Winsock no tiene API pública de reinicio.
     */
    public static NetfixResult run(boolean dns, boolean neighbors, boolean winsock, int ifIndex) {
        List<NetfixResult.Step> steps = new ArrayList<>();
        boolean reboot = false;
        LOGGER.info(IT, "Netfix requested (dns {}, neighbors {} on {}, winsock {})", dns, neighbors, ifIndex, winsock);
        if (dns) {
            // SIN DECLARACION EN EL SDK: SOLO SE DISTINGUE SI WINDOWS LA ACEPTO
            int rc = NetFlush.dns();
            steps.add(new NetfixResult.Step("Caché DNS", rc == 0, rc, rc == 0 ? "Caché del resolvedor DNS vaciada."
                    : rc == -2 ? "Windows no ofrece la función para vaciar la caché DNS."
                    : "Windows rechazó vaciar la caché DNS: revisa que el servicio Cliente DNS esté en ejecución."));
        }
        if (neighbors) {
            if (!Privilege.elevated()) steps.add(new NetfixResult.Step("Vecinos ARP/NDP", false, 5, ADMIN));
            else {
                // UN INDICE CONCRETO O CADA ADAPTADOR ACTIVO (SIN LOOPBACK) POR SU INDICE IPv4 E IPv6
                Map<Integer, String> targets = new LinkedHashMap<>();
                if (ifIndex > 0) {
                    Iphlp.Identity identity = Iphlp.identity(ifIndex);
                    targets.put(ifIndex, identity == null ? "interfaz " + ifIndex : identity.alias());
                } else
                    for (Adapter adapter: Iphlp.adapters())
                        if (adapter.up() && adapter.category() != Adapter.Category.LOOPBACK) {
                            targets.putIfAbsent(adapter.ifIndex(), adapter.friendly());
                            if (adapter.ipv6IfIndex() > 0) targets.putIfAbsent(adapter.ipv6IfIndex(), adapter.friendly());
                        }
                if (targets.isEmpty()) steps.add(new NetfixResult.Step("Vecinos ARP/NDP", false, 1168, "No hay adaptadores activos."));
                for (Map.Entry<Integer, String> target: targets.entrySet()) {
                    int rc = NetFlush.neighbors(target.getKey());
                    steps.add(new NetfixResult.Step("Vecinos ARP/NDP de " + target.getValue(), rc == 0, rc, rc == 0
                            ? "Tabla de vecinos vaciada. Windows la rellena al volver a comunicarse."
                            : rc == -2 ? "Windows no ofrece la función para vaciar la tabla de vecinos." : Win32Exception.text(rc)));
                }
            }
        }
        if (winsock) {
            NetfixResult.Step step = winsock();
            reboot = step.ok();
            steps.add(step);
        }
        NetfixResult result = new NetfixResult(steps, reboot);
        LOGGER.info(IT, "Netfix finished: ok={} steps={} reboot={}", result.ok(), steps.size(), reboot);
        return result;
    }

    // %SystemRoot%\System32\netsh.exe RESUELTO POR CARPETA CONOCIDA Y CON ENTORNO SANEADO. LA SALIDA SE DESCARTA PARA QUE
    // EL PROCESO NUNCA SE BLOQUEE ESCRIBIENDO Y EL CODIGO DE SALIDA DECIDE
    private static NetfixResult.Step winsock() {
        String name = "Catálogo de Winsock";
        if (!Privilege.elevated()) return new NetfixResult.Step(name, false, 5, ADMIN);
        File system = UserFolders.system();
        File netsh = system == null ? null : new File(system, "netsh.exe");
        if (netsh == null || !netsh.isFile()) return new NetfixResult.Step(name, false, 2, "Windows no tiene netsh.exe en System32.");
        try {
            Process process = WinTools.process(netsh.getPath(), "winsock", "reset").redirectErrorStream(true)
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
            if (!process.waitFor(WINSOCK_TIMEOUT_MS, TimeUnit.MILLISECONDS)) {
                process.destroyForcibly();
                return new NetfixResult.Step(name, false, 1460, "netsh no terminó en " + WINSOCK_TIMEOUT_MS / 1_000 + " s y se detuvo.");
            }
            int exit = process.exitValue();
            LOGGER.info(IT, "netsh winsock reset exited with {}", exit);
            return exit == 0 ? new NetfixResult.Step(name, true, 0, "Catálogo de Winsock restablecido: reinicia el equipo para aplicarlo.")
                    : new NetfixResult.Step(name, false, exit, "netsh no pudo restablecer Winsock (salida " + exit + ").");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new NetfixResult.Step(name, false, -1, "Operación cancelada.");
        } catch (IOException | IllegalStateException e) {
            LOGGER.warn(IT, "netsh winsock reset failed", e);
            return new NetfixResult.Step(name, false, -1, "No se pudo ejecutar netsh: " + e.getMessage());
        }
    }
}
