/* SHIM NATIVO MINIMO: VALIDA LA CADENA DE COMPILACION Y CARGA POR FFM Y POR JNI
   SOBRE LA MISMA DLL, ANTES DE ATACAR IPHLPAPI, WLANAPI Y LAS SESIONES ETW. */

#include <jni.h>

/* SIMBOLO PLANO PARA EL DOWNCALL FFM */
__declspec(dllexport) int nexus_sum(int a, int b) {
    return a + b;
}

JNIEXPORT jint JNICALL Java_com_nexus_diagnosis_bridge_JniBridge_jniSum(JNIEnv *env, jclass clazz, jint a, jint b) {
    (void) env;
    (void) clazz;
    return a + b;
}
