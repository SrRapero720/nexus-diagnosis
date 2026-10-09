#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setupapi.h>
#include <wincrypt.h>
#include <shellapi.h>
#include <shlobj.h>
#include <knownfolders.h>
#include <strsafe.h>

// INSTALADOR (CON NUCLEO EMBEBIDO) Y DESINSTALADOR (/DUNINSTALLER, SIN CARGA) DE NEXUS DIAGNOSIS.
// EL MANIFIESTO EXIGE ADMINISTRADOR; EL NUCLEO SE EXTRAE DENTRO DE Program Files PARA QUE NADIE LO SUSTITUYA.
#define PAYLOAD_CAB 101
#define CORE_HASH 103
#define UNINSTALLER_EXE 104
#define CORE_NAME L"NexusDiagnosis.exe"
#define PRODUCT L"NeXus Diagnosis"
#define SETUP_MUTEX L"Local\\NexusDiagnosis-Setup"

typedef struct { WCHAR target[MAX_PATH]; } Extract;

static BOOL read_resource(int id, const BYTE **data, DWORD *size) {
    HRSRC resource = FindResourceW(NULL, MAKEINTRESOURCEW(id), RT_RCDATA);
    HGLOBAL loaded = resource ? LoadResource(NULL, resource) : NULL;
    *data = loaded ? LockResource(loaded) : NULL;
    *size = resource ? SizeofResource(NULL, resource) : 0;
    return *data != NULL && *size != 0;
}

static BOOL write_resource(int id, const WCHAR *path) {
    const BYTE *data; DWORD size, written; HANDLE file;
    if (!read_resource(id, &data, &size)) return FALSE;
    file = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    BOOL ok = WriteFile(file, data, size, &written, NULL) && written == size;
    CloseHandle(file); return ok;
}

static BOOL hash_file(const WCHAR *path, WCHAR hex[65]) {
    HCRYPTPROV provider; HCRYPTHASH hash; HANDLE file; BYTE buffer[65536], digest[32]; DWORD read, length = sizeof(digest);
    if (!CryptAcquireContextW(&provider, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) return FALSE;
    if (!CryptCreateHash(provider, CALG_SHA_256, 0, 0, &hash)) { CryptReleaseContext(provider, 0); return FALSE; }
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) { CryptDestroyHash(hash); CryptReleaseContext(provider, 0); return FALSE; }
    for (;;) {
        if (!ReadFile(file, buffer, sizeof(buffer), &read, NULL)) { CloseHandle(file); CryptDestroyHash(hash); CryptReleaseContext(provider, 0); return FALSE; }
        if (!read) break;
        if (!CryptHashData(hash, buffer, read, 0)) { CloseHandle(file); CryptDestroyHash(hash); CryptReleaseContext(provider, 0); return FALSE; }
    }
    CloseHandle(file);
    if (!CryptGetHashParam(hash, HP_HASHVAL, digest, &length, 0)) { CryptDestroyHash(hash); CryptReleaseContext(provider, 0); return FALSE; }
    for (DWORD i = 0; i < length; i++) StringCchPrintfW(hex + i * 2, 3, L"%02x", digest[i]);
    CryptDestroyHash(hash); CryptReleaseContext(provider, 0); return TRUE;
}

static BOOL resource_text(int id, WCHAR out[65]) {
    const BYTE *data; DWORD size;
    if (!read_resource(id, &data, &size) || size >= 65) return FALSE;
    for (DWORD i = 0; i < size; i++) out[i] = (WCHAR)data[i];
    out[size] = 0; return TRUE;
}

static UINT CALLBACK extract_callback(PVOID context, UINT notice, UINT_PTR first, UINT_PTR second) {
    UNREFERENCED_PARAMETER(second);
    if (notice != SPFILENOTIFY_FILEINCABINET) return NO_ERROR;
    FILE_IN_CABINET_INFO_W *info = (FILE_IN_CABINET_INFO_W *)first;
    Extract *extract = context;
    if (lstrcmpiW(info->NameInCabinet, CORE_NAME)) return FILEOP_SKIP;
    return SUCCEEDED(StringCchCopyW(info->FullTargetName, MAX_PATH, extract->target)) ? FILEOP_DOIT : FILEOP_SKIP;
}

// CARPETAS DEL SISTEMA DESDE EL REGISTRO DE CARPETAS CONOCIDAS: %ProgramFiles% Y %SystemRoot% SON MANIPULABLES.
static BOOL known(REFKNOWNFOLDERID id, WCHAR out[MAX_PATH]) {
    PWSTR path = NULL;
    BOOL ok = SUCCEEDED(SHGetKnownFolderPath(id, 0, NULL, &path)) && SUCCEEDED(StringCchCopyW(out, MAX_PATH, path));
    CoTaskMemFree(path); return ok;
}

// EJECUTA EL NUCLEO CON EL TOKEN ELEVADO HEREDADO Y DEVUELVE SU CODIGO DE SALIDA.
static DWORD run(const WCHAR *exe, const WCHAR *args, const WCHAR *cwd) {
    WCHAR line[2 * MAX_PATH + 64]; STARTUPINFOW startup = { .cb = sizeof(startup) }; PROCESS_INFORMATION process = {0}; DWORD code = 1;
    if (StringCchPrintfW(line, ARRAYSIZE(line), L"\"%s\" %s", exe, args) != S_OK) return 77;
    if (!CreateProcessW(exe, line, NULL, NULL, FALSE, 0, NULL, cwd, &startup, &process)) return 75;
    WaitForSingleObject(process.hProcess, INFINITE);
    GetExitCodeProcess(process.hProcess, &code);
    CloseHandle(process.hThread); CloseHandle(process.hProcess); return code;
}

// BORRA UNA CARPETA DE Program Files CON cmd.exe DE System32; delayed ESPERA A QUE ESTE PROCESO SALGA.
static void remove_tree(const WCHAR *directory, BOOL delayed) {
    WCHAR system[MAX_PATH], cmd[MAX_PATH], line[2 * MAX_PATH + 96]; STARTUPINFOW startup = { .cb = sizeof(startup) }; PROCESS_INFORMATION process = {0};
    if (!known(&FOLDERID_System, system) || StringCchPrintfW(cmd, MAX_PATH, L"%s\\cmd.exe", system) != S_OK) return;
    if (StringCchPrintfW(line, ARRAYSIZE(line), delayed ? L"\"%s\" /d /c ping -n 3 127.0.0.1 >nul & rd /s /q \"%s\"" : L"\"%s\" /d /c rd /s /q \"%s\"",
            cmd, directory) != S_OK) return;
    if (!CreateProcessW(cmd, line, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, system, &startup, &process)) return;
    if (!delayed) WaitForSingleObject(process.hProcess, INFINITE);
    CloseHandle(process.hThread); CloseHandle(process.hProcess);
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE previous, PWSTR command, int show) {
    UNREFERENCED_PARAMETER(instance); UNREFERENCED_PARAMETER(previous); UNREFERENCED_PARAMETER(command); UNREFERENCED_PARAMETER(show);
    // SE EJECUTA DESDE DESCARGAS: NINGUNA DLL CARGADA EN TIEMPO DE EJECUCION SALE DE LA CARPETA DEL EXE NI DEL PATH.
    // LAS IMPORTACIONES ESTATICAS LAS CUBRE /DEPENDENTLOADFLAG AL ENLAZAR
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    WCHAR programFiles[MAX_PATH], target[MAX_PATH], core[MAX_PATH];
    if (!known(&FOLDERID_ProgramFiles, programFiles) || StringCchPrintfW(target, MAX_PATH, L"%s\\%s", programFiles, PRODUCT) != S_OK) return 71;
    HANDLE mutex = CreateMutexW(NULL, TRUE, SETUP_MUTEX);
    if (!mutex || GetLastError() == ERROR_ALREADY_EXISTS) { if (mutex) CloseHandle(mutex); return 72; }
    DWORD code;
#ifdef UNINSTALLER
    // EL NUCLEO RETIRA TAREA, ACCESOS Y REGISTRO; LA CARPETA SE BORRA CUANDO ESTE PROCESO YA SALIO.
    if (StringCchPrintfW(core, MAX_PATH, L"%s\\%s", target, CORE_NAME) != S_OK || GetFileAttributesW(core) == INVALID_FILE_ATTRIBUTES) code = 80;
    else {
        code = run(core, L"--uninstall", target);
        if (code == 0) remove_tree(target, TRUE);
    }
#else
    WCHAR staging[MAX_PATH], cab[MAX_PATH], uninstaller[MAX_PATH], expected[65], actual[65], args[MAX_PATH + 16]; Extract extract;
    if (StringCchPrintfW(staging, MAX_PATH, L"%s\\.setup", target) != S_OK || StringCchPrintfW(core, MAX_PATH, L"%s\\%s", staging, CORE_NAME) != S_OK
            || StringCchPrintfW(cab, MAX_PATH, L"%s\\payload.cab", staging) != S_OK || StringCchPrintfW(uninstaller, MAX_PATH, L"%s\\uninstall.exe", staging) != S_OK
            || StringCchPrintfW(args, ARRAYSIZE(args), L"\"--install=%s\"", uninstaller) != S_OK) code = 77;
    else if (!resource_text(CORE_HASH, expected)) code = 70;
    else {
        remove_tree(staging, FALSE);
        CreateDirectoryW(target, NULL); CreateDirectoryW(staging, NULL);
        StringCchCopyW(extract.target, MAX_PATH, core);
        if (!write_resource(PAYLOAD_CAB, cab) || !write_resource(UNINSTALLER_EXE, uninstaller)) code = 73;
        else if (!SetupIterateCabinetW(cab, 0, extract_callback, &extract) || !hash_file(core, actual) || lstrcmpiW(actual, expected)) code = 74;
        else code = run(core, args, staging);
        remove_tree(staging, FALSE);
        RemoveDirectoryW(target);
    }
#endif
    ReleaseMutex(mutex); CloseHandle(mutex);
    return (int)code;
}
