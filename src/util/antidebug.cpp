// util/antidebug.cpp
#include "antidebug.hpp"
#include "xstr.hpp"
#include <windows.h>
#include <winternl.h>
#include <intrin.h>
#include <thread>
#include <atomic>

static std::atomic<bool> g_adbg{true};

bool is_debugged() {

    // ── IsDebuggerPresent ─────────────────────────────────────────────────────
    if (IsDebuggerPresent()) return true;

    // ── NtGlobalFlag via PEB ──────────────────────────────────────────────────
    // ORIGINAL : masque 0x70 correct mais vérification avec & pas == 
    // -> faux positifs possibles si d'autres bits sont set
    PPEB peb = reinterpret_cast<PPEB>(__readgsqword(0x60));
    ULONG ntgf = *reinterpret_cast<PULONG>(
        reinterpret_cast<PUCHAR>(peb) + 0xBC);
    if ((ntgf & 0x70) == 0x70) return true;

    // ── Heap flags ────────────────────────────────────────────────────────────
    // ORIGINAL : offset 0x44 = ForceFlags (x64), correct
    // Mais GetProcessHeap() pas garanti = heap[0] en x64
    // FIX : lire depuis PEB->ProcessHeap directement
    PVOID heap = *reinterpret_cast<PVOID*>(
        reinterpret_cast<PUCHAR>(peb) + 0x30);
    if (heap) {
        ULONG flags       = *reinterpret_cast<PULONG>(
            reinterpret_cast<PUCHAR>(heap) + 0x40);
        ULONG force_flags = *reinterpret_cast<PULONG>(
            reinterpret_cast<PUCHAR>(heap) + 0x44);
        if ((flags & ~0x40000062) || force_flags != 0) return true;
    }

    // ── CheckRemoteDebuggerPresent ────────────────────────────────────────────
    BOOL remote = FALSE;
    CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote);
    if (remote) return true;

    // ── RDTSC timing ─────────────────────────────────────────────────────────
    // ORIGINAL : seuil 1000000 — trop sensible sur machines lentes
    // FIX : répété 3 fois, médiane, seuil 5000000
    {
        uint64_t deltas[3];
        for (int i = 0; i < 3; ++i) {
            uint64_t t1 = __rdtsc();
            GetProcessHeap(); // opération légère et reproductible
            uint64_t t2 = __rdtsc();
            deltas[i] = t2 - t1;
        }
        // Sort manuel des 3 valeurs pour prendre la médiane
        if (deltas[0] > deltas[1]) std::swap(deltas[0], deltas[1]);
        if (deltas[1] > deltas[2]) std::swap(deltas[1], deltas[2]);
        if (deltas[0] > deltas[1]) std::swap(deltas[0], deltas[1]);
        if (deltas[1] > 5000000ULL) return true;
    }

    // ── Hardware breakpoints (DR registers) ───────────────────────────────────
    CONTEXT ctx{}; ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (GetThreadContext(GetCurrentThread(), &ctx))
        if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3) return true;

    // ── OutputDebugString trick ───────────────────────────────────────────────
    // ORIGINAL : marche sur XP/Vista, peu fiable sur Win10+
    // Gardé mais non suffisant seul
    SetLastError(0);
    OutputDebugStringA(XS("x"));
    if (GetLastError() == 0) return true;

    // ── CloseHandle exception ─────────────────────────────────────────────────
    // ORIGINAL : correct — un debugger intercepte l'exception STATUS_INVALID_HANDLE
    // et ne la repasse pas -> __except n'est jamais atteint -> return true
    // Note : sur certains EDR ce trick est détecté lui-même
    __try {
        CloseHandle(reinterpret_cast<HANDLE>(0xDEADBEEF));
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return true;
    }

    // ── NtQueryInformationProcess ─────────────────────────────────────────────
    // ORIGINAL : LoadLibraryA("ntdll.dll") inutile, déjà chargé
    // FIX : GetModuleHandleA
    typedef NTSTATUS(WINAPI* NtQIP_t)(
        HANDLE, UINT, PVOID, ULONG, PULONG);
    auto NtQIP = reinterpret_cast<NtQIP_t>(
        GetProcAddress(GetModuleHandleA(XS("ntdll.dll")),
                       XS("NtQueryInformationProcess")));
    if (NtQIP) {
        // ProcessDebugPort (7)
        DWORD dbg_port = 0;
        NtQIP(GetCurrentProcess(), 7,
              &dbg_port, sizeof(dbg_port), nullptr);
        if (dbg_port != 0) return true;

        // ProcessDebugFlags (31) — 0 = debuggé
        DWORD dbg_flags = 0;
        NtQIP(GetCurrentProcess(), 31,
              &dbg_flags, sizeof(dbg_flags), nullptr);
        if (dbg_flags == 0) return true;

        // ProcessDebugObjectHandle (30) — non null = debuggé
        HANDLE dbg_obj = nullptr;
        NtQIP(GetCurrentProcess(), 30,
              &dbg_obj, sizeof(dbg_obj), nullptr);
        if (dbg_obj) return true;
    }

    // ── Heap32 trick — HeapWalk détecte les heap flags debug ─────────────────
    {
        HANDLE h = HeapCreate(0, 0, 0);
        if (h) {
            PROCESS_HEAP_ENTRY entry{};
            bool flagged = false;
            while (HeapWalk(h, &entry)) {
                // En mode debug, _PROCESS_HEAP_ENTRY.wFlags contient des bits internes
                if (entry.wFlags & 0x100) { flagged = true; break; }
            }
            HeapDestroy(h);
            if (flagged) return true;
        }
    }

    // ── Timing Sleep ─────────────────────────────────────────────────────────
    // Certains debuggers ralentissent les Sleep (single-step, trace)
    {
        DWORD t1 = GetTickCount();
        Sleep(100);
        DWORD t2 = GetTickCount();
        DWORD elapsed = t2 - t1;
        // Tolérance ±50ms — un debugger en single step peut doubler ou tripler
        if (elapsed < 90 || elapsed > 500) return true;
    }

    return false;
}

void antidebug_loop() {
    // ORIGINAL : thread dans un thread — double detach inutile
    // FIX : direct, appelé depuis main.cpp qui fait déjà le detach
    while (g_adbg.load()) {
        if (is_debugged()) {
            // Crash immédiat non catchable — pas de SEH possible
            // Évite un simple ExitProcess qui peut être hooké
            HANDLE h = GetCurrentProcess();
            TerminateProcess(h, 0xDEAD);
        }
        Sleep(300);
    }
}