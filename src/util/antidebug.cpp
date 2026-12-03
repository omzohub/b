#include "antidebug.hpp"
#include "xstr.hpp"
#include <windows.h>
#include <winternl.h>
#include <intrin.h>
#include <thread>
#include <atomic>

static std::atomic<bool> g_adbg{true};

bool is_debugged() {
    // 1. IsDebuggerPresent
    if (IsDebuggerPresent()) return true;

    // 2. PEB->NtGlobalFlag (offset 0xBC x64)
    PPEB peb = reinterpret_cast<PPEB>(__readgsqword(0x60));
    if (*reinterpret_cast<PULONG>(reinterpret_cast<PUCHAR>(peb) + 0xBC) & 0x70)
        return true;

    // 3. Heap flags debug
    PVOID heap = GetProcessHeap();
    if (*reinterpret_cast<PULONG>(reinterpret_cast<PUCHAR>(heap) + 0x44) & 0x40000000)
        return true;

    // 4. Remote debugger
    BOOL remote = FALSE;
    CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote);
    if (remote) return true;

    // 5. RDTSC timing
    uint64_t t1 = __rdtsc();
    GetProcessHeap();
    uint64_t t2 = __rdtsc();
    if ((t2 - t1) > 1000000ULL) return true;

    // 6. Hardware breakpoints
    CONTEXT ctx{}; ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    GetThreadContext(GetCurrentThread(), &ctx);
    if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3) return true;

    // 7. OutputDebugString trick
    SetLastError(0);
    OutputDebugStringA(XS("x").c_str());
    if (GetLastError() == 0) return true;

    // 8. CloseHandle invalid handle -> exception si debugger
    __try { CloseHandle(reinterpret_cast<HANDLE>(0xDEADBEEF)); }
    __except(EXCEPTION_EXECUTE_HANDLER) { return true; }

    // 9. NtQueryInformationProcess via syscall direct
    typedef NTSTATUS(WINAPI* NtQIP_t)(HANDLE, UINT, PVOID, ULONG, PULONG);
    auto NtQIP = reinterpret_cast<NtQIP_t>(
        GetProcAddress(LoadLibraryA(XS("ntdll.dll").c_str()),
                       XS("NtQueryInformationProcess").c_str()));
    if (NtQIP) {
        DWORD dbg_port = 0;
        NtQIP(GetCurrentProcess(), 7, &dbg_port, sizeof(dbg_port), nullptr);
        if (dbg_port != 0) return true;
    }

    return false;
}

void antidebug_loop() {
    std::thread([] {
        while (g_adbg) {
            if (is_debugged()) {
                // Crash non récupérable -> pas de dump analysable
                volatile int* p = nullptr;
                *p = 0;
            }
            Sleep(300);
        }
    }).detach();
}