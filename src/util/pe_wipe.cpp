#include "pe_wipe.hpp"
#include <windows.h>

void wipe_pe_header() {
    LPVOID base = GetModuleHandleA(nullptr);
    DWORD old;
    // Rend le header modifiable
    VirtualProtect(base, 0x1000, PAGE_READWRITE, &old);
    // Efface — Process Hacker / x64dbg ne peut plus lire le PE
    RtlZeroMemory(base, 0x1000);
    // Remet read-only
    VirtualProtect(base, 0x1000, PAGE_READONLY, &old);
}