#include "pe_wipe.hpp"
#include <windows.h>

void wipe_pe_header() {
    LPVOID base = GetModuleHandleA(nullptr);
    DWORD old;
    VirtualProtect(base, 0x1000, PAGE_READWRITE, &old);
    RtlZeroMemory(base, 0x1000);
    VirtualProtect(base, 0x1000, PAGE_READONLY, &old);
}