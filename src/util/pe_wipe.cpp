// util/pe_wipe.cpp
#include "pe_wipe.hpp"
#include <windows.h>

void wipe_pe_header() {
    LPVOID base = GetModuleHandleA(nullptr);
    if (!base) return;

    // Lit la taille réelle des headers depuis le PE
    // ORIGINAL : 0x1000 hardcodé — peut wiper trop peu ou trop
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    DWORD header_size = 0x1000; // fallback
    if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
        auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(
            reinterpret_cast<BYTE*>(base) + dos->e_lfanew);
        if (nt->Signature == IMAGE_NT_SIGNATURE)
            header_size = nt->OptionalHeader.SizeOfHeaders;
    }

    DWORD old;
    if (!VirtualProtect(base, header_size, PAGE_READWRITE, &old))
        return;

    // Zero le contenu
    RtlZeroMemory(base, header_size);

    // Remet en PAGE_NOACCESS plutôt que PAGE_READONLY
    // -> toute lecture du header crashe le process au lieu de lire des zéros
    // ce qui rend le dump mémoire inutilisable
    VirtualProtect(base, header_size, PAGE_NOACCESS, &old);
}