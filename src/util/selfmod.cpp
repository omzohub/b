#include "selfmod.hpp"
#include <cstdint>
#include <cstdlib>
#include <windows.h>

void mutate_text_section() {
    srand(static_cast<unsigned>(GetTickCount64()));
    HMODULE base = GetModuleHandleA(nullptr);
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    auto* nt  = reinterpret_cast<IMAGE_NT_HEADERS*>(
        reinterpret_cast<uint8_t*>(base) + dos->e_lfanew);
    auto* sec = IMAGE_FIRST_SECTION(nt);

    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++, sec++) {
        if (!(sec->Characteristics & IMAGE_SCN_CNT_CODE)) continue;
        uint8_t* text = reinterpret_cast<uint8_t*>(base) + sec->VirtualAddress;
        SIZE_T   tsz  = sec->Misc.VirtualSize;
        DWORD old;
        VirtualProtect(text, tsz, PAGE_EXECUTE_READWRITE, &old);
        for (SIZE_T j = 0; j < tsz - 4; j++) {
            if (text[j]==0x90 && text[j+1]==0x90 &&
                text[j+2]==0x90 && text[j+3]==0x90) {
                uint8_t key = static_cast<uint8_t>(rand() & 0xFF);
                for (SIZE_T k = j; k < tsz && text[k] == 0x90; k++)
                    text[k] = key;
            }
            if (text[j] == 0xCC)
                text[j] = static_cast<uint8_t>(0x66 + (rand() & 0x01));
        }
        VirtualProtect(text, tsz, old, &old);
    }
}