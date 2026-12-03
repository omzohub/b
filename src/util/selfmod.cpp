#include "selfmod.hpp"
#include <windows.h>
#include <cstdlib>
#include <ctime>

void mutate_text_section() {
    srand(static_cast<unsigned>(GetTickCount64()));

    HMODULE base = GetModuleHandleA(nullptr);
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    auto* nt  = reinterpret_cast<IMAGE_NT_HEADERS*>(
        reinterpret_cast<uint8_t*>(base) + dos->e_lfanew);
    auto* sec = IMAGE_FIRST_SECTION(nt);

    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++, sec++) {
        // Mute uniquement les sections de code
        if (!(sec->Characteristics & IMAGE_SCN_CNT_CODE)) continue;

        uint8_t* text  = reinterpret_cast<uint8_t*>(base) + sec->VirtualAddress;
        SIZE_T   tsz   = sec->Misc.VirtualSize;
        DWORD old;
        VirtualProtect(text, tsz, PAGE_EXECUTE_READWRITE, &old);

        // XOR les NOP sleds (séquences 0x90 0x90 0x90+)
        // et les zones de padding inter-fonction (0xCC = int3)
        for (SIZE_T j = 0; j < tsz - 4; j++) {
            // Détecte NOP sled (4+ NOPs consécutifs)
            if (text[j]==0x90 && text[j+1]==0x90 &&
                text[j+2]==0x90 && text[j+3]==0x90) {
                uint8_t key = static_cast<uint8_t>(rand() & 0xFF);
                // Remplace par des bytes aléatoires non-exécutables dans ce contexte
                // (zone non-atteinte par le flow normal)
                for (SIZE_T k = j; k < tsz && text[k] == 0x90; k++)
                    text[k] = key; // bytes junk inoffensifs
            }
            // Remplace int3 padding
            if (text[j] == 0xCC) {
                text[j] = static_cast<uint8_t>(0x66 + (rand() & 0x01)); // 0x66 ou 0x67 (prefixes inoffensifs)
            }
        }

        VirtualProtect(text, tsz, old, &old);
    }
}