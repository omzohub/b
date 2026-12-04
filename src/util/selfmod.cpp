// util/selfmod.cpp
#include "selfmod.hpp"
#include <cstdint>
#include <cstdlib>
#include <windows.h>

void mutate_text_section() {
    HMODULE base = GetModuleHandleA(nullptr);
    if (!base) return;

    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;

    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(
        reinterpret_cast<uint8_t*>(base) + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;

    // Seed depuis plusieurs sources — GetTickCount64 seul est trop prévisible
    // en sandbox (uptime fixe)
    {
        LARGE_INTEGER qpc{};
        QueryPerformanceCounter(&qpc);
        srand(static_cast<unsigned>(
            GetTickCount64() ^
            static_cast<uint64_t>(qpc.QuadPart) ^
            reinterpret_cast<uintptr_t>(base)));
    }

    auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        if (!(sec->Characteristics & IMAGE_SCN_CNT_CODE)) continue;

        uint8_t* text = reinterpret_cast<uint8_t*>(base)
                      + sec->VirtualAddress;
        SIZE_T tsz = sec->Misc.VirtualSize;
        if (!tsz) continue;

        DWORD old_prot = 0;
        if (!VirtualProtect(text, tsz, PAGE_EXECUTE_READWRITE, &old_prot))
            continue;

        // ── Remplacement des NOP sleds ────────────────────────────────────────
        // ORIGINAL : correct mais le key aléatoire est identique pour toute
        // la sled — peu de variance
        // FIX : byte différent par position dans la sled
        for (SIZE_T j = 0; j + 4 < tsz; ++j) {
            if (text[j]   == 0x90 && text[j+1] == 0x90 &&
                text[j+2] == 0x90 && text[j+3] == 0x90) {
                SIZE_T k = j;
                while (k < tsz && text[k] == 0x90) {
                    // NOP -> MOV EAX, imm8 (0xB8 + reg) ou XCHG variante
                    // On utilise des bytes inoffensifs mais non-uniformes
                    text[k] = static_cast<uint8_t>(
                        0x40 + (rand() & 0x07)); // INC rAX..rDI (REX prefixes x64)
                    ++k;
                }
                j = k; // saute la sled entière
            }
        }

        // ── Remplacement des INT3 (0xCC) ──────────────────────────────────────
        // ORIGINAL : remplace par 0x66 ou 0x67 — prefix opcode valides,
        // mais si suivi d'un opcode incompatible -> comportement indéfini
        // FIX : remplace par un NOP 2-byte safe (0x66 0x90 = NOP word)
        // mais on ne touche qu'au premier byte — le second est déjà là
        for (SIZE_T j = 0; j < tsz; ++j) {
            if (text[j] == 0xCC) {
                // Vérifie qu'on n'est pas sur un breakpoint intentionnel
                // dans une section de debug (heuristique : séquence isolée)
                bool isolated = (j == 0       || text[j-1] != 0xCC) &&
                                (j+1 >= tsz   || text[j+1] != 0xCC);
                if (isolated)
                    text[j] = 0x90; // NOP simple — safe, pas de prefix ambiguë
            }
        }

        // ── Padding sections avec du junk code ───────────────────────────────
        // Remplace les blocs de 0x00 en fin de section (padding compilateur)
        // par du junk inoffensif pour changer la signature statique
        {
            SIZE_T j = tsz;
            // Recule depuis la fin pour trouver le padding
            while (j > 0 && text[j-1] == 0x00) --j;
            SIZE_T pad_start = j;
            SIZE_T pad_size  = tsz - pad_start;
            // Junk : séquences PUSH/POP alternées (inoffensives en dead code)
            static const uint8_t junk[] = {
                0x50, 0x58, // PUSH RAX / POP RAX
                0x51, 0x59, // PUSH RCX / POP RCX
                0x52, 0x5A, // PUSH RDX / POP RDX
            };
            for (SIZE_T k = 0; k < pad_size; ++k)
                text[pad_start + k] = junk[k % sizeof(junk)];
        }

        // Restaure les permissions originales
        DWORD tmp;
        VirtualProtect(text, tsz, old_prot, &tmp);
    }
}