#pragma once
#include <windows.h>
#include <vector>
#include <cstdint>

namespace sc {

// Lit ntdll depuis le disque (non hookée) et récupère le SSN
DWORD get_ssn(const char* func_name);

// Alloue mémoire via syscall direct (bypass hooks NtAllocateVirtualMemory)
LPVOID alloc(SIZE_T size, ULONG protect = PAGE_READWRITE);

// Protège mémoire via syscall direct
bool protect(LPVOID addr, SIZE_T size, ULONG new_prot, PULONG old_prot);

} // namespace sc