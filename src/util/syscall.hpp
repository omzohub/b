#pragma once
#include <windows.h>
#include <vector>
#include <cstdint>

namespace sc {
DWORD  get_ssn(const char* func_name);
LPVOID alloc(SIZE_T size, ULONG protect = PAGE_READWRITE);
bool   protect(LPVOID addr, SIZE_T size, ULONG new_prot, PULONG old_prot);
} // namespace sc