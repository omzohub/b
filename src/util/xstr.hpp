#pragma once
#include <array>
#include <string>
#include <cstdint>

constexpr uint8_t XKEY() {
    const char* t = __TIME__;
    return static_cast<uint8_t>(
        (t[0] ^ t[1] ^ t[3] ^ t[4] ^ t[6] ^ t[7]) & 0xFF
    );
}

template<size_t N, uint8_t KEY = XKEY()>
struct XStr {
    std::array<char, N> enc{};
    constexpr XStr(const char (&s)[N]) {
        for (size_t i = 0; i < N; i++)
            enc[i] = static_cast<char>(s[i] ^ KEY ^ static_cast<uint8_t>(i * 7));
    }
    std::string dec() const {
        std::string out(N - 1, '\0');
        for (size_t i = 0; i < N - 1; i++)
            out[i] = static_cast<char>(enc[i] ^ XKEY() ^ static_cast<uint8_t>(i * 7));
        return out;
    }
    operator std::string() const { return dec(); }
};

#define XS(s) ([&]{ constexpr XStr x(s); return x.dec(); }())
#define XAPI(mod, fn) reinterpret_cast<decltype(&fn)>( \
    GetProcAddress(LoadLibraryA(XS(mod).c_str()), XS(#fn).c_str()))