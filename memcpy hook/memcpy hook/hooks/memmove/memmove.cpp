#include "memmove.h"

namespace hook_handlers
{
    extern "C" void* __cdecl memmove_handler(void* dst, const void* src, size_t size)
    {
        DbgPrint("CALLED\n");

        auto* d = static_cast<unsigned char*>(dst);
        const auto* s = static_cast<const unsigned char*>(src);

        if (d == s || size == 0) {
            return dst;
        }

        if (d > s) {
            d += size;
            s += size;

            while (size >= 8) {
                d -= 8;
                s -= 8;
                *reinterpret_cast<UINT64*>(d) = *reinterpret_cast<const UINT64*>(s);
                size -= 8;
            }

            while (size--) {
                d--;
                s--;
                *d = *s;
            }
        }
        else {
            while (size >= 8) {
                *reinterpret_cast<UINT64*>(d) = *reinterpret_cast<const UINT64*>(s);
                d += 8;
                s += 8;
                size -= 8;
            }

            while (size--) {
                *d++ = *s++;
            }
        }

        return dst;
    }
}
