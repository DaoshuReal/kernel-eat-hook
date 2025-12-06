#pragma once
#include <ntifs.h>

namespace hook_handlers
{
	extern "C" void* __cdecl memmove_handler(void* dst, const void* src, size_t size);
}
