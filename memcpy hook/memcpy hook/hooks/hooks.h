#pragma once
#include <ntifs.h>

namespace hooks
{
	bool place_hook_ntoskrnl(const char* export_name, void* handler);

	bool register_hooks();
	bool restore_hooks();
}
