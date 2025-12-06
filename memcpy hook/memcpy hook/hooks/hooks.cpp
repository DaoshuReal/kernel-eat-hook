#include "hooks.h"

#include "../logger/logger.h"
#include "../kernel_utils/kernel_utils.h"
#include "../pe/pe.h"

#include "memmove/memmove.h"

namespace hooks
{
    struct hook_info
    {
        const char* name;
        void* handler;
        void* original;
    };

    static uintptr_t ntoskrnl_base = 0;

    static hook_info hooks_list[] = {
        { "memmove", (void*)hook_handlers::memmove_handler, nullptr }
    };

    static const int hooks_count = sizeof(hooks_list) / sizeof(hooks_list[0]);

    bool place_hook_ntoskrnl(hook_info* hook)
    {
        auto func_addr = pe::get_exported_function(ntoskrnl_base, hook->name);
        if (!func_addr)
            return false;

        if (!pe::hook_export(ntoskrnl_base, hook->name, hook->handler, &hook->original))
            return false;

        logger::log("[hooks] Hooked %s. Original: 0x%p\n", hook->name, hook->original);
        return true;
    }

    bool register_hooks()
    {
        ntoskrnl_base = kernel_utils::get_kernel_module_base("ntoskrnl.exe");
        if (!ntoskrnl_base)
            return false;

        for (int i = 0; i < hooks_count; i++)
        {
            if (!place_hook_ntoskrnl(&hooks_list[i]))
                return false;
        }

        return true;
    }

    bool restore_hooks()
    {
        if (!ntoskrnl_base)
            return false;

        for (int i = 0; i < hooks_count; i++)
        {
            if (hooks_list[i].original)
            {
                pe::hook_export(ntoskrnl_base, hooks_list[i].name, hooks_list[i].original, nullptr);
                logger::log("[hooks] Restored %s\n", hooks_list[i].name);
            }
        }

        return true;
    }
}