#include "kernel_utils.h"

#include "../logger/logger.h"

namespace kernel_utils
{
    uintptr_t get_kernel_module_base(const char* module_name)
    {
        PLIST_ENTRY list = (PLIST_ENTRY)PsLoadedModuleList;
        if (!list) return 0;

        for (PLIST_ENTRY entry = list->Flink; entry != list; entry = entry->Flink)
        {
            PLDR_DATA_TABLE_ENTRY mod = CONTAINING_RECORD(entry, LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);

            ANSI_STRING ansi;
            if (!NT_SUCCESS(RtlUnicodeStringToAnsiString(&ansi, &mod->BaseDllName, TRUE)))
                continue;

            if (_stricmp(ansi.Buffer, module_name) == 0)
            {
                uintptr_t base = (uintptr_t)mod->DllBase;
                RtlFreeAnsiString(&ansi);

                logger::log("[get_kernel_module_base] Module '%s' found at base address: %p\n", module_name, base);

                return base;
            }
            RtlFreeAnsiString(&ansi);
        }

        logger::log("[get_kernel_module_base] Module '%s' not found.\n", module_name);

        return 0;
    }
}
