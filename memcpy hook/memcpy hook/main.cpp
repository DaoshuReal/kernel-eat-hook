#include <ntifs.h>

#include "hooks/hooks.h"

#include "pe/pe.h"
#include "kernel_utils/kernel_utils.h"
#include "logger/logger.h"

VOID DriverUnload(_In_ PDRIVER_OBJECT driver_object)
{
    UNREFERENCED_PARAMETER(driver_object);
    hooks::restore_hooks();
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT driver_object, _In_ PUNICODE_STRING registry_path)
{
    UNREFERENCED_PARAMETER(registry_path);
    driver_object->DriverUnload = DriverUnload;

    if (!hooks::register_hooks())
        return STATUS_UNSUCCESSFUL;

    char src[] = "Test";
    char dest[10] = { 0 };

    typedef void* (*memmove_t)(void*, const void*, size_t);
    auto memmove_addr = pe::get_exported_function(kernel_utils::get_kernel_module_base("ntoskrnl.exe"), "memmove");
    auto memmove_func = (memmove_t)memmove_addr;

    logger::log("[test] Calling hooked memmove at 0x%p\n", memmove_addr);
    memmove_func(dest, src, sizeof(src));
    logger::log("[test] Result: %s\n", dest);

    return STATUS_SUCCESS;
}
