#include "pe.h"

#include "../logger/logger.h"

namespace pe
{
    PIMAGE_NT_HEADERS get_nt_headers(uintptr_t module_base)
    {
        if (!module_base || !MmIsAddressValid((PVOID)module_base)) {
            logger::log("[pe] Invalid module_base or not accessible");
            return nullptr;
        }

        auto dos_header = reinterpret_cast<PIMAGE_DOS_HEADER>(module_base);
        if (!MmIsAddressValid(dos_header) || dos_header->e_magic != IMAGE_DOS_SIGNATURE) {
            logger::log("[pe] Invalid DOS header or bad e_magic: 0x%x", dos_header->e_magic);
            return nullptr;
        }

        auto nt_header = reinterpret_cast<PIMAGE_NT_HEADERS>(module_base + dos_header->e_lfanew);
        if (!MmIsAddressValid(nt_header) || nt_header->Signature != IMAGE_NT_SIGNATURE) {
            logger::log("[pe] Invalid NT header or bad Signature: 0x%x", nt_header->Signature);
            return nullptr;
        }

        logger::log("[pe] NT header found at 0x%p", nt_header);
        return nt_header;
    }

    PIMAGE_EXPORT_DIRECTORY get_export_directory(uintptr_t module_base)
    {
        if (!module_base) {
            logger::log("[pe] module_base is null");
            return nullptr;
        }

        auto nt_headers = get_nt_headers(module_base);
        if (!nt_headers) {
            logger::log("[pe] Failed to get NT headers");
            return nullptr;
        }

        auto export_dir_rva = nt_headers->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
        auto export_dir_size = nt_headers->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;

        if (!export_dir_rva || !export_dir_size) {
            logger::log("[pe] No export directory found (RVA: 0x%x, Size: 0x%x)", export_dir_rva, export_dir_size);
            return nullptr;
        }

        auto export_dir = reinterpret_cast<PIMAGE_EXPORT_DIRECTORY>(module_base + export_dir_rva);
        if (!MmIsAddressValid(export_dir)) {
            logger::log("[pe] Export directory not accessible at 0x%p", export_dir);
            return nullptr;
        }

        logger::log("[pe] Export directory found at 0x%p", export_dir);
        return export_dir;
    }

    uintptr_t get_exported_function(uintptr_t module_base, const char* function_name)
    {
        if (!module_base || !function_name) {
            logger::log("[pe] Invalid module_base or function_name");
            return 0;
        }

        auto export_dir = get_export_directory(module_base);
        if (!export_dir) {
            logger::log("[pe] Failed to get export directory");
            return 0;
        }

        if (export_dir->NumberOfNames == 0 || export_dir->NumberOfNames > 0x10000) {
            logger::log("[pe] Invalid number of exported names: %u", export_dir->NumberOfNames);
            return 0;
        }

        auto functions = reinterpret_cast<DWORD*>(module_base + export_dir->AddressOfFunctions);
        auto names = reinterpret_cast<DWORD*>(module_base + export_dir->AddressOfNames);
        auto ordinals = reinterpret_cast<WORD*>(module_base + export_dir->AddressOfNameOrdinals);

        for (DWORD i = 0; i < export_dir->NumberOfNames; i++) {
            auto name = reinterpret_cast<const char*>(module_base + names[i]);
            if (strcmp(name, function_name) == 0) {
                auto function_rva = functions[ordinals[i]];
                auto function_address = module_base + function_rva;
                logger::log("[pe] Found function '%s' at 0x%p", function_name, function_address);
                return function_address;
            }
        }

        logger::log("[pe] Function '%s' not found", function_name);
        return 0;
    }

    bool pe::hook_export(uintptr_t module_base, const char* function_name, void* hook_function, void** original_function)
    {
        if (!module_base || !function_name || !hook_function)
            return false;

        auto export_dir = get_export_directory(module_base);
        if (!export_dir)
            return false;

        auto functions = reinterpret_cast<DWORD*>(module_base + export_dir->AddressOfFunctions);
        auto names = reinterpret_cast<DWORD*>(module_base + export_dir->AddressOfNames);
        auto ordinals = reinterpret_cast<WORD*>(module_base + export_dir->AddressOfNameOrdinals);

        for (DWORD i = 0; i < export_dir->NumberOfNames; i++)
        {
            auto name = reinterpret_cast<const char*>(module_base + names[i]);
            if (strcmp(name, function_name) == 0)
            {
                auto ordinal = ordinals[i];
                DWORD* function_entry = &functions[ordinal];

                if (original_function)
                    *original_function = (void*)(module_base + *function_entry);

                PMDL mdl = IoAllocateMdl(function_entry, sizeof(DWORD), FALSE, FALSE, NULL);
                if (!mdl)
                    return false;

                MmProbeAndLockPages(mdl, KernelMode, IoReadAccess);
                DWORD* mapped = (DWORD*)MmMapLockedPagesSpecifyCache(mdl, KernelMode, MmCached, NULL, FALSE, NormalPagePriority);

                if (!mapped)
                {
                    MmUnlockPages(mdl);
                    IoFreeMdl(mdl);
                    return false;
                }

                *mapped = (DWORD)((uintptr_t)hook_function - module_base);

                MmUnmapLockedPages(mapped, mdl);
                MmUnlockPages(mdl);
                IoFreeMdl(mdl);

                return true;
            }
        }

        return false;
    }
}
