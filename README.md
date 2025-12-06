# Kernel Export Address Table (EAT) Hooking

so i wanted to learn how to hook kernel functions via the export table. this repo is the result of a learning session where i figured out how to parse PE headers in kernel mode and modify export tables to redirect function calls.

## what is this?

this is a windows kernel driver that hooks functions exported by `ntoskrnl.exe` (or any kernel module) by modifying their Export Address Table entries. instead of inline hooking (patching function bytes), we just change the pointer in the export table to point to our handler.

currently hooks `memmove` as a proof of concept, but the code is structured so you can easily add more hooks.

## how it works

1. **parse the PE header** - read the DOS header, NT headers, and locate the export directory
2. **find the export** - search through the export names table for the target function
3. **modify the EAT entry** - change the RVA in the export table to point to our hook handler
4. **save the original** - keep the original function pointer so we can restore it later

the hook intercepts any kernel code that calls the function through its export. this won't catch inline calls or direct addresses, but it's simpler than inline hooking.

## the journey

started by trying to parse `win32k.sys` exports and immediately hit a BSOD. turns out session-space drivers aren't accessible from `DriverEntry` context. switched to `ntoskrnl.exe` which is always mapped.

once module enumeration worked, the PE parsing was straightforward. the tricky part was making the memory writable - you can't just write to kernel memory. used MDL + `MmMapLockedPagesSpecifyCache` to temporarily map it as writable.

BSOD reached: **CRITICAL_STRUCTURE_CORRUPTION** BSOD. the hook handler needs `extern "C"` and `__cdecl` calling convention, otherwise C++ name mangling and wrong stack cleanup corrupts everything.

![driver loading and hook working](images/driver%20load%20result.png)

## code structure

```
├── main.cpp                 # driver entry/unload
├── hooks/
│   ├── hooks.cpp           # hook management (register/restore)
│   └── memmove/
│       └── memmove.cpp     # memmove hook handler
├── pe/
│   └── pe.cpp              # PE parsing and EAT modification
├── kernel_utils/
│   └── kernel_utils.cpp    # module enumeration via PsLoadedModuleList
└── logger/
    └── logger.cpp          # debug logging wrapper
```

## key functions

**`pe::get_exported_function()`** - walks the EAT to find a function address by name

**`pe::hook_export()`** - replaces an EAT entry with your hook handler, saves original

**`hooks::register_hooks()`** - installs all hooks from the hooks list

**`hooks::restore_hooks()`** - restores original function pointers on driver unload

![ntoskrnl memmove export in IDA](images/ntoskrnl%20exports.png)

## testing the hook

the driver calls the hooked `memmove` directly during `DriverEntry` to verify it works:

```cpp
char src[] = "Test";
char dest[10] = {0};
auto memmove_func = (memmove_t)pe::get_exported_function(ntoskrnl_base, "memmove");
memmove_func(dest, src, sizeof(src));
```

if you see `CALLED` in the debug output, the hook is working.

## adding more hooks

edit `hooks/hooks.cpp`:

```cpp
static hook_info hooks_list[] = {
    { "memmove", (void*)hook_handlers::memmove_handler, nullptr },
    { "memcpy", (void*)hook_handlers::memcpy_handler, nullptr }  // add here
};
```

create your handler in `hooks/` with the exact function signature and `extern "C" __cdecl`.

## notes

- **usermode won't trigger this** - usermode apps use their own C runtime, not kernel exports
- **only hooks EAT calls** - if code calls the function directly by address, it bypasses the hook
- **don't hook critical functions** - hooking things like `memmove` is risky since they're called constantly. use this for learning, not production
- **calling convention matters** - always use `extern "C"` and `__cdecl` for hook handlers

## why EAT hooking?

- simpler than inline hooking (no instruction disassembly needed)
- no need to handle relative jumps or trampolines
- easier to restore (just write back the original RVA)
- good learning project for PE format and kernel memory manipulation

## disclaimer

this is a learning project. messing with kernel memory can easily BSOD your system. use in a VM. also, modern windows has protections against this (PatchGuard), so don't expect this to work undetected on a real system.