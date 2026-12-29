# Silverwing

A minimal Windows API hooking proof-of-concept demonstrating inline hooking of native NT API functions using Microsoft Detours, paired with a DLL injector to load the hook into a running target process.

## Demo

https://github.com/user-attachments/assets/6f5ce540-c599-40c8-a945-05707582225e

## Overview

Silverwing is split into three components that work together to demonstrate classic DLL injection + API hooking:

1. **`classicinjection-NTAPI.exe`** — a target process that, after the user presses Enter, calls native NT APIs to allocate memory, change its protection, write to it, and spawn a thread — ultimately popping a calculator.
2. **`hook.dll`** — a hooking DLL built with [Detours](https://github.com/microsoft/Detours) that intercepts the following NT APIs, logs their arguments, and calls through to the real functions:
   - `NtAllocateVirtualMemory`
   - `NtProtectVirtualMemory`
   - `NtWriteVirtualMemory`
   - `NtCreateThreadEx`
3. **DLL Injector** — a remote DLL injector (separate repo: [RemoteDLLInjection](https://github.com/dilipk5/Malware-Development/tree/main/RemoteDLLInjection)) used to inject `hook.dll` into the running target process.

## How It Works

- `hook.dll` resolves the addresses of the target NT APIs and stores them in function pointers.
- `InstallHook()` uses Detours to redirect each NT API call to its corresponding hook function.
- Each hook function logs the original call's arguments to the console, then calls through to the real NT API so the target process continues to work normally.
- `InstallHook()` is called automatically from `DllMain` on `DLL_PROCESS_ATTACH`, so the hooks are installed as soon as the DLL is loaded into the target process.

## Usage

1. Build `classicinjection-NTAPI.exe` and run it. It will print a prompt and wait at `getchar()`.
2. Build `hook.dll` (linked against Detours).
3. While `classicinjection-NTAPI.exe` is running, use the [RemoteDLLInjection](https://github.com/dilipk5/Malware-Development/tree/main/RemoteDLLInjection) injector to inject `hook.dll` into the process.
4. Switch back to `classicinjection-NTAPI.exe` and press Enter.
5. The NT API calls are now intercepted — the console prints the original arguments for each hooked call, and the calculator still pops as expected.
