# Silverwing
 
A minimal Windows API hooking proof-of-concept demonstrating inline hooking of `MessageBoxA` using Microsoft Detours, paired with a DLL injector to load the hook into a running target process.

## Demo 

https://github.com/user-attachments/assets/4bffea3a-88dc-48c7-8156-58fa0ae57fe7

## Overview
 
Silverwing is split into three components that work together to demonstrate classic DLL injection + API hooking:
 
1. **`simple-msg.exe`** — a target process that calls `MessageBoxA` twice after the user presses Enter.
2. **`hook.dll`** — a hooking DLL built with [Detours](https://github.com/microsoft/Detours) that intercepts calls to `MessageBoxA`, logs the original arguments, and replaces the displayed text/caption before calling through to the real function.
3. **DLL Injector** — a remote DLL injector (separate repo: [RemoteDLLInjection](https://github.com/dilipk5/Malware-Development/tree/main/RemoteDLLInjection)) used to inject `hook.dll` into the running `simple-msg.exe` process.
 
## How It Works
 
- `hook.dll` resolves the address of `MessageBoxA` and stores it in a function pointer (`p_fnMessageBoxA`).
- `InstallHook()` uses Detours to redirect calls from `MessageBoxA` to `MyMessageBoxA`.
- `MyMessageBoxA` prints the original `text` and `caption` arguments to the console, then calls the real `MessageBoxA` with hardcoded replacement strings (`"Hooked Text"` / `"Hooked Caption"`).
- `InstallHook()` is called automatically from `DllMain` on `DLL_PROCESS_ATTACH`, so the hook is installed as soon as the DLL is loaded into the target process.
 
## Usage
 
1. Build `simple-msg.exe` and run it. It will print a prompt and wait at `getchar()`.
2. Build `hook.dll` (linked against Detours).
3. While `simple-msg.exe` is running, use the [RemoteDLLInjection](https://github.com/dilipk5/Malware-Development/tree/main/RemoteDLLInjection) injector to inject `hook.dll` into the `simple-msg.exe` process.
4. Switch back to `simple-msg.exe` and press Enter.
5. The `MessageBoxA` calls are now intercepted — the console prints the original arguments, and the message boxes that pop up show the hooked text/caption instead of the originals.
