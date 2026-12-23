#include <Windows.h>
#include <stdio.h>
#include <detours/detours.h>

typedef int (WINAPI* fnMessageBoxA)(HWND hWnd, LPCSTR text, LPCSTR caption, UINT uType);

fnMessageBoxA p_fnMessageBoxA = MessageBoxA;

INT WINAPI MyMessageBoxA(HWND hWnd, LPCSTR text, LPCSTR caption, UINT uType) {
    printf("Original text: %s \n", text);
    printf("Original caption: %s \n", caption);
    return p_fnMessageBoxA(hWnd, "Hooked Text", "Hooked Caption", uType);
}

extern __declspec(dllexport) BOOL InstallHook() {
    DWORD dwDetoursErr = NO_ERROR;
    if ((dwDetoursErr = DetourTransactionBegin()) != NO_ERROR) {
        printf("[!] DetourTransactionBegin Failed with Error : %d", dwDetoursErr);
        return FALSE;
    }
    if ((dwDetoursErr = DetourUpdateThread(GetCurrentThread())) != NO_ERROR) {
        printf("[!] DetourUpdateThread Failed with Error : %d", dwDetoursErr);
        return FALSE;
    }
    if ((dwDetoursErr = DetourAttach((PVOID*)&p_fnMessageBoxA, (PVOID)MyMessageBoxA)) != NO_ERROR) {
        printf("[!] DetourAttach Failed with Error : %d", dwDetoursErr);
        return FALSE;
    }
    if ((dwDetoursErr = DetourTransactionCommit()) != NO_ERROR) {
        printf("[!] DetourTransactionCommit Failed with Error : %d", dwDetoursErr);
        return FALSE;
    }
    return TRUE;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved)
{
    switch (ul_reason_for_call)
    {
    case DLL_PROCESS_ATTACH:
        InstallHook();
    case DLL_THREAD_ATTACH:
    case DLL_THREAD_DETACH:
    case DLL_PROCESS_DETACH:
        break;
    }
    return TRUE;
}