#include <Windows.h>
#include <stdio.h>
#include <detours/detours.h>

HMODULE hModule = GetModuleHandleA("ntdll.dll"); // global

typedef struct _UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWCH   Buffer;
} UNICODE_STRING, * PUNICODE_STRING;

typedef struct _OBJECT_ATTRIBUTES {
    ULONG Length;
    HANDLE RootDirectory;
    PUNICODE_STRING ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES, * POBJECT_ATTRIBUTES;

typedef const OBJECT_ATTRIBUTES* PCOBJECT_ATTRIBUTES;

typedef struct _CLIENT_ID {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
} CLIENT_ID, * PCLIENT_ID;

// Manually define the NtOpenProcess function pointer type (with different name to avoid conflict)
typedef NTSTATUS(NTAPI* fnOpenProcess)(
    _Out_ PHANDLE ProcessHandle,
    _In_ ACCESS_MASK DesiredAccess,
    _In_ PCOBJECT_ATTRIBUTES ObjectAttributes,
    _In_opt_ PCLIENT_ID ClientId
    );

typedef NTSTATUS(NTAPI* fnNtWriteVirtualMemory)(
    IN HANDLE ProcessHandle,
    IN PVOID BaseAddress,
    IN PVOID Buffer,
    IN SIZE_T NumberOfBytesToWrite,
    OUT PSIZE_T NumberOfBytesWritten OPTIONAL);

typedef NTSTATUS(NTAPI* fnNtAllocateVirtualMemory)(
    IN HANDLE ProcessHandle,
    IN OUT PVOID* BaseAddress,
    IN ULONG ZeroBits,
    IN OUT PSIZE_T RegionSize,
    IN ULONG AllocationType,
    IN ULONG Protect);

typedef NTSTATUS(NTAPI* fnNtProtectVirtualMemory)(
    IN HANDLE ProcessHandle,
    IN OUT PVOID* BaseAddress,
    IN OUT PSIZE_T RegionSize,
    IN ULONG NewProtect,
    OUT PULONG OldProtect);

typedef struct _PS_ATTRIBUTE
{
    ULONG  Attribute;
    SIZE_T Size;
    union
    {
        ULONG Value;
        PVOID ValuePtr;
    } u1;
    PSIZE_T ReturnLength;
} PS_ATTRIBUTE, * PPS_ATTRIBUTE;
typedef struct _PS_ATTRIBUTE_LIST
{
    SIZE_T       TotalLength;
    PS_ATTRIBUTE Attributes[1];
} PS_ATTRIBUTE_LIST, * PPS_ATTRIBUTE_LIST;

typedef NTSTATUS(NTAPI* fnNtCreateThreadEx)(
    OUT PHANDLE ThreadHandle,
    IN ACCESS_MASK DesiredAccess,
    IN POBJECT_ATTRIBUTES ObjectAttributes OPTIONAL,
    IN HANDLE ProcessHandle,
    IN PVOID StartRoutine,
    IN PVOID Argument OPTIONAL,
    IN ULONG CreateFlags,
    IN SIZE_T ZeroBits,
    IN SIZE_T StackSize,
    IN SIZE_T MaximumStackSize,
    IN PPS_ATTRIBUTE_LIST AttributeList OPTIONAL);

fnNtAllocateVirtualMemory pNtAllocateVirtualMemory = (fnNtAllocateVirtualMemory)GetProcAddress(hModule, "NtAllocateVirtualMemory");
fnNtProtectVirtualMemory pNtProtectVirtualMemory = (fnNtProtectVirtualMemory)GetProcAddress(hModule, "NtProtectVirtualMemory");
fnNtWriteVirtualMemory pNtWriteVirtualMemory = (fnNtWriteVirtualMemory)GetProcAddress(hModule, "NtWriteVirtualMemory");
fnNtCreateThreadEx pNtCreateThreadEx = (fnNtCreateThreadEx)GetProcAddress(hModule, "NtCreateThreadEx");

NTSTATUS NTAPI MypNtAllocateVirtualMemory(IN HANDLE ProcessHandle,
    IN OUT PVOID* BaseAddress,
    IN ULONG ZeroBits,
    IN OUT PSIZE_T RegionSize,
    IN ULONG AllocationType,
    IN ULONG Protect) {
    printf("[HOOK DLL] NtAllocateVirtualMemory Detected with protection: %d \n", Protect);
    return pNtAllocateVirtualMemory(ProcessHandle, BaseAddress, ZeroBits, RegionSize, AllocationType, Protect);
}

NTSTATUS NTAPI MypNtProtectVirtualMemory(
    IN HANDLE ProcessHandle,
    IN OUT PVOID* BaseAddress,
    IN OUT PSIZE_T RegionSize,
    IN ULONG NewProtect,
    OUT PULONG OldProtect
) {
    printf("[HOOK DLL] NtProtectVirtualMemory Detected with protection: %lu\n", NewProtect);

    return pNtProtectVirtualMemory(
        ProcessHandle,
        BaseAddress,
        RegionSize,
        NewProtect,
        OldProtect
    );
}


NTSTATUS NTAPI MypNtWriteVirtualMemory(
    IN HANDLE ProcessHandle,
    IN PVOID BaseAddress,
    IN PVOID Buffer,
    IN SIZE_T NumberOfBytesToWrite,
    OUT PSIZE_T NumberOfBytesWritten
) {
    printf("[HOOK DLL] NtWriteVirtualMemory Detected. Bytes to write: %zu\n",
        NumberOfBytesToWrite);

    return pNtWriteVirtualMemory(
        ProcessHandle,
        BaseAddress,
        Buffer,
        NumberOfBytesToWrite,
        NumberOfBytesWritten
    );
}


NTSTATUS NTAPI MypNtCreateThreadEx(
    OUT PHANDLE ThreadHandle,
    IN ACCESS_MASK DesiredAccess,
    IN POBJECT_ATTRIBUTES ObjectAttributes,
    IN HANDLE ProcessHandle,
    IN PVOID StartRoutine,
    IN PVOID Argument,
    IN ULONG CreateFlags,
    IN SIZE_T ZeroBits,
    IN SIZE_T StackSize,
    IN SIZE_T MaximumStackSize,
    IN PPS_ATTRIBUTE_LIST AttributeList
) {
    printf("[HOOK DLL] NtCreateThreadEx Detected.\n");

    return pNtCreateThreadEx(
        ThreadHandle,
        DesiredAccess,
        ObjectAttributes,
        ProcessHandle,
        StartRoutine,
        Argument,
        CreateFlags,
        ZeroBits,
        StackSize,
        MaximumStackSize,
        AttributeList
    );
}

BOOL HookNtAllocateVirtualMemory() {
    DWORD dwDetoursErr = NO_ERROR;
    if ((dwDetoursErr = DetourTransactionBegin()) != NO_ERROR) {
        printf("[!] DetourTransactionBegin Failed with Error : %d", dwDetoursErr);
        return FALSE;
    }
    if ((dwDetoursErr = DetourUpdateThread(GetCurrentThread())) != NO_ERROR) {
        printf("[!] DetourUpdateThread Failed with Error : %d", dwDetoursErr);
        return FALSE;
    }
    if ((dwDetoursErr = DetourAttach((PVOID*)&pNtAllocateVirtualMemory, (PVOID)MypNtAllocateVirtualMemory)) != NO_ERROR) {
        printf("[!] DetourAttach Failed with Error : %d", dwDetoursErr);
        return FALSE;
    }
    if ((dwDetoursErr = DetourTransactionCommit()) != NO_ERROR) {
        printf("[!] DetourTransactionCommit Failed with Error : %d", dwDetoursErr);
        return FALSE;
    }
    return TRUE;
}
BOOL HookNtProtectVirtualMemory() {
    DWORD dwDetoursErr = NO_ERROR;
    if ((dwDetoursErr = DetourTransactionBegin()) != NO_ERROR) { printf("[!] DetourTransactionBegin Failed with Error : %d", dwDetoursErr); return FALSE; }
    if ((dwDetoursErr = DetourUpdateThread(GetCurrentThread())) != NO_ERROR) { printf("[!] DetourUpdateThread Failed with Error : %d", dwDetoursErr); return FALSE; }
    if ((dwDetoursErr = DetourAttach((PVOID*)&pNtProtectVirtualMemory, (PVOID)MypNtProtectVirtualMemory)) != NO_ERROR) { printf("[!] DetourAttach Failed with Error : %d", dwDetoursErr); return FALSE; }
    if ((dwDetoursErr = DetourTransactionCommit()) != NO_ERROR) { printf("[!] DetourTransactionCommit Failed with Error : %d", dwDetoursErr); return FALSE; }
    return TRUE;
}

BOOL HookNtWriteVirtualMemory() {
    DWORD dwDetoursErr = NO_ERROR;
    if ((dwDetoursErr = DetourTransactionBegin()) != NO_ERROR) { printf("[!] DetourTransactionBegin Failed with Error : %d", dwDetoursErr); return FALSE; }
    if ((dwDetoursErr = DetourUpdateThread(GetCurrentThread())) != NO_ERROR) { printf("[!] DetourUpdateThread Failed with Error : %d", dwDetoursErr); return FALSE; }
    if ((dwDetoursErr = DetourAttach((PVOID*)&pNtWriteVirtualMemory, (PVOID)MypNtWriteVirtualMemory)) != NO_ERROR) { printf("[!] DetourAttach Failed with Error : %d", dwDetoursErr); return FALSE; }
    if ((dwDetoursErr = DetourTransactionCommit()) != NO_ERROR) { printf("[!] DetourTransactionCommit Failed with Error : %d", dwDetoursErr); return FALSE; }
    return TRUE;
}

BOOL HookNtCreateThreadEx() {
    DWORD dwDetoursErr = NO_ERROR;
    if ((dwDetoursErr = DetourTransactionBegin()) != NO_ERROR) { printf("[!] DetourTransactionBegin Failed with Error : %d", dwDetoursErr); return FALSE; }
    if ((dwDetoursErr = DetourUpdateThread(GetCurrentThread())) != NO_ERROR) { printf("[!] DetourUpdateThread Failed with Error : %d", dwDetoursErr); return FALSE; }
    if ((dwDetoursErr = DetourAttach((PVOID*)&pNtCreateThreadEx, (PVOID)MypNtCreateThreadEx)) != NO_ERROR) { printf("[!] DetourAttach Failed with Error : %d", dwDetoursErr); return FALSE; }
    if ((dwDetoursErr = DetourTransactionCommit()) != NO_ERROR) { printf("[!] DetourTransactionCommit Failed with Error : %d", dwDetoursErr); return FALSE; }
    return TRUE;
}

extern __declspec(dllexport) BOOL InstallHook() {
    HookNtAllocateVirtualMemory();
    HookNtProtectVirtualMemory();
    HookNtWriteVirtualMemory();
    HookNtCreateThreadEx();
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