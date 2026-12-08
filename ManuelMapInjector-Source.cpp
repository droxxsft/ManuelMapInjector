#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <tlhelp32.h>
#include <cstdio>
#include <cstring>
#include <cstddef>
#include <vector>
#include <string>

#ifdef _MSC_VER
#pragma warning(disable : 4996)
#endif

#define MAX_REMOTE_MODULES 512
#define MAX_IMPORT_DESCRIPTORS 4096
#define MAX_IMPORT_THUNKS 65536
#define MAX_EXPORT_NAMES 65536
#define MAX_RELOC_BLOCKS 65536

struct RemoteModule
{
    ULONGLONG base;
    DWORD     size;
    char      name[MAX_PATH];
};

struct MappingContext
{
    HANDLE    hProcess;
    ULONGLONG loadLibraryA;
    ULONGLONG getProcAddress;
    RemoteModule modules[MAX_REMOTE_MODULES];
    DWORD     moduleCount;
};

static bool readRemote(HANDLE hProcess, ULONGLONG address, void* buffer, SIZE_T size)
{
    SIZE_T done = 0;
    return ReadProcessMemory(hProcess, (LPCVOID)address, buffer, size, &done) != FALSE;
}

static bool writeRemote(HANDLE hProcess, ULONGLONG address, const void* buffer, SIZE_T size)
{
    SIZE_T done = 0;
    return WriteProcessMemory(hProcess, (LPVOID)address, buffer, size, &done) != FALSE;
}

static bool readU16(HANDLE hProcess, ULONGLONG address, WORD* out)
{
    return readRemote(hProcess, address, out, sizeof(WORD));
}

static bool readU32(HANDLE hProcess, ULONGLONG address, DWORD* out)
{
    return readRemote(hProcess, address, out, sizeof(DWORD));
}

#ifdef _WIN64
static bool readU64(HANDLE hProcess, ULONGLONG address, ULONGLONG* out)
{
    return readRemote(hProcess, address, out, sizeof(ULONGLONG));
}
#endif

static bool readCString(HANDLE hProcess, ULONGLONG address, char* out, DWORD outSize)
{
    DWORD i = 0;
    out[0] = 0;
    while (i + 1 < outSize)
    {
        char c = 0;
        if (!readRemote(hProcess, address + i, &c, 1))
            return false;
        out[i] = c;
        if (c == 0)
            return true;
        i++;
    }
    out[outSize - 1] = 0;
    return true;
}

static void toLower(char* s)
{
    for (; *s; s++)
        if (*s >= 'A' && *s <= 'Z')
            *s = (char)(*s - 'A' + 'a');
}

static int findModuleIndex(const MappingContext* ctx, const char* name)
{
    char want[MAX_PATH];
    strncpy(want, name, MAX_PATH - 1);
    want[MAX_PATH - 1] = 0;
    toLower(want);

    for (DWORD i = 0; i < ctx->moduleCount; i++)
    {
        char have[MAX_PATH];
        strncpy(have, ctx->modules[i].name, MAX_PATH - 1);
        have[MAX_PATH - 1] = 0;
        toLower(have);
        if (strcmp(have, want) == 0)
            return (int)i;
    }
    return -1;
}

static bool collectModules(MappingContext* ctx)
{
#ifdef _WIN64
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32,
        GetProcessId(ctx->hProcess));
    if (hSnapshot == INVALID_HANDLE_VALUE)
        return false;

    MODULEENTRY32W me;
    ZeroMemory(&me, sizeof(me));
    me.dwSize = sizeof(me);

    ctx->moduleCount = 0;
    if (Module32FirstW(hSnapshot, &me))
    {
        do
        {
            if (ctx->moduleCount >= MAX_REMOTE_MODULES)
                break;
            RemoteModule* m = &ctx->modules[ctx->moduleCount];
            m->base = (ULONGLONG)me.modBaseAddr;
            m->size = me.modBaseSize;
            WideCharToMultiByte(CP_ACP, 0, me.szModule, -1, m->name, MAX_PATH, NULL, NULL);
            ctx->moduleCount++;
        } while (Module32NextW(hSnapshot, &me));
    }
    CloseHandle(hSnapshot);
#else
    ULONGLONG peb32 = 0;
    typedef LONG(NTAPI* NtQueryInformationProcessFn)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    NtQueryInformationProcessFn query = (NtQueryInformationProcessFn)
        GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess");
    if (!query)
        return false;
    if (query(ctx->hProcess, 26, &peb32, sizeof(peb32), NULL) != 0 || peb32 == 0)
        return false;

    DWORD ldr = 0;
    if (!readU32(ctx->hProcess, peb32 + 0x0C, &ldr) || ldr == 0)
        return false;

    DWORD head = ldr + 0x0C;
    DWORD cur = 0;
    if (!readU32(ctx->hProcess, head, &cur))
        return false;

    ctx->moduleCount = 0;
    DWORD guard = 0;
    while (cur != 0 && cur != head && guard < MAX_REMOTE_MODULES)
    {
        guard++;
        DWORD modBase = 0, modSize = 0;
        if (!readU32(ctx->hProcess, cur + 0x18, &modBase))
            break;
        if (!readU32(ctx->hProcess, cur + 0x20, &modSize))
            break;
        RemoteModule* m = &ctx->modules[ctx->moduleCount];
        m->base = modBase;
        m->size = modSize;
        m->name[0] = 0;
        WORD nameLen = 0;
        DWORD nameBuf = 0;
        if (readU16(ctx->hProcess, cur + 0x2C, &nameLen) &&
            readU32(ctx->hProcess, cur + 0x30, &nameBuf) &&
            nameLen > 0 && nameBuf != 0)
        {
            DWORD chars = nameLen / 2;
            if (chars >= MAX_PATH)
                chars = MAX_PATH - 1;
            std::vector<WCHAR> wide(chars + 1, 0);
            if (readRemote(ctx->hProcess, nameBuf, &wide[0], chars * sizeof(WCHAR)))
            {
                wide[chars] = 0;
                WideCharToMultiByte(CP_ACP, 0, &wide[0], -1, m->name, MAX_PATH, NULL, NULL);
            }
        }
        ctx->moduleCount++;
        if (!readU32(ctx->hProcess, cur, &cur))
            break;
    }
#endif
    return ctx->moduleCount > 0;
}

static bool ensureRemoteModule(MappingContext* ctx, const char* dllName, ULONGLONG* outBase);

static bool remoteExportByName(MappingContext* ctx, ULONGLONG moduleBase,
    const char* name, DWORD depth, ULONGLONG* out)
{
    if (depth > 4 || moduleBase == 0)
        return false;

    WORD mz = 0;
    if (!readU16(ctx->hProcess, moduleBase, &mz) || mz != IMAGE_DOS_SIGNATURE)
        return false;

    DWORD lfanew = 0;
    if (!readU32(ctx->hProcess, moduleBase + 0x3C, &lfanew))
        return false;

    ULONGLONG nt = moduleBase + lfanew;
    DWORD signature = 0;
    if (!readU32(ctx->hProcess, nt, &signature) || signature != IMAGE_NT_SIGNATURE)
        return false;

#ifdef _WIN64
    const DWORD dirOffset = 0x18 + 112;
    const WORD expectedMagic = 0x20B;
#else
    const DWORD dirOffset = 0x18 + 96;
    const WORD expectedMagic = 0x10B;
#endif
    WORD magic = 0;
    if (!readU16(ctx->hProcess, nt + 0x18, &magic))
        return false;
    if (magic != expectedMagic)
        return false;

    DWORD exportRva = 0, exportSize = 0;
    if (!readU32(ctx->hProcess, nt + dirOffset, &exportRva))
        return false;
    if (!readU32(ctx->hProcess, nt + dirOffset + 4, &exportSize))
        return false;
    if (exportRva == 0)
        return false;

    ULONGLONG exportDir = moduleBase + exportRva;
    DWORD numberOfNames = 0, addressOfFunctions = 0, addressOfNames = 0, addressOfOrdinals = 0;
    if (!readU32(ctx->hProcess, exportDir + 24, &numberOfNames))
        return false;
    if (!readU32(ctx->hProcess, exportDir + 28, &addressOfFunctions))
        return false;
    if (!readU32(ctx->hProcess, exportDir + 32, &addressOfNames))
        return false;
    if (!readU32(ctx->hProcess, exportDir + 36, &addressOfOrdinals))
        return false;

    if (numberOfNames == 0 || numberOfNames > MAX_EXPORT_NAMES || addressOfFunctions == 0)
        return false;

    size_t wantLen = strlen(name);
    for (DWORD i = 0; i < numberOfNames; i++)
    {
        DWORD nameRva = 0;
        if (!readU32(ctx->hProcess, moduleBase + addressOfNames + (ULONGLONG)i * 4, &nameRva))
            return false;

        char found[256];
        if (!readCString(ctx->hProcess, moduleBase + nameRva, found, sizeof(found)))
            return false;

        if (strlen(found) != wantLen || strcmp(found, name) != 0)
            continue;

        WORD ordinal = 0;
        if (!readU16(ctx->hProcess, moduleBase + addressOfOrdinals + (ULONGLONG)i * 2, &ordinal))
            return false;

        DWORD funcRva = 0;
        if (!readU32(ctx->hProcess, moduleBase + addressOfFunctions + (ULONGLONG)ordinal * 4, &funcRva))
            return false;
        if (funcRva == 0)
            return false;

        if (funcRva >= exportRva && funcRva < exportRva + exportSize)
        {
            char forwarder[256];
            if (!readCString(ctx->hProcess, moduleBase + funcRva, forwarder, sizeof(forwarder)))
                return false;

            char* dot = strrchr(forwarder, '.');
            if (!dot)
                return false;
            *dot = 0;
            const char* targetName = dot + 1;

            char moduleName[256];
            strncpy(moduleName, forwarder, sizeof(moduleName) - 1);
            moduleName[sizeof(moduleName) - 1] = 0;
            strncat(moduleName, ".dll", sizeof(moduleName) - strlen(moduleName) - 1);

            ULONGLONG forwardedBase = 0;
            if (!ensureRemoteModule(ctx, moduleName, &forwardedBase))
            {
                printf("[!] Could not load forwarder target: %s -> %s\n", name, moduleName);
                return false;
            }

            return remoteExportByName(ctx, forwardedBase, targetName, depth + 1, out);
        }

        *out = moduleBase + funcRva;
        return true;
    }
    return false;
}

static bool remoteExportByOrdinal(MappingContext* ctx, ULONGLONG moduleBase, DWORD ordinal, ULONGLONG* out)
{
    if (moduleBase == 0)
        return false;

    WORD mz = 0;
    if (!readU16(ctx->hProcess, moduleBase, &mz) || mz != IMAGE_DOS_SIGNATURE)
        return false;

    DWORD lfanew = 0;
    if (!readU32(ctx->hProcess, moduleBase + 0x3C, &lfanew))
        return false;

    ULONGLONG nt = moduleBase + lfanew;
#ifdef _WIN64
    const DWORD dirOffset = 0x18 + 112;
#else
    const DWORD dirOffset = 0x18 + 96;
#endif
    DWORD exportRva = 0;
    if (!readU32(ctx->hProcess, nt + dirOffset, &exportRva) || exportRva == 0)
        return false;

    ULONGLONG exportDir = moduleBase + exportRva;
    DWORD ordinalBase = 0, numberOfFunctions = 0, addressOfFunctions = 0;
    if (!readU32(ctx->hProcess, exportDir + 16, &ordinalBase))
        return false;
    if (!readU32(ctx->hProcess, exportDir + 20, &numberOfFunctions))
        return false;
    if (!readU32(ctx->hProcess, exportDir + 28, &addressOfFunctions))
        return false;

    if (ordinal < ordinalBase || ordinal - ordinalBase >= numberOfFunctions)
        return false;

    DWORD funcRva = 0;
    if (!readU32(ctx->hProcess, moduleBase + addressOfFunctions + (ULONGLONG)(ordinal - ordinalBase) * 4, &funcRva))
        return false;
    if (funcRva == 0)
        return false;

    *out = moduleBase + funcRva;
    return true;
}

static bool looksLikeApiSet(const char* name)
{
    return (_strnicmp(name, "api-ms-win-", 11) == 0) ||
        (_strnicmp(name, "ext-ms-win-", 11) == 0) ||
        (_strnicmp(name, "api-ms-onecore-", 15) == 0);
}

static bool resolveApiSetName(const char* apiSetName, char* out, DWORD outSize)
{
    static const struct { const char* pattern; const char* target; } table[] = {
        { "synch",        "kernelbase.dll" },
        { "processthreads","kernelbase.dll" },
        { "memory",       "kernelbase.dll" },
        { "file",         "kernelbase.dll" },
        { "handle",       "kernelbase.dll" },
        { "io",           "kernelbase.dll" },
        { "console",      "kernelbase.dll" },
        { "libraryloader","kernelbase.dll" },
        { "errhandling",  "kernelbase.dll" },
        { "string",       "kernelbase.dll" },
        { "util",         "kernelbase.dll" },
        { "sysinfo",      "kernelbase.dll" },
        { "debug",        "kernelbase.dll" },
        { "profile",      "kernelbase.dll" },
        { "localization", "kernelbase.dll" },
        { "namedpipe",    "kernelbase.dll" },
        { "threadpool",   "kernelbase.dll" },
        { "rtl",          "ntdll.dll" },
        { "heap",         "ntdll.dll" },
        { "registry",     "advapi32.dll" },
        { "security",     "advapi32.dll" },
        { "crt",          "msvcrt.dll" },
        { "datetime",     "kernelbase.dll" },
        { "timezone",     "kernelbase.dll" },
        { "com",          "combase.dll" },
        { "ole",          "combase.dll" },
        { "winrt",        "combase.dll" },
        { "shell",        "shell32.dll" },
        { "shlwapi",      "shlwapi.dll" },
        { "user",         "user32.dll" },
        { "windowing",    "user32.dll" },
        { "gdi",          "gdi32.dll" },
        { "dwm",          "dwmapi.dll" },
        { "net",          "ws2_32.dll" },
        { "winsock",      "ws2_32.dll" },
        { "crypt",        "crypt32.dll" },
        { "bcrypt",       "bcrypt.dll" },
        { "ncrypt",       "ncrypt.dll" },
        { "version",      "version.dll" },
        { NULL, NULL }
    };

    char lower[256];
    strncpy(lower, apiSetName, sizeof(lower) - 1);
    lower[sizeof(lower) - 1] = 0;
    toLower(lower);

    for (int i = 0; table[i].pattern; i++)
    {
        if (strstr(lower, table[i].pattern))
        {
            strncpy(out, table[i].target, outSize - 1);
            out[outSize - 1] = 0;
            return true;
        }
    }

    strncpy(out, "kernelbase.dll", outSize - 1);
    out[outSize - 1] = 0;
    return true;
}

static bool ensureRemoteModule(MappingContext* ctx, const char* dllName, ULONGLONG* outBase)
{
    int idx = findModuleIndex(ctx, dllName);
    if (idx >= 0)
    {
        *outBase = ctx->modules[idx].base;
        return true;
    }

    int kernelIdx = findModuleIndex(ctx, "kernel32.dll");
    if (kernelIdx < 0)
        return false;

    ULONGLONG loadLibraryW = 0;
    if (!remoteExportByName(ctx, ctx->modules[kernelIdx].base, "LoadLibraryW", 0, &loadLibraryW))
        return false;

    WCHAR wide[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, dllName, -1, wide, MAX_PATH);

    SIZE_T bytes = (wcslen(wide) + 1) * sizeof(WCHAR);
    LPVOID remoteBuffer = VirtualAllocEx(ctx->hProcess, NULL, bytes,
        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remoteBuffer)
        return false;

    if (!writeRemote(ctx->hProcess, (ULONGLONG)remoteBuffer, wide, bytes))
    {
        VirtualFreeEx(ctx->hProcess, remoteBuffer, 0, MEM_RELEASE);
        return false;
    }

    HANDLE hThread = CreateRemoteThread(ctx->hProcess, NULL, 0,
        (LPTHREAD_START_ROUTINE)(ULONG_PTR)loadLibraryW,
        remoteBuffer, 0, NULL);
    if (!hThread)
    {
        VirtualFreeEx(ctx->hProcess, remoteBuffer, 0, MEM_RELEASE);
        return false;
    }

    WaitForSingleObject(hThread, 15000);
    CloseHandle(hThread);
    VirtualFreeEx(ctx->hProcess, remoteBuffer, 0, MEM_RELEASE);

    if (!collectModules(ctx))
        return false;

    idx = findModuleIndex(ctx, dllName);
    if (idx >= 0)
    {
        *outBase = ctx->modules[idx].base;
        return true;
    }

    if (looksLikeApiSet(dllName))
    {
        char backing[256];
        if (resolveApiSetName(dllName, backing, sizeof(backing)))
        {
            int backingIdx = findModuleIndex(ctx, backing);
            if (backingIdx < 0)
            {
                WCHAR wideBacking[MAX_PATH];
                MultiByteToWideChar(CP_ACP, 0, backing, -1, wideBacking, MAX_PATH);
                SIZE_T backingBytes = (wcslen(wideBacking) + 1) * sizeof(WCHAR);
                LPVOID backingBuffer = VirtualAllocEx(ctx->hProcess, NULL, backingBytes,
                    MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (backingBuffer && writeRemote(ctx->hProcess, (ULONGLONG)backingBuffer, wideBacking, backingBytes))
                {
                    HANDLE t2 = CreateRemoteThread(ctx->hProcess, NULL, 0,
                        (LPTHREAD_START_ROUTINE)(ULONG_PTR)loadLibraryW,
                        backingBuffer, 0, NULL);
                    if (t2)
                    {
                        WaitForSingleObject(t2, 15000);
                        CloseHandle(t2);
                    }
                    VirtualFreeEx(ctx->hProcess, backingBuffer, 0, MEM_RELEASE);
                    collectModules(ctx);
                    backingIdx = findModuleIndex(ctx, backing);
                }
            }

            if (backingIdx >= 0)
            {
                printf("[*] API set %s -> %s\n", dllName, backing);
                *outBase = ctx->modules[backingIdx].base;
                return true;
            }
        }
    }

    return false;
}

static bool resolveImports(MappingContext* ctx, BYTE* mapped, SIZE_T mappedSize,
    DWORD importRva, DWORD* resolvedCount)
{
    *resolvedCount = 0;
    if (importRva == 0)
        return true;

    DWORD descRva = importRva;
    for (DWORD d = 0; d < MAX_IMPORT_DESCRIPTORS; d++)
    {
        if ((SIZE_T)descRva + sizeof(IMAGE_IMPORT_DESCRIPTOR) > mappedSize)
            return false;

        IMAGE_IMPORT_DESCRIPTOR desc;
        memcpy(&desc, mapped + descRva, sizeof(desc));

        if (desc.Name == 0 && desc.FirstThunk == 0)
            return true;
        if (desc.Name == 0 || desc.Name >= mappedSize)
            return false;

        const char* dllName = (const char*)(mapped + desc.Name);
        if (dllName[0] == 0)
            return false;

        ULONGLONG moduleBase = 0;
        if (!ensureRemoteModule(ctx, dllName, &moduleBase))
        {
            printf("[!] Could not load dependency: %s\n", dllName);
            return false;
        }

        DWORD intRva = desc.OriginalFirstThunk ? desc.OriginalFirstThunk : desc.FirstThunk;
        DWORD iatRva = desc.FirstThunk;

        for (DWORD i = 0; i < MAX_IMPORT_THUNKS; i++)
        {
#ifdef _WIN64
            const SIZE_T entrySize = sizeof(ULONGLONG);
            ULONGLONG thunk = 0;
            if ((SIZE_T)intRva + (SIZE_T)i * entrySize + entrySize > mappedSize)
                return false;
            memcpy(&thunk, mapped + intRva + i * entrySize, entrySize);
            if (thunk == 0)
                break;

            ULONGLONG resolved = 0;
            if (thunk & IMAGE_ORDINAL_FLAG64)
            {
                DWORD ordinal = (DWORD)(thunk & 0xFFFF);
                if (!remoteExportByOrdinal(ctx, moduleBase, ordinal, &resolved))
                    return false;
            }
            else
            {
                DWORD hintRva = (DWORD)(thunk & 0x7FFFFFFF);
                if ((SIZE_T)hintRva + 2 >= mappedSize)
                    return false;
                const char* funcName = (const char*)(mapped + hintRva + 2);
                if (!remoteExportByName(ctx, moduleBase, funcName, 0, &resolved))
                {
                    printf("[!] Export not found: %s!%s\n", dllName, funcName);
                    return false;
                }
            }

            if ((SIZE_T)iatRva + (SIZE_T)i * entrySize + entrySize > mappedSize)
                return false;
            memcpy(mapped + iatRva + i * entrySize, &resolved, entrySize);
#else
            const SIZE_T entrySize = sizeof(DWORD);
            DWORD thunk = 0;
            if ((SIZE_T)intRva + (SIZE_T)i * entrySize + entrySize > mappedSize)
                return false;
            memcpy(&thunk, mapped + intRva + i * entrySize, entrySize);
            if (thunk == 0)
                break;

            ULONGLONG resolved64 = 0;
            if (thunk & IMAGE_ORDINAL_FLAG32)
            {
                DWORD ordinal = (DWORD)(thunk & 0xFFFF);
                if (!remoteExportByOrdinal(ctx, moduleBase, ordinal, &resolved64))
                    return false;
            }
            else
            {
                DWORD hintRva = (DWORD)(thunk & 0x7FFFFFFF);
                if ((SIZE_T)hintRva + 2 >= mappedSize)
                    return false;
                const char* funcName = (const char*)(mapped + hintRva + 2);
                if (!remoteExportByName(ctx, moduleBase, funcName, 0, &resolved64))
                {
                    printf("[!] Export not found: %s!%s\n", dllName, funcName);
                    return false;
                }
            }

            DWORD resolved = (DWORD)resolved64;
            if ((SIZE_T)iatRva + (SIZE_T)i * entrySize + entrySize > mappedSize)
                return false;
            memcpy(mapped + iatRva + i * entrySize, &resolved, entrySize);
#endif
            (*resolvedCount)++;
        }
        descRva += sizeof(IMAGE_IMPORT_DESCRIPTOR);
    }
    return false;
}

static void applyProtections(HANDLE hProcess, PIMAGE_NT_HEADERS pNtHeaders, ULONGLONG base)
{
    PIMAGE_SECTION_HEADER section = IMAGE_FIRST_SECTION(pNtHeaders);
    for (WORD i = 0; i < pNtHeaders->FileHeader.NumberOfSections; i++)
    {
        if (section[i].SizeOfRawData == 0 && section[i].Misc.VirtualSize == 0)
            continue;

        DWORD characteristics = section[i].Characteristics;
        DWORD protection = PAGE_READONLY;

        bool executable = (characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        bool writable = (characteristics & IMAGE_SCN_MEM_WRITE) != 0;

        if (executable && writable)
            protection = PAGE_EXECUTE_READWRITE;
        else if (executable)
            protection = PAGE_EXECUTE_READ;
        else if (writable)
            protection = PAGE_READWRITE;

        DWORD oldProtect = 0;
        DWORD size = section[i].Misc.VirtualSize ? section[i].Misc.VirtualSize
            : section[i].SizeOfRawData;
        VirtualProtectEx(hProcess, (LPVOID)(base + section[i].VirtualAddress), size,
            protection, &oldProtect);
    }

    DWORD oldProtect = 0;
    VirtualProtectEx(hProcess, (LPVOID)base, pNtHeaders->OptionalHeader.SizeOfHeaders,
        PAGE_READONLY, &oldProtect);
}

static bool callRemotePointer(HANDLE hProcess, ULONGLONG functionAddress,
    ULONGLONG a1, ULONGLONG a2, ULONGLONG a3, ULONGLONG* result)
{
    LPVOID slot = VirtualAllocEx(hProcess, NULL, sizeof(ULONGLONG),
        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!slot)
        return false;

    ULONGLONG zero = 0;
    writeRemote(hProcess, (ULONGLONG)slot, &zero, sizeof(zero));

#ifdef _WIN64
    BYTE stub[] = {
        0x48, 0x83, 0xEC, 0x28,
        0x48, 0xB9, 0,0,0,0,0,0,0,0,
        0x48, 0xBA, 0,0,0,0,0,0,0,0,
        0x49, 0xB8, 0,0,0,0,0,0,0,0,
        0x48, 0xB8, 0,0,0,0,0,0,0,0,
        0xFF, 0xD0,
        0x48, 0xA3, 0,0,0,0,0,0,0,0,
        0x48, 0x83, 0xC4, 0x28,
        0x31, 0xC0,
        0xC3
    };
    memcpy(&stub[6], &a1, 8);
    memcpy(&stub[16], &a2, 8);
    memcpy(&stub[26], &a3, 8);
    memcpy(&stub[36], &functionAddress, 8);
    ULONGLONG slotAddress = (ULONGLONG)slot;
    memcpy(&stub[48], &slotAddress, 8);
#else
    BYTE stub[] = {
        0x68, 0,0,0,0,
        0x68, 0,0,0,0,
        0x68, 0,0,0,0,
        0xB8, 0,0,0,0,
        0xFF, 0xD0,
        0xA3, 0,0,0,0,
        0x31, 0xC0,
        0xC3
    };
    DWORD a1_32 = (DWORD)a1, a2_32 = (DWORD)a2, a3_32 = (DWORD)a3;
    DWORD fn32 = (DWORD)functionAddress;
    DWORD slot32 = (DWORD)(ULONG_PTR)slot;
    memcpy(&stub[1], &a3_32, 4);
    memcpy(&stub[6], &a2_32, 4);
    memcpy(&stub[11], &a1_32, 4);
    memcpy(&stub[16], &fn32, 4);
    memcpy(&stub[23], &slot32, 4);
#endif

    LPVOID remoteStub = VirtualAllocEx(hProcess, NULL, sizeof(stub),
        MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!remoteStub)
    {
        VirtualFreeEx(hProcess, slot, 0, MEM_RELEASE);
        return false;
    }

    if (!writeRemote(hProcess, (ULONGLONG)remoteStub, stub, sizeof(stub)))
    {
        VirtualFreeEx(hProcess, remoteStub, 0, MEM_RELEASE);
        VirtualFreeEx(hProcess, slot, 0, MEM_RELEASE);
        return false;
    }

    HANDLE hThread = CreateRemoteThread(hProcess, NULL, 0,
        (LPTHREAD_START_ROUTINE)remoteStub, NULL, 0, NULL);
    bool ok = false;
    if (hThread)
    {
        DWORD wait = WaitForSingleObject(hThread, 15000);
        CloseHandle(hThread);
        if (wait == WAIT_OBJECT_0)
        {
            ULONGLONG value = 0;
            if (readRemote(hProcess, (ULONGLONG)slot, &value, sizeof(value)))
            {
                *result = value;
                ok = true;
            }
        }
    }

    VirtualFreeEx(hProcess, remoteStub, 0, MEM_RELEASE);
    VirtualFreeEx(hProcess, slot, 0, MEM_RELEASE);
    return ok;
}

static bool callRemote(HANDLE hProcess, ULONGLONG functionAddress,
    ULONGLONG a1, ULONGLONG a2, ULONGLONG a3, DWORD* returnValue)
{
    ULONGLONG value = 0;
    if (!callRemotePointer(hProcess, functionAddress, a1, a2, a3, &value))
        return false;
    *returnValue = (DWORD)value;
    return true;
}

static void registerUnwindInfo(HANDLE hProcess, MappingContext* ctx,
    PIMAGE_NT_HEADERS pNtHeaders, ULONGLONG base)
{
#ifdef _WIN64
    DWORD pdataRva = pNtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress;
    DWORD pdataSize = pNtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
    if (pdataRva == 0 || pdataSize < 12)
        return;

    int ntdllIndex = findModuleIndex(ctx, "ntdll.dll");
    if (ntdllIndex < 0)
        return;

    ULONGLONG addFunctionTable = 0;
    if (!remoteExportByName(ctx, ctx->modules[ntdllIndex].base, "RtlAddFunctionTable", 0, &addFunctionTable))
        return;

    DWORD count = pdataSize / 12;
    DWORD result = 0;
    if (!callRemote(hProcess, addFunctionTable, base + pdataRva, count, base, &result))
    {
        printf("[!] RtlAddFunctionTable call failed\n");
        return;
    }
    if ((result & 0xFF) == 0)
        printf("[!] RtlAddFunctionTable returned FALSE\n");
    else
        printf("[*] %lu unwind entries registered\n", count);
#else
    (void)hProcess; (void)ctx; (void)pNtHeaders; (void)base;
#endif
}

static void runTlsCallbacks(HANDLE hProcess, BYTE* mapped, SIZE_T mappedSize, ULONGLONG base)
{
    DWORD tlsRva = 0;
#ifdef _WIN64
    const DWORD tlsDirOffset = 0x18 + 112 + IMAGE_DIRECTORY_ENTRY_TLS * 8;
#else
    const DWORD tlsDirOffset = 0x18 + 96 + IMAGE_DIRECTORY_ENTRY_TLS * 8;
#endif
    if ((SIZE_T)tlsDirOffset + 8 > mappedSize)
        return;
    memcpy(&tlsRva, mapped + tlsDirOffset, 4);
    if (tlsRva == 0)
        return;
    if ((SIZE_T)tlsRva + sizeof(IMAGE_TLS_DIRECTORY) > mappedSize)
        return;

    IMAGE_TLS_DIRECTORY tls;
    memcpy(&tls, mapped + tlsRva, sizeof(tls));
    if (tls.AddressOfCallBacks == 0)
        return;

    for (DWORD i = 0; i < 64; i++)
    {
        ULONGLONG callback = 0;
#ifdef _WIN64
        if (!readU64(hProcess, tls.AddressOfCallBacks + (ULONGLONG)i * 8, &callback))
            break;
#else
        DWORD cb32 = 0;
        if (!readU32(hProcess, (ULONGLONG)(DWORD_PTR)tls.AddressOfCallBacks + i * 4, &cb32))
            break;
        callback = cb32;
#endif
        if (callback == 0)
            break;

        DWORD ignored = 0;
        if (!callRemote(hProcess, callback, base, DLL_PROCESS_ATTACH, 0, &ignored))
        {
            printf("[!] Could not call TLS callback %lu\n", i);
            break;
        }
        printf("[*] TLS callback %lu executed\n", i);
    }
}

static bool validateImage(const BYTE* file, SIZE_T fileSize, PIMAGE_NT_HEADERS pNtHeaders)
{
    SIZE_T sizeOfHeaders = pNtHeaders->OptionalHeader.SizeOfHeaders;
    SIZE_T sizeOfImage = pNtHeaders->OptionalHeader.SizeOfImage;

    if (sizeOfHeaders == 0 || sizeOfHeaders > fileSize)
    {
        printf("[!] SizeOfHeaders exceeds the file size\n");
        return false;
    }
    if (sizeOfImage == 0 || sizeOfImage < sizeOfHeaders || sizeOfImage > 0x40000000)
    {
        printf("[!] Invalid SizeOfImage\n");
        return false;
    }

    PIMAGE_SECTION_HEADER section = IMAGE_FIRST_SECTION(pNtHeaders);
    for (WORD i = 0; i < pNtHeaders->FileHeader.NumberOfSections; i++)
    {
        SIZE_T va = section[i].VirtualAddress;
        SIZE_T vs = section[i].Misc.VirtualSize;
        SIZE_T raw = section[i].SizeOfRawData;
        SIZE_T ptr = section[i].PointerToRawData;

        if (vs == 0 && raw == 0)
            continue;

        SIZE_T span = vs > raw ? vs : raw;
        if (va + span > sizeOfImage)
        {
            printf("[!] Section %u exceeds SizeOfImage\n", (unsigned)i);
            return false;
        }
        if (raw > 0 && ptr + raw > fileSize)
        {
            printf("[!] Raw data for section %u is outside the file\n", (unsigned)i);
            return false;
        }
    }

    DWORD entryPoint = pNtHeaders->OptionalHeader.AddressOfEntryPoint;
    if (entryPoint != 0)
    {
        bool inside = false;
        for (WORD i = 0; i < pNtHeaders->FileHeader.NumberOfSections; i++)
        {
            SIZE_T va = section[i].VirtualAddress;
            SIZE_T span = section[i].Misc.VirtualSize > section[i].SizeOfRawData
                ? section[i].Misc.VirtualSize : section[i].SizeOfRawData;
            if (entryPoint >= va && entryPoint < va + span)
            {
                inside = true;
                break;
            }
        }
        if (!inside)
        {
            printf("[!] Entry point is not inside any section\n");
            return false;
        }
    }
    return true;
}

static DWORD findProcessId(const char* processName)
{
    if (!processName)
        return 0;

    DWORD pid = 0;
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE)
        return 0;

    PROCESSENTRY32W pe32;
    ZeroMemory(&pe32, sizeof(pe32));
    pe32.dwSize = sizeof(pe32);

    if (Process32FirstW(hSnapshot, &pe32))
    {
        do
        {
            char exeName[MAX_PATH] = { 0 };
            int written = WideCharToMultiByte(CP_ACP, 0, pe32.szExeFile, -1,
                exeName, MAX_PATH, NULL, NULL);
            if (written > 0 && _stricmp(exeName, processName) == 0)
            {
                pid = pe32.th32ProcessID;
                break;
            }
        } while (Process32NextW(hSnapshot, &pe32));
    }

    CloseHandle(hSnapshot);
    return pid;
}

static void buildExeRelativePath(const char* fileName, char* out, DWORD outSize)
{
    char exePath[MAX_PATH] = { 0 };
    GetModuleFileNameA(NULL, exePath, MAX_PATH);

    char* lastSlash = exePath;
    for (char* p = exePath; *p; ++p)
        if (*p == '\\' || *p == '/')
            lastSlash = p + 1;
    *lastSlash = 0;

#ifdef _MSC_VER
    _snprintf_s(out, outSize, _TRUNCATE, "%s%s", exePath, fileName);
#else
    _snprintf(out, outSize, "%s%s", exePath, fileName);
#endif
    out[outSize - 1] = 0;
}

static bool ManualMap(HANDLE hProcess, const char* dllPath)
{
    HANDLE hFile = CreateFileA(dllPath, GENERIC_READ, FILE_SHARE_READ, NULL,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE)
    {
        DWORD err = GetLastError();
        printf("could not open dll file - GetLastError=%lu\n", err);
        if (err == ERROR_FILE_NOT_FOUND)
        {
            printf("Searched path: %s\n", dllPath);
            printf("(The DLL must be in the same folder as the EXE, or you must provide a full path.)\n");
        }
        return false;
    }

    DWORD fileSize = GetFileSize(hFile, NULL);
    if (fileSize == INVALID_FILE_SIZE || fileSize == 0)
    {
        printf("Could not get dll size\n");
        CloseHandle(hFile);
        return false;
    }

    std::vector<BYTE> file(fileSize);
    DWORD bytesRead = 0;
    BOOL readOk = ReadFile(hFile, &file[0], fileSize, &bytesRead, NULL);
    CloseHandle(hFile);
    if (!readOk || bytesRead != fileSize)
    {
        printf("Could not read dll file\n");
        return false;
    }

    PIMAGE_DOS_HEADER pDosHeader = (PIMAGE_DOS_HEADER)&file[0];
    if (pDosHeader->e_magic != IMAGE_DOS_SIGNATURE)
    {
        printf("Not a valid dll (no MZ signature)\n");
        return false;
    }

    if ((SIZE_T)pDosHeader->e_lfanew + sizeof(IMAGE_NT_HEADERS) > fileSize)
    {
        printf("Not a valid dll (NT headers outside the file)\n");
        return false;
    }

    PIMAGE_NT_HEADERS pNtHeaders = (PIMAGE_NT_HEADERS)(&file[0] + pDosHeader->e_lfanew);
    if (pNtHeaders->Signature != IMAGE_NT_SIGNATURE)
    {
        printf("Not a valid dll (no PE signature)\n");
        return false;
    }

#ifdef _WIN64
    if (pNtHeaders->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64)
    {
        printf("Dll is not x64 - build the project as x64 or inject an x64 dll\n");
        return false;
    }
#else
    if (pNtHeaders->FileHeader.Machine != IMAGE_FILE_MACHINE_I386)
    {
        printf("Dll is not x86 - build the project as x86 or inject an x86 dll\n");
        return false;
    }
#endif

    if (!validateImage(&file[0], fileSize, pNtHeaders))
        return false;

    SIZE_T sizeOfImage = pNtHeaders->OptionalHeader.SizeOfImage;
    SIZE_T sizeOfHeaders = pNtHeaders->OptionalHeader.SizeOfHeaders;
    ULONGLONG preferredBase = (ULONGLONG)pNtHeaders->OptionalHeader.ImageBase;

    LPVOID remoteBase = VirtualAllocEx(hProcess, NULL, sizeOfImage,
        MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!remoteBase)
    {
        printf("Could not allocate memory in target process - GetLastError=%lu\n", GetLastError());
        return false;
    }
    printf("[*] %#llx allocated bytes: %p\n", (unsigned long long)sizeOfImage, remoteBase);

    ULONGLONG delta = (ULONGLONG)remoteBase - preferredBase;
    printf("[*] ImageBase %#llx, diff %#llx\n",
        (unsigned long long)preferredBase, (unsigned long long)delta);

    std::vector<BYTE> mapped(sizeOfImage, 0);
    memcpy(&mapped[0], &file[0], sizeOfHeaders);

    PIMAGE_SECTION_HEADER section = IMAGE_FIRST_SECTION(pNtHeaders);
    for (WORD i = 0; i < pNtHeaders->FileHeader.NumberOfSections; i++)
    {
        if (section[i].SizeOfRawData == 0)
            continue;

        SIZE_T take = section[i].Misc.VirtualSize < section[i].SizeOfRawData
            ? section[i].Misc.VirtualSize : section[i].SizeOfRawData;
        if (take == 0)
            continue;

        SIZE_T src = section[i].PointerToRawData;
        SIZE_T dst = section[i].VirtualAddress;
        if (src + take > fileSize || dst + take > sizeOfImage)
        {
            printf("[!] Section is not %u copied.\n", (unsigned)i);
            VirtualFreeEx(hProcess, remoteBase, 0, MEM_RELEASE);
            return false;
        }
        memcpy(&mapped[dst], &file[src], take);
    }

    if (delta != 0)
    {
        DWORD relocRva = pNtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
        DWORD relocSize = pNtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;

        if (relocRva == 0 || relocSize == 0)
        {
            printf("[!] DLL has no relocations, cannot load at preferred address.\n");
            VirtualFreeEx(hProcess, remoteBase, 0, MEM_RELEASE);
            return false;
        }

        SIZE_T offset = relocRva;
        SIZE_T end = (SIZE_T)relocRva + relocSize;
        DWORD applied = 0;
        DWORD blocks = 0;

        while (offset + sizeof(IMAGE_BASE_RELOCATION) <= end && blocks < MAX_RELOC_BLOCKS)
        {
            IMAGE_BASE_RELOCATION block;
            memcpy(&block, &mapped[offset], sizeof(block));
            if (block.SizeOfBlock == 0)
                break;

            DWORD count = (block.SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
            WORD* entries = (WORD*)&mapped[offset + sizeof(IMAGE_BASE_RELOCATION)];

            for (DWORD e = 0; e < count; e++)
            {
                WORD type = (WORD)(entries[e] >> 12);
                SIZE_T patchOffset = block.VirtualAddress + (entries[e] & 0x0FFF);
                if (patchOffset + sizeof(ULONGLONG) > sizeOfImage)
                    continue;

                if (type == IMAGE_REL_BASED_DIR64)
                {
                    ULONGLONG* target = (ULONGLONG*)&mapped[patchOffset];
                    *target += delta;
                    applied++;
                }
                else if (type == IMAGE_REL_BASED_HIGHLOW)
                {
                    DWORD* target = (DWORD*)&mapped[patchOffset];
                    *target += (DWORD)delta;
                    applied++;
                }
                else if (type == IMAGE_REL_BASED_HIGH)
                {
                    WORD* target = (WORD*)&mapped[patchOffset];
                    *target = (WORD)(*target + HIWORD(delta));
                    applied++;
                }
                else if (type == IMAGE_REL_BASED_LOW)
                {
                    WORD* target = (WORD*)&mapped[patchOffset];
                    *target = (WORD)(*target + LOWORD(delta));
                    applied++;
                }
            }
            offset += block.SizeOfBlock;
            blocks++;
        }
        printf("[*] %lu relocation is applied\n", applied);
    }

    MappingContext ctx;
    ZeroMemory(&ctx, sizeof(ctx));
    ctx.hProcess = hProcess;
    ctx.loadLibraryA = (ULONGLONG)GetProcAddress(GetModuleHandleA("kernel32.dll"), "LoadLibraryA");
    ctx.getProcAddress = (ULONGLONG)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetProcAddress");

    if (!collectModules(&ctx))
    {
        printf("[!] Failed to enumerate modules on target - GetLastError=%lu\n", GetLastError());
        VirtualFreeEx(hProcess, remoteBase, 0, MEM_RELEASE);
        return false;
    }
    printf("[*] Found %lu module(s) on target\n", ctx.moduleCount);

    DWORD importRva = pNtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    DWORD resolved = 0;
    if (!resolveImports(&ctx, &mapped[0], sizeOfImage, importRva, &resolved))
    {
        printf("[!] Import failed to resolve\n");
        VirtualFreeEx(hProcess, remoteBase, 0, MEM_RELEASE);
        return false;
    }
    printf("[*] %lu import solved\n", resolved);

    if (!writeRemote(hProcess, (ULONGLONG)remoteBase, &mapped[0], sizeOfImage))
    {
        printf("Could not write image - GetLastError=%lu\n", GetLastError());
        VirtualFreeEx(hProcess, remoteBase, 0, MEM_RELEASE);
        return false;
    }

    applyProtections(hProcess, pNtHeaders, (ULONGLONG)remoteBase);

    registerUnwindInfo(hProcess, &ctx, pNtHeaders, (ULONGLONG)remoteBase);

    runTlsCallbacks(hProcess, &mapped[0], sizeOfImage, (ULONGLONG)remoteBase);

    if (pNtHeaders->OptionalHeader.AddressOfEntryPoint == 0)
    {
        printf("[*] Entry point none, DllMain is not called.\n");
        return true;
    }

    ULONGLONG entry = (ULONGLONG)remoteBase + pNtHeaders->OptionalHeader.AddressOfEntryPoint;
    printf("[*] DllMain calling @ %#llx\n", (unsigned long long)entry);

    DWORD entryResult = 0;
    if (!callRemote(hProcess, entry, (ULONGLONG)remoteBase, DLL_PROCESS_ATTACH, 0, &entryResult))
    {
        printf("[!] DllMain call is not incomplete.\n");
        return false;
    }

    if (entryResult == 0)
    {
        printf("[!] DllMain returned FALSE.\n");
        return false;
    }

    printf("[*] DllMain returned TRUE.\n");
    return true;
}

int main(int argc, char** argv)
{
    const char* targetProcessName = "target_process_name.exe";
    const char* dllName = "dll_name.dll";

    if (argc > 1 && argv[1][0] != 0)
        targetProcessName = argv[1];
    if (argc > 2 && argv[2][0] != 0)
        dllName = argv[2];

    char dllPath[MAX_PATH] = { 0 };
    if (strchr(dllName, '\\') || strchr(dllName, '/'))
    {
        strncpy(dllPath, dllName, MAX_PATH - 1);
        dllPath[MAX_PATH - 1] = 0;
    }
    else
    {
        buildExeRelativePath(dllName, dllPath, MAX_PATH);
    }

    printf("Target process : %s\n", targetProcessName);
    printf("Dll           : %s\n", dllPath);

    DWORD processId = findProcessId(targetProcessName);
    if (processId == 0)
    {
        printf("Could not find target process.\n");
        return 1;
    }

    HANDLE hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, processId);
    if (!hProcess)
    {
        printf("Could not open process - GetLastError=%lu\n", GetLastError());
        printf("(\"Try running the program as administrator\")\n");
        return 1;
    }

    printf("\n%s (PID %lu) %s will be injected into it.\n", targetProcessName, processId, dllName);
    printf("Do you confirm? [y/n]: ");

    int answer = getchar();
    if (answer != 'y' && answer != 'Y' && answer != 'n' && answer != 'N')
    {
        printf("terminated.\n");
        CloseHandle(hProcess);
        return 0;
    }

    if (ManualMap(hProcess, dllPath))
        printf("Dll manual map successful\n");
    else
        printf("Dll manual map failed\n");

    CloseHandle(hProcess);
    return 0;
}
