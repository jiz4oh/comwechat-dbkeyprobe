#include <windows.h>
#include <tlhelp32.h>
#include <cstdlib>
#include <cwctype>
#include <cstdio>
#include <string>
#include <vector>

using std::vector;
using std::wstring;

namespace
{
wstring ToLower(wstring value)
{
    for (auto &ch : value)
        ch = static_cast<wchar_t>(towlower(ch));
    return value;
}

wstring Basename(const wstring &path)
{
    size_t pos = path.find_last_of(L"\\/");
    if (pos == wstring::npos)
        return path;
    return path.substr(pos + 1);
}

wstring ParentDirectory(const wstring &path)
{
    size_t pos = path.find_last_of(L"\\/");
    if (pos == wstring::npos)
        return L"";
    return path.substr(0, pos);
}

wstring GetExecutablePath()
{
    vector<wchar_t> buffer(MAX_PATH);
    while (true)
    {
        DWORD written = GetModuleFileNameW(NULL, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (written == 0)
            return L"";
        if (written < buffer.size() - 1)
            return wstring(buffer.data(), written);
        buffer.resize(buffer.size() * 2);
    }
}

wstring ResolveDllPath(const wstring &dll_path)
{
    if (dll_path.empty())
        return L"";
    wstring normalized = dll_path;
    for (auto &ch : normalized)
    {
        if (ch == L'/')
            ch = L'\\';
    }
    if (!normalized.empty() && normalized[0] == L'\\')
        return L"Z:" + normalized;
    if (normalized.find(L":\\") != wstring::npos)
        return normalized;
    return ParentDirectory(GetExecutablePath()) + L"\\" + normalized;
}

DWORD FindProcessIdByName(const wchar_t *name)
{
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
        return 0;

    PROCESSENTRY32W entry = {0};
    entry.dwSize = sizeof(entry);
    DWORD pid = 0;
    if (Process32FirstW(snapshot, &entry))
    {
        do
        {
            if (_wcsicmp(entry.szExeFile, name) == 0)
            {
                pid = entry.th32ProcessID;
                break;
            }
        } while (Process32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
    return pid;
}

bool IsModuleLoaded(DWORD pid, const wstring &module_name)
{
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snapshot == INVALID_HANDLE_VALUE)
        return false;

    MODULEENTRY32W entry = {0};
    entry.dwSize = sizeof(entry);
    bool loaded = false;
    wstring target = ToLower(Basename(module_name));
    if (Module32FirstW(snapshot, &entry))
    {
        do
        {
            if (ToLower(entry.szModule) == target || ToLower(Basename(entry.szExePath)) == target)
            {
                loaded = true;
                break;
            }
        } while (Module32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
    return loaded;
}

bool InjectDll(DWORD pid, const wstring &dll_path)
{
    HANDLE process = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION |
                                     PROCESS_VM_WRITE | PROCESS_VM_READ,
                                 FALSE, pid);
    if (process == NULL)
        return false;

    SIZE_T bytes = (dll_path.length() + 1) * sizeof(wchar_t);
    LPVOID remote_path = VirtualAllocEx(process, NULL, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (remote_path == NULL)
    {
        CloseHandle(process);
        return false;
    }

    SIZE_T written = 0;
    if (!WriteProcessMemory(process, remote_path, dll_path.c_str(), bytes, &written) || written != bytes)
    {
        VirtualFreeEx(process, remote_path, 0, MEM_RELEASE);
        CloseHandle(process);
        return false;
    }

    LPTHREAD_START_ROUTINE load_library = reinterpret_cast<LPTHREAD_START_ROUTINE>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW"));
    if (load_library == NULL)
    {
        VirtualFreeEx(process, remote_path, 0, MEM_RELEASE);
        CloseHandle(process);
        return false;
    }

    HANDLE thread = CreateRemoteThread(process, NULL, 0, load_library, remote_path, 0, NULL);
    if (thread == NULL)
    {
        VirtualFreeEx(process, remote_path, 0, MEM_RELEASE);
        CloseHandle(process);
        return false;
    }

    WaitForSingleObject(thread, INFINITE);
    DWORD exit_code = 0;
    GetExitCodeThread(thread, &exit_code);
    CloseHandle(thread);
    VirtualFreeEx(process, remote_path, 0, MEM_RELEASE);
    CloseHandle(process);
    return exit_code != 0;
}

void PrintUsage()
{
    fwprintf(stderr, L"Usage: DbKeyProbeInjector.exe [--dll PATH] [--pid PID] [--wait-ms MS]\n");
}
} // namespace

int wmain(int argc, wchar_t **argv)
{
    wstring dll_path = L"DbKeyProbe.dll";
    DWORD pid = 0;
    DWORD wait_ms = 15000;

    for (int i = 1; i < argc; i++)
    {
        wstring arg = argv[i];
        if (arg == L"--dll" && i + 1 < argc)
        {
            dll_path = argv[++i];
        }
        else if (arg == L"--pid" && i + 1 < argc)
        {
            pid = static_cast<DWORD>(_wtoi(argv[++i]));
        }
        else if (arg == L"--wait-ms" && i + 1 < argc)
        {
            wait_ms = static_cast<DWORD>(_wtoi(argv[++i]));
        }
        else
        {
            PrintUsage();
            return 2;
        }
    }

    dll_path = ResolveDllPath(dll_path);
    if (dll_path.empty() || GetFileAttributesW(dll_path.c_str()) == INVALID_FILE_ATTRIBUTES)
    {
        fwprintf(stderr, L"DbKeyProbe dll not found: %ls\n", dll_path.c_str());
        return 3;
    }

    if (pid == 0)
    {
        DWORD waited = 0;
        while (waited <= wait_ms)
        {
            pid = FindProcessIdByName(L"WeChat.exe");
            if (pid != 0)
                break;
            Sleep(500);
            waited += 500;
        }
    }

    if (pid == 0)
    {
        fwprintf(stderr, L"WeChat.exe not found.\n");
        return 4;
    }

    if (IsModuleLoaded(pid, dll_path))
    {
        wprintf(L"DbKeyProbe already loaded in pid %lu.\n", pid);
        return 0;
    }

    if (!InjectDll(pid, dll_path))
    {
        fwprintf(stderr, L"Failed to inject %ls into pid %lu.\n", dll_path.c_str(), pid);
        return 5;
    }

    wprintf(L"Injected %ls into pid %lu.\n", dll_path.c_str(), pid);
    return 0;
}
