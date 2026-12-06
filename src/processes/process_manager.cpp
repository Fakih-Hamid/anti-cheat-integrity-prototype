#include "processes/process_manager.h"

#include <tlhelp32.h>
#include <psapi.h>

#include <array>
#include <stdexcept>

namespace security::processes
{
    std::vector<ProcessInfo> ProcessManager::EnumerateProcesses() const
    {
        std::vector<ProcessInfo> processes;

        HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snapshot == INVALID_HANDLE_VALUE)
        {
            return processes;
        }

        PROCESSENTRY32 entry { .dwSize = sizeof(PROCESSENTRY32) };

        if (Process32First(snapshot, &entry))
        {
            do
            {
                processes.push_back(ProcessInfo {
                    .processId = entry.th32ProcessID,
                    .name = entry.szExeFile
                });
            } while (Process32Next(snapshot, &entry));
        }

        CloseHandle(snapshot);

        return processes;
    }

    std::optional<ProcessInfo> ProcessManager::GetProcessInfo(DWORD processId) const
    {
        HANDLE processHandle = OpenProcessHandle(processId, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ);
        if (!processHandle)
        {
            return std::nullopt;
        }

        std::array<wchar_t, MAX_PATH> buffer {};
        if (GetModuleFileNameEx(processHandle, nullptr, buffer.data(), static_cast<DWORD>(buffer.size())) == 0)
        {
            CloseHandle(processHandle);
            return std::nullopt;
        }

        CloseHandle(processHandle);

        ProcessInfo info { processId, buffer.data() };
        return info;
    }

    HANDLE ProcessManager::OpenProcessHandle(DWORD processId, DWORD access) const
    {
        return OpenProcess(access, FALSE, processId);
    }
} // namespace security::processes


