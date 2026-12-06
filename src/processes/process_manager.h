#pragma once

#include <optional>
#include <string>
#include <vector>

#include <windows.h>

namespace security::processes
{
    struct ProcessInfo
    {
        DWORD processId { 0 };
        std::wstring name;
    };

    class ProcessManager
    {
    public:
        [[nodiscard]] std::vector<ProcessInfo> EnumerateProcesses() const;
        [[nodiscard]] std::optional<ProcessInfo> GetProcessInfo(DWORD processId) const;
        [[nodiscard]] HANDLE OpenProcessHandle(DWORD processId, DWORD access) const;
    };
} // namespace security::processes


