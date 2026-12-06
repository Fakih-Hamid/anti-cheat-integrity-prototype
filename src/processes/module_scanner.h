#pragma once

#include <vector>
#include <string>
#include <optional>

#include <windows.h>

namespace security::processes
{
    struct ModuleInfo
    {
        std::wstring name;
        std::wstring path;
        uintptr_t baseAddress { 0 };
        DWORD size { 0 };
    };

    class ModuleScanner
    {
    public:
        [[nodiscard]] std::vector<ModuleInfo> EnumerateModules(HANDLE process) const;
        [[nodiscard]] std::optional<ModuleInfo> GetModuleByName(HANDLE process, const std::wstring& moduleName) const;
    };
} // namespace security::processes


