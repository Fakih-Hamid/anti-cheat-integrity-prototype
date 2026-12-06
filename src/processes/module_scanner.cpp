#include "processes/module_scanner.h"

#include <psapi.h>

#include <array>
#include <cwchar>
#include <stdexcept>

namespace security::processes
{
    std::vector<ModuleInfo> ModuleScanner::EnumerateModules(HANDLE process) const
    {
        std::vector<ModuleInfo> modules;

        if (!process)
        {
            return modules;
        }

        std::array<HMODULE, 1024> handles {};
        DWORD needed = 0;

        if (!EnumProcessModules(process, handles.data(), static_cast<DWORD>(handles.size() * sizeof(HMODULE)), &needed))
        {
            return modules;
        }

        const size_t moduleCount = needed / sizeof(HMODULE);

        for (size_t i = 0; i < moduleCount; ++i)
        {
            std::array<wchar_t, MAX_PATH> moduleName {};
            std::array<wchar_t, MAX_PATH> modulePath {};

            if (GetModuleBaseName(process, handles[i], moduleName.data(), static_cast<DWORD>(moduleName.size())) == 0)
            {
                continue;
            }

            if (GetModuleFileNameEx(process, handles[i], modulePath.data(), static_cast<DWORD>(modulePath.size())) == 0)
            {
                continue;
            }

            MODULEINFO moduleInfo {};
            if (!GetModuleInformation(process, handles[i], &moduleInfo, sizeof(moduleInfo)))
            {
                continue;
            }

            modules.push_back(ModuleInfo {
                .name = moduleName.data(),
                .path = modulePath.data(),
                .baseAddress = reinterpret_cast<uintptr_t>(moduleInfo.lpBaseOfDll),
                .size = moduleInfo.SizeOfImage
            });
        }

        return modules;
    }

    std::optional<ModuleInfo> ModuleScanner::GetModuleByName(HANDLE process, const std::wstring& moduleName) const
    {
        const auto modules = EnumerateModules(process);

        for (const auto& module : modules)
        {
            if (_wcsicmp(module.name.c_str(), moduleName.c_str()) == 0)
            {
                return module;
            }
        }

        return std::nullopt;
    }
} // namespace security::processes


