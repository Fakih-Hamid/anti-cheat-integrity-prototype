#pragma once

#include <string>
#include <vector>

#include <windows.h>

namespace security::processes
{
    struct IntegrityReport
    {
        std::wstring modulePath;
        bool signatureValid { false };
        std::wstring message;
    };

    class IntegrityChecker
    {
    public:
        IntegrityChecker() = default;

        [[nodiscard]] IntegrityReport VerifyModuleSignature(const std::wstring& modulePath) const;
        [[nodiscard]] std::vector<IntegrityReport> VerifyModules(const std::vector<std::wstring>& modules) const;
    };
} // namespace security::processes


