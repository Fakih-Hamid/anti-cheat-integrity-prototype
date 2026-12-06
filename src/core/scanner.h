#pragma once

#include <memory>
#include <vector>
#include <cstdint>
#include <optional>
#include <windows.h>

#include "memory/pattern_scanner.h"
#include "memory/signature_database.h"

namespace security::core
{
    struct SuspiciousRegion
    {
        uintptr_t address {0};
        SIZE_T size {0};
        std::wstring reason;
    };

    class MemoryScanner
    {
    public:
        explicit MemoryScanner(memory::PatternScanner patternScanner,
                               std::shared_ptr<memory::SignatureDatabase> signatureDatabase);

        [[nodiscard]] std::vector<SuspiciousRegion> ScanProcess(HANDLE process) const;
        [[nodiscard]] std::vector<MEMORY_BASIC_INFORMATION> GetExecutableRegions(HANDLE process) const;
        [[nodiscard]] bool DetectCodeInjection(HANDLE process) const;

    private:
        [[nodiscard]] std::optional<SuspiciousRegion> AnalyzeRegion(HANDLE process,
                                                                    const MEMORY_BASIC_INFORMATION& mbi) const;

        memory::PatternScanner m_patternScanner;
        std::shared_ptr<memory::SignatureDatabase> m_signatureDatabase;
    };
} // namespace security::core


