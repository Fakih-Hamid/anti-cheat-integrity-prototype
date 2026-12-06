#pragma once

#include <optional>
#include <string>
#include <vector>
#include <cstdint>
#include <windows.h>

namespace security::memory
{
    struct Signature
    {
        std::wstring name;
        std::vector<uint8_t> pattern;
        std::vector<std::optional<uint8_t>> mask;
    };

    enum class SignatureCategory
    {
        CheatEngine,
        SuspiciousAllocation
    };

    class PatternScanner
    {
    public:
        PatternScanner() = default;

        [[nodiscard]] std::optional<std::vector<uint8_t>> ReadRegion(HANDLE process,
                                                                     const MEMORY_BASIC_INFORMATION& mbi) const;

        [[nodiscard]] bool ContainsPattern(const std::vector<uint8_t>& haystack,
                                           const std::vector<uint8_t>& pattern) const;

        [[nodiscard]] bool ContainsPattern(const std::vector<uint8_t>& haystack,
                                           const std::vector<uint8_t>& pattern,
                                           const std::vector<std::optional<uint8_t>>& mask) const;

        [[nodiscard]] bool HasWritableExecutableProtect(const MEMORY_BASIC_INFORMATION& mbi) const;
    };
} // namespace security::memory


