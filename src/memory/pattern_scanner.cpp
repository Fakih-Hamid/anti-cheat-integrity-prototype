#include "memory/pattern_scanner.h"

#include <algorithm>
#include <span>
#include <stdexcept>

namespace security::memory
{
    std::optional<std::vector<uint8_t>> PatternScanner::ReadRegion(
        HANDLE process,
        const MEMORY_BASIC_INFORMATION& mbi) const
    {
        if (process == nullptr || mbi.RegionSize == 0)
        {
            return std::nullopt;
        }

        std::vector<uint8_t> buffer(static_cast<size_t>(mbi.RegionSize), 0);
        SIZE_T bytesRead = 0;

        if (!ReadProcessMemory(process, mbi.BaseAddress, buffer.data(), mbi.RegionSize, &bytesRead))
        {
            return std::nullopt;
        }

        buffer.resize(bytesRead);
        return buffer;
    }

    bool PatternScanner::ContainsPattern(const std::vector<uint8_t>& haystack,
                                         const std::vector<uint8_t>& pattern) const
    {
        if (pattern.empty() || haystack.size() < pattern.size())
        {
            return false;
        }

        return std::search(haystack.begin(), haystack.end(), pattern.begin(), pattern.end()) != haystack.end();
    }

    bool PatternScanner::ContainsPattern(
        const std::vector<uint8_t>& haystack,
        const std::vector<uint8_t>& pattern,
        const std::vector<std::optional<uint8_t>>& mask) const
    {
        if (pattern.empty() || pattern.size() != mask.size() || haystack.size() < pattern.size())
        {
            return false;
        }

        for (size_t i = 0; i <= haystack.size() - pattern.size(); ++i)
        {
            bool match = true;

            for (size_t j = 0; j < pattern.size(); ++j)
            {
                if (mask[j].has_value() && haystack[i + j] != mask[j].value())
                {
                    match = false;
                    break;
                }

                if (!mask[j].has_value() && haystack[i + j] != pattern[j])
                {
                    match = false;
                    break;
                }
            }

            if (match)
            {
                return true;
            }
        }

        return false;
    }

    bool PatternScanner::HasWritableExecutableProtect(const MEMORY_BASIC_INFORMATION& mbi) const
    {
        return (mbi.Protect & PAGE_EXECUTE_READWRITE) || (mbi.Protect & PAGE_EXECUTE_WRITECOPY);
    }
} // namespace security::memory


