#include "core/scanner.h"

#include <algorithm>
#include <array>
#include <stdexcept>

namespace security::core
{
    using memory::SignatureCategory;

    namespace
    {
        constexpr DWORD kReadPermissions = PROCESS_VM_READ | PROCESS_QUERY_INFORMATION;
    }

    MemoryScanner::MemoryScanner(memory::PatternScanner patternScanner,
                                 std::shared_ptr<memory::SignatureDatabase> signatureDatabase)
        : m_patternScanner(std::move(patternScanner)),
          m_signatureDatabase(std::move(signatureDatabase))
    {
        if (m_signatureDatabase == nullptr)
        {
            throw std::invalid_argument("Signature database must not be null");
        }
    }

    std::vector<SuspiciousRegion> MemoryScanner::ScanProcess(HANDLE process) const
    {
        std::vector<SuspiciousRegion> suspicious;

        if (process == nullptr)
        {
            throw std::invalid_argument("Invalid process handle");
        }

        const auto regions = GetExecutableRegions(process);

        for (const auto& region : regions)
        {
            if (auto match = AnalyzeRegion(process, region))
            {
                suspicious.push_back(*match);
            }
        }

        return suspicious;
    }

    std::vector<MEMORY_BASIC_INFORMATION> MemoryScanner::GetExecutableRegions(HANDLE process) const
    {
        std::vector<MEMORY_BASIC_INFORMATION> regions;

        if (process == nullptr)
        {
            return regions;
        }

        MEMORY_BASIC_INFORMATION mbi {};
        uintptr_t address = 0;

        while (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) == sizeof(mbi))
        {
            if ((mbi.State == MEM_COMMIT) &&
                (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)))
            {
                regions.push_back(mbi);
            }

            address += mbi.RegionSize;

            if (address == 0)
            {
                break; // overflow
            }
        }

        return regions;
    }

    bool MemoryScanner::DetectCodeInjection(HANDLE process) const
    {
        const auto regions = ScanProcess(process);
        return std::any_of(regions.begin(), regions.end(), [](const SuspiciousRegion& region) {
            return region.reason.find(L"injection") != std::wstring::npos;
        });
    }

    std::optional<SuspiciousRegion> MemoryScanner::AnalyzeRegion(
        HANDLE process,
        const MEMORY_BASIC_INFORMATION& mbi) const
    {
        const auto base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);

        auto buffer = m_patternScanner.ReadRegion(process, mbi);
        if (!buffer.has_value())
        {
            return std::nullopt;
        }

        if (!m_signatureDatabase)
        {
            return std::nullopt;
        }

        const auto signatures = m_signatureDatabase->GetSignatures(SignatureCategory::CheatEngine);

        for (const auto& signature : signatures)
        {
            if (m_patternScanner.ContainsPattern(*buffer, signature.pattern))
            {
                auto reason = std::wstring(L"Pattern match: ") + signature.name;
                return SuspiciousRegion { base, mbi.RegionSize, reason };
            }
        }

        if (m_patternScanner.HasWritableExecutableProtect(mbi))
        {
            return SuspiciousRegion { base, mbi.RegionSize, L"Writable + executable region suggests injection" };
        }

        return std::nullopt;
    }
} // namespace security::core


