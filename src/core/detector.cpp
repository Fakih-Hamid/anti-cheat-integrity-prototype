#include "core/detector.h"

#include <algorithm>
#include <cmath>

namespace security::core
{
    CheatDetector::CheatType CheatDetector::AnalyzeSuspiciousBehavior(const ProcessData& data) const
    {
        const auto suspiciousCount = data.suspiciousRegions.size();
        const auto unsignedModules =
            std::count_if(data.integrityReports.begin(), data.integrityReports.end(),
                          [](const processes::IntegrityReport& report) { return !report.signatureValid; });

        if (suspiciousCount > 5 && unsignedModules > 2)
        {
            return CheatType::AIMBOT;
        }

        if (suspiciousCount >= 3)
        {
            return CheatType::WALLHACK;
        }

        if (unsignedModules >= 1 && !data.suspiciousRegions.empty())
        {
            return CheatType::SPEEDHACK;
        }

        return CheatType::UNKNOWN;
    }

    std::optional<std::wstring> CheatDetector::ExplainDetection(const ProcessData& data) const
    {
        switch (AnalyzeSuspiciousBehavior(data))
        {
            case CheatType::AIMBOT:
                return L"Multiple unsigned modules and high number of suspicious memory regions indicate aimbot-like behavior.";
            case CheatType::WALLHACK:
                return L"Elevated number of suspicious regions suggests wallhack patterns.";
            case CheatType::SPEEDHACK:
                return L"Unsigned module combined with suspicious memory region hints at speedhack modifications.";
            default:
                return std::nullopt;
        }
    }
} // namespace security::core


