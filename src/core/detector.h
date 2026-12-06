#pragma once

#include <optional>

#include "core/monitor.h"

namespace security::core
{
    class CheatDetector
    {
    public:
        enum class CheatType { AIMBOT, WALLHACK, SPEEDHACK, UNKNOWN };

        [[nodiscard]] CheatType AnalyzeSuspiciousBehavior(const ProcessData& data) const;
        [[nodiscard]] std::optional<std::wstring> ExplainDetection(const ProcessData& data) const;
    };
} // namespace security::core


