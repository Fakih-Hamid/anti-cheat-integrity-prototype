#pragma once

#include <memory>
#include <optional>
#include <string>

#include "core/detector.h"
#include "core/monitor.h"
#include "processes/process_manager.h"

namespace security::ui
{
    class ConsoleInterface
    {
    public:
        ConsoleInterface(security::processes::ProcessManager processManager,
                         std::shared_ptr<security::core::ProcessMonitor> monitor,
                         security::core::CheatDetector detector);

        void Run();

    private:
        void DisplayBanner() const;
        void ListProcesses() const;
        [[nodiscard]] std::optional<DWORD> PromptForProcess() const;
        void MonitorProcess(DWORD processId);

        security::processes::ProcessManager m_processManager;
        std::shared_ptr<security::core::ProcessMonitor> m_monitor;
        security::core::CheatDetector m_detector;
    };
} // namespace security::ui


