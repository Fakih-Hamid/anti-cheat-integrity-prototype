#include "ui/console_interface.h"

#include <format>
#include <iostream>
#include <limits>
#include <string>

namespace security::ui
{
    ConsoleInterface::ConsoleInterface(security::processes::ProcessManager processManager,
                                       std::shared_ptr<security::core::ProcessMonitor> monitor,
                                       security::core::CheatDetector detector)
        : m_processManager(std::move(processManager)),
          m_monitor(std::move(monitor)),
          m_detector(std::move(detector))
    {
    }

    void ConsoleInterface::Run()
    {
        DisplayBanner();
        ListProcesses();

        const auto processId = PromptForProcess();
        if (!processId.has_value())
        {
            std::wcout << L"[INFO] No process selected. Exiting.\n";
            return;
        }

        MonitorProcess(*processId);
    }

    void ConsoleInterface::DisplayBanner() const
    {
        std::wcout << L"=============================================\n";
        std::wcout << L"  Game Security Tool - Anti-Cheat Framework  \n";
        std::wcout << L"=============================================\n\n";
    }

    void ConsoleInterface::ListProcesses() const
    {
        const auto processes = m_processManager.EnumerateProcesses();

        std::wcout << L"[INFO] Available processes:\n";
        for (const auto& process : processes)
        {
            std::wcout << std::format(L"  {:>6}  {}\n", process.processId, process.name);
        }
        std::wcout << L"\n";
    }

    std::optional<DWORD> ConsoleInterface::PromptForProcess() const
    {
        std::wcout << L"Enter target process ID (0 to exit): ";
        DWORD processId = 0;
        std::wcin >> processId;
        if (!std::wcin.good() || processId == 0)
        {
            return std::nullopt;
        }
        std::wcin.ignore(std::numeric_limits<std::streamsize>::max(), L'\n');
        return processId;
    }

    void ConsoleInterface::MonitorProcess(DWORD processId)
    {
        auto callback = [](const std::wstring& message) {
            std::wcout << message << L"\n";
        };

        if (!m_monitor)
        {
            std::wcout << L"[ERROR] Monitor unavailable.\n";
            return;
        }

        if (!m_monitor->StartMonitoring(processId, callback))
        {
            std::wcout << L"[ERROR] Failed to start monitoring. Check permissions.\n";
            return;
        }

        std::wcout << L"[INFO] Monitoring started. Commands: snapshot | stop\n";

        for (std::wstring command; std::wcout << L"> " && std::getline(std::wcin, command);)
        {
            if (command == L"stop")
            {
                break;
            }

            if (command == L"snapshot")
            {
                if (const auto data = m_monitor->Snapshot())
                {
                    std::wcout << std::format(L"[INFO] Process ID: {}\n", data->processId);
                    for (const auto& region : data->suspiciousRegions)
                    {
                        std::wcout << std::format(L"[WARN] Suspicious memory region at 0x{0:016X} ({1} bytes) - {2}\n",
                                                  region.address,
                                                  region.size,
                                                  region.reason);
                    }

                    for (const auto& report : data->integrityReports)
                    {
                        std::wcout << std::format(L"[REPORT] {0} - {1}\n",
                                                  report.modulePath,
                                                  report.signatureValid ? L"Signature OK" : report.message);
                    }

                    if (const auto explanation = m_detector.ExplainDetection(*data))
                    {
                        std::wcout << L"[ALERT] " << *explanation << L"\n";
                    }
                    else
                    {
                        std::wcout << L"[INFO] No cheat patterns detected.\n";
                    }
                }
                else
                {
                    std::wcout << L"[WARN] Snapshot unavailable.\n";
                }
            }
            else
            {
                std::wcout << L"[INFO] Unknown command.\n";
            }
        }

        if (m_monitor)
        {
            m_monitor->StopMonitoring();
        }
        std::wcout << L"[INFO] Monitoring stopped.\n";
    }
} // namespace security::ui


