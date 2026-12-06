#pragma once

#include <atomic>
#include <functional>
#include <mutex>
#include <optional>
#include <thread>
#include <vector>

#include <windows.h>

#include "core/scanner.h"
#include "processes/module_scanner.h"
#include "processes/integrity_checker.h"

namespace security::core
{
    struct ProcessData
    {
        DWORD processId { 0 };
        std::vector<processes::ModuleInfo> modules;
        std::vector<SuspiciousRegion> suspiciousRegions;
        std::vector<processes::IntegrityReport> integrityReports;
    };

    class ProcessMonitor
    {
    public:
        using EventCallback = std::function<void(const std::wstring&)>;

        ProcessMonitor(MemoryScanner scanner,
                       processes::ModuleScanner moduleScanner,
                       processes::IntegrityChecker integrityChecker);
        ~ProcessMonitor();

        ProcessMonitor(const ProcessMonitor&) = delete;
        ProcessMonitor& operator=(const ProcessMonitor&) = delete;
        ProcessMonitor(ProcessMonitor&&) noexcept = delete;
        ProcessMonitor& operator=(ProcessMonitor&&) noexcept = delete;

        bool StartMonitoring(DWORD processId, EventCallback callback);
        void StopMonitoring();

        [[nodiscard]] std::vector<processes::ModuleInfo> GetLoadedModules() const;
        [[nodiscard]] bool VerifyModuleIntegrity(const std::wstring& modulePath) const;
        [[nodiscard]] std::optional<ProcessData> Snapshot() const;

    private:
        void MonitorLoop();
        void Cleanup();

        MemoryScanner m_scanner;
        processes::ModuleScanner m_moduleScanner;
        processes::IntegrityChecker m_integrityChecker;

        HANDLE m_processHandle { nullptr };
        DWORD m_processId { 0 };
        EventCallback m_callback;

        mutable std::mutex m_mutex;
        std::atomic_bool m_running { false };
        std::jthread m_worker;
        ProcessData m_lastSnapshot;
    };
} // namespace security::core


