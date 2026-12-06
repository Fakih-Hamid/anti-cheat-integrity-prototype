#include "core/monitor.h"

#include <algorithm>
#include <chrono>
#include <format>
#include <thread>

#include <psapi.h>

namespace security::core
{
    namespace
    {
        constexpr DWORD kMonitorAccess = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ;
        constexpr auto kMonitorInterval = std::chrono::seconds(2);
    }

    ProcessMonitor::ProcessMonitor(MemoryScanner scanner,
                                   processes::ModuleScanner moduleScanner,
                                   processes::IntegrityChecker integrityChecker)
        : m_scanner(std::move(scanner)),
          m_moduleScanner(std::move(moduleScanner)),
          m_integrityChecker(std::move(integrityChecker))
    {
    }

    ProcessMonitor::~ProcessMonitor()
    {
        StopMonitoring();
    }

    bool ProcessMonitor::StartMonitoring(DWORD processId, EventCallback callback)
    {
        std::scoped_lock lock(m_mutex);

        if (m_running)
        {
            return false;
        }

        HANDLE handle = OpenProcess(kMonitorAccess, FALSE, processId);
        if (!handle)
        {
            return false;
        }

        m_processHandle = handle;
        m_processId = processId;
        m_callback = std::move(callback);
        m_running = true;

        m_worker = std::jthread([this](std::stop_token stopToken) {
            while (!stopToken.stop_requested() && m_running.load())
            {
                MonitorLoop();
                std::this_thread::sleep_for(kMonitorInterval);
            }
        });

        return true;
    }

    void ProcessMonitor::StopMonitoring()
    {
        {
            std::scoped_lock lock(m_mutex);
            if (!m_running)
            {
                return;
            }
            m_running = false;
        }

        if (m_worker.joinable())
        {
            m_worker.request_stop();
            m_worker.join();
        }

        Cleanup();
    }

    std::vector<processes::ModuleInfo> ProcessMonitor::GetLoadedModules() const
    {
        std::scoped_lock lock(m_mutex);
        if (!m_processHandle)
        {
            return {};
        }

        return m_moduleScanner.EnumerateModules(m_processHandle);
    }

    bool ProcessMonitor::VerifyModuleIntegrity(const std::wstring& modulePath) const
    {
        return m_integrityChecker.VerifyModuleSignature(modulePath).signatureValid;
    }

    std::optional<ProcessData> ProcessMonitor::Snapshot() const
    {
        std::scoped_lock lock(m_mutex);
        if (!m_running)
        {
            return std::nullopt;
        }
        return m_lastSnapshot;
    }

    void ProcessMonitor::MonitorLoop()
    {
        std::scoped_lock lock(m_mutex);
        if (!m_processHandle)
        {
            m_running = false;
            return;
        }

        ProcessData snapshot;
        snapshot.processId = m_processId;
        snapshot.modules = m_moduleScanner.EnumerateModules(m_processHandle);

        std::vector<std::wstring> modulePaths;
        modulePaths.reserve(snapshot.modules.size());
        for (const auto& module : snapshot.modules)
        {
            modulePaths.push_back(module.path);
        }

        snapshot.integrityReports = m_integrityChecker.VerifyModules(modulePaths);
        snapshot.suspiciousRegions = m_scanner.ScanProcess(m_processHandle);

        m_lastSnapshot = snapshot;

        if (m_callback)
        {
            for (const auto& region : snapshot.suspiciousRegions)
            {
                m_callback(std::format(L"[ALERT] Suspicious region at 0x{0:016X}: {1}", region.address, region.reason));
            }

            size_t verified =
                std::count_if(snapshot.integrityReports.begin(), snapshot.integrityReports.end(),
                              [](const processes::IntegrityReport& report) { return report.signatureValid; });

            m_callback(std::format(L"[REPORT] Integrity check passed: {0}/{1} modules verified",
                                   verified,
                                   snapshot.integrityReports.size()));
        }
    }

    void ProcessMonitor::Cleanup()
    {
        std::scoped_lock lock(m_mutex);
        if (m_processHandle)
        {
            CloseHandle(m_processHandle);
            m_processHandle = nullptr;
        }
        m_processId = 0;
        m_lastSnapshot = {};
    }
} // namespace security::core


