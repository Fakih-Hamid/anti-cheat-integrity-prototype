#include <iostream>
#include <memory>
#include <windows.h>

#include "core/scanner.h"
#include "core/monitor.h"
#include "core/detector.h"
#include "memory/pattern_scanner.h"
#include "memory/signature_database.h"
#include "processes/module_scanner.h"
#include "processes/process_manager.h"
#include "processes/integrity_checker.h"
#include "ui/console_interface.h"

int wmain()
{
    using namespace security;

    SetConsoleOutputCP(CP_UTF8);

    try
    {
        auto signatureDatabase = std::make_shared<memory::SignatureDatabase>();
        memory::PatternScanner patternScanner;
        core::MemoryScanner memoryScanner(patternScanner, signatureDatabase);

        processes::ModuleScanner moduleScanner;
        processes::IntegrityChecker integrityChecker;
        auto monitor = std::make_shared<core::ProcessMonitor>(
            memoryScanner,
            moduleScanner,
            integrityChecker);

        processes::ProcessManager processManager;
        core::CheatDetector detector;

        ui::ConsoleInterface console(
            std::move(processManager),
            std::move(monitor),
            std::move(detector));

        console.Run();
    }
    catch (const std::exception& ex)
    {
        std::wcerr << L"[ERROR] Unhandled exception: " << ex.what() << L"\n";
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}


