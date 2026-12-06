#include "processes/integrity_checker.h"

#include <softpub.h>
#include <wincrypt.h>
#include <wintrust.h>

#include <filesystem>

namespace security::processes
{
    namespace
    {
        GUID kWinTrustActionGenericVerifyV2 = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    }

    IntegrityReport IntegrityChecker::VerifyModuleSignature(const std::wstring& modulePath) const
    {
        IntegrityReport report { modulePath, false, L"Unknown error" };

        if (!std::filesystem::exists(modulePath))
        {
            report.message = L"Module file missing";
            return report;
        }

        WINTRUST_FILE_INFO fileInfo {};
        fileInfo.cbStruct = sizeof(WINTRUST_FILE_INFO);
        fileInfo.pcwszFilePath = modulePath.c_str();
        fileInfo.hFile = nullptr;
        fileInfo.pgKnownSubject = nullptr;

        WINTRUST_DATA wintrustData {};
        wintrustData.cbStruct = sizeof(WINTRUST_DATA);
        wintrustData.pFile = &fileInfo;
        wintrustData.dwUIChoice = WTD_UI_NONE;
        wintrustData.fdwRevocationChecks = WTD_REVOKE_NONE;
        wintrustData.dwUnionChoice = WTD_CHOICE_FILE;
        wintrustData.dwStateAction = WTD_STATEACTION_IGNORE;
        wintrustData.dwProvFlags = WTD_SAFER_FLAG;

        const LONG status = WinVerifyTrust(static_cast<HWND>(nullptr), &kWinTrustActionGenericVerifyV2, &wintrustData);

        if (status == ERROR_SUCCESS)
        {
            report.signatureValid = true;
            report.message = L"Signature verified";
        }
        else if (status == TRUST_E_NOSIGNATURE)
        {
            report.message = L"No signature present";
        }
        else if (status == CERT_E_UNTRUSTEDROOT)
        {
            report.message = L"Untrusted signing certificate";
        }
        else
        {
            report.message = L"Signature check failed";
        }

        return report;
    }

    std::vector<IntegrityReport> IntegrityChecker::VerifyModules(const std::vector<std::wstring>& modules) const
    {
        std::vector<IntegrityReport> reports;
        reports.reserve(modules.size());

        for (const auto& module : modules)
        {
            reports.push_back(VerifyModuleSignature(module));
        }

        return reports;
    }
} // namespace security::processes


