#include <gtest/gtest.h>

#include "processes/integrity_checker.h"

using security::processes::IntegrityChecker;

TEST(IntegrityCheckerTests, ReportsMissingModule)
{
    IntegrityChecker checker;
    const auto report = checker.VerifyModuleSignature(L"C:\\nonexistent\\module.dll");

    EXPECT_FALSE(report.signatureValid);
    EXPECT_EQ(L"Module file missing", report.message);
}


