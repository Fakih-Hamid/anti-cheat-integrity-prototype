#include <gtest/gtest.h>

#include "core/detector.h"
#include "core/monitor.h"

using security::core::CheatDetector;
using security::core::ProcessData;

TEST(CheatDetectorTests, DetectsAimbot)
{
    CheatDetector detector;
    ProcessData data;
    data.suspiciousRegions.resize(6);
    data.integrityReports.resize(3);
    data.integrityReports[0].signatureValid = false;
    data.integrityReports[1].signatureValid = false;
    data.integrityReports[2].signatureValid = false;

    EXPECT_EQ(CheatDetector::CheatType::AIMBOT, detector.AnalyzeSuspiciousBehavior(data));
}

TEST(CheatDetectorTests, DetectsUnknownWhenClean)
{
    CheatDetector detector;
    ProcessData data;

    EXPECT_EQ(CheatDetector::CheatType::UNKNOWN, detector.AnalyzeSuspiciousBehavior(data));
}


