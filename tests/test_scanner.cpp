#include <gtest/gtest.h>

#include "memory/pattern_scanner.h"

using security::memory::PatternScanner;

TEST(PatternScannerTests, ContainsPatternWithoutMask)
{
    PatternScanner scanner;
    std::vector<uint8_t> haystack { 0x90, 0x90, 0xCC, 0xFF };
    std::vector<uint8_t> pattern { 0xCC, 0xFF };

    EXPECT_TRUE(scanner.ContainsPattern(haystack, pattern));
}

TEST(PatternScannerTests, ContainsPatternWithMask)
{
    PatternScanner scanner;
    std::vector<uint8_t> haystack { 0x90, 0x10, 0x20, 0x30 };
    std::vector<uint8_t> pattern { 0x10, 0x20 };
    std::vector<std::optional<uint8_t>> mask { std::nullopt, 0x20 };

    EXPECT_TRUE(scanner.ContainsPattern(haystack, pattern, mask));
}

TEST(PatternScannerTests, WritableExecutableDetection)
{
    PatternScanner scanner;
    MEMORY_BASIC_INFORMATION mbi {};
    mbi.Protect = PAGE_EXECUTE_READWRITE;

    EXPECT_TRUE(scanner.HasWritableExecutableProtect(mbi));
}


