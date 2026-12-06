#pragma once

#include <windows.h>

namespace security::memory
{
    class ScopedProtection
    {
    public:
        ScopedProtection(HANDLE process, void* address, SIZE_T size, DWORD newProtect);
        ~ScopedProtection();

        ScopedProtection(const ScopedProtection&) = delete;
        ScopedProtection& operator=(const ScopedProtection&) = delete;
        ScopedProtection(ScopedProtection&&) noexcept = delete;
        ScopedProtection& operator=(ScopedProtection&&) noexcept = delete;

        [[nodiscard]] bool IsApplied() const noexcept { return m_applied; }

    private:
        HANDLE m_process { nullptr };
        void* m_address { nullptr };
        SIZE_T m_size { 0 };
        DWORD m_oldProtect { 0 };
        bool m_applied { false };
    };
} // namespace security::memory


