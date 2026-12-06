#include "memory/memory_protection.h"

namespace security::memory
{
    ScopedProtection::ScopedProtection(HANDLE process, void* address, SIZE_T size, DWORD newProtect)
        : m_process(process),
          m_address(address),
          m_size(size)
    {
        if (m_process != nullptr && m_address != nullptr && m_size > 0)
        {
            m_applied = VirtualProtectEx(m_process, m_address, m_size, newProtect, &m_oldProtect) != 0;
        }
    }

    ScopedProtection::~ScopedProtection()
    {
        if (m_applied)
        {
            DWORD ignore = 0;
            VirtualProtectEx(m_process, m_address, m_size, m_oldProtect, &ignore);
        }
    }
} // namespace security::memory


