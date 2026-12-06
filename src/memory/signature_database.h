#pragma once

#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "memory/pattern_scanner.h"

namespace security::memory
{
    class SignatureDatabase
    {
    public:
        SignatureDatabase();

        void AddSignature(SignatureCategory category, Signature signature);
        [[nodiscard]] std::vector<Signature> GetSignatures(SignatureCategory category) const;
        [[nodiscard]] bool LoadFromFile(const std::wstring& path);

    private:
        void LoadDefaultSignatures();

        std::map<SignatureCategory, std::vector<Signature>> m_signatures;
        mutable std::mutex m_mutex;
    };
} // namespace security::memory


