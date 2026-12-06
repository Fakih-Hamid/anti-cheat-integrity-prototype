#include "memory/signature_database.h"

#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace
{
    std::vector<uint8_t> ParseHexBytes(const std::wstring& input)
    {
        std::vector<uint8_t> bytes;
        std::wistringstream stream(input);
        std::wstring token;

        while (stream >> token)
        {
            const auto value = std::stoul(token, nullptr, 16);
            bytes.push_back(static_cast<uint8_t>(value));
        }

        return bytes;
    }
} // namespace

namespace security::memory
{
    SignatureDatabase::SignatureDatabase()
    {
        LoadDefaultSignatures();
    }

    void SignatureDatabase::AddSignature(SignatureCategory category, Signature signature)
    {
        std::scoped_lock lock(m_mutex);
        m_signatures[category].push_back(std::move(signature));
    }

    std::vector<Signature> SignatureDatabase::GetSignatures(SignatureCategory category) const
    {
        std::scoped_lock lock(m_mutex);
        const auto it = m_signatures.find(category);

        if (it == m_signatures.end())
        {
            return {};
        }

        return it->second;
    }

    bool SignatureDatabase::LoadFromFile(const std::wstring& path)
    {
        std::wifstream file { std::filesystem::path(path) };
        if (!file.is_open())
        {
            return false;
        }

        std::wstring line;
        while (std::getline(file, line))
        {
            if (line.empty() || line[0] == L'#')
            {
                continue;
            }

            std::wistringstream stream(line);
            std::wstring categoryToken;
            std::wstring nameToken;
            std::wstring patternToken;

            stream >> categoryToken >> nameToken;
            std::getline(stream, patternToken);

            if (categoryToken.empty() || nameToken.empty() || patternToken.empty())
            {
                continue;
            }

            SignatureCategory category = SignatureCategory::CheatEngine;
            if (categoryToken == L"allocation")
            {
                category = SignatureCategory::SuspiciousAllocation;
            }

            auto pattern = ParseHexBytes(patternToken);

            Signature signature {
                .name = nameToken,
                .pattern = std::move(pattern),
                .mask = {}
            };

            AddSignature(category, std::move(signature));
        }

        return true;
    }

    void SignatureDatabase::LoadDefaultSignatures()
    {
        Signature cheatEngineSignature {
            .name = L"CheatEnginePointerScan",
            .pattern = { 0x90, 0x90, 0x90, 0x90 },
            .mask = {}
        };

        Signature suspiciousAlloc {
            .name = L"RWXAllocation",
            .pattern = { 0xCC, 0xCC, 0xCC, 0xCC },
            .mask = {}
        };

        AddSignature(SignatureCategory::CheatEngine, std::move(cheatEngineSignature));
        AddSignature(SignatureCategory::SuspiciousAllocation, std::move(suspiciousAlloc));
    }
} // namespace security::memory


