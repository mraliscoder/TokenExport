#include "common.h"
#include "container.h"

#include <iostream>
#include <map>

namespace {
void require(bool condition, const wchar_t* message) {
    if (!condition) throw AppError(message);
}

std::map<std::wstring, std::string> hashes(const fs::path& directory) {
    std::map<std::wstring, std::string> result;
    for (const wchar_t* name : {L"header.key", L"name.key", L"primary.key", L"primary2.key", L"masks.key", L"masks2.key"}) {
        result.emplace(name, sha256File(directory / name));
    }
    return result;
}
}

int wmain(int argc, wchar_t** argv) {
    if (argc != 3) {
        std::wcerr << L"Usage: TokenExportTests.exe <original-container> <new-test-root>\n";
        return 2;
    }
    try {
        const fs::path original = fs::absolute(argv[1]);
        const fs::path root = fs::absolute(argv[2]);
        std::error_code ec;
        if (fs::exists(root, ec)) fs::remove_all(root, ec);
        const fs::path container = root / L"5678";
        fs::create_directories(container);
        for (const wchar_t* name : {L"header.key", L"name.key", L"primary.key", L"primary2.key", L"masks.key", L"masks2.key"}) {
            writeFile(container / name, readFile(original / name));
        }
        const auto originalHashes = hashes(original);
        require(hashes(container) == originalHashes, L"Test copy differs from the fixture");

        ContainerProcessor processor(root);
        const auto before = processor.inspect(container);
        require(!before.empty(), L"No matching certificates found before conversion");
        require(before.front().exportability == Exportability::No, L"Fixture should be non-exportable");
        require(!before.front().certificate.subject.empty(), L"Subject was not decoded");
        require(!before.front().certificate.fullName.empty() && before.front().certificate.fullName != L"—",
            L"Full name was not decoded");
        require(!before.front().certificate.validUntil.empty() && before.front().certificate.validUntil != L"—",
            L"Validity was not decoded");
        const Bytes certificateBefore = before.front().certificate.der;

        processor.makeExportable(container);
        require(isContainerDirectory(root / L"5678_backup"), L"Backup was not created");
        require(hashes(root / L"5678_backup") == originalHashes, L"Backup differs from the fixture");
        require(hashes(original) == originalHashes, L"Source fixture was modified");

        const auto after = processor.inspect(container);
        require(!after.empty(), L"No matching certificates found after conversion");
        require(after.front().exportability == Exportability::Yes, L"Container is still non-exportable");
        require(after.front().certificate.der == certificateBefore, L"Certificate changed after conversion");

        std::wcout << L"OK: " << before.size() << L" certificate(s), backup verified, exportability enabled.\n";
        return 0;
    } catch (const AppError& error) {
        std::wcerr << L"FAIL: " << error.wideWhat() << L"\n";
        return 1;
    } catch (const std::exception& error) {
        std::cerr << "FAIL: " << error.what() << "\n";
        return 1;
    }
}
