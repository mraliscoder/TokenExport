#include "common.h"
#include "container.h"
#include "jacarta_reader.h"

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
    if (argc != 4 && argc != 5) {
        std::wcerr << L"Usage: JaCartaTests.exe <reader-name> <pin> <new-test-root> [verified-container]\n";
        return 2;
    }
    try {
        const std::wstring reader = argv[1];
        const std::wstring pin = argv[2];
        const fs::path root = fs::absolute(argv[3]);
        const fs::path verified = argc == 5 ? fs::absolute(argv[4]) : fs::path{};
        std::error_code ec;
        require(!fs::exists(root, ec), L"Test output root already exists; refusing to overwrite it");

        const auto readers = listJacartaReaders();
        require(!readers.empty(), L"No JaCarta readers found");
        bool found = false;
        for (const auto& item : readers) found = found || item.name == reader;
        require(found, L"The requested JaCarta reader is not available");

        readJacartaContainers(reader, pin, root);
        ContainerProcessor processor(root);
        unsigned containers = 0;
        unsigned certificates = 0;
        bool referenceMatched = verified.empty();
        const auto referenceHashes = verified.empty()
            ? std::map<std::wstring, std::string>{} : hashes(verified);
        for (fs::recursive_directory_iterator it(root, ec), end; !ec && it != end; it.increment(ec)) {
            if (!it->is_directory(ec) || ec || !isContainerDirectory(it->path())) continue;
            ++containers;
            if (!verified.empty() && hashes(it->path()) == referenceHashes) referenceMatched = true;
            const auto records = processor.inspect(it->path());
            require(!records.empty(), L"CryptoPro could not inspect the extracted container");
            require(!records.front().certificate.subject.empty(), L"Certificate subject was not decoded");
            certificates += static_cast<unsigned>(records.size());
            it.disable_recursion_pending();
        }
        require(!ec, L"Failed while traversing extracted JaCarta containers");
        require(containers >= 1, L"No containers were extracted from JaCarta");
        require(referenceMatched, L"None of the extracted containers matches the verified reference");
        require(certificates >= containers, L"Not every extracted container contains a certificate");
        std::wcout << L"OK: " << containers << L" container(s), " << certificates
                   << L" certificate(s); live APDU extraction and CryptoPro inspection passed.\n";
        return 0;
    } catch (const AppError& error) {
        std::wcerr << L"FAIL: " << error.wideWhat() << L"\n";
        return 1;
    } catch (const std::exception& error) {
        std::cerr << "FAIL: " << error.what() << "\n";
        return 1;
    }
}
