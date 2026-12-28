#include "container.h"

#include "resources.h"

#include <algorithm>
#include <array>
#include <map>
#include <optional>

namespace {
const wchar_t* const kFiles[6] = {
    L"header.key", L"name.key", L"primary.key", L"primary2.key", L"masks.key", L"masks2.key"
};
constexpr const char* kHelperSha256 = "373142bac4fca7f5f951be3ed8033719f64a4c50e532cea85dbf5eee1f2fffd9";

struct ProcessResult {
    DWORD exitCode = 0;
    std::wstring output;
};

std::wstring quoteArgument(const std::wstring& value) {
    std::wstring result = L"\"";
    unsigned slashes = 0;
    for (wchar_t ch : value) {
        if (ch == L'\\') {
            ++slashes;
        } else if (ch == L'\"') {
            result.append(slashes * 2 + 1, L'\\');
            result += ch;
            slashes = 0;
        } else {
            result.append(slashes, L'\\');
            slashes = 0;
            result += ch;
        }
    }
    result.append(slashes * 2, L'\\');
    result += L'\"';
    return result;
}

ProcessResult runProcess(const fs::path& executable, const std::vector<std::wstring>& arguments,
    const fs::path& workingDirectory) {
    SECURITY_ATTRIBUTES security{};
    security.nLength = sizeof(security);
    security.bInheritHandle = TRUE;
    HANDLE readPipe = nullptr;
    HANDLE writePipe = nullptr;
    if (!CreatePipe(&readPipe, &writePipe, &security, 0)) {
        throw AppError(windowsError(GetLastError(), L"Не удалось создать канал p12utility"));
    }
    if (!SetHandleInformation(readPipe, HANDLE_FLAG_INHERIT, 0)) {
        CloseHandle(readPipe);
        CloseHandle(writePipe);
        throw AppError(windowsError(GetLastError(), L"Не удалось настроить канал p12utility"));
    }

    std::wstring command = quoteArgument(executable.wstring());
    for (const auto& argument : arguments) command += L" " + quoteArgument(argument);
    std::vector<wchar_t> mutableCommand(command.begin(), command.end());
    mutableCommand.push_back(L'\0');

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    startup.wShowWindow = SW_HIDE;
    startup.hStdOutput = writePipe;
    startup.hStdError = writePipe;
    startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    PROCESS_INFORMATION process{};
    const BOOL created = CreateProcessW(nullptr, mutableCommand.data(), nullptr, nullptr, TRUE,
        CREATE_NO_WINDOW, nullptr, workingDirectory.c_str(), &startup, &process);
    const DWORD createError = created ? ERROR_SUCCESS : GetLastError();
    CloseHandle(writePipe);
    if (!created) {
        CloseHandle(readPipe);
        throw AppError(windowsError(createError, L"Не удалось запустить p12utility"));
    }

    std::string output;
    const ULONGLONG deadline = GetTickCount64() + 60000;
    bool finished = false;
    bool timedOut = false;
    while (!finished) {
        DWORD available = 0;
        if (PeekNamedPipe(readPipe, nullptr, 0, nullptr, &available, nullptr) && available) {
            std::array<char, 4096> buffer{};
            const DWORD chunk = std::min<DWORD>(available, static_cast<DWORD>(buffer.size()));
            DWORD read = 0;
            if (ReadFile(readPipe, buffer.data(), chunk, &read, nullptr) && read) {
                output.append(buffer.data(), read);
            }
            continue;
        }
        const DWORD wait = WaitForSingleObject(process.hProcess, 25);
        if (wait == WAIT_OBJECT_0) finished = true;
        if (GetTickCount64() >= deadline && !finished) {
            TerminateProcess(process.hProcess, 255);
            WaitForSingleObject(process.hProcess, 5000);
            timedOut = true;
            finished = true;
        }
    }
    for (;;) {
        DWORD available = 0;
        if (!PeekNamedPipe(readPipe, nullptr, 0, nullptr, &available, nullptr) || !available) break;
        std::array<char, 4096> buffer{};
        DWORD read = 0;
        if (!ReadFile(readPipe, buffer.data(), std::min<DWORD>(available, buffer.size()), &read, nullptr) || !read) break;
        output.append(buffer.data(), read);
    }
    DWORD exitCode = 0;
    const BOOL gotExitCode = GetExitCodeProcess(process.hProcess, &exitCode);
    const DWORD exitError = gotExitCode ? ERROR_SUCCESS : GetLastError();
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    CloseHandle(readPipe);
    if (timedOut) throw AppError(L"p12utility не ответил в течение 60 секунд; процесс остановлен");
    if (!gotExitCode) throw AppError(windowsError(exitError, L"Не удалось получить результат p12utility"));
    return {exitCode, decodeConsole(output)};
}

struct PublicKeys {
    int provider = 0;
    Bytes exchange;
    std::optional<Bytes> signature;

    bool operator==(const PublicKeys& other) const {
        return exchange == other.exchange && signature == other.signature;
    }
};

void removeIfExists(const fs::path& path) {
    std::error_code ec;
    fs::remove(path, ec);
}

PublicKeys extractPublicKeys(const fs::path& helper, const fs::path& work,
    std::optional<int> onlyProvider = std::nullopt) {
    std::wstring errors;
    const std::array<int, 2> providers{80, 75};
    for (int provider : providers) {
        if (onlyProvider && provider != *onlyProvider) continue;
        removeIfExists(work / L"public1");
        removeIfExists(work / L"public2");
        const ProcessResult result = runProcess(helper,
            {L"--cppublic", L"--container_folder", L".", L"--provtype", std::to_wstring(provider)}, work);
        std::error_code ec;
        if (result.exitCode == 0 && fs::is_regular_file(work / L"public1", ec) && !ec) {
            PublicKeys keys;
            keys.provider = provider;
            keys.exchange = readFile(work / L"public1");
            if (fs::is_regular_file(work / L"public2", ec) && !ec) {
                keys.signature = readFile(work / L"public2");
            }
            return keys;
        }
        if (!errors.empty()) errors += L"\n";
        errors += L"Провайдер " + std::to_wstring(provider) + L": код " +
            std::to_wstring(result.exitCode) + (result.output.empty() ? L"" : L"; " + result.output);
    }
    throw AppError(L"Не удалось получить открытый ключ контейнера.\n" + errors);
}

void validateContainer(const fs::path& directory) {
    if (!isContainerDirectory(directory)) {
        throw AppError(L"Каталог не содержит полный набор из шести непустых KEY-файлов: " + pathText(directory));
    }
}

void copyContainerFiles(const fs::path& source, const fs::path& destination, bool overwrite) {
    std::error_code ec;
    fs::create_directories(destination, ec);
    if (ec) throw AppError(L"Не удалось создать каталог " + pathText(destination));
    for (const wchar_t* name : kFiles) writeFile(destination / name, readFile(source / name), overwrite);
}

Exportability detectExportability(const fs::path& directory) {
    bool allExact = true;
    for (const wchar_t* name : {L"primary.key", L"primary2.key"}) {
        const Bytes data = readFile(directory / name);
        if (data.size() < 2) return Exportability::Unknown;
        size_t position = 1;
        const std::uint8_t first = data[position++];
        size_t length = 0;
        if (first < 0x80) {
            length = first;
        } else {
            const size_t count = first & 0x7F;
            if (count == 0 || count > 4 || position + count > data.size()) return Exportability::Unknown;
            for (size_t i = 0; i < count; ++i) length = (length << 8) | data[position++];
        }
        if (length > data.size() - position) return Exportability::Unknown;
        const size_t derEnd = position + length;
        if (derEnd != data.size()) {
            allExact = false;
            const bool nonExportablePadding = std::all_of(data.begin() + static_cast<std::ptrdiff_t>(derEnd),
                data.end(), [](std::uint8_t byte) { return byte == 0xFF; });
            if (!nonExportablePadding) return Exportability::Unknown;
        }
    }
    return allExact ? Exportability::Yes : Exportability::No;
}

std::map<std::wstring, std::string> containerHashes(const fs::path& directory) {
    std::map<std::wstring, std::string> result;
    for (const wchar_t* name : kFiles) result.emplace(name, sha256File(directory / name));
    return result;
}

void commitContainer(const fs::path& work, const fs::path& source, const fs::path& backup) {
    std::vector<fs::path> temporaryFiles;
    try {
        for (const wchar_t* name : kFiles) {
            const fs::path destination = source / name;
            const fs::path temporary = source / (L"." + std::wstring(name) + L".tokenexport-new-" +
                std::to_wstring(GetCurrentProcessId()));
            temporaryFiles.push_back(temporary);
            writeFile(temporary, readFile(work / name), true);
            if (!ReplaceFileW(destination.c_str(), temporary.c_str(), nullptr, REPLACEFILE_WRITE_THROUGH,
                nullptr, nullptr)) {
                throw AppError(windowsError(GetLastError(), L"Не удалось заменить " + pathText(destination)));
            }
            removeIfExists(temporary);
        }
    } catch (...) {
        std::wstring rollbackError;
        for (const wchar_t* name : kFiles) {
            try {
                writeFile(source / name, readFile(backup / name), true);
            } catch (const AppError& error) {
                if (!rollbackError.empty()) rollbackError += L"\n";
                rollbackError += error.wideWhat();
            }
        }
        for (const auto& temporary : temporaryFiles) removeIfExists(temporary);
        if (!rollbackError.empty()) {
            throw AppError(L"Изменение не выполнено, и автоматический откат завершился с ошибками.\n" +
                rollbackError + L"\nИсходные файлы сохранены в " + pathText(backup));
        }
        throw;
    }
}
}

std::wstring exportabilityText(Exportability value) {
    switch (value) {
    case Exportability::Yes: return L"Да";
    case Exportability::No: return L"Нет";
    default: return L"Неизвестно";
    }
}

struct ContainerProcessor::Impl {
    TempDirectory session;
    fs::path helper;

    explicit Impl(const fs::path& parent) : session(parent, L".tokenexport-helper") {
        helper = session.path() / L"p12utility.win32.exe";
        HRSRC resource = FindResourceW(nullptr, MAKEINTRESOURCEW(IDR_P12UTILITY), RT_RCDATA);
        if (!resource) throw AppError(windowsError(GetLastError(), L"Встроенный p12utility не найден"));
        const DWORD size = SizeofResource(nullptr, resource);
        HGLOBAL loaded = LoadResource(nullptr, resource);
        const void* data = loaded ? LockResource(loaded) : nullptr;
        if (!data || size == 0) throw AppError(L"Не удалось прочитать встроенный p12utility");
        const auto* begin = static_cast<const std::uint8_t*>(data);
        writeFile(helper, Bytes(begin, begin + size));
        if (sha256File(helper) != kHelperSha256) {
            throw AppError(L"Контрольная сумма встроенного p12utility не совпадает; запуск запрещён");
        }
    }
};

ContainerProcessor::ContainerProcessor(const fs::path& temporaryParent)
    : impl_(std::make_unique<Impl>(temporaryParent)) {}
ContainerProcessor::~ContainerProcessor() = default;

std::vector<ContainerCertificate> ContainerProcessor::inspect(const fs::path& containerDirectory) {
    validateContainer(containerDirectory);
    TempDirectory work(impl_->session.path(), L"inspect");
    copyContainerFiles(containerDirectory, work.path(), false);
    const PublicKeys publicKeys = extractPublicKeys(impl_->helper, work.path());
    const auto candidates = findEmbeddedCertificates(readFile(work.path() / L"header.key"));
    const Exportability exportability = detectExportability(containerDirectory);

    std::vector<ContainerCertificate> result;
    auto append = [&](const Bytes& key, const wchar_t* purpose) {
        const auto der = findCertificateForPublicKey(key, candidates);
        if (!der) {
            throw AppError(L"В header.key не найден сертификат, соответствующий открытому ключу контейнера " +
                containerDirectory.filename().wstring());
        }
        result.push_back({containerDirectory, containerDirectory.filename().wstring(), purpose,
            describeCertificate(*der), exportability});
    };
    append(publicKeys.exchange, L"Обмен ключами");
    if (publicKeys.signature) append(*publicKeys.signature, L"Подпись");
    if (result.empty()) throw AppError(L"В контейнере не найдено сертификатов");
    return result;
}

void ContainerProcessor::makeExportable(const fs::path& containerDirectory) {
    validateContainer(containerDirectory);
    const fs::path source = fs::absolute(containerDirectory);
    const fs::path backup = source.parent_path() / (source.filename().wstring() + L"_backup");
    const auto sourceHashes = containerHashes(source);
    std::error_code ec;
    if (fs::exists(backup, ec)) {
        if (!isContainerDirectory(backup)) throw AppError(L"Резервный каталог уже существует и повреждён: " + pathText(backup));
        if (containerHashes(backup) != sourceHashes) {
            throw AppError(L"Резервный каталог уже существует, но не совпадает с исходным контейнером: " +
                pathText(backup));
        }
    } else {
        copyContainerFiles(source, backup, false);
        if (containerHashes(backup) != sourceHashes) {
            throw AppError(L"Проверка резервной копии не пройдена: " + pathText(backup));
        }
    }

    TempDirectory staging(source.parent_path(), L".tokenexport-convert");
    copyContainerFiles(source, staging.path(), false);
    const PublicKeys before = extractPublicKeys(impl_->helper, staging.path());
    const auto candidates = findEmbeddedCertificates(readFile(staging.path() / L"header.key"));
    std::vector<std::wstring> arguments{L"--cprepair", L"--container_folder", L"."};

    const auto exchangeCertificate = findCertificateForPublicKey(before.exchange, candidates);
    if (!exchangeCertificate) throw AppError(L"Не найден сертификат обмена для " + source.filename().wstring());
    writeFile(staging.path() / L"cert_exchange.cer", *exchangeCertificate);
    arguments.insert(arguments.end(), {L"--cert", L"cert_exchange.cer", L"--keyexport"});
    if (before.signature) {
        const auto signatureCertificate = findCertificateForPublicKey(*before.signature, candidates);
        if (!signatureCertificate) throw AppError(L"Не найден сертификат подписи для " + source.filename().wstring());
        writeFile(staging.path() / L"cert_signature.cer", *signatureCertificate);
        arguments.insert(arguments.end(), {L"--certsg", L"cert_signature.cer", L"--keyexport_sg"});
    }

    const ProcessResult repair = runProcess(impl_->helper, arguments, staging.path());
    if (repair.exitCode != 0) {
        throw AppError(L"p12utility завершил изменение с кодом " + std::to_wstring(repair.exitCode) +
            (repair.output.empty() ? L"" : L":\n" + repair.output));
    }
    removeIfExists(staging.path() / L"cert_exchange.cer");
    removeIfExists(staging.path() / L"cert_signature.cer");
    validateContainer(staging.path());
    const PublicKeys after = extractPublicKeys(impl_->helper, staging.path(), before.provider);
    if (!(before == after)) throw AppError(L"Открытые ключи изменились после cprepair; исходный контейнер не изменён");
    commitContainer(staging.path(), source, backup);
}
