#include "common.h"

#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <fstream>
#include <iomanip>
#include <sstream>

namespace {
std::wstring wideFromBytes(UINT codePage, const char* data, int size) {
    if (size == 0) return {};
    const int needed = MultiByteToWideChar(codePage, 0, data, size, nullptr, 0);
    if (needed <= 0) throw AppError(windowsError(GetLastError(), L"Не удалось преобразовать кодировку"));
    std::wstring result(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(codePage, 0, data, size, result.data(), needed);
    return result;
}
}

AppError::AppError(std::wstring message) : message_(std::move(message)) {
    if (message_.empty()) return;
    const int size = WideCharToMultiByte(CP_UTF8, 0, message_.data(),
        static_cast<int>(message_.size()), nullptr, 0, nullptr, nullptr);
    if (size > 0) {
        narrow_.resize(static_cast<size_t>(size));
        WideCharToMultiByte(CP_UTF8, 0, message_.data(), static_cast<int>(message_.size()),
            narrow_.data(), size, nullptr, nullptr);
    }
}

const wchar_t* AppError::wideWhat() const noexcept { return message_.c_str(); }
const char* AppError::what() const noexcept { return narrow_.c_str(); }

std::wstring wideFromAscii(const std::string& value) {
    return wideFromBytes(CP_UTF8, value.data(), static_cast<int>(value.size()));
}

std::wstring decodeConsole(const std::string& value) {
    if (value.empty()) return {};
    try {
        return wideFromBytes(CP_OEMCP, value.data(), static_cast<int>(value.size()));
    } catch (const AppError&) {
        return wideFromBytes(CP_ACP, value.data(), static_cast<int>(value.size()));
    }
}

std::wstring windowsError(DWORD error, const std::wstring& operation) {
    wchar_t* buffer = nullptr;
    const DWORD flags = FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
        FORMAT_MESSAGE_IGNORE_INSERTS;
    const DWORD length = FormatMessageW(flags, nullptr, error, 0,
        reinterpret_cast<wchar_t*>(&buffer), 0, nullptr);
    std::wstring detail = length && buffer ? std::wstring(buffer, length) : L"Неизвестная ошибка";
    if (buffer) LocalFree(buffer);
    while (!detail.empty() && (detail.back() == L'\r' || detail.back() == L'\n' || detail.back() == L' ')) {
        detail.pop_back();
    }
    wchar_t code[24]{};
    wsprintfW(code, L" (0x%08lX)", error);
    return operation + L": " + detail + code;
}

std::wstring pathText(const fs::path& path) { return path.wstring(); }

Bytes readFile(const fs::path& path) {
    std::ifstream stream(path, std::ios::binary | std::ios::ate);
    if (!stream) throw AppError(L"Не удалось открыть файл: " + pathText(path));
    const auto end = stream.tellg();
    if (end < 0 || end > 64 * 1024 * 1024) {
        throw AppError(L"Недопустимый размер файла: " + pathText(path));
    }
    Bytes result(static_cast<size_t>(end));
    stream.seekg(0);
    if (!result.empty()) {
        stream.read(reinterpret_cast<char*>(result.data()), static_cast<std::streamsize>(result.size()));
        if (!stream) throw AppError(L"Не удалось прочитать файл: " + pathText(path));
    }
    return result;
}

void writeFile(const fs::path& path, const Bytes& data, bool overwrite) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
        overwrite ? CREATE_ALWAYS : CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        throw AppError(windowsError(GetLastError(), L"Не удалось создать файл " + pathText(path)));
    }
    bool ok = true;
    size_t offset = 0;
    while (offset < data.size()) {
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(data.size() - offset, 65536));
        DWORD written = 0;
        if (!WriteFile(file, data.data() + offset, chunk, &written, nullptr) || written != chunk) {
            ok = false;
            break;
        }
        offset += written;
    }
    const DWORD writeError = ok ? ERROR_SUCCESS : GetLastError();
    if (!CloseHandle(file) && ok) ok = false;
    if (!ok) {
        DeleteFileW(path.c_str());
        throw AppError(windowsError(writeError, L"Не удалось записать файл " + pathText(path)));
    }
}

std::string sha256File(const fs::path& path) {
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    NTSTATUS status = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (status < 0) throw AppError(L"BCrypt: не удалось открыть SHA-256");
    DWORD objectSize = 0, resultSize = 0, hashSize = 0;
    status = BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH,
        reinterpret_cast<PUCHAR>(&objectSize), sizeof(objectSize), &resultSize, 0);
    if (status >= 0) {
        status = BCryptGetProperty(algorithm, BCRYPT_HASH_LENGTH,
            reinterpret_cast<PUCHAR>(&hashSize), sizeof(hashSize), &resultSize, 0);
    }
    std::vector<UCHAR> object(objectSize);
    if (status >= 0) {
        status = BCryptCreateHash(algorithm, &hash, object.data(), objectSize, nullptr, 0, 0);
    }
    BCryptCloseAlgorithmProvider(algorithm, 0);
    if (status < 0 || !hash) throw AppError(L"BCrypt: не удалось создать SHA-256");

    std::ifstream stream(path, std::ios::binary);
    if (!stream) {
        BCryptDestroyHash(hash);
        throw AppError(L"Не удалось открыть файл для контрольной суммы: " + pathText(path));
    }
    std::array<char, 65536> buffer{};
    while (stream) {
        stream.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const auto count = stream.gcount();
        if (count > 0) {
            status = BCryptHashData(hash, reinterpret_cast<PUCHAR>(buffer.data()),
                static_cast<ULONG>(count), 0);
            if (status < 0) break;
        }
    }
    std::vector<UCHAR> digest(hashSize);
    if (status >= 0 && stream.bad()) status = -1;
    if (status >= 0) status = BCryptFinishHash(hash, digest.data(), hashSize, 0);
    BCryptDestroyHash(hash);
    if (status < 0) throw AppError(L"Не удалось вычислить SHA-256: " + pathText(path));

    std::ostringstream output;
    output << std::hex << std::setfill('0');
    for (UCHAR byte : digest) output << std::setw(2) << static_cast<unsigned>(byte);
    return output.str();
}

TempDirectory::TempDirectory(const fs::path& parent, const std::wstring& prefix) {
    static std::atomic<unsigned> sequence{0};
    std::error_code ec;
    fs::create_directories(parent, ec);
    if (ec) throw AppError(L"Не удалось создать каталог: " + pathText(parent));
    for (unsigned attempt = 0; attempt < 100; ++attempt) {
        path_ = parent / (prefix + L"-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
            std::to_wstring(GetTickCount64()) + L"-" + std::to_wstring(++sequence));
        if (fs::create_directory(path_, ec)) return;
        if (!ec) ec = std::make_error_code(std::errc::file_exists);
    }
    throw AppError(L"Не удалось создать временный каталог в " + pathText(parent));
}

TempDirectory::~TempDirectory() {
    std::error_code ec;
    fs::remove_all(path_, ec);
}

const fs::path& TempDirectory::path() const noexcept { return path_; }
