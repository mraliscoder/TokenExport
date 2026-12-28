#pragma once

#include <windows.h>

#include <cstdint>
#include <exception>
#include <filesystem>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using Bytes = std::vector<std::uint8_t>;

class AppError : public std::exception {
public:
    explicit AppError(std::wstring message);
    const wchar_t* wideWhat() const noexcept;
    const char* what() const noexcept override;

private:
    std::wstring message_;
    std::string narrow_;
};

std::wstring wideFromAscii(const std::string& value);
std::wstring decodeConsole(const std::string& value);
std::wstring windowsError(DWORD error, const std::wstring& operation);
std::wstring pathText(const fs::path& path);

Bytes readFile(const fs::path& path);
void writeFile(const fs::path& path, const Bytes& data, bool overwrite = false);
std::string sha256File(const fs::path& path);

class TempDirectory {
public:
    explicit TempDirectory(const fs::path& parent, const std::wstring& prefix);
    ~TempDirectory();
    TempDirectory(const TempDirectory&) = delete;
    TempDirectory& operator=(const TempDirectory&) = delete;
    const fs::path& path() const noexcept;

private:
    fs::path path_;
};
