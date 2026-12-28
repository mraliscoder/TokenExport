#pragma once

#include "common.h"

#include <optional>

struct ReaderInfo {
    std::wstring name;
};

class PinError : public AppError {
public:
    PinError(std::wstring message, std::optional<unsigned> remainingAttempts);
    std::optional<unsigned> remainingAttempts() const noexcept;

private:
    std::optional<unsigned> remainingAttempts_;
};

std::vector<ReaderInfo> listRutokenReaders();
void exportRutokenContainers(const std::wstring& readerName, std::wstring pin,
    const fs::path& outputRoot);
bool isContainerDirectory(const fs::path& directory);
