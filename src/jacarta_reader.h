#pragma once

#include "token_reader.h"

std::vector<ReaderInfo> listJacartaReaders();
void readJacartaContainers(const std::wstring& readerName, std::wstring pin,
    const fs::path& outputRoot);
