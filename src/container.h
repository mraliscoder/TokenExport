#pragma once

#include "certificate.h"
#include "token_reader.h"

#include <memory>

enum class Exportability {
    Yes,
    No,
    Unknown
};

struct ContainerCertificate {
    fs::path directory;
    std::wstring containerName;
    std::wstring purpose;
    CertificateInfo certificate;
    Exportability exportability = Exportability::Unknown;
};

std::wstring exportabilityText(Exportability value);

class ContainerProcessor {
public:
    explicit ContainerProcessor(const fs::path& temporaryParent);
    ~ContainerProcessor();
    ContainerProcessor(const ContainerProcessor&) = delete;
    ContainerProcessor& operator=(const ContainerProcessor&) = delete;

    std::vector<ContainerCertificate> inspect(const fs::path& containerDirectory);
    void makeExportable(const fs::path& containerDirectory);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
