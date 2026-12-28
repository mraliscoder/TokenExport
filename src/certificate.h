#pragma once

#include "common.h"

#include <optional>

struct EmbeddedCertificate {
    Bytes der;
    Bytes publicKey;
};

struct CertificateInfo {
    Bytes der;
    std::wstring subject;
    std::wstring fullName;
    std::wstring validFrom;
    std::wstring validUntil;
};

std::vector<EmbeddedCertificate> findEmbeddedCertificates(const Bytes& header);
std::optional<Bytes> findCertificateForPublicKey(
    const Bytes& publicKey, const std::vector<EmbeddedCertificate>& candidates);
CertificateInfo describeCertificate(const Bytes& der);
