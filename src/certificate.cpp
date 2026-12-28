#include "certificate.h"

#include <wincrypt.h>

#include <algorithm>
#include <array>

namespace {
struct DerElement {
    std::uint8_t tag = 0;
    size_t body = 0;
    size_t end = 0;
};

DerElement derElement(const Bytes& data, size_t offset, size_t limit) {
    if (offset + 2 > limit || limit > data.size()) throw AppError(L"Повреждён DER-элемент");
    DerElement result;
    result.tag = data[offset];
    if ((result.tag & 0x1F) == 0x1F) throw AppError(L"Многобайтовые DER-теги не поддерживаются");
    const std::uint8_t first = data[offset + 1];
    size_t position = offset + 2;
    size_t length = 0;
    if (first < 0x80) {
        length = first;
    } else {
        const size_t count = first & 0x7F;
        if (count == 0 || count > 4 || position + count > limit) {
            throw AppError(L"Недопустимая DER-длина");
        }
        for (size_t i = 0; i < count; ++i) length = (length << 8) | data[position++];
    }
    if (length > limit - position) throw AppError(L"DER-элемент выходит за границы данных");
    result.body = position;
    result.end = position + length;
    return result;
}

std::pair<size_t, Bytes> parseCertificate(const Bytes& data, size_t offset = 0,
    std::optional<size_t> explicitLimit = std::nullopt) {
    const size_t limit = explicitLimit.value_or(data.size());
    const DerElement certificate = derElement(data, offset, limit);
    if (certificate.tag != 0x30) throw AppError(L"Сертификат не является SEQUENCE");
    const DerElement tbs = derElement(data, certificate.body, certificate.end);
    if (tbs.tag != 0x30) throw AppError(L"В сертификате отсутствует TBSCertificate");
    size_t position = tbs.end;
    const std::uint8_t expectedTail[] = {0x30, 0x03};
    for (const std::uint8_t expected : expectedTail) {
        const DerElement child = derElement(data, position, certificate.end);
        if (child.tag != expected) throw AppError(L"Некорректное окончание сертификата");
        position = child.end;
    }
    if (position != certificate.end) throw AppError(L"Лишние поля сертификата");

    position = tbs.body;
    const DerElement first = derElement(data, position, tbs.end);
    if (first.tag == 0xA0) position = first.end;
    const std::uint8_t expectedTbs[] = {0x02, 0x30, 0x30, 0x30, 0x30};
    for (const std::uint8_t expected : expectedTbs) {
        const DerElement child = derElement(data, position, tbs.end);
        if (child.tag != expected) throw AppError(L"Некорректная структура TBSCertificate");
        position = child.end;
    }
    const DerElement spki = derElement(data, position, tbs.end);
    if (spki.tag != 0x30) throw AppError(L"Отсутствует SubjectPublicKeyInfo");
    const DerElement algorithm = derElement(data, spki.body, spki.end);
    const DerElement key = derElement(data, algorithm.end, spki.end);
    if (algorithm.tag != 0x30 || key.tag != 0x03 || key.end != spki.end || key.body >= key.end ||
        data[key.body] != 0) {
        throw AppError(L"Некорректный SubjectPublicKeyInfo");
    }
    return {certificate.end, Bytes(data.begin() + static_cast<std::ptrdiff_t>(key.body + 1),
        data.begin() + static_cast<std::ptrdiff_t>(key.end))};
}

std::vector<Bytes> publicVariants(const Bytes& encoded) {
    std::vector<Bytes> result{encoded};
    try {
        const DerElement element = derElement(encoded, 0, encoded.size());
        if (element.tag == 0x04 && element.end == encoded.size()) {
            const Bytes raw(encoded.begin() + static_cast<std::ptrdiff_t>(element.body),
                encoded.begin() + static_cast<std::ptrdiff_t>(element.end));
            result.push_back(raw);
            if (raw.size() <= 255) {
                Bytes shortDer{0x04, static_cast<std::uint8_t>(raw.size())};
                shortDer.insert(shortDer.end(), raw.begin(), raw.end());
                result.push_back(std::move(shortDer));
            }
        }
    } catch (const AppError&) {
    }
    return result;
}

bool equalsAny(const Bytes& key, const Bytes& encodedPublic) {
    const auto variants = publicVariants(encodedPublic);
    return std::find(variants.begin(), variants.end(), key) != variants.end();
}

std::wstring formatTime(const FILETIME& value) {
    FILETIME local{};
    SYSTEMTIME time{};
    if (!FileTimeToLocalFileTime(&value, &local) || !FileTimeToSystemTime(&local, &time)) return L"—";
    wchar_t buffer[64]{};
    wsprintfW(buffer, L"%02u.%02u.%04u %02u:%02u", time.wDay, time.wMonth, time.wYear,
        time.wHour, time.wMinute);
    return buffer;
}

struct NameAttributes {
    std::wstring commonName;
    std::wstring surname;
    std::wstring givenName;
};

NameAttributes decodeName(const CERT_NAME_BLOB& blob) {
    NameAttributes result;
    DWORD size = 0;
    if (!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_UNICODE_NAME, blob.pbData, blob.cbData,
        0, nullptr, nullptr, &size) || size == 0) {
        return result;
    }
    Bytes storage(size);
    auto* name = reinterpret_cast<CERT_NAME_INFO*>(storage.data());
    if (!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_UNICODE_NAME, blob.pbData, blob.cbData,
        0, nullptr, name, &size)) {
        return result;
    }
    for (DWORD r = 0; r < name->cRDN; ++r) {
        CERT_RDN& rdn = name->rgRDN[r];
        for (DWORD a = 0; a < rdn.cRDNAttr; ++a) {
            CERT_RDN_ATTR& attribute = rdn.rgRDNAttr[a];
            const int needed = CertRDNValueToStrW(attribute.dwValueType, &attribute.Value, nullptr, 0);
            if (needed <= 1) continue;
            std::wstring value(static_cast<size_t>(needed), L'\0');
            CertRDNValueToStrW(attribute.dwValueType, &attribute.Value, value.data(), needed);
            value.resize(static_cast<size_t>(needed - 1));
            const std::string oid = attribute.pszObjId ? attribute.pszObjId : "";
            if (oid == szOID_COMMON_NAME && result.commonName.empty()) result.commonName = value;
            if (oid == szOID_SUR_NAME && result.surname.empty()) result.surname = value;
            if (oid == szOID_GIVEN_NAME && result.givenName.empty()) result.givenName = value;
        }
    }
    return result;
}
}

std::vector<EmbeddedCertificate> findEmbeddedCertificates(const Bytes& header) {
    std::vector<EmbeddedCertificate> result;
    if (header.size() < 16) return result;
    for (size_t offset = 0; offset + 16 < header.size(); ++offset) {
        if (header[offset] != 0x30) continue;
        try {
            auto [end, publicKey] = parseCertificate(header, offset);
            if (end <= offset || end > header.size()) continue;
            result.push_back({Bytes(header.begin() + static_cast<std::ptrdiff_t>(offset),
                header.begin() + static_cast<std::ptrdiff_t>(end)), std::move(publicKey)});
            offset = end - 1;
        } catch (const AppError&) {
        }
    }
    return result;
}

std::optional<Bytes> findCertificateForPublicKey(
    const Bytes& publicKey, const std::vector<EmbeddedCertificate>& candidates) {
    for (const auto& candidate : candidates) {
        if (equalsAny(publicKey, candidate.publicKey)) return candidate.der;
    }
    return std::nullopt;
}

CertificateInfo describeCertificate(const Bytes& der) {
    PCCERT_CONTEXT context = CertCreateCertificateContext(X509_ASN_ENCODING, der.data(),
        static_cast<DWORD>(der.size()));
    if (!context) throw AppError(windowsError(GetLastError(), L"Не удалось разобрать сертификат"));

    CertificateInfo result;
    result.der = der;
    DWORD length = CertNameToStrW(X509_ASN_ENCODING, &context->pCertInfo->Subject,
        CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG, nullptr, 0);
    if (length > 1) {
        result.subject.resize(length);
        CertNameToStrW(X509_ASN_ENCODING, &context->pCertInfo->Subject,
            CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG, result.subject.data(), length);
        result.subject.resize(length - 1);
    }
    const NameAttributes names = decodeName(context->pCertInfo->Subject);
    if (!names.surname.empty() || !names.givenName.empty()) {
        result.fullName = names.surname;
        if (!result.fullName.empty() && !names.givenName.empty()) result.fullName += L" ";
        result.fullName += names.givenName;
    } else {
        result.fullName = names.commonName;
    }
    if (result.subject.empty()) result.subject = result.fullName;
    if (result.fullName.empty()) result.fullName = L"—";
    result.validFrom = formatTime(context->pCertInfo->NotBefore);
    result.validUntil = formatTime(context->pCertInfo->NotAfter);
    CertFreeCertificateContext(context);
    return result;
}
