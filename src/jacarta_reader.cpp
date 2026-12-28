#include "jacarta_reader.h"

#include <winscard.h>

#include <algorithm>
#include <cstdint>
#include <cwctype>
#include <functional>
#include <map>
#include <set>

namespace {
constexpr std::uint8_t kDataStoreAid[] = {
    0xA0, 0x00, 0x00, 0x04, 0x48, 0x00, 0x03, 0x01
};
constexpr std::uint16_t kReadChunk = 200;

struct Response {
    Bytes data;
    std::uint16_t sw = 0;
};

struct Descriptor {
    std::uint16_t handle = 0;
    std::uint8_t parentHandle = 0;
    std::uint8_t selfCode = 0;
    std::uint8_t access = 0;
    std::uint16_t size = 0;
};

struct Entry {
    Descriptor descriptor;
    std::uint16_t fid = 0;
    bool isDirectory() const { return descriptor.size == 0; }
};

void checkPcsc(LONG status, const std::wstring& operation) {
    if (status == SCARD_S_SUCCESS) return;
    wchar_t code[32]{};
    wsprintfW(code, L"0x%08lX", static_cast<unsigned long>(status));
    throw AppError(operation + L": ошибка PC/SC " + code);
}

class Card {
public:
    Card() = default;
    ~Card() {
        if (transaction_) SCardEndTransaction(handle_, SCARD_LEAVE_CARD);
        if (handle_) SCardDisconnect(handle_, SCARD_LEAVE_CARD);
        if (context_) SCardReleaseContext(context_);
    }

    void establish() {
        checkPcsc(SCardEstablishContext(SCARD_SCOPE_SYSTEM, nullptr, nullptr, &context_),
            L"Не удалось подключиться к службе смарт-карт");
    }

    std::vector<std::wstring> readers() const {
        DWORD size = SCARD_AUTOALLOCATE;
        LPWSTR buffer = nullptr;
        const LONG status = SCardListReadersW(context_, nullptr,
            reinterpret_cast<LPWSTR>(&buffer), &size);
        if (status == SCARD_E_NO_READERS_AVAILABLE) return {};
        checkPcsc(status, L"Не удалось получить список считывателей");
        std::vector<std::wstring> result;
        if (buffer) {
            for (const wchar_t* p = buffer; *p; p += wcslen(p) + 1) result.emplace_back(p);
            SCardFreeMemory(context_, buffer);
        }
        return result;
    }

    void connect(const std::wstring& name) {
        DWORD protocol = SCARD_PROTOCOL_UNDEFINED;
        checkPcsc(SCardConnectW(context_, name.c_str(), SCARD_SHARE_SHARED,
            SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1, &handle_, &protocol),
            L"Не удалось подключиться к JaCarta");
        protocol_ = protocol;
        checkPcsc(SCardBeginTransaction(handle_), L"Не удалось начать транзакцию JaCarta");
        transaction_ = true;
    }

    Response transmit(const Bytes& command) {
        if (!handle_ || !transaction_) throw AppError(L"JaCarta не подключена");
        Bytes current = command;
        Bytes assembled;
        for (unsigned redirects = 0; redirects < 12; ++redirects) {
            if (current.size() < 4 || current.size() > 261) {
                throw AppError(L"Некорректная APDU-команда JaCarta");
            }
            const SCARD_IO_REQUEST* pci = protocol_ == SCARD_PROTOCOL_T1 ? SCARD_PCI_T1 : SCARD_PCI_T0;
            std::uint8_t buffer[4096]{};
            DWORD received = sizeof(buffer);
            checkPcsc(SCardTransmit(handle_, pci, current.data(), static_cast<DWORD>(current.size()),
                nullptr, buffer, &received), L"Ошибка обмена с JaCarta");
            if (received < 2) throw AppError(L"Короткий ответ JaCarta");
            const size_t dataSize = received - 2;
            assembled.insert(assembled.end(), buffer, buffer + dataSize);
            const std::uint16_t sw = static_cast<std::uint16_t>(
                (static_cast<std::uint16_t>(buffer[dataSize]) << 8) | buffer[dataSize + 1]);
            if (sw == 0x9000) return {assembled, sw};
            const std::uint8_t sw1 = static_cast<std::uint8_t>(sw >> 8);
            const std::uint8_t sw2 = static_cast<std::uint8_t>(sw & 0xFF);
            if (sw1 == 0x61) {
                current = {0x00, 0xC0, 0x00, 0x00, sw2};
                continue;
            }
            if (sw1 == 0x6C) {
                if (current.size() == 4 || current.size() == 6) current.push_back(sw2);
                else current.back() = sw2;
                assembled.clear();
                continue;
            }
            return {assembled, sw};
        }
        throw AppError(L"Слишком много APDU-перенаправлений JaCarta");
    }

    void selectDataStore() {
        Bytes command = {0x00, 0xA4, 0x04, 0x00,
            static_cast<std::uint8_t>(sizeof(kDataStoreAid))};
        command.insert(command.end(), std::begin(kDataStoreAid), std::end(kDataStoreAid));
        requireSuccess(transmit(command), L"SELECT JaCarta DataStore");
    }

    void verifyUserPin(Bytes pin) {
        if (pin.empty() || pin.size() > 128) throw AppError(L"Недопустимая длина PIN-кода JaCarta");
        Bytes command = {
            0x80, 0x10, 0x10, 0x00,
            static_cast<std::uint8_t>(pin.size() + 2), 0x00,
            static_cast<std::uint8_t>(pin.size())
        };
        command.insert(command.end(), pin.begin(), pin.end());
        SecureZeroMemory(pin.data(), pin.size());
        const Response response = transmit(command);
        SecureZeroMemory(command.data(), command.size());
        if (response.sw == 0x9000) return;
        if ((response.sw & 0xFFF0) == 0x63C0) {
            const unsigned remaining = response.sw & 0x0F;
            throw PinError(L"Неверный PIN-код JaCarta. Осталось попыток: " +
                std::to_wstring(remaining) + L".", remaining);
        }
        requireSuccess(response, L"Проверка PIN-кода JaCarta");
    }

    std::vector<Descriptor> enumerateDescriptors() {
        std::vector<Descriptor> result;
        std::uint32_t next = 0;
        for (unsigned page = 0; page < 512; ++page) {
            if (next > 0xFFFF) throw AppError(L"Исчерпано пространство дескрипторов JaCarta");
            const Bytes command = {
                0x80, 0x20, 0x60, 0x00, 0x02,
                static_cast<std::uint8_t>(next >> 8), static_cast<std::uint8_t>(next & 0xFF), 0x00
            };
            const Response response = transmit(command);
            requireSuccess(response, L"Перечисление объектов JaCarta DataStore");
            if (response.data.empty()) return result;
            if (response.data.size() % 7 != 0) {
                throw AppError(L"Метаданные JaCarta не состоят из семибайтовых записей");
            }
            const size_t count = response.data.size() / 7;
            std::uint16_t last = 0;
            for (size_t i = 0; i < count; ++i) {
                const size_t offset = i * 7;
                Descriptor descriptor;
                descriptor.handle = static_cast<std::uint16_t>(
                    (response.data[offset] << 8) | response.data[offset + 1]);
                descriptor.parentHandle = response.data[offset + 2];
                descriptor.selfCode = response.data[offset + 3];
                descriptor.access = response.data[offset + 4];
                descriptor.size = static_cast<std::uint16_t>(
                    (response.data[offset + 5] << 8) | response.data[offset + 6]);
                if (descriptor.handle != next) {
                    throw AppError(L"Дескрипторы JaCarta DataStore не непрерывны");
                }
                last = descriptor.handle;
                result.push_back(descriptor);
                ++next;
            }
            if (last == 0xFFFF) return result;
        }
        throw AppError(L"Слишком много страниц метаданных JaCarta DataStore");
    }

    Bytes readObject(std::uint16_t handle, std::uint16_t size) {
        Bytes result;
        result.reserve(size);
        std::uint32_t offset = 0;
        while (offset < size) {
            const std::uint16_t chunk = static_cast<std::uint16_t>(
                std::min<std::uint32_t>(kReadChunk, size - offset));
            const Bytes command = {
                0x80, 0x20, 0x30, 0x00, 0x06,
                static_cast<std::uint8_t>(handle >> 8), static_cast<std::uint8_t>(handle & 0xFF),
                static_cast<std::uint8_t>(offset >> 8), static_cast<std::uint8_t>(offset & 0xFF),
                static_cast<std::uint8_t>(chunk >> 8), static_cast<std::uint8_t>(chunk & 0xFF), 0x00
            };
            const Response response = transmit(command);
            requireSuccess(response, L"Чтение объекта JaCarta DataStore");
            if (response.data.size() != chunk) {
                throw AppError(L"Некорректная длина данных JaCarta DataStore");
            }
            result.insert(result.end(), response.data.begin(), response.data.end());
            offset += chunk;
        }
        return result;
    }

private:
    SCARDCONTEXT context_ = 0;
    SCARDHANDLE handle_ = 0;
    DWORD protocol_ = SCARD_PROTOCOL_UNDEFINED;
    bool transaction_ = false;

    static void requireSuccess(const Response& response, const std::wstring& operation) {
        if (response.sw == 0x9000) return;
        wchar_t code[16]{};
        wsprintfW(code, L"%04X", response.sw);
        throw AppError(operation + L" отклонён, SW1/SW2=" + code);
    }
};

bool fidForSelfCode(std::uint8_t code, std::uint16_t& fid) {
    static const std::map<unsigned, unsigned> known = {
        {0x3F, 0x3F00}, {0xEE, 0xE00E},
        {0x0B, 0x0B00}, {0x0C, 0x0C00}, {0x1C, 0x0C01},
        {0xC0, 0xCC00}, {0xC1, 0xCC01}, {0xC2, 0xCC02}, {0xC3, 0xCC03},
        {0xC4, 0xCC04}, {0xC5, 0xCC05}, {0xC6, 0xCC06}, {0xC7, 0xCC07},
        {0xC8, 0xCC08}, {0xC9, 0xCC09}, {0x10, 0xCC0A}, {0x11, 0xCC0B},
        {0x12, 0xCC0C}, {0x13, 0xCC0D}, {0x14, 0xCC0E}, {0x15, 0xCC0F},
        {0xCA, 0xCC10}, {0xCB, 0xCC11}, {0xCC, 0xCC12}, {0xCD, 0xCC13},
        {0xCE, 0xCC14}, {0xCF, 0xCC15}, {0x16, 0xCC16}, {0x17, 0xCC17},
        {0x18, 0xCC18}, {0x19, 0xCC19}, {0x1A, 0xCC1A}, {0x1B, 0xCC1B},
        {0xBC, 0xCC1C}, {0x1D, 0xCC1D}, {0x1E, 0xCC1E}, {0x1F, 0xCC1F},
        {0x20, 0xCC20}, {0x21, 0xCC21}, {0x22, 0xCC22}, {0x23, 0xCC23},
        {0x24, 0xCC24},
        {0xF0, 0xF000}, {0xF1, 0xF001}, {0xF2, 0xF002}, {0xF3, 0xF003},
        {0xF4, 0xF004}, {0xF5, 0xF005}, {0xF6, 0xF006}, {0xF7, 0xF007},
        {0xDE, 0xDE01}, {0xDF, 0xDE02},
        {0xA1, 0x7210}, {0xA2, 0xBAD0}, {0xA3, 0xE1F8}, {0xA4, 0x0043},
        {0xA5, 0x1213}, {0xA6, 0x7000}, {0xA7, 0x130A}, {0xA8, 0x1805},
        {0xA9, 0x0001}, {0xAA, 0xA002}, {0xAB, 0x1212}, {0xAC, 0x5555},
        {0xAD, 0x6666}, {0xAE, 0x7777}, {0xAF, 0x0001}
    };
    const auto found = known.find(code);
    if (found == known.end()) return false;
    fid = static_cast<std::uint16_t>(found->second);
    return true;
}

std::wstring savedNameForFid(std::uint16_t fid) {
    switch (fid) {
    case 0xF001: return L"masks.key";
    case 0xF002: return L"primary.key";
    case 0xF003: return L"header.key";
    case 0xF004: return L"masks2.key";
    case 0xF005: return L"primary2.key";
    case 0xF006: return L"name.key";
    default: return std::to_wstring(fid);
    }
}

size_t derElementSize(const Bytes& raw) {
    if (raw.size() < 2 || raw[0] != 0x30) {
        throw AppError(L"Объект контейнера JaCarta не является DER SEQUENCE");
    }
    size_t headerSize = 2;
    size_t contentSize = 0;
    if ((raw[1] & 0x80) == 0) {
        contentSize = raw[1];
    } else {
        const size_t lengthOctets = raw[1] & 0x7F;
        if (lengthOctets == 0 || lengthOctets > 4 || raw.size() < 2 + lengthOctets) {
            throw AppError(L"Некорректная DER-длина объекта JaCarta");
        }
        headerSize += lengthOctets;
        for (size_t i = 0; i < lengthOctets; ++i) {
            contentSize = (contentSize << 8) | raw[2 + i];
        }
    }
    if (contentSize > raw.size() - headerSize) {
        throw AppError(L"DER-значение объекта JaCarta обрезано");
    }
    return headerSize + contentSize;
}

Bytes containerContentForFid(std::uint16_t fid, const Bytes& raw) {
    size_t fileSize = 0;
    switch (fid) {
    case 0xF001:
    case 0xF004:
        fileSize = 60;
        break;
    case 0xF002:
    case 0xF005:
        fileSize = 70;
        break;
    case 0xF003:
        fileSize = 0;
        break;
    case 0xF006:
        fileSize = 300;
        break;
    default:
        return raw;
    }
    const size_t used = derElementSize(raw);
    if (!std::all_of(raw.begin() + static_cast<std::ptrdiff_t>(used), raw.end(),
        [](std::uint8_t byte) { return byte == 0; })) {
        throw AppError(L"Ненулевые данные после DER-значения контейнера JaCarta");
    }
    Bytes result(raw.begin(), raw.begin() + static_cast<std::ptrdiff_t>(used));
    if (fileSize != 0) {
        if (used > fileSize) throw AppError(L"DER-значение JaCarta превышает размер KEY-файла");
        result.resize(fileSize, 0xFF);
    }
    return result;
}

class FileSystemView {
public:
    explicit FileSystemView(const std::vector<Descriptor>& descriptors) {
        for (const Descriptor& descriptor : descriptors) {
            std::uint16_t fid = 0;
            if (!fidForSelfCode(descriptor.selfCode, fid)) continue;
            Entry entry{descriptor, fid};
            if (!entries_.emplace(descriptor.handle, entry).second) {
                throw AppError(L"Повторяющийся дескриптор JaCarta DataStore");
            }
        }
        const auto root = std::find_if(entries_.begin(), entries_.end(), [](const auto& item) {
            return item.second.fid == 0x3F00 && item.second.isDirectory();
        });
        if (root == entries_.end()) throw AppError(L"Корень JaCarta DataStore 3F00 не найден");
        rootHandle_ = root->first;
        validateReachable();
    }

    const Entry& root() const { return entries_.at(rootHandle_); }

    std::vector<const Entry*> children(std::uint16_t parentHandle) const {
        std::vector<const Entry*> result;
        for (const auto& item : entries_) {
            const Entry& entry = item.second;
            if (item.first != rootHandle_ && entry.descriptor.parentHandle == parentHandle) {
                result.push_back(&entry);
            }
        }
        std::sort(result.begin(), result.end(), [](const Entry* left, const Entry* right) {
            return left->fid < right->fid;
        });
        return result;
    }

private:
    std::map<std::uint16_t, Entry> entries_;
    std::uint16_t rootHandle_ = 0;

    void validateReachable() const {
        std::set<std::uint16_t> visited;
        std::function<void(std::uint16_t)> visit = [&](std::uint16_t handle) {
            if (!visited.insert(handle).second) throw AppError(L"Цикл в дереве JaCarta DataStore");
            for (const Entry* child : children(handle)) visit(child->descriptor.handle);
        };
        visit(rootHandle_);
        if (visited.size() != entries_.size()) {
            throw AppError(L"В JaCarta DataStore обнаружена некорректная цепочка родителей");
        }
    }
};

void exportTree(Card& card, const FileSystemView& view, std::uint16_t handle,
    const fs::path& directory, std::set<std::uint16_t>& ancestors) {
    if (!ancestors.insert(handle).second) throw AppError(L"Цикл в дереве экспорта JaCarta");
    for (const Entry* child : view.children(handle)) {
        const fs::path childPath = directory / std::to_wstring(child->fid);
        if (child->isDirectory()) {
            exportTree(card, view, child->descriptor.handle, childPath, ancestors);
        } else {
            const Bytes raw = card.readObject(child->descriptor.handle, child->descriptor.size);
            const Bytes content = containerContentForFid(child->fid, raw);
            std::error_code ec;
            fs::create_directories(directory, ec);
            if (ec) throw AppError(L"Не удалось создать временный каталог JaCarta");
            writeFile(directory / savedNameForFid(child->fid), content);
        }
    }
    ancestors.erase(handle);
}

Bytes encodePin(std::wstring& pin) {
    if (pin.empty() || pin.size() > 128) {
        throw AppError(L"PIN-код JaCarta должен содержать от 1 до 128 символов");
    }
    const int size = WideCharToMultiByte(CP_ACP, WC_NO_BEST_FIT_CHARS, pin.data(),
        static_cast<int>(pin.size()), nullptr, 0, nullptr, nullptr);
    if (size <= 0 || size > 128) throw AppError(L"Не удалось преобразовать PIN-код JaCarta");
    Bytes result(static_cast<size_t>(size));
    WideCharToMultiByte(CP_ACP, WC_NO_BEST_FIT_CHARS, pin.data(), static_cast<int>(pin.size()),
        reinterpret_cast<char*>(result.data()), size, nullptr, nullptr);
    SecureZeroMemory(pin.data(), pin.size() * sizeof(pin[0]));
    return result;
}
}

std::vector<ReaderInfo> listJacartaReaders() {
    Card card;
    card.establish();
    std::vector<ReaderInfo> result;
    for (const auto& name : card.readers()) {
        std::wstring lower = name;
        std::transform(lower.begin(), lower.end(), lower.begin(),
            [](wchar_t ch) { return static_cast<wchar_t>(std::towlower(ch)); });
        if (lower.find(L"jacarta") != std::wstring::npos) result.push_back({name});
    }
    return result;
}

void readJacartaContainers(const std::wstring& readerName, std::wstring pin,
    const fs::path& outputRoot) {
    Card card;
    card.establish();
    const auto readers = card.readers();
    if (std::find(readers.begin(), readers.end(), readerName) == readers.end()) {
        throw AppError(L"Выбранная JaCarta больше не доступна. Обновите список.");
    }
    card.connect(readerName);
    card.selectDataStore();
    Bytes encodedPin = encodePin(pin);
    card.verifyUserPin(std::move(encodedPin));
    SecureZeroMemory(encodedPin.data(), encodedPin.size());
    const auto descriptors = card.enumerateDescriptors();
    const FileSystemView view(descriptors);
    std::set<std::uint16_t> ancestors;
    exportTree(card, view, view.root().descriptor.handle, outputRoot, ancestors);
}
