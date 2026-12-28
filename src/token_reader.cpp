#include "token_reader.h"

#include <winscard.h>

#include <algorithm>
#include <cctype>
#include <cwctype>
#include <functional>
#include <map>

namespace {
const wchar_t* const kContainerNames[6] = {
    L"name.key", L"header.key", L"primary.key",
    L"masks.key", L"primary2.key", L"masks2.key"
};

struct Response {
    Bytes data;
    std::uint16_t sw = 0;
};

struct FileInfo {
    std::uint16_t fid = 0;
    std::uint16_t type = 0;
    std::uint32_t size = 0;
    bool hasSize = false;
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
            L"Не удалось подключиться к Рутокену");
        protocol_ = protocol;
        checkPcsc(SCardBeginTransaction(handle_), L"Не удалось начать транзакцию");
        transaction_ = true;
        readAtr();
    }

    Response transmit(const Bytes& command, bool automaticRetries = true) {
        if (!handle_ || !transaction_) throw AppError(L"Рутокен не подключён");
        Bytes current = command;
        Bytes assembled;
        for (unsigned redirects = 0; redirects < 12; ++redirects) {
            if (current.size() < 4 || current.size() > 261) throw AppError(L"Некорректная APDU-команда");
            const SCARD_IO_REQUEST* pci = protocol_ == SCARD_PROTOCOL_T1 ? SCARD_PCI_T1 : SCARD_PCI_T0;
            std::uint8_t buffer[4096]{};
            DWORD received = sizeof(buffer);
            checkPcsc(SCardTransmit(handle_, pci, current.data(), static_cast<DWORD>(current.size()),
                nullptr, buffer, &received), L"Ошибка обмена с Рутокеном");
            if (received < 2) throw AppError(L"Короткий ответ Рутокена");
            const size_t dataSize = received - 2;
            assembled.insert(assembled.end(), buffer, buffer + dataSize);
            const std::uint16_t sw = static_cast<std::uint16_t>(
                (static_cast<std::uint16_t>(buffer[dataSize]) << 8) | buffer[dataSize + 1]);
            if (sw == 0x9000) {
                Response response{assembled, sw};
                SecureZeroMemory(current.data(), current.size());
                return response;
            }
            const std::uint8_t sw1 = static_cast<std::uint8_t>(sw >> 8);
            const std::uint8_t sw2 = static_cast<std::uint8_t>(sw & 0xFF);
            if (sw1 == 0x61 && automaticRetries) {
                current = {0x00, 0xC0, 0x00, 0x00, sw2};
                continue;
            }
            if (sw1 == 0x6C && automaticRetries) {
                if (current.size() == 4 || current.size() == 6) current.push_back(sw2);
                else current.back() = sw2;
                assembled.clear();
                continue;
            }
            Response response{assembled, sw};
            SecureZeroMemory(current.data(), current.size());
            return response;
        }
        SecureZeroMemory(current.data(), current.size());
        throw AppError(L"Слишком много APDU-перенаправлений");
    }

    void selectMf() { requireSuccess(transmit({0x00, 0xA4, 0x00, 0x00, 0x02, 0x3F, 0x00}), L"SELECT MF"); }

    void selectDf(std::uint16_t fid) {
        requireSuccess(transmit(selectApdu(1, 4, fid, true)), L"SELECT DF");
    }

    Response selectEf(std::uint16_t fid, const std::wstring& model) {
        std::uint8_t p1 = model == L"ecp" ? 2 : 0;
        Response response = transmit(selectApdu(p1, 0, fid, true));
        if (response.sw != 0x9000 && model == L"auto" && isSelectMismatch(response.sw)) {
            response = transmit(selectApdu(p1 == 0 ? 2 : 0, 0, fid, true));
        }
        requireSuccess(response, L"SELECT EF");
        return response;
    }

    std::vector<FileInfo> enumerate(const std::function<void()>& restoreParent) {
        std::vector<FileInfo> result;
        Bytes command = {0x00, 0xA4, 0x00, 0x00, 0x00};
        bool exhausted = false;
        for (unsigned index = 0; index < 4096; ++index) {
            if (index != 0) restoreParent();
            Response response = transmit(command);
            if (response.sw == 0x6A82) {
                exhausted = true;
                break;
            }
            requireSuccess(response, L"Перечисление файлов Рутокена");
            FileInfo info = parseFcp(response.data);
            if (info.fid == 0) throw AppError(L"FCP не содержит идентификатор файла");
            if (info.type == 1 || info.type == 0x38) result.push_back(info);
            command = selectApdu(0, 2, info.fid, true);
        }
        if (!exhausted) throw AppError(L"Слишком много файлов или цикл в каталогах Рутокена");
        return result;
    }

    Bytes readBinary(std::uint16_t fid, std::uint32_t size, const std::wstring& model) {
        if (size > 0x80FD) throw AppError(L"Файл Рутокена превышает поддерживаемый размер");
        Response selected = selectEf(fid, model);
        FileInfo selectedInfo = parseFcp(selected.data, false);
        if (selectedInfo.hasSize) size = selectedInfo.size;
        if (size > 0x80FD) throw AppError(L"Выбранный файл слишком большой");
        Bytes result;
        result.reserve(size);
        std::uint32_t offset = 0;
        while (offset < size) {
            std::uint32_t chunk = std::min<std::uint32_t>(256, size - offset);
            if (offset < 0x7FFF && offset + chunk > 0x7FFF) chunk = 0x7FFF - offset;
            const std::uint8_t le = chunk == 256 ? 0 : static_cast<std::uint8_t>(chunk);
            Response response = transmit({0x00, 0xB0, static_cast<std::uint8_t>(offset >> 8),
                static_cast<std::uint8_t>(offset & 0xFF), le});
            requireSuccess(response, L"READ BINARY");
            if (response.data.size() != chunk) throw AppError(L"Некорректная длина данных READ BINARY");
            result.insert(result.end(), response.data.begin(), response.data.end());
            offset += chunk;
        }
        return result;
    }

    void verifyUserPin(Bytes pin) {
        if (pin.empty() || pin.size() > 255) throw AppError(L"Недопустимая длина PIN-кода");
        Bytes command = {0x00, 0x20, 0x00, 0x02, static_cast<std::uint8_t>(pin.size())};
        command.insert(command.end(), pin.begin(), pin.end());
        SecureZeroMemory(pin.data(), pin.size());
        Response response = transmit(command, false);
        if (response.sw == 0x6F86) {
            Response logout = transmit({0x80, 0x40, 0x00, 0x00}, false);
            requireSuccess(logout, L"LOGOUT после VERIFY");
            response = transmit(command, false);
        }
        SecureZeroMemory(command.data(), command.size());
        SecureZeroMemory(pin.data(), pin.size());
        if (response.sw == 0x9000) return;
        if ((response.sw & 0xFFF0) == 0x63C0) {
            const unsigned remaining = response.sw & 0x0F;
            throw PinError(L"Неверный PIN-код. Осталось попыток: " + std::to_wstring(remaining) + L".",
                remaining);
        }
        requireSuccess(response, L"VERIFY пользовательского PIN");
    }

    std::wstring detectModel() const {
        std::string printable;
        for (std::uint8_t byte : atr_) {
            printable.push_back(byte >= 0x20 && byte <= 0x7E
                ? static_cast<char>(std::tolower(byte)) : ' ');
        }
        if (printable.find("ecp") != std::string::npos) return L"ecp";
        if (printable.find("lite") != std::string::npos) return L"lite";
        return L"auto";
    }

    static void requireSuccess(const Response& response, const std::wstring& operation) {
        if (response.sw == 0x9000) return;
        wchar_t code[16]{};
        wsprintfW(code, L"%04X", response.sw);
        throw AppError(operation + L" отклонён, SW1/SW2=" + code);
    }

private:
    SCARDCONTEXT context_ = 0;
    SCARDHANDLE handle_ = 0;
    DWORD protocol_ = SCARD_PROTOCOL_UNDEFINED;
    bool transaction_ = false;
    Bytes atr_;

    void readAtr() {
        wchar_t readerName[512]{};
        DWORD readerLength = sizeof(readerName);
        std::uint8_t atr[64]{};
        DWORD atrLength = sizeof(atr);
        DWORD state = 0, protocol = 0;
        checkPcsc(SCardStatusW(handle_, readerName, &readerLength, &state, &protocol, atr, &atrLength),
            L"Не удалось получить состояние Рутокена");
        atr_.assign(atr, atr + atrLength);
    }

    static bool isSelectMismatch(std::uint16_t sw) {
        return sw == 0x6A82 || sw == 0x6A86 || sw == 0x6A88 || sw == 0x6D00;
    }

    static Bytes selectApdu(std::uint8_t p1, std::uint8_t p2, std::uint16_t fid,
        bool responseExpected = false) {
        Bytes command = {0x00, 0xA4, p1, p2, 0x02,
            static_cast<std::uint8_t>(fid >> 8), static_cast<std::uint8_t>(fid & 0xFF)};
        if (responseExpected) command.push_back(0x00);
        return command;
    }

    static bool readTlv(const Bytes& data, size_t& position, std::uint8_t& tag, Bytes& value) {
        if (position + 2 > data.size()) return false;
        tag = data[position++];
        const std::uint8_t first = data[position++];
        size_t length = 0;
        if (first < 0x80) {
            length = first;
        } else {
            const size_t count = first & 0x7F;
            if (count == 0 || count > 2 || position + count > data.size()) return false;
            for (size_t i = 0; i < count; ++i) length = (length << 8) | data[position++];
        }
        if (length > data.size() - position) return false;
        value.assign(data.begin() + static_cast<std::ptrdiff_t>(position),
            data.begin() + static_cast<std::ptrdiff_t>(position + length));
        position += length;
        return true;
    }

    static void parseFcpLevel(const Bytes& data, FileInfo& info, bool requireFields) {
        size_t position = 0;
        while (position < data.size()) {
            std::uint8_t tag = 0;
            Bytes value;
            if (!readTlv(data, position, tag, value)) {
                if (requireFields) throw AppError(L"Повреждён FCP");
                return;
            }
            if (tag == 0x62 || tag == 0x6F) {
                parseFcpLevel(value, info, requireFields);
            } else if (tag == 0x80 && !value.empty() && value.size() <= 4) {
                std::uint32_t size = 0;
                for (std::uint8_t byte : value) size = (size << 8) | byte;
                info.size = size;
                info.hasSize = true;
            } else if (tag == 0x82 && !value.empty()) {
                info.type = value[0];
            } else if (tag == 0x83 && value.size() >= 2) {
                info.fid = static_cast<std::uint16_t>((value[0] << 8) | value[1]);
            }
        }
    }

    static FileInfo parseFcp(const Bytes& data, bool requireFields = true) {
        FileInfo info;
        if (!data.empty()) parseFcpLevel(data, info, requireFields);
        if (requireFields && info.fid == 0) throw AppError(L"FCP не содержит идентификатор файла");
        return info;
    }
};

Bytes pinBytes(std::wstring& pin) {
    if (pin.empty() || pin.size() > 128) throw AppError(L"PIN-код должен содержать от 1 до 128 символов");
    const int size = WideCharToMultiByte(CP_ACP, WC_NO_BEST_FIT_CHARS, pin.data(),
        static_cast<int>(pin.size()), nullptr, 0, nullptr, nullptr);
    if (size <= 0 || size > 255) throw AppError(L"Не удалось преобразовать PIN-код");
    Bytes result(static_cast<size_t>(size));
    WideCharToMultiByte(CP_ACP, WC_NO_BEST_FIT_CHARS, pin.data(), static_cast<int>(pin.size()),
        reinterpret_cast<char*>(result.data()), size, nullptr, nullptr);
    SecureZeroMemory(pin.data(), pin.size() * sizeof(pin[0]));
    return result;
}

void exportTree(Card& card, const fs::path& staging, const std::wstring& model) {
    auto selectPath = [&](const std::vector<std::uint16_t>& path) {
        card.selectMf();
        for (std::uint16_t fid : path) card.selectDf(fid);
    };
    struct Walker {
        Card& card;
        const fs::path& staging;
        const std::wstring& model;
        decltype(selectPath)& selectPath;

        void walk(const std::vector<std::uint16_t>& path, unsigned depth) {
            if (depth > 16) throw AppError(L"Слишком глубокая вложенность каталогов Рутокена");
            selectPath(path);
            std::vector<FileInfo> entries = card.enumerate([&]() { selectPath(path); });
            std::vector<FileInfo> files;
            std::vector<std::uint16_t> folders;
            for (const FileInfo& info : entries) {
                if (info.type == 0x38) folders.push_back(info.fid);
                else if (info.type == 1) files.push_back(info);
            }
            fs::path localDirectory = staging;
            for (std::uint16_t fid : path) localDirectory /= std::to_wstring(fid);
            if (!files.empty()) {
                std::error_code ec;
                fs::create_directories(localDirectory, ec);
                if (ec) throw AppError(L"Не удалось создать временный каталог экспорта");
            }
            for (size_t i = 0; i < files.size(); ++i) {
                const FileInfo& info = files[i];
                const std::wstring savedName = files.size() == 6 ? kContainerNames[i]
                    : std::to_wstring(info.fid);
                writeFile(localDirectory / savedName, card.readBinary(info.fid, info.size, model));
            }
            for (std::uint16_t fid : folders) {
                auto child = path;
                child.push_back(fid);
                walk(child, depth + 1);
            }
        }
    };
    Walker walker{card, staging, model, selectPath};
    walker.walk({}, 0);
}
}

PinError::PinError(std::wstring message, std::optional<unsigned> remainingAttempts)
    : AppError(std::move(message)), remainingAttempts_(remainingAttempts) {}

std::optional<unsigned> PinError::remainingAttempts() const noexcept { return remainingAttempts_; }

std::vector<ReaderInfo> listRutokenReaders() {
    Card card;
    card.establish();
    std::vector<ReaderInfo> result;
    for (const auto& name : card.readers()) {
        std::wstring lower = name;
        std::transform(lower.begin(), lower.end(), lower.begin(),
            [](wchar_t ch) { return static_cast<wchar_t>(std::towlower(ch)); });
        if (lower.find(L"rutoken") != std::wstring::npos || lower.find(L"рутокен") != std::wstring::npos) {
            result.push_back({name});
        }
    }
    return result;
}

bool isContainerDirectory(const fs::path& directory) {
    std::error_code ec;
    if (!fs::is_directory(directory, ec) || ec) return false;
    for (const wchar_t* name : kContainerNames) {
        if (!fs::is_regular_file(directory / name, ec) || ec || fs::file_size(directory / name, ec) == 0 || ec) {
            return false;
        }
    }
    return true;
}

void exportRutokenContainers(const std::wstring& readerName, std::wstring pin,
    const fs::path& outputRoot) {
    Card card;
    card.establish();
    const auto readers = card.readers();
    if (std::find(readers.begin(), readers.end(), readerName) == readers.end()) {
        throw AppError(L"Выбранный Рутокен больше не доступен. Обновите список.");
    }
    card.connect(readerName);
    Bytes encodedPin = pinBytes(pin);
    card.verifyUserPin(std::move(encodedPin));
    SecureZeroMemory(encodedPin.data(), encodedPin.size());

    const std::wstring model = card.detectModel();
    fs::path parent = outputRoot.parent_path();
    if (parent.empty()) parent = fs::current_path();
    TempDirectory temporary(parent, L".tokenexport-read");
    exportTree(card, temporary.path(), model);

    std::map<std::wstring, fs::path> containers;
    std::error_code ec;
    for (fs::recursive_directory_iterator it(temporary.path(), ec), end; !ec && it != end; it.increment(ec)) {
        if (!it->is_directory(ec) || ec || !isContainerDirectory(it->path())) continue;
        const std::wstring leaf = it->path().filename().wstring();
        const auto [existing, inserted] = containers.emplace(leaf, it->path());
        if (!inserted && existing->second != it->path()) {
            throw AppError(L"На токене найдено несколько контейнеров с именем " + leaf);
        }
        it.disable_recursion_pending();
    }
    if (ec) throw AppError(L"Не удалось обработать данные, прочитанные с Рутокена");
    if (containers.empty()) throw AppError(L"На Рутокене не найдено контейнеров из шести KEY-файлов");

    fs::create_directories(outputRoot, ec);
    if (ec) throw AppError(L"Не удалось создать каталог " + pathText(outputRoot));
    for (const auto& [leaf, source] : containers) {
        const fs::path destination = outputRoot / leaf;
        fs::create_directories(destination, ec);
        if (ec) throw AppError(L"Не удалось создать каталог " + pathText(destination));
        for (const wchar_t* name : kContainerNames) {
            writeFile(destination / name, readFile(source / name), true);
        }
    }
}
