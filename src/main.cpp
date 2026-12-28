#include "common.h"
#include "container.h"
#include "jacarta_reader.h"
#include "resources.h"
#include "token_reader.h"

#include <commctrl.h>
#include <shobjidl.h>
#include <windowsx.h>
#include <wincrypt.h>

#include <algorithm>
#include <array>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <thread>
#include <vector>

#pragma comment(lib, "comctl32.lib")

namespace {
constexpr int IDC_TAB = 200;
constexpr int IDC_READER_COMBO = 201;
constexpr int IDC_REFRESH = 202;
constexpr int IDC_CONTINUE = 203;
constexpr int IDC_CERTIFICATES = 204;
constexpr int IDC_CONVERT = 205;
constexpr int IDC_STATUS = 206;
constexpr int IDC_READER_LABEL = 207;
constexpr int IDC_SAVE = 209;
constexpr UINT WM_SCAN_FINISHED = WM_APP + 10;
constexpr UINT WM_CONVERT_FINISHED = WM_APP + 20;
constexpr UINT WM_SAVE_FINISHED = WM_APP + 30;

const wchar_t* const kContainerFiles[6] = {
    L"header.key", L"name.key", L"primary.key",
    L"primary2.key", L"masks.key", L"masks2.key"
};

enum class TokenKind { Rutoken, JaCarta };
enum class Operation { Scan, Convert, Save };

struct PageState {
    std::vector<ReaderInfo> readers;
    std::vector<ContainerCertificate> records;
    std::set<std::wstring> selected;
    std::unique_ptr<TempDirectory> staging;
    std::wstring reader;
    std::wstring status;
};

struct OperationResult {
    bool success = false;
    bool wrongPin = false;
    TokenKind kind = TokenKind::Rutoken;
    std::wstring message;
    std::vector<ContainerCertificate> records;
    std::vector<std::wstring> warnings;
    std::unique_ptr<TempDirectory> staging;
};

HWND g_window = nullptr;
HWND g_tab = nullptr;
HWND g_readerLabel = nullptr;
HWND g_readerCombo = nullptr;
HWND g_refresh = nullptr;
HWND g_continue = nullptr;
HWND g_list = nullptr;
HWND g_convert = nullptr;
HWND g_save = nullptr;
HWND g_status = nullptr;
HFONT g_font = nullptr;
PageState g_pages[2];
TokenKind g_activeKind = TokenKind::Rutoken;
std::thread g_worker;
bool g_busy = false;
bool g_populating = false;
int g_dpi = 96;
fs::path g_workRoot;

size_t pageIndex(TokenKind kind) { return kind == TokenKind::JaCarta ? 1 : 0; }
PageState& page(TokenKind kind) { return g_pages[pageIndex(kind)]; }
PageState& activePage() { return page(g_activeKind); }

int scale(int value) { return MulDiv(value, g_dpi, 96); }

void setStatus(const std::wstring& text) {
    activePage().status = text;
    SetWindowTextW(g_status, text.c_str());
}

void setFont(HWND control) {
    SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(g_font), TRUE);
}

HWND createControl(DWORD exStyle, const wchar_t* className, const wchar_t* text, DWORD style,
    int id, HWND parent = nullptr) {
    HWND control = CreateWindowExW(exStyle, className, text, WS_CHILD | style, 0, 0, 0, 0,
        parent ? parent : g_window, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),
        GetModuleHandleW(nullptr), nullptr);
    if (!control) throw AppError(windowsError(GetLastError(), L"Не удалось создать элемент интерфейса"));
    setFont(control);
    return control;
}

void moveControl(HWND control, int x, int y, int width, int height, bool visible = true) {
    MoveWindow(control, scale(x), scale(y), scale(width), scale(height), TRUE);
    ShowWindow(control, visible ? SW_SHOW : SW_HIDE);
}

void layoutWindow() {
    RECT client{};
    GetClientRect(g_window, &client);
    const int width = client.right - client.left;
    const int height = client.bottom - client.top;
    MoveWindow(g_tab, scale(10), scale(10), width - scale(20), height - scale(20), TRUE);
    ShowWindow(g_tab, SW_SHOW);
    const int logicalWidth = MulDiv(width, 96, g_dpi);
    const int logicalHeight = MulDiv(height, 96, g_dpi);
    const bool hasRecords = !activePage().records.empty();

    moveControl(g_readerLabel, 26, 54, 400, 20);
    moveControl(g_readerCombo, 26, 77, std::max(180, logicalWidth - 220), 300);
    moveControl(g_refresh, logicalWidth - 178, 76, 152, 27);
    moveControl(g_continue, 26, 116, 140, 28);
    moveControl(g_list, 26, 157, logicalWidth - 52, std::max(100, logicalHeight - 218));
    moveControl(g_convert, 26, logicalHeight - 49, 200, 30, hasRecords);
    moveControl(g_save, 236, logicalHeight - 49, 120, 30, hasRecords);
    moveControl(g_status, 370, logicalHeight - 44, std::max(180, logicalWidth - 396), 22);
}

std::wstring selectedReader() {
    const int selection = ComboBox_GetCurSel(g_readerCombo);
    if (selection < 0) return {};
    const int length = ComboBox_GetLBTextLen(g_readerCombo, selection);
    if (length <= 0) return {};
    std::wstring result(static_cast<size_t>(length) + 1, L'\0');
    ComboBox_GetLBText(g_readerCombo, selection, result.data());
    result.resize(static_cast<size_t>(length));
    return result;
}

void captureSelection() {
    auto& state = activePage();
    state.selected.clear();
    state.reader = selectedReader();
    const int count = ListView_GetItemCount(g_list);
    for (int i = 0; i < count; ++i) {
        if (!ListView_GetCheckState(g_list, i)) continue;
        LVITEMW item{};
        item.mask = LVIF_PARAM;
        item.iItem = i;
        if (!ListView_GetItem(g_list, &item)) continue;
        const size_t index = static_cast<size_t>(item.lParam);
        if (index < state.records.size()) state.selected.insert(state.records[index].directory.wstring());
    }
}

void updateButtons() {
    EnableWindow(g_tab, !g_busy);
    EnableWindow(g_readerCombo, !g_busy);
    EnableWindow(g_refresh, !g_busy);
    EnableWindow(g_continue, !g_busy && ComboBox_GetCurSel(g_readerCombo) >= 0);
    bool anyChecked = false;
    bool anyConvertible = false;
    const auto& records = activePage().records;
    const int count = ListView_GetItemCount(g_list);
    for (int i = 0; i < count; ++i) {
        if (!ListView_GetCheckState(g_list, i)) continue;
        anyChecked = true;
        LVITEMW item{};
        item.mask = LVIF_PARAM;
        item.iItem = i;
        if (ListView_GetItem(g_list, &item)) {
            const size_t index = static_cast<size_t>(item.lParam);
            if (index < records.size() && records[index].exportability != Exportability::Yes) {
                anyConvertible = true;
            }
        }
    }
    EnableWindow(g_convert, !g_busy && anyConvertible);
    EnableWindow(g_save, !g_busy && anyChecked);
}

std::wstring joinWarnings(const std::vector<std::wstring>& warnings) {
    std::wstring result;
    for (const auto& warning : warnings) {
        if (!result.empty()) result += L"\n\n";
        result += L"• " + warning;
    }
    return result;
}

void inspectOutput(const fs::path& root, OperationResult& result) {
    ContainerProcessor processor(g_workRoot);
    std::error_code ec;
    if (!fs::is_directory(root, ec) || ec) return;
    for (fs::recursive_directory_iterator it(root, ec), end; !ec && it != end; it.increment(ec)) {
        if (!it->is_directory(ec) || ec) continue;
        const std::wstring name = it->path().filename().wstring();
        if (name.size() >= 7 && name.compare(name.size() - 7, 7, L"_backup") == 0) {
            it.disable_recursion_pending();
            continue;
        }
        if (!isContainerDirectory(it->path())) continue;
        try {
            auto records = processor.inspect(it->path());
            std::move(records.begin(), records.end(), std::back_inserter(result.records));
        } catch (const AppError& error) {
            result.warnings.push_back(name + L": " + error.wideWhat());
        }
        it.disable_recursion_pending();
    }
    if (ec) result.warnings.push_back(L"Не удалось полностью просмотреть прочитанные контейнеры");
    std::sort(result.records.begin(), result.records.end(), [](const auto& left, const auto& right) {
        if (left.containerName != right.containerName) return left.containerName < right.containerName;
        return left.purpose < right.purpose;
    });
}

void populateTable() {
    auto& state = activePage();
    g_populating = true;
    ListView_DeleteAllItems(g_list);
    for (size_t index = 0; index < state.records.size(); ++index) {
        const auto& record = state.records[index];
        LVITEMW item{};
        item.mask = LVIF_TEXT | LVIF_PARAM;
        item.iItem = static_cast<int>(index);
        item.pszText = const_cast<wchar_t*>(L"");
        item.lParam = static_cast<LPARAM>(index);
        const int row = ListView_InsertItem(g_list, &item);
        ListView_SetItemText(g_list, row, 1, const_cast<wchar_t*>(record.containerName.c_str()));
        ListView_SetItemText(g_list, row, 2, const_cast<wchar_t*>(record.purpose.c_str()));
        ListView_SetItemText(g_list, row, 3, const_cast<wchar_t*>(record.certificate.subject.c_str()));
        ListView_SetItemText(g_list, row, 4, const_cast<wchar_t*>(record.certificate.fullName.c_str()));
        ListView_SetItemText(g_list, row, 5, const_cast<wchar_t*>(record.certificate.validUntil.c_str()));
        const std::wstring exportability = exportabilityText(record.exportability);
        ListView_SetItemText(g_list, row, 6, const_cast<wchar_t*>(exportability.c_str()));
        ListView_SetCheckState(g_list, row,
            state.selected.find(record.directory.wstring()) != state.selected.end());
    }
    g_populating = false;
    layoutWindow();
    updateButtons();
}

void loadPageControls() {
    auto& state = activePage();
    ComboBox_ResetContent(g_readerCombo);
    for (const auto& reader : state.readers) ComboBox_AddString(g_readerCombo, reader.name.c_str());
    int selection = -1;
    for (size_t i = 0; i < state.readers.size(); ++i) {
        if (state.readers[i].name == state.reader) {
            selection = static_cast<int>(i);
            break;
        }
    }
    if (selection < 0 && !state.readers.empty()) selection = 0;
    ComboBox_SetCurSel(g_readerCombo, selection);
    state.reader = selectedReader();
    SetWindowTextW(g_readerLabel,
        g_activeKind == TokenKind::Rutoken ? L"Доступные Рутокены:" : L"Доступные JaCarta:");
    SetWindowTextW(g_status, state.status.c_str());
    populateTable();
}

void refreshReaders() {
    if (g_busy) return;
    auto& state = activePage();
    state.records.clear();
    state.selected.clear();
    state.staging.reset();
    state.readers.clear();
    state.reader.clear();
    ComboBox_ResetContent(g_readerCombo);
    populateTable();
    try {
        state.readers = g_activeKind == TokenKind::Rutoken ? listRutokenReaders() : listJacartaReaders();
        for (const auto& reader : state.readers) ComboBox_AddString(g_readerCombo, reader.name.c_str());
        if (!state.readers.empty()) {
            ComboBox_SetCurSel(g_readerCombo, 0);
            state.reader = selectedReader();
            setStatus((g_activeKind == TokenKind::Rutoken ? L"Найдено Рутокенов: " : L"Найдено JaCarta: ") +
                std::to_wstring(state.readers.size()));
        } else {
            setStatus(g_activeKind == TokenKind::Rutoken
                ? L"Рутокены не найдены. Подключите токен и нажмите «Обновить»."
                : L"JaCarta не найдена. Подключите токен и нажмите «Обновить».");
        }
    } catch (const AppError& error) {
        setStatus(L"Ошибка поиска токенов");
        MessageBoxW(g_window, error.wideWhat(), L"TokenExport", MB_OK | MB_ICONERROR);
    }
    updateButtons();
}

void switchPage(TokenKind kind) {
    if (g_busy || kind == g_activeKind) return;
    captureSelection();
    g_activeKind = kind;
    loadPageControls();
    if (activePage().readers.empty()) refreshReaders();
}

// PIN извлекается до уничтожения модального диалога.
std::optional<std::wstring> promptPin() {
    struct Context {
        std::wstring pin;
        TokenKind kind = g_activeKind;
    } context;
    const INT_PTR answer = DialogBoxParamW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(IDD_PIN_DIALOG),
        g_window, [](HWND dialog, UINT message, WPARAM wParam, LPARAM lParam) -> INT_PTR {
            if (message == WM_INITDIALOG) {
                SetWindowLongPtrW(dialog, DWLP_USER, lParam);
                const auto* context = reinterpret_cast<const Context*>(lParam);
                SetWindowTextW(dialog, context->kind == TokenKind::JaCarta
                    ? L"PIN-код JaCarta" : L"PIN-код Рутокена");
                SetForegroundWindow(dialog);
                SetFocus(GetDlgItem(dialog, IDC_PIN_EDIT));
                return FALSE;
            }
            if (message != WM_COMMAND) return FALSE;
            auto* context = reinterpret_cast<Context*>(GetWindowLongPtrW(dialog, DWLP_USER));
            if (LOWORD(wParam) == IDOK) {
                const int length = GetWindowTextLengthW(GetDlgItem(dialog, IDC_PIN_EDIT));
                if (length <= 0 || length > 128) {
                    MessageBoxW(dialog, L"PIN-код должен содержать от 1 до 128 символов.",
                        L"TokenExport", MB_OK | MB_ICONWARNING);
                    return TRUE;
                }
                context->pin.resize(static_cast<size_t>(length) + 1);
                GetWindowTextW(GetDlgItem(dialog, IDC_PIN_EDIT), context->pin.data(), length + 1);
                context->pin.resize(static_cast<size_t>(length));
                EndDialog(dialog, IDOK);
                return TRUE;
            }
            if (LOWORD(wParam) == IDCANCEL) {
                EndDialog(dialog, IDCANCEL);
                return TRUE;
            }
            return FALSE;
        }, reinterpret_cast<LPARAM>(&context));
    if (answer != IDOK) return std::nullopt;
    return context.pin;
}

void startScan(std::optional<std::wstring> pin = std::nullopt) {
    if (g_busy) return;
    const std::wstring reader = selectedReader();
    if (reader.empty()) return;
    if (g_worker.joinable()) g_worker.join();
    const TokenKind kind = g_activeKind;
    auto& state = activePage();
    state.records.clear();
    state.selected.clear();
    state.staging.reset();
    state.reader = reader;
    populateTable();
    auto staging = std::make_unique<TempDirectory>(g_workRoot, L".tokenexport-scan");
    g_busy = true;
    setStatus(kind == TokenKind::Rutoken
        ? L"Проверка PIN и чтение контейнеров Рутокена…"
        : L"Проверка PIN и чтение контейнеров JaCarta…");
    updateButtons();
    g_worker = std::thread([kind, reader, pin = std::move(pin), staging = std::move(staging)]() mutable {
        auto result = std::make_unique<OperationResult>();
        result->kind = kind;
        try {
            if (kind == TokenKind::Rutoken) {
                exportRutokenContainers(reader, std::move(*pin), staging->path());
            } else {
                readJacartaContainers(reader, std::move(*pin), staging->path());
            }
            inspectOutput(staging->path(), *result);
            if (result->records.empty()) throw AppError(L"На токене не найдено читаемых контейнеров ГОСТ");
            result->success = true;
            result->staging = std::move(staging);
            result->message = L"Найдено сертификатов: " + std::to_wstring(result->records.size()) + L".";
        } catch (const PinError& error) {
            result->wrongPin = true;
            result->message = error.wideWhat();
        } catch (const AppError& error) {
            result->message = error.wideWhat();
        } catch (...) {
            result->message = L"Неизвестная ошибка при чтении токена";
        }
        PostMessageW(g_window, WM_SCAN_FINISHED, 0, reinterpret_cast<LPARAM>(result.release()));
    });
    g_worker.detach();
}

void continueScan() {
    if (g_busy || ComboBox_GetCurSel(g_readerCombo) < 0) return;
    if (g_activeKind == TokenKind::JaCarta) {
        auto pin = promptPin();
        if (pin) startScan(std::move(pin));
        return;
    }
    const int answer = MessageBoxW(g_window,
        L"Попробовать PIN-код по умолчанию 12345678?\n\nНеверный PIN расходует попытку и может заблокировать токен.",
        L"PIN-код Рутокена", MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON1);
    std::optional<std::wstring> pin;
    if (answer == IDYES) pin = L"12345678";
    else if (answer == IDNO) pin = promptPin();
    if (pin) startScan(std::move(pin));
}

std::vector<fs::path> selectedContainers(bool onlyNonExportable) {
    std::map<std::wstring, fs::path> selected;
    const auto& records = activePage().records;
    const int count = ListView_GetItemCount(g_list);
    for (int i = 0; i < count; ++i) {
        if (!ListView_GetCheckState(g_list, i)) continue;
        LVITEMW item{};
        item.mask = LVIF_PARAM;
        item.iItem = i;
        if (!ListView_GetItem(g_list, &item)) continue;
        const size_t index = static_cast<size_t>(item.lParam);
        if (index >= records.size()) continue;
        if (onlyNonExportable && records[index].exportability == Exportability::Yes) continue;
        selected.emplace(records[index].directory.wstring(), records[index].directory);
    }
    std::vector<fs::path> result;
    for (const auto& [name, path] : selected) {
        (void)name;
        result.push_back(path);
    }
    return result;
}

void convertSelected() {
    if (g_busy) return;
    const auto containers = selectedContainers(true);
    if (containers.empty()) {
        MessageBoxW(g_window, L"Выберите хотя бы один контейнер, который ещё не является экспортируемым.",
            L"TokenExport", MB_OK | MB_ICONINFORMATION);
        return;
    }
    if (MessageBoxW(g_window,
        L"Резервные копии будут созданы во временном хранилище. После изменения используйте «Сохранить», чтобы записать выбранные контейнеры в каталог. Продолжить?",
        L"Сделать экспортируемыми", MB_YESNO | MB_ICONQUESTION) != IDYES) {
        return;
    }
    captureSelection();
    if (g_worker.joinable()) g_worker.join();
    const TokenKind kind = g_activeKind;
    const fs::path root = activePage().staging->path();
    g_busy = true;
    setStatus(L"Создание резервных копий и изменение выбранных контейнеров…");
    updateButtons();
    g_worker = std::thread([kind, root, containers]() {
        auto result = std::make_unique<OperationResult>();
        result->kind = kind;
        unsigned converted = 0;
        try {
            ContainerProcessor processor(g_workRoot);
            for (const auto& directory : containers) {
                try {
                    processor.makeExportable(directory);
                    ++converted;
                } catch (const AppError& error) {
                    result->warnings.push_back(directory.filename().wstring() + L": " + error.wideWhat());
                }
            }
            inspectOutput(root, *result);
            result->success = true;
            result->message = L"Изменено контейнеров: " + std::to_wstring(converted) + L" из " +
                std::to_wstring(containers.size()) + L".";
        } catch (const AppError& error) {
            result->message = error.wideWhat();
        } catch (...) {
            result->message = L"Неизвестная ошибка при изменении контейнеров";
        }
        PostMessageW(g_window, WM_CONVERT_FINISHED, 0, reinterpret_cast<LPARAM>(result.release()));
    });
    g_worker.detach();
}

std::optional<fs::path> chooseDirectory() {
    IFileOpenDialog* dialog = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER,
        IID_PPV_ARGS(&dialog));
    if (FAILED(hr)) throw AppError(windowsError(static_cast<DWORD>(hr), L"Не удалось открыть выбор каталога"));
    DWORD options = 0;
    dialog->GetOptions(&options);
    dialog->SetOptions(options | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
    dialog->SetTitle(L"Выберите каталог для сохранения контейнеров");
    hr = dialog->Show(g_window);
    if (hr == HRESULT_FROM_WIN32(ERROR_CANCELLED)) {
        dialog->Release();
        return std::nullopt;
    }
    if (FAILED(hr)) {
        dialog->Release();
        throw AppError(windowsError(static_cast<DWORD>(hr), L"Не удалось показать выбор каталога"));
    }
    IShellItem* item = nullptr;
    hr = dialog->GetResult(&item);
    dialog->Release();
    if (FAILED(hr)) throw AppError(windowsError(static_cast<DWORD>(hr), L"Каталог не выбран"));
    PWSTR value = nullptr;
    hr = item->GetDisplayName(SIGDN_FILESYSPATH, &value);
    item->Release();
    if (FAILED(hr) || !value) {
        throw AppError(windowsError(static_cast<DWORD>(hr), L"Не удалось получить путь к каталогу"));
    }
    fs::path result(value);
    CoTaskMemFree(value);
    return result;
}

void saveContainer(const fs::path& source, const fs::path& destinationRoot) {
    const fs::path destination = destinationRoot / source.filename();
    std::error_code ec;
    if (fs::exists(destination, ec)) {
        throw AppError(L"Каталог уже существует; перезапись запрещена: " + pathText(destination));
    }
    if (!fs::create_directories(destination, ec) || ec) {
        throw AppError(windowsError(ec.value(), L"Не удалось создать каталог " + pathText(destination)));
    }
    try {
        for (const wchar_t* name : kContainerFiles) {
            writeFile(destination / name, readFile(source / name));
        }
    } catch (...) {
        fs::remove_all(destination, ec);
        throw;
    }
}

void saveSelected() {
    if (g_busy) return;
    const auto containers = selectedContainers(false);
    if (containers.empty()) {
        MessageBoxW(g_window, L"Выберите хотя бы один контейнер для сохранения.",
            L"TokenExport", MB_OK | MB_ICONINFORMATION);
        return;
    }
    const auto destination = chooseDirectory();
    if (!destination) return;
    captureSelection();
    if (g_worker.joinable()) g_worker.join();
    const TokenKind kind = g_activeKind;
    g_busy = true;
    setStatus(L"Сохранение выбранных контейнеров…");
    updateButtons();
    g_worker = std::thread([kind, destination = *destination, containers]() {
        auto result = std::make_unique<OperationResult>();
        result->kind = kind;
        unsigned saved = 0;
        for (const auto& source : containers) {
            try {
                saveContainer(source, destination);
                ++saved;
            } catch (const AppError& error) {
                result->warnings.push_back(source.filename().wstring() + L": " + error.wideWhat());
            } catch (...) {
                result->warnings.push_back(source.filename().wstring() + L": неизвестная ошибка сохранения");
            }
        }
        result->success = true;
        result->message = L"Сохранено контейнеров: " + std::to_wstring(saved) + L" из " +
            std::to_wstring(containers.size()) + L". Каталог: " + pathText(destination);
        PostMessageW(g_window, WM_SAVE_FINISHED, 0, reinterpret_cast<LPARAM>(result.release()));
    });
    g_worker.detach();
}

void finishOperation(std::unique_ptr<OperationResult> result, Operation operation) {
    g_busy = false;
    auto& state = page(result->kind);
    if (result->success) {
        if (operation == Operation::Scan) {
            state.records = std::move(result->records);
            state.staging = std::move(result->staging);
            state.selected.clear();
        } else if (operation == Operation::Convert) {
            state.records = std::move(result->records);
        }
        state.status = result->message;
        if (result->kind == g_activeKind) {
            SetWindowTextW(g_status, state.status.c_str());
            populateTable();
        }
        if (!result->warnings.empty()) {
            MessageBoxW(g_window, (result->message + L"\n\nПредупреждения:\n" +
                joinWarnings(result->warnings)).c_str(), L"TokenExport", MB_OK | MB_ICONWARNING);
        } else if (operation != Operation::Scan) {
            MessageBoxW(g_window, result->message.c_str(), L"TokenExport", MB_OK | MB_ICONINFORMATION);
        }
    } else {
        state.status = result->wrongPin ? L"Неверный PIN-код" : L"Операция не выполнена";
        if (result->kind == g_activeKind) SetWindowTextW(g_status, state.status.c_str());
        MessageBoxW(g_window, result->message.c_str(), L"TokenExport", MB_OK | MB_ICONERROR);
        if (result->wrongPin && result->kind == g_activeKind) {
            auto pin = promptPin();
            if (pin) startScan(std::move(pin));
        }
    }
    layoutWindow();
    updateButtons();
}

LRESULT CALLBACK windowProc(HWND window, UINT message, WPARAM wParam, LPARAM lParam) {
    switch (message) {
    case WM_CREATE:
        try {
            g_window = window;
            g_dpi = static_cast<int>(GetDpiForWindow(window));
            g_font = CreateFontW(-MulDiv(9, g_dpi, 72), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
            g_tab = createControl(0, WC_TABCONTROLW, L"", 0, IDC_TAB);
            TCITEMW tab{};
            tab.mask = TCIF_TEXT;
            tab.pszText = const_cast<wchar_t*>(L"Рутокен");
            TabCtrl_InsertItem(g_tab, 0, &tab);
            tab.pszText = const_cast<wchar_t*>(L"JaCarta");
            TabCtrl_InsertItem(g_tab, 1, &tab);
            g_readerLabel = createControl(0, WC_STATICW, L"Доступные Рутокены:", 0, IDC_READER_LABEL);
            g_readerCombo = createControl(0, WC_COMBOBOXW, L"", CBS_DROPDOWNLIST | WS_VSCROLL,
                IDC_READER_COMBO);
            g_refresh = createControl(0, WC_BUTTONW, L"Обновить", 0, IDC_REFRESH);
            g_continue = createControl(0, WC_BUTTONW, L"Продолжить", BS_DEFPUSHBUTTON, IDC_CONTINUE);
            g_list = createControl(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
                LVS_REPORT | LVS_SHOWSELALWAYS | LVS_SINGLESEL, IDC_CERTIFICATES);
            ListView_SetExtendedListViewStyle(g_list, LVS_EX_CHECKBOXES | LVS_EX_FULLROWSELECT |
                LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER | LVS_EX_LABELTIP);
            const std::vector<std::pair<const wchar_t*, int>> columns = {
                {L"", 34}, {L"Контейнер", 100}, {L"Назначение", 120}, {L"Subject", 360},
                {L"ФИО", 220}, {L"Действует до", 135}, {L"Экспортируемый?", 120}
            };
            for (size_t i = 0; i < columns.size(); ++i) {
                LVCOLUMNW column{};
                column.mask = LVCF_TEXT | LVCF_WIDTH;
                column.pszText = const_cast<wchar_t*>(columns[i].first);
                column.cx = scale(columns[i].second);
                ListView_InsertColumn(g_list, static_cast<int>(i), &column);
            }
            g_convert = createControl(0, WC_BUTTONW, L"Сделать экспортируемыми", 0, IDC_CONVERT);
            g_save = createControl(0, WC_BUTTONW, L"Сохранить", 0, IDC_SAVE);
            g_status = createControl(0, WC_STATICW, L"", SS_PATHELLIPSIS, IDC_STATUS);
            layoutWindow();
            refreshReaders();
            return 0;
        } catch (const AppError& error) {
            MessageBoxW(window, error.wideWhat(), L"TokenExport", MB_OK | MB_ICONERROR);
            return -1;
        }
    case WM_SIZE:
        if (g_tab) layoutWindow();
        return 0;
    case WM_DPICHANGED: {
        g_dpi = HIWORD(wParam);
        const RECT* suggested = reinterpret_cast<const RECT*>(lParam);
        SetWindowPos(window, nullptr, suggested->left, suggested->top,
            suggested->right - suggested->left, suggested->bottom - suggested->top, SWP_NOZORDER);
        return 0;
    }
    case WM_NOTIFY: {
        const auto* header = reinterpret_cast<const NMHDR*>(lParam);
        if (header->hwndFrom == g_tab && header->code == TCN_SELCHANGE) {
            switchPage(TabCtrl_GetCurSel(g_tab) == 1 ? TokenKind::JaCarta : TokenKind::Rutoken);
            return 0;
        }
        if (header->hwndFrom == g_list && header->code == LVN_ITEMCHANGED && !g_populating) {
            captureSelection();
            updateButtons();
        }
        break;
    }
    case WM_COMMAND:
        switch (LOWORD(wParam)) {
        case IDC_REFRESH: refreshReaders(); return 0;
        case IDC_CONTINUE: continueScan(); return 0;
        case IDC_CONVERT: convertSelected(); return 0;
        case IDC_SAVE: saveSelected(); return 0;
        case IDC_READER_COMBO:
            activePage().reader = selectedReader();
            updateButtons();
            return 0;
        }
        break;
    case WM_SCAN_FINISHED:
        finishOperation(std::unique_ptr<OperationResult>(reinterpret_cast<OperationResult*>(lParam)), Operation::Scan);
        return 0;
    case WM_CONVERT_FINISHED:
        finishOperation(std::unique_ptr<OperationResult>(reinterpret_cast<OperationResult*>(lParam)), Operation::Convert);
        return 0;
    case WM_SAVE_FINISHED:
        finishOperation(std::unique_ptr<OperationResult>(reinterpret_cast<OperationResult*>(lParam)), Operation::Save);
        return 0;
    case WM_CLOSE:
        if (g_busy) {
            MessageBoxW(window, L"Дождитесь завершения текущей операции.", L"TokenExport",
                MB_OK | MB_ICONINFORMATION);
            return 0;
        }
        DestroyWindow(window);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(window, message, wParam, lParam);
}
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int show) {
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    INITCOMMONCONTROLSEX controls{};
    controls.dwSize = sizeof(controls);
    controls.dwICC = ICC_TAB_CLASSES | ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&controls);

    const HRESULT com = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    if (FAILED(com)) {
        MessageBoxW(nullptr, L"Не удалось инициализировать COM", L"TokenExport", MB_OK | MB_ICONERROR);
        return 1;
    }
    try {
        g_workRoot = fs::current_path();
        WNDCLASSEXW windowClass{};
        windowClass.cbSize = sizeof(windowClass);
        windowClass.lpfnWndProc = windowProc;
        windowClass.hInstance = instance;
        windowClass.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        windowClass.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
        windowClass.lpszClassName = L"TokenExportMainWindow";
        windowClass.hIcon = static_cast<HICON>(LoadImageW(instance, MAKEINTRESOURCEW(IDI_APP_ICON),
            IMAGE_ICON, GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON), LR_DEFAULTCOLOR));
        windowClass.hIconSm = static_cast<HICON>(LoadImageW(instance, MAKEINTRESOURCEW(IDI_APP_ICON),
            IMAGE_ICON, GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR));
        if (!RegisterClassExW(&windowClass)) {
            throw AppError(windowsError(GetLastError(), L"Не удалось зарегистрировать окно"));
        }
        HWND window = CreateWindowExW(0, windowClass.lpszClassName, L"TokenExport",
            WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 1180, 720,
            nullptr, nullptr, instance, nullptr);
        if (!window) {
            CoUninitialize();
            return 1;
        }
        ShowWindow(window, show);
        UpdateWindow(window);
        MSG message{};
        while (GetMessageW(&message, nullptr, 0, 0) > 0) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
        if (g_worker.joinable()) g_worker.join();
        if (g_font) DeleteObject(g_font);
        CoUninitialize();
        return static_cast<int>(message.wParam);
    } catch (const AppError& error) {
        MessageBoxW(nullptr, error.wideWhat(), L"TokenExport", MB_OK | MB_ICONERROR);
        CoUninitialize();
        return 1;
    }
}
