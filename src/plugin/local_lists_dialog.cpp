#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "sqlite_store.hpp"

#include <filesystem>
#include <memory>
#include <string>
#include <vector>

namespace {
constexpr int kTypeId = 8201;
constexpr int kValueId = 8202;
constexpr int kNoteId = 8203;
constexpr int kListId = 8204;
constexpr int kAddId = 8205;
constexpr int kDeleteId = 8206;
constexpr int kCloseId = 8207;

HINSTANCE g_instance = nullptr;
HWND g_dialog = nullptr;
HWND g_type = nullptr;
HWND g_value = nullptr;
HWND g_note = nullptr;
HWND g_list = nullptr;
std::unique_ptr<beckyas::SqliteStore> g_store;
std::vector<beckyas::LocalListEntry> g_entries;

constexpr const wchar_t* kTypeNames[] = {
    L"安心する差出人", L"安心するドメイン", L"迷惑な差出人",
    L"迷惑なドメイン", L"悪性URLドメイン"
};

std::string wide_to_utf8(const std::wstring& value) {
    if (value.empty()) return {};
    const int size = WideCharToMultiByte(CP_UTF8, 0, value.data(),
        static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (size <= 0) return {};
    std::string result(static_cast<std::size_t>(size), '\0');
    if (WideCharToMultiByte(CP_UTF8, 0, value.data(),
        static_cast<int>(value.size()), result.data(), size, nullptr, nullptr) <= 0)
        return {};
    return result;
}

std::wstring utf8_to_wide(const std::string& value) {
    if (value.empty()) return {};
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
        value.data(), static_cast<int>(value.size()), nullptr, 0);
    if (size <= 0) return L"(文字列を表示できません)";
    std::wstring result(static_cast<std::size_t>(size), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
        value.data(), static_cast<int>(value.size()), result.data(), size) <= 0)
        return L"(文字列を表示できません)";
    return result;
}

HWND make_control(HWND parent, const wchar_t* cls, const wchar_t* text,
                  DWORD style, int x, int y, int width, int height, int id = 0) {
    HWND control = CreateWindowExW(0, cls, text, WS_CHILD | WS_VISIBLE | style,
        x, y, width, height, parent,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), g_instance, nullptr);
    if (control)
        SendMessageW(control, WM_SETFONT,
            reinterpret_cast<WPARAM>(GetStockObject(DEFAULT_GUI_FONT)), TRUE);
    return control;
}

void refresh_list() {
    if (!g_store || !g_list) return;
    std::string error;
    if (!g_store->get_local_list_entries(g_entries, &error)) {
        MessageBoxW(g_dialog, utf8_to_wide(error).c_str(),
            L"ローカルリスト", MB_OK | MB_ICONERROR);
        return;
    }
    SendMessageW(g_list, LB_RESETCONTENT, 0, 0);
    for (const auto& entry : g_entries) {
        const auto type = static_cast<int>(entry.type);
        const wchar_t* type_name = type >= 0 && type < 5 ? kTypeNames[type] : L"不明";
        std::wstring row = type_name;
        row += L"  |  ";
        row += utf8_to_wide(entry.value);
        if (!entry.note.empty()) {
            row += L"  |  ";
            row += utf8_to_wide(entry.note);
        }
        const LRESULT index = SendMessageW(g_list, LB_ADDSTRING, 0,
            reinterpret_cast<LPARAM>(row.c_str()));
        if (index != LB_ERR && index != LB_ERRSPACE)
            SendMessageW(g_list, LB_SETITEMDATA, static_cast<WPARAM>(index),
                static_cast<LPARAM>(&entry - g_entries.data()));
    }
}

void add_entry() {
    const int type = static_cast<int>(SendMessageW(g_type, CB_GETCURSEL, 0, 0));
    if (type < 0 || type > 4) return;
    const int value_length = GetWindowTextLengthW(g_value);
    const int note_length = GetWindowTextLengthW(g_note);
    if (value_length <= 0) {
        MessageBoxW(g_dialog, L"登録する値を入力してください。",
            L"入力内容の確認", MB_OK | MB_ICONWARNING);
        return;
    }
    std::wstring value(static_cast<std::size_t>(value_length) + 1, L'\0');
    std::wstring note(static_cast<std::size_t>(note_length) + 1, L'\0');
    GetWindowTextW(g_value, value.data(), value_length + 1);
    GetWindowTextW(g_note, note.data(), note_length + 1);
    value.resize(static_cast<std::size_t>(value_length));
    note.resize(static_cast<std::size_t>(note_length));

    std::string error;
    if (!g_store->add_local_list_entry(
        static_cast<beckyas::LocalListType>(type),
        wide_to_utf8(value), wide_to_utf8(note), &error)) {
        MessageBoxW(g_dialog, utf8_to_wide(error).c_str(),
            L"登録できません", MB_OK | MB_ICONWARNING);
        return;
    }
    SetWindowTextW(g_value, L"");
    SetWindowTextW(g_note, L"");
    refresh_list();
}

void delete_entry() {
    const LRESULT selected = SendMessageW(g_list, LB_GETCURSEL, 0, 0);
    if (selected == LB_ERR) {
        MessageBoxW(g_dialog, L"削除する項目を選択してください。",
            L"ローカルリスト", MB_OK | MB_ICONINFORMATION);
        return;
    }
    const LRESULT item = SendMessageW(g_list, LB_GETITEMDATA,
        static_cast<WPARAM>(selected), 0);
    if (item == LB_ERR || item < 0 ||
        static_cast<std::size_t>(item) >= g_entries.size()) return;
    const auto entry = g_entries[static_cast<std::size_t>(item)];
    std::string error;
    if (!g_store->remove_local_list_entry(entry.type, entry.value, &error)) {
        MessageBoxW(g_dialog, utf8_to_wide(error).c_str(),
            L"削除できません", MB_OK | MB_ICONERROR);
        return;
    }
    refresh_list();
}

LRESULT CALLBACK list_dialog_proc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
    switch (message) {
    case WM_CREATE:
        make_control(hwnd, L"STATIC", L"リストの種類：", 0, 16, 16, 100, 22);
        g_type = make_control(hwnd, L"COMBOBOX", L"",
            CBS_DROPDOWNLIST | WS_TABSTOP | WS_VSCROLL, 120, 12, 460, 140, kTypeId);
        for (const auto* name : kTypeNames)
            SendMessageW(g_type, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(name));
        SendMessageW(g_type, CB_SETCURSEL, 2, 0);
        make_control(hwnd, L"STATIC", L"値：", 0, 16, 48, 100, 22);
        g_value = make_control(hwnd, L"EDIT", L"",
            WS_BORDER | ES_AUTOHSCROLL | WS_TABSTOP, 120, 44, 460, 24, kValueId);
        make_control(hwnd, L"STATIC", L"メモ（任意）：", 0, 16, 80, 100, 22);
        g_note = make_control(hwnd, L"EDIT", L"",
            WS_BORDER | ES_AUTOHSCROLL | WS_TABSTOP, 120, 76, 460, 24, kNoteId);
        make_control(hwnd, L"STATIC", L"登録済みリスト：", 0, 16, 112, 160, 22);
        g_list = make_control(hwnd, L"LISTBOX", L"",
            WS_BORDER | WS_VSCROLL | WS_HSCROLL | LBS_NOTIFY | LBS_NOINTEGRALHEIGHT | WS_TABSTOP,
            16, 136, 564, 220, kListId);
        make_control(hwnd, L"BUTTON", L"登録 / 更新", BS_PUSHBUTTON | WS_TABSTOP,
            16, 372, 110, 28, kAddId);
        make_control(hwnd, L"BUTTON", L"選択項目を削除", BS_PUSHBUTTON | WS_TABSTOP,
            136, 372, 130, 28, kDeleteId);
        make_control(hwnd, L"BUTTON", L"閉じる", BS_PUSHBUTTON | WS_TABSTOP,
            470, 372, 110, 28, kCloseId);
        refresh_list();
        return 0;
    case WM_COMMAND:
        if (LOWORD(wp) == kAddId) { add_entry(); return 0; }
        if (LOWORD(wp) == kDeleteId) { delete_entry(); return 0; }
        if (LOWORD(wp) == kCloseId) { DestroyWindow(hwnd); return 0; }
        if (LOWORD(wp) == kListId && HIWORD(wp) == LBN_DBLCLK) {
            const LRESULT selected = SendMessageW(g_list, LB_GETCURSEL, 0, 0);
            if (selected != LB_ERR) {
                const LRESULT item = SendMessageW(g_list, LB_GETITEMDATA,
                    static_cast<WPARAM>(selected), 0);
                if (item != LB_ERR && item >= 0 &&
                    static_cast<std::size_t>(item) < g_entries.size()) {
                    const auto& entry = g_entries[static_cast<std::size_t>(item)];
                    SendMessageW(g_type, CB_SETCURSEL,
                        static_cast<WPARAM>(entry.type), 0);
                    SetWindowTextW(g_value, utf8_to_wide(entry.value).c_str());
                    SetWindowTextW(g_note, utf8_to_wide(entry.note).c_str());
                }
            }
            return 0;
        }
        break;
    case WM_CLOSE:
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        g_dialog = nullptr;
        g_type = g_value = g_note = g_list = nullptr;
        g_store.reset();
        g_entries.clear();
        return 0;
    }
    return DefWindowProcW(hwnd, message, wp, lp);
}
} // namespace

void show_local_lists(HINSTANCE instance, HWND owner, const std::wstring& directory) {
    if (g_dialog && IsWindow(g_dialog)) {
        ShowWindow(g_dialog, SW_SHOWNORMAL);
        SetForegroundWindow(g_dialog);
        return;
    }
    g_instance = instance;
    const auto database_path = std::filesystem::path(directory) / L"training.sqlite3";
    const int needed = WideCharToMultiByte(CP_UTF8, 0, database_path.c_str(), -1,
        nullptr, 0, nullptr, nullptr);
    if (needed <= 1) {
        MessageBoxW(owner, L"データベースのパスを変換できません。",
            L"ローカルリスト", MB_OK | MB_ICONERROR);
        return;
    }
    std::string path(static_cast<std::size_t>(needed), '\0');
    if (WideCharToMultiByte(CP_UTF8, 0, database_path.c_str(), -1,
        path.data(), needed, nullptr, nullptr) <= 0) {
        MessageBoxW(owner, L"データベースのパスを変換できません。",
            L"ローカルリスト", MB_OK | MB_ICONERROR);
        return;
    }
    path.pop_back();
    g_store = std::make_unique<beckyas::SqliteStore>(path);
    std::string error;
    if (!g_store->open(&error)) {
        MessageBoxW(owner, utf8_to_wide(error).c_str(),
            L"データベースを開けません", MB_OK | MB_ICONERROR);
        g_store.reset();
        return;
    }

    const wchar_t class_name[] = L"BeckyAntiSpamLocalListsDialog";
    static bool registered = false;
    if (!registered) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = list_dialog_proc;
        wc.hInstance = instance;
        wc.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
        wc.lpszClassName = class_name;
        if (!RegisterClassExW(&wc) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
            MessageBoxW(owner, L"ローカルリスト画面を登録できません。",
                L"Becky AntiSpam", MB_OK | MB_ICONERROR);
            g_store.reset();
            return;
        }
        registered = true;
    }
    g_dialog = CreateWindowExW(WS_EX_DLGMODALFRAME, class_name,
        L"Becky AntiSpam - ローカルリスト管理",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU,
        CW_USEDEFAULT, CW_USEDEFAULT, 620, 450,
        owner, nullptr, instance, nullptr);
    if (!g_dialog) {
        MessageBoxW(owner, L"ローカルリスト画面を作成できません。",
            L"Becky AntiSpam", MB_OK | MB_ICONERROR);
        g_store.reset();
        return;
    }
    ShowWindow(g_dialog, SW_SHOWNORMAL);
    UpdateWindow(g_dialog);
}
