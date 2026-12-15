#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <algorithm>
#include <array>
#include <cwctype>
#include <cwchar>
#include <cstdlib>
#include <iterator>
#include <string>
#include <vector>

namespace {
constexpr int kProfileCombo = 8101;
constexpr int kProfileName = 8102;
constexpr int kSave = 8103;
constexpr int kSaveAs = 8104;
constexpr int kRecommended = 8105;
constexpr int kDelete = 8106;
constexpr int kClose = 8107;
constexpr int kFirstEdit = 8200;

struct ScoreField {
    const wchar_t* label;
    const wchar_t* key;
    int fallback;
};
constexpr std::array<ScoreField, 20> kFields{{
    {L"SPF fail", L"spf_fail", 25},
    {L"DKIM fail", L"dkim_fail", 20},
    {L"DMARC fail", L"dmarc_fail", 25},
    {L"From / Return-Path 不一致", L"return_path_mismatch", 10},
    {L"From / Reply-To 不一致", L"reply_to_mismatch", 5},
    {L"ブランド不一致（片方一致）", L"brand_domain_mismatch_single", 30},
    {L"ブランド不一致（両方一致）", L"brand_domain_mismatch_both", 35},
    {L"類似ブランドドメイン", L"brand_lookalike_domain", 15},
    {L"ブランド関連URL不一致", L"brand_url_domain_mismatch", 15},
    {L"アカウント誘導", L"account_lure", 10},
    {L"支払い誘導", L"payment_lure", 10},
    {L"配送・再配達誘導", L"delivery_lure", 10},
    {L"緊急性・期限の強調", L"urgency", 5},
    {L"誘導表現 + URL", L"lure_with_url", 10},
    {L"汎用アカウント/支払い誘導 + URL", L"generic_lure_url", 22},
    {L"操作を促す文言 + URL", L"call_to_action_url", 8},
    {L"IPアドレス直指定URL", L"url_ip_literal", 20},
    {L"Punycode URL", L"url_punycode", 10},
    {L"短縮URL", L"url_shortener", 8},
    {L"URL複数検出", L"url_multiple", 8}
}};

HINSTANCE g_instance = nullptr;
HWND g_window = nullptr;
HWND g_profile = nullptr;
HWND g_name = nullptr;
std::array<HWND, 3> g_thresholds{};
std::array<HWND, kFields.size()> g_weights{};
std::wstring g_ini;
std::wstring g_active = L"Recommended";

HWND make_control(HWND parent, const wchar_t* cls, const wchar_t* text,
                  DWORD style, int x, int y, int w, int h, int id = 0) {
    HWND result = CreateWindowExW(0, cls, text, WS_CHILD | WS_VISIBLE | style,
        x, y, w, h, parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),
        g_instance, nullptr);
    if (result) SendMessageW(result, WM_SETFONT,
        reinterpret_cast<WPARAM>(GetStockObject(DEFAULT_GUI_FONT)), TRUE);
    return result;
}

std::wstring section_for(const std::wstring& name) {
    return L"scoring.profile." + name;
}

bool is_recommended() {
    return g_active == L"Recommended";
}

void set_text(HWND control, int value) {
    const auto text = std::to_wstring(value);
    SetWindowTextW(control, text.c_str());
}

int read_number(HWND control, int fallback) {
    wchar_t value[32]{};
    GetWindowTextW(control, value, static_cast<int>(std::size(value)));
    if (!value[0]) return fallback;
    wchar_t* end = nullptr;
    const long parsed = wcstol(value, &end, 10);
    if (end == value || *end != L'\0') return -1;
    if (parsed < 0 || parsed > 100) return -1;
    return static_cast<int>(parsed);
}

void populate_profiles() {
    SendMessageW(g_profile, CB_RESETCONTENT, 0, 0);
    SendMessageW(g_profile, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Recommended"));
    std::vector<wchar_t> names(32768, L'\0');
    GetPrivateProfileSectionNamesW(names.data(), static_cast<DWORD>(names.size()), g_ini.c_str());
    const std::wstring prefix = L"scoring.profile.";
    for (const wchar_t* p = names.data(); *p; p += wcslen(p) + 1) {
        const std::wstring section(p);
        if (section.compare(0, prefix.size(), prefix) == 0) {
            const auto name = section.substr(prefix.size());
            if (!name.empty() && name != L"Recommended")
                SendMessageW(g_profile, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(name.c_str()));
        }
    }
    const LRESULT count = SendMessageW(g_profile, CB_GETCOUNT, 0, 0);
    for (LRESULT i = 0; i < count; ++i) {
        wchar_t value[80]{};
        SendMessageW(g_profile, CB_GETLBTEXT, static_cast<WPARAM>(i),
                     reinterpret_cast<LPARAM>(value));
        if (g_active == value) {
            SendMessageW(g_profile, CB_SETCURSEL, static_cast<WPARAM>(i), 0);
            return;
        }
    }
    g_active = L"Recommended";
    SendMessageW(g_profile, CB_SETCURSEL, 0, 0);
}

void load_profile(const std::wstring& name) {
    g_active = name.empty() ? L"Recommended" : name;
    const auto section = section_for(g_active);
    const bool recommended = is_recommended();
    const int review = recommended ? 30 :
        GetPrivateProfileIntW(section.c_str(), L"review_threshold", 30, g_ini.c_str());
    const int spam = recommended ? 60 :
        GetPrivateProfileIntW(section.c_str(), L"spam_threshold", 60, g_ini.c_str());
    const int bayes = recommended ? 40 :
        GetPrivateProfileIntW(section.c_str(), L"bayes_max_score", 40, g_ini.c_str());
    set_text(g_thresholds[0], review);
    set_text(g_thresholds[1], spam);
    set_text(g_thresholds[2], bayes);
    for (std::size_t i = 0; i < kFields.size(); ++i) {
        const int value = recommended ? kFields[i].fallback :
            GetPrivateProfileIntW(section.c_str(), kFields[i].key,
                                  kFields[i].fallback, g_ini.c_str());
        set_text(g_weights[i], value);
    }
    SetWindowTextW(g_name, L"");
    const bool custom = !recommended;
    EnableWindow(GetDlgItem(g_window, kDelete), custom);
}

bool read_all(int& review, int& spam, int& bayes,
              std::array<int, kFields.size()>& weights) {
    review = read_number(g_thresholds[0], 30);
    spam = read_number(g_thresholds[1], 60);
    bayes = read_number(g_thresholds[2], 40);
    if (review < 0 || spam < 0 || bayes < 0 || review >= spam) {
        MessageBoxW(g_window,
            L"閾値は0～100で入力し、Review閾値はSpam閾値より小さくしてください。",
            L"判定基準の入力エラー", MB_OK | MB_ICONWARNING);
        return false;
    }
    for (std::size_t i = 0; i < weights.size(); ++i) {
        weights[i] = read_number(g_weights[i], kFields[i].fallback);
        if (weights[i] < 0) {
            MessageBoxW(g_window, L"各ルールの加点は0～100で入力してください。",
                        L"判定基準の入力エラー", MB_OK | MB_ICONWARNING);
            return false;
        }
    }
    return true;
}

bool write_profile(const std::wstring& name, bool activate) {
    int review = 0, spam = 0, bayes = 0;
    std::array<int, kFields.size()> weights{};
    if (!read_all(review, spam, bayes, weights)) return false;
    const auto section = section_for(name);
    bool ok = true;
    auto write = [&](const wchar_t* key, int value) {
        const auto text = std::to_wstring(value);
        ok = WritePrivateProfileStringW(section.c_str(), key, text.c_str(), g_ini.c_str()) != FALSE && ok;
    };
    write(L"review_threshold", review);
    write(L"spam_threshold", spam);
    write(L"bayes_max_score", bayes);
    for (std::size_t i = 0; i < weights.size(); ++i)
        write(kFields[i].key, weights[i]);
    if (activate)
        ok = WritePrivateProfileStringW(L"scoring", L"active_profile",
                                        name.c_str(), g_ini.c_str()) != FALSE && ok;
    if (!ok) MessageBoxW(g_window, L"プロファイルを保存できませんでした。",
                         L"保存エラー", MB_OK | MB_ICONERROR);
    return ok;
}

bool valid_profile_name(const std::wstring& value) {
    if (value.empty() || value.size() > 32) return false;
    std::wstring reserved = value;
    std::transform(reserved.begin(), reserved.end(), reserved.begin(),
        [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
    if (reserved == L"recommended") return false;
    return std::all_of(value.begin(), value.end(), [](wchar_t c) {
        return c >= 0x20 && c != L'[' && c != L']' && c != L'=';
    });
}

void save_as() {
    wchar_t name[64]{};
    GetWindowTextW(g_name, name, static_cast<int>(std::size(name)));
    std::wstring value(name);
    while (!value.empty() && iswspace(value.front())) value.erase(value.begin());
    while (!value.empty() && iswspace(value.back())) value.pop_back();
    if (!valid_profile_name(value)) {
        MessageBoxW(g_window,
            L"プロファイル名は英数字・空白・ハイフン・アンダースコアで32文字以内にしてください。Recommendedは予約名です。",
            L"プロファイル名の確認", MB_OK | MB_ICONWARNING);
        return;
    }
    if (write_profile(value, true)) {
        populate_profiles();
        load_profile(value);
        MessageBoxW(g_window, L"ユーザープロファイルを保存しました。",
                    L"判定基準", MB_OK | MB_ICONINFORMATION);
    }
}

void save_active() {
    if (is_recommended()) {
        MessageBoxW(g_window, L"おすすめ設定は上書きできません。「名前を付けて保存」を使用してください。",
                    L"判定基準", MB_OK | MB_ICONINFORMATION);
        return;
    }
    if (write_profile(g_active, true))
        MessageBoxW(g_window, L"プロファイルを保存しました。Becky!の再起動後に判定へ反映されます。",
                    L"判定基準", MB_OK | MB_ICONINFORMATION);
}

void restore_recommended() {
    g_active = L"Recommended";
    WritePrivateProfileStringW(L"scoring", L"active_profile", L"Recommended", g_ini.c_str());
    populate_profiles();
    load_profile(g_active);
    MessageBoxW(g_window, L"おすすめ設定に戻しました。保存済みのユーザープロファイルは削除されません。",
                L"判定基準", MB_OK | MB_ICONINFORMATION);
}

void delete_profile() {
    if (is_recommended()) return;
    const auto question = L"プロファイル「" + g_active + L"」を削除しますか？";
    if (MessageBoxW(g_window, question.c_str(), L"プロファイル削除",
                    MB_YESNO | MB_ICONQUESTION) != IDYES) return;
    const auto section = section_for(g_active);
    WritePrivateProfileStringW(section.c_str(), nullptr, nullptr, g_ini.c_str());
    restore_recommended();
}

LRESULT CALLBACK proc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
    switch (message) {
    case WM_CREATE: {
        g_window = hwnd;
        make_control(hwnd, L"STATIC", L"プロファイル：", 0, 18, 16, 100, 22);
        g_profile = make_control(hwnd, L"COMBOBOX", L"",
            CBS_DROPDOWNLIST | WS_TABSTOP | WS_VSCROLL, 118, 13, 300, 220, kProfileCombo);
        make_control(hwnd, L"STATIC", L"閾値・Bayes上限（0～100）", 0, 18, 50, 330, 20);
        const wchar_t* threshold_labels[] = {L"Review", L"Spam", L"Bayes最大加点"};
        for (int i = 0; i < 3; ++i) {
            const int x = 18 + i * 240;
            make_control(hwnd, L"STATIC", threshold_labels[i], 0, x, 75, 115, 22);
            g_thresholds[i] = make_control(hwnd, L"EDIT", L"", WS_BORDER | ES_NUMBER | WS_TABSTOP,
                x + 118, 72, 58, 25, kFirstEdit + i);
        }
        make_control(hwnd, L"STATIC", L"ルール別の加点（0～100）", 0, 18, 110, 330, 20);
        for (std::size_t i = 0; i < kFields.size(); ++i) {
            const bool right = i >= 10;
            const int row = static_cast<int>(right ? i - 10 : i);
            const int x = right ? 390 : 18;
            const int y = 140 + row * 36;
            make_control(hwnd, L"STATIC", kFields[i].label, 0, x, y, 270, 22);
            g_weights[i] = make_control(hwnd, L"EDIT", L"", WS_BORDER | ES_NUMBER | WS_TABSTOP,
                x + 274, y - 3, 58, 25, kFirstEdit + 3 + static_cast<int>(i));
        }
        make_control(hwnd, L"STATIC", L"プロファイル名：", 0, 18, 520, 105, 22);
        g_name = make_control(hwnd, L"EDIT", L"", WS_BORDER | ES_AUTOHSCROLL | WS_TABSTOP,
            128, 517, 230, 25, kProfileName);
        make_control(hwnd, L"STATIC", L"選択したプロファイルは「現在の設定を保存」で有効化されます。反映にはBecky!の再起動が必要です。", 0, 18, 545, 710, 18);
        make_control(hwnd, L"BUTTON", L"現在の設定を保存", BS_PUSHBUTTON | WS_TABSTOP,
            18, 570, 145, 30, kSave);
        make_control(hwnd, L"BUTTON", L"名前を付けて保存", BS_PUSHBUTTON | WS_TABSTOP,
            172, 570, 145, 30, kSaveAs);
        make_control(hwnd, L"BUTTON", L"おすすめに戻す", BS_PUSHBUTTON | WS_TABSTOP,
            326, 570, 130, 30, kRecommended);
        make_control(hwnd, L"BUTTON", L"削除", BS_PUSHBUTTON | WS_TABSTOP,
            465, 570, 80, 30, kDelete);
        make_control(hwnd, L"BUTTON", L"閉じる", BS_PUSHBUTTON | WS_TABSTOP,
            650, 570, 80, 30, kClose);
        populate_profiles();
        load_profile(g_active);
        return 0;
    }
    case WM_COMMAND:
        if (LOWORD(wp) == kProfileCombo && HIWORD(wp) == CBN_SELCHANGE) {
            wchar_t name[80]{};
            const LRESULT selected = SendMessageW(g_profile, CB_GETCURSEL, 0, 0);
            if (selected != CB_ERR)
                SendMessageW(g_profile, CB_GETLBTEXT, static_cast<WPARAM>(selected),
                             reinterpret_cast<LPARAM>(name));
            load_profile(name);
            return 0;
        }
        if (LOWORD(wp) == kSave) { save_active(); return 0; }
        if (LOWORD(wp) == kSaveAs) { save_as(); return 0; }
        if (LOWORD(wp) == kRecommended) { restore_recommended(); return 0; }
        if (LOWORD(wp) == kDelete) { delete_profile(); return 0; }
        if (LOWORD(wp) == kClose) { DestroyWindow(hwnd); return 0; }
        break;
    case WM_CLOSE: DestroyWindow(hwnd); return 0;
    case WM_DESTROY: g_window = nullptr; return 0;
    }
    return DefWindowProcW(hwnd, message, wp, lp);
}
} // namespace

void show_scoring_settings(HINSTANCE instance, HWND owner, const std::wstring& directory) {
    if (g_window && IsWindow(g_window)) {
        ShowWindow(g_window, SW_SHOWNORMAL);
        SetForegroundWindow(g_window);
        return;
    }
    g_instance = instance;
    g_ini = directory + L"\\settings.ini";
    const wchar_t class_name[] = L"BeckyAntiSpamScoringSettings";
    static bool registered = false;
    if (!registered) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = proc;
        wc.hInstance = g_instance;
        wc.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
        wc.lpszClassName = class_name;
        if (!RegisterClassExW(&wc) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
            MessageBoxW(owner, L"判定基準画面を登録できませんでした。",
                        L"Becky AntiSpam", MB_OK | MB_ICONERROR);
            return;
        }
        registered = true;
    }
    wchar_t active[64] = L"Recommended";
    GetPrivateProfileStringW(L"scoring", L"active_profile", L"Recommended",
                             active, static_cast<DWORD>(std::size(active)), g_ini.c_str());
    g_active = active;
    g_window = CreateWindowExW(WS_EX_DLGMODALFRAME, class_name,
        L"Becky AntiSpam - 判定基準", WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU,
        CW_USEDEFAULT, CW_USEDEFAULT, 760, 650, owner, nullptr, g_instance, nullptr);
    if (g_window) {
        ShowWindow(g_window, SW_SHOWNORMAL);
        UpdateWindow(g_window);
    }
}
