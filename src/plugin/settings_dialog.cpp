#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <string>
#include <shellapi.h>

#include <string>
#include <filesystem>
#include <cwctype>
#include <vector>
#include <wincrypt.h>
#include "data_paths.hpp"

void show_scoring_settings(HINSTANCE instance, HWND owner, const std::wstring& directory);
void show_local_lists(HINSTANCE instance, HWND owner, const std::wstring& directory);

namespace {
constexpr int kLogId = 7101, kTestId = 7102, kSaveId = 7103, kCloseId = 7104;
constexpr int kFolderId = 7105, kMigrationId = 7108, kHamKeyId = 7109, kSpamKeyId = 7110;
constexpr int kHeaderId = 7111, kSpfId = 7112, kDkimId = 7113, kDmarcId = 7114;
constexpr int kReceivedId = 7115, kIdentityId = 7116, kIpDbId = 7117, kDomainDbId = 7118;
constexpr int kDbTypeId = 7119, kDqsKeyId = 7120, kLocalDbId = 7121, kAuthservId = 7122, kScoringId = 7123, kLocalListsId = 7125;

HINSTANCE g_plugin_instance = nullptr;
volatile LONG g_create_stage = 0; // 0=before WM_NCCREATE, 1=WM_NCCREATE, 2=WM_CREATE, 3=WM_CREATE completed
HWND g_window = nullptr, g_log = nullptr, g_test = nullptr, g_ham_key = nullptr, g_spam_key = nullptr;
HWND g_header = nullptr, g_spf = nullptr, g_dkim = nullptr, g_dmarc = nullptr, g_received = nullptr;
HWND g_identity = nullptr, g_ip_db = nullptr, g_domain_db = nullptr, g_db_type = nullptr;
HWND g_dqs_key = nullptr, g_local_db = nullptr, g_authserv = nullptr, g_received_by = nullptr;
std::wstring g_dir, g_ini;

void font(HWND h) {
    if (h) SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(GetStockObject(DEFAULT_GUI_FONT)), TRUE);
}
HWND control(HWND parent, const wchar_t* cls, const wchar_t* text, DWORD style,
             int x, int y, int w, int h, int id = 0) {
    HWND v = CreateWindowExW(0, cls, text, WS_CHILD | WS_VISIBLE | style,
        x, y, w, h, parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),
        g_plugin_instance, nullptr);
    font(v); return v;
}
bool paths() {
    std::filesystem::path directory; std::wstring error;
    if (!beckyas::plugin::prepare_data_directory(directory, &error)) {
        MessageBoxW(nullptr, error.c_str(), L"Becky AntiSpam", MB_OK | MB_ICONERROR); return false;
    }
    g_dir = directory.wstring(); g_ini = g_dir + L"\\settings.ini"; return true;
}
void check(HWND h, const wchar_t* section, const wchar_t* key, int fallback) {
    SendMessageW(h, BM_SETCHECK, GetPrivateProfileIntW(section, key, fallback, g_ini.c_str()) ? BST_CHECKED : BST_UNCHECKED, 0);
}
bool checked(HWND h) { return SendMessageW(h, BM_GETCHECK, 0, 0) == BST_CHECKED; }
std::wstring hex_encode(const BYTE* data, DWORD size) {
    static constexpr wchar_t digits[]=L"0123456789ABCDEF";
    std::wstring out; out.reserve(size*2);
    for(DWORD i=0;i<size;++i){out.push_back(digits[data[i]>>4]);out.push_back(digits[data[i]&15]);}
    return out;
}
bool hex_decode(const std::wstring& value,std::vector<BYTE>& out) {
    if(value.empty() || value.size()%2) return false;
    auto nibble=[](wchar_t c)->int{if(c>=L'0'&&c<=L'9')return c-L'0';if(c>=L'a'&&c<=L'f')return c-L'a'+10;if(c>=L'A'&&c<=L'F')return c-L'A'+10;return -1;};
    out.clear();out.reserve(value.size()/2);
    for(std::size_t i=0;i<value.size();i+=2){int a=nibble(value[i]),b=nibble(value[i+1]);if(a<0||b<0)return false;out.push_back(static_cast<BYTE>((a<<4)|b));}
    return true;
}
std::wstring protect_key(const wchar_t* plain) {
    if(!plain||!*plain)return {};
    DATA_BLOB input{static_cast<DWORD>((wcslen(plain)+1)*sizeof(wchar_t)),reinterpret_cast<BYTE*>(const_cast<wchar_t*>(plain))};
    DATA_BLOB output{};
    if(!CryptProtectData(&input,L"Becky AntiSpam Spamhaus DQS key",nullptr,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&output))return {};
    auto encoded=hex_encode(output.pbData,output.cbData);LocalFree(output.pbData);return encoded;
}
std::wstring unprotect_key(const std::wstring& encoded) {
    std::vector<BYTE> bytes;if(!hex_decode(encoded,bytes))return {};
    DATA_BLOB input{static_cast<DWORD>(bytes.size()),bytes.data()},output{};
    if(!CryptUnprotectData(&input,nullptr,nullptr,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&output))return {};
    std::wstring plain;
    if(output.cbData>=sizeof(wchar_t) && output.cbData%sizeof(wchar_t)==0)
        plain.assign(reinterpret_cast<wchar_t*>(output.pbData),output.cbData/sizeof(wchar_t));
    LocalFree(output.pbData);return plain;
}
void load() {
    check(g_log,L"logging",L"enabled",1); check(g_test,L"test_mode",L"enabled",0);
    wchar_t ham[8]=L"A", spam[8]=L"S", key[128]{};
    GetPrivateProfileStringW(L"review",L"ham_key",L"A",ham,8,g_ini.c_str());
    GetPrivateProfileStringW(L"review",L"spam_key",L"S",spam,8,g_ini.c_str());
    SetWindowTextW(g_ham_key,ham); SetWindowTextW(g_spam_key,spam);
    check(g_header,L"header_check",L"enabled",0);
    check(g_spf,L"header_check",L"spf",1); check(g_dkim,L"header_check",L"dkim",1);
    check(g_dmarc,L"header_check",L"dmarc",1); check(g_received,L"header_check",L"received",1);
    check(g_identity,L"header_check",L"identity",1);
    wchar_t authserv[256]{};
    GetPrivateProfileStringW(L"header_check",L"trusted_authserv_id",L"",authserv,256,g_ini.c_str());
    SetWindowTextW(g_authserv,authserv);
    wchar_t received_by[256]{};
    GetPrivateProfileStringW(L"header_check",L"trusted_received_by_host",L"",received_by,256,g_ini.c_str());
    SetWindowTextW(g_received_by,received_by);
    check(g_ip_db,L"blacklist",L"ip_enabled",0); check(g_domain_db,L"blacklist",L"domain_enabled",0);
    check(g_local_db,L"blacklist",L"local_enabled",1);
    const int type=GetPrivateProfileIntW(L"blacklist",L"provider",0,g_ini.c_str());
    SendMessageW(g_db_type,CB_SETCURSEL,type>=0&&type<=2?type:0,0);
    wchar_t protected_key[1024]{};
    GetPrivateProfileStringW(L"blacklist",L"dqs_key_protected",L"",protected_key,1024,g_ini.c_str());
    const auto plain_key=unprotect_key(protected_key);
    SetWindowTextW(g_dqs_key,plain_key.c_str());
}
bool save() {
    wchar_t ham[8]{}, spam[8]{}, key[128]{};
    GetWindowTextW(g_ham_key,ham,8); GetWindowTextW(g_spam_key,spam,8);
    if (wcslen(ham)!=1 || wcslen(spam)!=1 || towupper(ham[0])<L'A' || towupper(ham[0])>L'Z' ||
        towupper(spam[0])<L'A' || towupper(spam[0])>L'Z' || towupper(ham[0])==towupper(spam[0])) {
        MessageBoxW(g_window,L"正常・迷惑のキーは、重複しないアルファベット1文字（A～Z）を指定してください。",L"入力内容の確認",MB_OK|MB_ICONWARNING);
        return false;
    }
    ham[0]=towupper(ham[0]); spam[0]=towupper(spam[0]);
    GetWindowTextW(g_dqs_key,key,128);
    wchar_t authserv[256]{}, received_by[256]{}; GetWindowTextW(g_authserv,authserv,256); GetWindowTextW(g_received_by,received_by,256);
    const int type=static_cast<int>(SendMessageW(g_db_type,CB_GETCURSEL,0,0));
    auto write_check=[&](const wchar_t* section,const wchar_t* name,HWND h) {
        return WritePrivateProfileStringW(section,name,checked(h)?L"1":L"0",g_ini.c_str())!=FALSE;
    };
    bool ok=true;
    ok &= write_check(L"logging",L"enabled",g_log);
    ok &= write_check(L"test_mode",L"enabled",g_test);
    ok &= WritePrivateProfileStringW(L"review",L"ham_key",ham,g_ini.c_str())!=FALSE;
    ok &= WritePrivateProfileStringW(L"review",L"spam_key",spam,g_ini.c_str())!=FALSE;
    ok &= write_check(L"header_check",L"enabled",g_header);
    ok &= write_check(L"header_check",L"spf",g_spf);
    ok &= write_check(L"header_check",L"dkim",g_dkim);
    ok &= write_check(L"header_check",L"dmarc",g_dmarc);
    ok &= write_check(L"header_check",L"received",g_received);
    ok &= write_check(L"header_check",L"identity",g_identity);
    ok &= WritePrivateProfileStringW(L"header_check",L"trusted_authserv_id",authserv,g_ini.c_str())!=FALSE;
    ok &= WritePrivateProfileStringW(L"header_check",L"trusted_received_by_host",received_by,g_ini.c_str())!=FALSE;
    ok &= WritePrivateProfileStringW(L"blacklist",L"provider",type>=0&&type<=2?(type==0?L"0":type==1?L"1":L"2"):L"0",g_ini.c_str())!=FALSE;
    ok &= write_check(L"blacklist",L"ip_enabled",g_ip_db);
    ok &= write_check(L"blacklist",L"domain_enabled",g_domain_db);
    ok &= write_check(L"blacklist",L"local_enabled",g_local_db);
    const auto protected_key=protect_key(key);
    if(key[0] && protected_key.empty()) {
        MessageBoxW(g_window,L"DQSキーをWindows DPAPIで保護できませんでした。設定は保存されません。",L"設定エラー",MB_OK|MB_ICONERROR);
        SecureZeroMemory(key,sizeof(key));return false;
    }
    ok &= WritePrivateProfileStringW(L"blacklist",L"dqs_key_protected",protected_key.c_str(),g_ini.c_str())!=FALSE;
    SecureZeroMemory(key,sizeof(key));
    return ok;
}
void show_migration(HWND hwnd) {
    std::wstring message=L"Becky AntiSpam の設定と学習データは、次のフォルダーに保存されています。\n\n"+g_dir;
    message+=L"\n\n【別のPCへの移行手順】\n1. 移行元PCでBecky!を完全に終了します。\n2. 上記の「BeckyAntiSpam」フォルダー全体をコピーします。\n3. 移行先PCでBecky!を一度起動して終了し、データ保存先を作成します。\n4. 移行先PCの設定画面で「フォルダーを開く」を押し、表示された場所にコピーしたフォルダーの中身を上書きコピーします。\n5. Becky!を起動します。\n\n【注意】\n・コピーの前に、移行元・移行先のBecky!を必ず終了してください。\n・移行先に既存データがある場合は、先に別の場所へバックアップしてください。\n・移行元と移行先で保存先のパスが異なる場合があります。\n・メール本文やメールデータは、このフォルダーには保存していません。";
    MessageBoxW(hwnd,message.c_str(),L"Becky AntiSpam - データ移行方法",MB_OK|MB_ICONINFORMATION);
}
LRESULT CALLBACK dialog_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch(msg) {
    case WM_NCCREATE: {
        InterlockedExchange(&g_create_stage, 1);
        const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lp);
        OutputDebugStringA(create
            ? "BeckyAntiSpam: settings WM_NCCREATE entered; CREATESTRUCT valid.\n"
            : "BeckyAntiSpam: settings WM_NCCREATE entered; CREATESTRUCT missing.\n");
        // WM_NCCREATE must return TRUE to allow CreateWindowExW to continue.
        return TRUE;
    }
    case WM_CREATE:
        InterlockedExchange(&g_create_stage, 2);
        OutputDebugStringA("BeckyAntiSpam: settings WM_CREATE entered.\n");
        control(hwnd,L"STATIC",L"Becky AntiSpam の動作設定",0,18,10,450,22);
        control(hwnd,L"BUTTON",L"ログ出力",BS_GROUPBOX,16,36,452,100);
        g_log=control(hwnd,L"BUTTON",L"通常ログを出力する（operation.log）",BS_AUTOCHECKBOX|WS_TABSTOP,30,58,420,22,kLogId);
        g_test=control(hwnd,L"BUTTON",L"詳細テストログを出力する（test-detail.log）",BS_AUTOCHECKBOX|WS_TABSTOP,30,84,420,22,kTestId);
        control(hwnd,L"BUTTON",L"判定キー",BS_GROUPBOX,16,142,452,78);
        control(hwnd,L"STATIC",L"正常：",0,30,166,60,22);
        g_ham_key=control(hwnd,L"EDIT",L"A",WS_BORDER|ES_AUTOHSCROLL|WS_TABSTOP,88,163,38,23,kHamKeyId);
        control(hwnd,L"STATIC",L"迷惑：",0,170,166,60,22);
        g_spam_key=control(hwnd,L"EDIT",L"S",WS_BORDER|ES_AUTOHSCROLL|WS_TABSTOP,228,163,38,23,kSpamKeyId);
        control(hwnd,L"STATIC",L"メール一覧で選択後に押すと、学習せず評価ラベルを登録",0,30,190,420,18);
        control(hwnd,L"BUTTON",L"ヘッダー解析",BS_GROUPBOX,16,226,452,166);
        g_header=control(hwnd,L"BUTTON",L"ヘッダー解析を有効にする",BS_AUTOCHECKBOX|WS_TABSTOP,30,247,420,22,kHeaderId);
        g_spf=control(hwnd,L"BUTTON",L"SPF",BS_AUTOCHECKBOX|WS_TABSTOP,42,274,75,22,kSpfId);
        g_dkim=control(hwnd,L"BUTTON",L"DKIM",BS_AUTOCHECKBOX|WS_TABSTOP,126,274,75,22,kDkimId);
        g_dmarc=control(hwnd,L"BUTTON",L"DMARC",BS_AUTOCHECKBOX|WS_TABSTOP,210,274,90,22,kDmarcId);
        g_received=control(hwnd,L"BUTTON",L"Received経路",BS_AUTOCHECKBOX|WS_TABSTOP,42,302,130,22,kReceivedId);
        g_identity=control(hwnd,L"BUTTON",L"From / Return-Path / Reply-To整合性",BS_AUTOCHECKBOX|WS_TABSTOP,190,302,255,22,kIdentityId);
        control(hwnd,L"STATIC",L"信頼するauthserv-id：",0,30,335,140,22);
        g_authserv=control(hwnd,L"EDIT",L"",WS_BORDER|ES_AUTOHSCROLL|WS_TABSTOP,175,332,265,23,kAuthservId);
        control(hwnd,L"STATIC",L"信頼するReceived byホスト名（完全一致）：",0,30,360,270,22);
        g_received_by=control(hwnd,L"EDIT",L"",WS_BORDER|ES_AUTOHSCROLL|WS_TABSTOP,300,357,140,23,7124);
        control(hwnd,L"BUTTON",L"ブラックリストDB",BS_GROUPBOX,16,400,452,154);
        control(hwnd,L"STATIC",L"照会先：",0,30,422,70,22);
        g_db_type=control(hwnd,L"COMBOBOX",L"",CBS_DROPDOWNLIST|WS_TABSTOP,102,419,340,120,kDbTypeId);
        SendMessageW(g_db_type,CB_ADDSTRING,0,reinterpret_cast<LPARAM>(L"無効（ローカルDBのみ）"));
        SendMessageW(g_db_type,CB_ADDSTRING,0,reinterpret_cast<LPARAM>(L"Spamhaus 公開DNSBL（利用条件を満たす場合）"));
        SendMessageW(g_db_type,CB_ADDSTRING,0,reinterpret_cast<LPARAM>(L"Spamhaus DQS（キーが必要）"));
        g_local_db=control(hwnd,L"BUTTON",L"ローカルSQLiteリストを使用",BS_AUTOCHECKBOX|WS_TABSTOP,30,449,220,22,kLocalDbId);
        g_ip_db=control(hwnd,L"BUTTON",L"IP：ZEN（シャドー）",BS_AUTOCHECKBOX|WS_TABSTOP,260,449,125,22,kIpDbId);
        g_domain_db=control(hwnd,L"BUTTON",L"ドメイン：DBL",BS_AUTOCHECKBOX|WS_TABSTOP,390,449,80,22,kDomainDbId);
        control(hwnd,L"STATIC",L"DQSキー：",0,30,479,75,22);
        g_dqs_key=control(hwnd,L"EDIT",L"",WS_BORDER|ES_AUTOHSCROLL|ES_PASSWORD|WS_TABSTOP,110,476,330,23,kDqsKeyId);
        control(hwnd,L"STATIC",L"※ DNS照会は外部通信です。初期状態では無効です。",0,30,512,420,22);\n        control(hwnd,L"BUTTON",L"ローカルリストの管理...",BS_PUSHBUTTON|WS_TABSTOP,300,529,142,24,kLocalListsId);
        control(hwnd,L"BUTTON",L"データ保存先",BS_GROUPBOX,16,560,452,78);
        control(hwnd,L"STATIC",g_dir.c_str(),SS_LEFT|SS_PATHELLIPSIS,30,579,420,18);
        control(hwnd,L"BUTTON",L"フォルダーを開く",BS_PUSHBUTTON|WS_TABSTOP,30,604,135,24,kFolderId);
        control(hwnd,L"BUTTON",L"移行方法",BS_PUSHBUTTON|WS_TABSTOP,178,604,110,24,kMigrationId);
        control(hwnd,L"BUTTON",L"判定基準の調整...",BS_PUSHBUTTON|WS_TABSTOP,30,649,150,26,kScoringId);
        control(hwnd,L"BUTTON",L"保存",BS_DEFPUSHBUTTON|WS_TABSTOP,300,699,78,26,kSaveId);
        control(hwnd,L"BUTTON",L"閉じる",BS_PUSHBUTTON|WS_TABSTOP,388,699,78,26,kCloseId);
        load();
        InterlockedExchange(&g_create_stage, 3);
        OutputDebugStringA("BeckyAntiSpam: settings WM_CREATE completed.\n");
        return 0;
    case WM_COMMAND:
        if(LOWORD(wp)==kScoringId){show_scoring_settings(g_plugin_instance,hwnd,g_dir);return 0;}\n        if(LOWORD(wp)==kLocalListsId){show_local_lists(g_plugin_instance,hwnd,g_dir);return 0;}
        if(LOWORD(wp)==kFolderId){ShellExecuteW(hwnd,L"open",g_dir.c_str(),nullptr,nullptr,SW_SHOWNORMAL);return 0;}
        if(LOWORD(wp)==kMigrationId){show_migration(hwnd);return 0;}
        if(LOWORD(wp)==kSaveId){
            if(save()) MessageBoxW(hwnd,L"設定を保存しました。\nBecky! を再起動すると反映されます。",L"Becky AntiSpam",MB_OK|MB_ICONINFORMATION);
            else MessageBoxW(hwnd,L"設定ファイルを保存できませんでした。",L"Becky AntiSpam",MB_OK|MB_ICONERROR);
            return 0;
        }
        if(LOWORD(wp)==kCloseId){DestroyWindow(hwnd);return 0;}
        break;
    case WM_CLOSE: DestroyWindow(hwnd); return 0;
    case WM_DESTROY:
        g_window=nullptr;g_log=g_test=g_ham_key=g_spam_key=nullptr;
        g_header=g_spf=g_dkim=g_dmarc=g_received=g_identity=nullptr;
        g_ip_db=g_domain_db=g_db_type=g_dqs_key=g_local_db=g_authserv=g_received_by=nullptr;return 0;
    }
    return DefWindowProcW(hwnd,msg,wp,lp);
}
void CALLBACK show_settings(HWND owner, LPARAM) {
    if(g_window&&IsWindow(g_window)){ShowWindow(g_window,SW_SHOWNORMAL);SetForegroundWindow(g_window);return;}
    if(!g_plugin_instance){
        OutputDebugStringA("BeckyAntiSpam: plugin module instance is unavailable.\n");
        MessageBoxW(owner,L"プラグインの初期化情報を取得できません。",L"Becky AntiSpam",MB_OK|MB_ICONERROR);
        return;
    }
    if(!paths()){MessageBoxW(owner,L"設定フォルダーを準備できませんでした。",L"Becky AntiSpam",MB_OK|MB_ICONERROR);return;}
    const wchar_t cls[]=L"BeckyAntiSpamSettingsDialog"; static bool registered=false;
    if(!registered){WNDCLASSEXW wc{};wc.cbSize=sizeof(wc);wc.lpfnWndProc=dialog_proc;wc.hInstance=g_plugin_instance;
        wc.hCursor=LoadCursorW(nullptr,MAKEINTRESOURCEW(32512));wc.hbrBackground=reinterpret_cast<HBRUSH>(COLOR_BTNFACE+1);wc.lpszClassName=cls;
        if(!RegisterClassExW(&wc)&&GetLastError()!=ERROR_CLASS_ALREADY_EXISTS){
            const DWORD error=GetLastError();
            OutputDebugStringA((std::string("BeckyAntiSpam: RegisterClassExW failed error=")+std::to_string(error)+"\n").c_str());
            MessageBoxW(owner,L"設定画面のクラスを登録できませんでした。",L"Becky AntiSpam",MB_OK|MB_ICONERROR);
            return;
        }
        registered=true;
    }
    InterlockedExchange(&g_create_stage, 0);
    OutputDebugStringA(IsWindow(owner) ? "BeckyAntiSpam: settings owner HWND is valid.\n" : "BeckyAntiSpam: settings owner HWND is null or invalid.\n");
    g_window=CreateWindowExW(WS_EX_DLGMODALFRAME,cls,L"Becky AntiSpam - 設定",
        WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU,CW_USEDEFAULT,CW_USEDEFAULT,500,790,owner,nullptr,g_plugin_instance,nullptr);
    if(g_window){ShowWindow(g_window,SW_SHOWNORMAL);UpdateWindow(g_window);}
    else {
        const DWORD error=GetLastError();
        const LONG stage=InterlockedCompareExchange(&g_create_stage, 0, 0);
        wchar_t message[512]{};
        wchar_t system_message[256]{};
        FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
            nullptr, error, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
            system_message, static_cast<DWORD>(std::size(system_message)), nullptr);
        swprintf_s(message, L"設定画面を作成できませんでした。\n\nCreateWindowExW error: %lu\nCreation stage: %ld\nOwner HWND valid: %s\n%s",
            static_cast<unsigned long>(error),
            static_cast<long>(stage), IsWindow(owner) ? L"yes" : L"no",
            system_message[0] ? system_message : L"(システム詳細なし)");
        OutputDebugStringA((std::string("BeckyAntiSpam: CreateWindowExW failed error=")+std::to_string(error)+"\n").c_str());
        MessageBoxW(owner,message,L"Becky AntiSpam",MB_OK|MB_ICONERROR);
    }
}
} // namespace
void set_plugin_module_instance(HINSTANCE instance) { g_plugin_instance = instance; }

int show_plugin_setup(HWND owner){show_settings(owner,0);return(g_window&&IsWindow(g_window))?1:0;}
