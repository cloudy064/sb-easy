#include "resource.h"
#include <windows.h>
#include <shellapi.h>
#include <sddl.h>
#include <objbase.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <time.h>
#include "../common.h"
#include "local_web.h"
#include "pipe_client.h"
#include "server_identity.h"
#include "service_start.h"
#include "tray_bridge.h"
#include "tray_smoke.h"

static const wchar_t default_pipe[] = L"\\\\.\\pipe\\sb-easy-control-v1";
enum { TRAY_MESSAGE = WM_APP + 1, OPEN_MESSAGE, UPDATE_CLOSE_MESSAGE, TRAY_REFRESH,
    COMMAND_OPEN = 100, COMMAND_EXPORT, COMMAND_EXIT, COMMAND_START, COMMAND_STOP, COMMAND_INHERIT,
    COMMAND_NODE = 200, UPDATE_TIMER = 1 };
typedef struct desktop {
    HWND window;
    HANDLE cancel;
    sbw_local_web *web;
    wchar_t *url, *pipe, *receipt;
    sbw_tray_input tray_input;
    HANDLE worker, wake;
    SRWLOCK lock;
    sbw_tray_view view;
    sbw_tray_job job;
    const wchar_t *failure_notice;
    bool tray_added, background, offline, menu_open;
} desktop;
static desktop *current;
static UINT taskbar_created;


static wchar_t *wide_copy(const wchar_t *text) {
    size_t size = (wcslen(text) + 1) * sizeof(wchar_t);
    wchar_t *copy = sb_xmalloc(size); memcpy(copy, text, size); return copy;
}

static sbj *failure(const sbj *id, const char *code, const char *text) {
    sbj *result = sbj_object(), *error = sbj_object();
    sbj_set(result, "id", id ? sbj_clone(id) : sbj_null());
    sbj_set_int(result, "version", 1); sbj_set_bool(result, "ok", false);
    sbj_set_str(error, "code", code); sbj_set_str(error, "message", text); sbj_set(result, "error", error);
    return result;
}

static bool httpdebug_local(desktop *app,sbj *request,char **response,sbw_error *error) {
    const char *method=sbj_get_str(request,"method","");bool export_har=sb_streq(method,"httpdebug.export"),open=sb_streq(method,"httpdebug.open")||export_har,remove=sb_streq(method,"httpdebug.untrust");
    sbj *query=sbj_clone(request);sbj_set_str(query,"method",open?"httpdebug.snapshot":"httpdebug.certificate");char *raw=sbj_dump(query,-1),*answer=NULL;sbj_free(query);
    int failed=sbw_pipe_request(app->pipe,raw,app->cancel,10000,&answer,error);free(raw);if(failed)return false;
    sbj *reply=sbw_json_parse(answer,strlen(answer),32,error);free(answer);bool ok=sbj_get_bool(reply,"ok",false);const sbj *result=sbj_get(reply,"result");
    if(!ok){sbw_fail(error,"HTTP_DEBUG_ERROR",sbj_get_str(sbj_get(reply,"error"),"message","Start HTTP debugging first."));sbj_free(reply);return false;}
    if(open) {
        const char *url=sbj_get_str(result,"url","");const char *prefix="http://127.0.0.1:17991/?token=";size_t n=strlen(prefix);
        ok=strlen(url)==n+64&&!strncmp(url,prefix,n)&&strspn(url+n,"0123456789abcdef")==64;
        if(ok){char destination[160];sprintf_s(destination,sizeof destination,"http://127.0.0.1:17991/%s?token=%s",export_har?"sbeasy.har":"",url+n);wchar_t *wide=sbw_wide(destination,error);ok=wide&&(INT_PTR)ShellExecuteW(NULL,L"open",wide,NULL,NULL,SW_SHOWNORMAL)>32;free(wide);}
    }else {
        const char *hex=sbj_get_str(result,"der","");DWORD size=0;ok=*hex&&strlen(hex)<32768&&CryptStringToBinaryA(hex,0,CRYPT_STRING_HEXRAW,NULL,&size,NULL,NULL);
        BYTE *bytes=ok?sb_xmalloc(size):NULL;PCCERT_CONTEXT cert=NULL;HCERTSTORE store=NULL;
        if(ok)ok=CryptStringToBinaryA(hex,0,CRYPT_STRING_HEXRAW,bytes,&size,NULL,NULL);
        if(ok){cert=CertCreateCertificateContext(X509_ASN_ENCODING,bytes,size);ok=cert!=NULL;}
        if(ok){store=CertOpenStore(CERT_STORE_PROV_SYSTEM_W,0,0,CERT_SYSTEM_STORE_CURRENT_USER,L"ROOT");ok=store!=NULL;}
        if(ok&&remove){PCCERT_CONTEXT found=CertFindCertificateInStore(store,X509_ASN_ENCODING,0,CERT_FIND_EXISTING,cert,NULL);ok=!found||CertDeleteCertificateFromStore(found);}
        else if(ok)ok=CertAddCertificateContextToStore(store,cert,CERT_STORE_ADD_USE_EXISTING,NULL);
        if (store) CertCloseStore(store, 0);
        if (cert) CertFreeCertificateContext(cert);
        free(bytes);
    }
    if(ok){sbj *body=sbj_object();sbj_set_bool(body,"ready",true);sbj_set(reply,"result",body);*response=sbj_dump(reply,-1);}
    else sbw_fail(error,"HTTP_DEBUG_ERROR",open?"Could not open the local capture window.":"Could not update this user's capture certificate.");
    sbj_free(reply);return ok;
}


static char *response_json(sbj *value) { char *text = sbj_dump(value, -1); sbj_free(value); return text; }
static char *ready_reply(const sbj *id) {
    sbj *result = sbj_object(), *detail = sbj_object();
    sbj_set(result, "id", sbj_clone(id)); sbj_set_int(result, "version", 1);
    sbj_set_bool(result, "ok", true); sbj_set_bool(detail, "ready", true); sbj_set(result, "result", detail);
    return response_json(result);
}
/* HTTP authentication and service process verification are separate checks. */
static char *request_service(const char *body, size_t length, void *user) {
    desktop *app = user; sbw_error error = {0};
    sbj *request = sbw_tray_request(body, length, &error);
    if (!request) return response_json(failure(NULL, error.code, error.message));
    const sbj *id = sbj_get(request, "id"); const char *method = sbj_get_str(request, "method", "");
    char *response = NULL;
    bool local = sb_streq(method, "service.start");
    bool debug = sb_streq(method, "httpdebug.open") || sb_streq(method, "httpdebug.export") ||
        sb_streq(method, "httpdebug.trust") || sb_streq(method, "httpdebug.untrust");
    if (local) {
        if (app->receipt || wcscmp(app->pipe, default_pipe) || sbj_obj_len(sbj_get(request, "params")))
            sbw_fail(&error, "INVALID_REQUEST", "Expected an installed service and empty params.");
        else if (!sbw_service_elevate(app->window, app->cancel, &error)) response = ready_reply(id);
    } else if (debug) {
        if (sbj_obj_len(sbj_get(request, "params"))) sbw_fail(&error, "INVALID_REQUEST", "Expected empty params.");
        else {
            HRESULT com = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
            (void)httpdebug_local(app, request, &response, &error);
            if (SUCCEEDED(com)) CoUninitialize();
        }
    } else {
        int unavailable = 0;
        if (!app->receipt && sb_streq(method, "protocol.hello")) {
            wchar_t *binary = sbw_expected_service_binary();
            sbw_service_start_options options = {app->pipe, binary, NULL, true};
            unavailable = sbw_service_ensure(&options, app->cancel, 12000, NULL, &error); free(binary);
        }
        DWORD timeout = app->receipt ? 3000 : (sb_streq(method, "connection.start") || sb_streq(method, "updates.install") || sb_streq(method, "preferences.sync") ? 90000 : 35000);
        char *serialized = sbj_dump(request, -1);
        if (!unavailable && !sbw_pipe_request(app->pipe, serialized, app->cancel, timeout, &response, &error)) {
            sbj *answer = sbw_json_parse(response, strlen(response), 32, &error);
            bool valid = sbj_is_object(answer) && sbj_equal(sbj_get(answer, "id"), id) &&
                sbj_is_integer(sbj_get(answer, "version")) && sbj_get_int(answer, "version", 0) == 1 && sbj_is_bool(sbj_get(answer, "ok"));
            if (!valid) { sbw_secret_free(response); response = NULL; sbw_fail(&error, "INVALID_RESPONSE", "Invalid service response."); }
            else if (sb_streq(method, "updates.install") && sbj_get_bool(answer, "ok", false) &&
                sbj_string_is(sbj_get(sbj_get(answer, "result"), "phase"), "installing"))
                PostMessageW(app->window, UPDATE_CLOSE_MESSAGE, 0, 0);
            sbj_free(answer);
        }
        sbw_secret_free(serialized);
    }
    if (!response) response = response_json(failure(id, *error.code ? error.code : "SERVICE_UNAVAILABLE",
        *error.message ? error.message : "Local service is unavailable."));
    sbj *password = sbj_get(sbj_get(request, "params"), "password");
    if (sbj_is_string(password)) SecureZeroMemory(password->v.str.ptr, password->v.str.len);
    sbj_free(request); return response;
}
static void open_web(desktop *app) {
    if (app->url && (INT_PTR)ShellExecuteW(app->window, L"open", app->url, NULL, NULL, SW_SHOWNORMAL) <= 32)
        MessageBoxW(app->window, L"无法打开默认浏览器，请检查浏览器设置。", L"sb-easy", MB_OK | MB_ICONERROR);
}
static void add_tray(desktop *app) {
    NOTIFYICONDATAW icon = {0}; icon.cbSize = sizeof icon; icon.hWnd = app->window; icon.uID = 1;
    icon.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP; icon.uCallbackMessage = TRAY_MESSAGE;
    icon.hIcon = (HICON)LoadImageW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDI_SB_EASY), IMAGE_ICON,
        GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_SHARED);
    wcscpy_s(icon.szTip, sizeof icon.szTip / sizeof *icon.szTip, L"sb-easy · 读取服务状态中");
    app->tray_added = Shell_NotifyIconW(NIM_ADD, &icon) != FALSE;
    icon.uVersion = NOTIFYICON_VERSION_4;
    app->tray_input.has_click = false;
    app->tray_input.version4 = app->tray_added && Shell_NotifyIconW(NIM_SETVERSION, &icon);
}
static void remove_tray(desktop *app) {
    if (!app->tray_added) return;
    NOTIFYICONDATAW icon = {0}; icon.cbSize = sizeof icon; icon.hWnd = app->window; icon.uID = 1;
    Shell_NotifyIconW(NIM_DELETE, &icon); app->tray_added = false;
}
/* The UI only exchanges snapshots with one serial worker. Never hold the
 * lock across an RPC, a Windows menu, or a shell notification. */
static DWORD WINAPI tray_worker(void *context) {
    desktop *app = context;
    HANDLE events[] = {app->cancel, app->wake};
    sbw_tray_view view = {0};
    /* Store the reminder timestamp only. Never put subscription names,
     * addresses, traffic totals or device credentials in notifications. */
    const wchar_t *key = L"Software\\sb-easy\\Tray";
    int64_t last = 0;
    DWORD bytes = sizeof last;
    if (RegGetValueW(HKEY_CURRENT_USER, key, L"SubscriptionNotice", RRF_RT_REG_QWORD,
                     NULL, &last, &bytes) != ERROR_SUCCESS || bytes != sizeof last) last = 0;
    unsigned degraded_polls = 0;
    for (;;) {
        DWORD event = WaitForMultipleObjects(2, events, FALSE, 15000);
        if (event != WAIT_TIMEOUT && event != WAIT_OBJECT_0 + 1) break;
        sbw_tray_job job = {0};
        if (event != WAIT_TIMEOUT) {
            AcquireSRWLockShared(&app->lock);
            job = app->job;
            ReleaseSRWLockShared(&app->lock);
        }
        const wchar_t *notice = sbw_tray_run(&view, &job, request_service, app);
        if (WaitForSingleObject(app->cancel, 0) == WAIT_OBJECT_0) break;
        if (job.command == SBW_TRAY_POLL) {
            int64_t now = (int64_t)time(NULL);
            if (!view.degraded) degraded_polls = 0;
            else if (degraded_polls < 2 && ++degraded_polls == 2)
                notice = L"连接持续异常，请打开本地网页检查网络和当前出口。";
            if (!notice && view.subscription_warning && sbw_tray_reminder_due(last, now)) {
                notice = L"有订阅临近到期、已到期或剩余流量不超过 10%。请打开本地网页查看订阅。";
                last = now;
                (void)RegSetKeyValueW(HKEY_CURRENT_USER, key, L"SubscriptionNotice", REG_QWORD, &last, sizeof last);
            }
        }
        AcquireSRWLockExclusive(&app->lock);
        app->view = view;
        app->failure_notice = notice;
        if (job.command != SBW_TRAY_POLL) app->job.command = SBW_TRAY_POLL;
        ReleaseSRWLockExclusive(&app->lock);
        PostMessageW(app->window, TRAY_REFRESH, notice != NULL, 0);
    }
    return 0;
}

static const wchar_t *tray_phase(const sbw_tray_view *view, sbw_tray_command pending) {
    if (pending == SBW_TRAY_CONNECT) return L"正在连接";
    if (pending == SBW_TRAY_DISCONNECT) return L"正在断开";
    if (pending != SBW_TRAY_POLL) return L"正在切换出口";
    return view->phase ? view->phase : L"读取服务状态中";
}
static void refresh_icon(desktop *app, bool notify) {
    if (!app->tray_added) return;
    NOTIFYICONDATAW icon = {0}; icon.cbSize = sizeof icon; icon.hWnd = app->window; icon.uID = 1;
    AcquireSRWLockShared(&app->lock);
    const wchar_t *phase = tray_phase(&app->view, app->job.command);
    const wchar_t *notice = app->failure_notice;
    char tag[SBW_TRAY_TAG]; memcpy(tag, app->view.outbound, sizeof tag);
    ReleaseSRWLockShared(&app->lock);
    wchar_t label[80];
    sbw_tray_label(label, 80, tag, false);
    icon.uFlags = NIF_TIP | NIF_SHOWTIP;
    swprintf_s(icon.szTip, 128, L"sb-easy · %ls%ls%ls", phase, *label ? L" · " : L"", label);
    if (notify && notice) {
        icon.uFlags |= NIF_INFO;
        icon.dwInfoFlags = NIIF_WARNING;
        wcscpy_s(icon.szInfoTitle, 64, L"sb-easy");
        wcscpy_s(icon.szInfo, 256, notice);
    }
    Shell_NotifyIconW(NIM_MODIFY, &icon);
}

static void queue_action(desktop *app, const sbw_tray_view *view, UINT choice) {
    sbw_tray_job job = {0};
    if (choice == COMMAND_START && view->can_start) job.command = SBW_TRAY_CONNECT;
    else if (choice == COMMAND_STOP && view->can_stop) job.command = SBW_TRAY_DISCONNECT;
    else if (view->editable) {
        if (choice == COMMAND_INHERIT) job.command = SBW_TRAY_INHERIT;
        else if (choice >= COMMAND_NODE && choice - COMMAND_NODE < view->count) {
            job.command = SBW_TRAY_SELECT;
            memcpy(job.node, view->nodes[choice - COMMAND_NODE], sizeof job.node);
        } else return;
        if (view->automatic && MessageBoxW(app->window,
                L"切换默认出口会退出这个分组的自动选线。继续切换？", L"sb-easy",
                MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) != IDYES) return;
        job.automatic = view->automatic;
        memcpy(job.etag, view->etag, sizeof job.etag);
    } else return;
    AcquireSRWLockExclusive(&app->lock);
    if (app->job.command == SBW_TRAY_POLL) {
        app->job = job;
        app->failure_notice = NULL;
        SetEvent(app->wake);
    }
    ReleaseSRWLockExclusive(&app->lock);
    refresh_icon(app, false);
}

static void append_exits(HMENU menu, const sbw_tray_view *view) {
    HMENU exits = CreatePopupMenu(); if (!exits) return;
    AppendMenuW(exits, MF_STRING | (view->inherited ? MF_CHECKED | MF_GRAYED : 0), COMMAND_INHERIT, L"使用配置中的默认出口");
    AppendMenuW(exits, MF_SEPARATOR, 0, NULL);
    for (size_t i = 0; i < view->count; ++i) {
        wchar_t label[96]; sbw_tray_label(label, 96, view->nodes[i], true);
        bool selected = !view->inherited && !view->automatic && !strcmp(view->nodes[i], view->outbound);
        AppendMenuW(exits, MF_STRING | (selected ? MF_CHECKED | MF_GRAYED : 0), COMMAND_NODE + i, label);
    }
    if (view->more) AppendMenuW(exits, MF_STRING, COMMAND_OPEN, L"在网页查看全部节点…");
    if (!AppendMenuW(menu, MF_POPUP, (UINT_PTR)exits, L"切换默认出口")) DestroyMenu(exits);
}

static void tray_menu(desktop *app) {
    HMENU menu = CreatePopupMenu(); if (!menu) return;
    /* TrackPopupMenu runs a nested message loop. Keep the displayed choices
     * stable even if a new catalog arrives before the user clicks. */
    AcquireSRWLockShared(&app->lock);
    sbw_tray_view view = app->view;
    sbw_tray_command pending = app->job.command;
    const wchar_t *notice = app->failure_notice;
    ReleaseSRWLockShared(&app->lock);
    AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, tray_phase(&view, pending));
    if (*view.outbound) {
        wchar_t label[96], line[128];
        sbw_tray_label(label, 96, view.outbound, true);
        swprintf_s(line, 128, L"%ls · %ls", view.automatic ? L"自动出口" : L"默认出口", label);
        AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, line);
    }
    if (notice) AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, notice);
    AppendMenuW(menu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(menu, MF_STRING, COMMAND_OPEN, L"打开网页");
    if (pending == SBW_TRAY_POLL && app->worker) {
        if (view.can_start) AppendMenuW(menu, MF_STRING, COMMAND_START, L"连接");
        if (view.can_stop) AppendMenuW(menu, MF_STRING, COMMAND_STOP, L"断开连接");
        if (view.editable && view.count) append_exits(menu, &view);
    }
    AppendMenuW(menu, MF_STRING, COMMAND_EXPORT, L"导出诊断");
    AppendMenuW(menu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(menu, MF_STRING, COMMAND_EXIT, L"退出托盘（保留后台服务）");
    POINT point; GetCursorPos(&point);
    SetForegroundWindow(app->window);
    UINT choice = (UINT)TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
                                       point.x, point.y, 0, app->window, NULL);
    DestroyMenu(menu); PostMessageW(app->window, WM_NULL, 0, 0);
    if (!choice || WaitForSingleObject(app->cancel, 0) == WAIT_OBJECT_0) return;
    if (choice == COMMAND_OPEN) open_web(app);
    else if (choice == COMMAND_EXIT) DestroyWindow(app->window);
    else if (choice == COMMAND_EXPORT) {
        sbw_error error = {0}; wchar_t *dir = sbw_executable_directory(&error);
        wchar_t *path = dir ? sbw_path_join(dir, L"Export-Diagnostics.cmd") : NULL;
        if (path) ShellExecuteW(app->window, L"open", path, NULL, dir, SW_HIDE);
        free(path); free(dir);
    } else if (app->worker && pending == SBW_TRAY_POLL) queue_action(app, &view, choice);
}

static void tray_action(desktop *app, LPARAM notification) {
    sbw_tray_action action = sbw_tray_notification(&app->tray_input, notification,
                                                 (DWORD)GetMessageTime(), GetDoubleClickTime());
    if (action == SBW_TRAY_OPEN) open_web(app);
    else if (action == SBW_TRAY_MENU && !app->menu_open) {
        app->menu_open = true;
        tray_menu(app);
        app->menu_open = false;
    }
}
static LRESULT CALLBACK window_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    desktop *app = current; if (!app) return DefWindowProcW(window, message, wparam, lparam);
    if (taskbar_created && message == taskbar_created) { add_tray(app); refresh_icon(app, false); return 0; }
    switch (message) {
    case OPEN_MESSAGE: open_web(app); return 0;
    case TRAY_REFRESH: refresh_icon(app, wparam != 0); return 0;
    case TRAY_MESSAGE: tray_action(app, lparam); return 0;
    case WM_QUERYENDSESSION: return TRUE;
    case WM_ENDSESSION: if (wparam) DestroyWindow(window); return 0;
    case WM_CLOSE: DestroyWindow(window); return 0;
    case WM_DESTROY: SetEvent(app->cancel); remove_tray(app); PostQuitMessage(0); return 0;
    case UPDATE_CLOSE_MESSAGE: SetTimer(window, UPDATE_TIMER, 700, NULL); return 0;
    case WM_TIMER: if (wparam == UPDATE_TIMER) DestroyWindow(window); return 0;
    default: return DefWindowProcW(window, message, wparam, lparam);
    }
}
static wchar_t *user_sid(void) {
    HANDLE token = NULL; DWORD size = 0; wchar_t *sid = NULL, *result = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return NULL;
    GetTokenInformation(token, TokenUser, NULL, 0, &size);
    TOKEN_USER *user = size && size <= 65536 ? sb_xmalloc(size) : NULL;
    if (user && GetTokenInformation(token, TokenUser, user, size, &size) && ConvertSidToStringSidW(user->User.Sid, &sid)) {
        result = wide_copy(sid); LocalFree(sid);
    }
    free(user); CloseHandle(token); return result;
}
static bool arguments(desktop *app) {
    int count = 0; wchar_t **args = CommandLineToArgvW(GetCommandLineW(), &count); bool ok = args != NULL;
    if (args && sbw_tray_arguments(count, (const wchar_t *const *)args, &app->background)) {
        LocalFree(args); return true;
    }
    for (int i = 1; args && i < count && ok; ++i) {
        if (!wcscmp(args[i], L"--background")) app->background = true;
        else if (!wcscmp(args[i], L"--open")) app->background = false;
        else if (!wcscmp(args[i], L"--expect-disconnected")) app->offline = true;
        else if (!wcscmp(args[i], L"--pipe-name") && i + 1 < count) { free(app->pipe); app->pipe = wide_copy(args[++i]); }
        else if (!wcscmp(args[i], L"--smoke-test") && i + 1 < count) { free(app->receipt); app->receipt = wide_copy(args[++i]); }
        else ok = false;
    }
    if (args) LocalFree(args);
    if (!app->receipt) ok = false;
    if ((wcscmp(app->pipe, default_pipe) != 0) != (app->receipt != NULL) || (app->offline && !app->receipt)) ok = false;
    if (wcsncmp(app->pipe, L"\\\\.\\pipe\\", 9) || wcslen(app->pipe) <= 9 ||
        wcslen(app->pipe) > 240 || wcspbrk(app->pipe + 9, L"\\/")) ok = false;
    return ok;
}
static bool unelevated(void) {
    HANDLE token = NULL; TOKEN_ELEVATION elevation = {0}; DWORD bytes = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    bool ok = GetTokenInformation(token, TokenElevation, &elevation, sizeof elevation, &bytes) && !elevation.TokenIsElevated;
    CloseHandle(token); return ok;
}
int WINAPI wWinMain(HINSTANCE instance, HINSTANCE previous, PWSTR command_line, int show_command) {
    (void)previous; (void)command_line; (void)show_command;
    int helper = sbw_service_start_helper(); if (helper >= 0) return helper;
    desktop app = {0}; app.pipe = wide_copy(default_pipe);
    if (!arguments(&app)) { free(app.pipe); free(app.receipt); return ERROR_INVALID_PARAMETER; }
    /* Headless smoke uses only its explicitly isolated pipe and never opens a
     * browser. This permits CI fixtures; normal HTTP sessions stay unelevated. */
    if (!app.receipt && !unelevated()) {
        MessageBoxW(NULL, L"请以普通用户权限启动 sb-easy 托盘。后台服务会继续运行。", L"sb-easy", MB_OK | MB_ICONERROR);
        free(app.pipe); return ERROR_ELEVATION_REQUIRED;
    }
    wchar_t *sid = user_sid(); if (!sid) { free(app.pipe); free(app.receipt); return ERROR_ACCESS_DENIED; }
    wchar_t mutex_name[256], class_name[256];
    (void)swprintf_s(class_name, 256, L"SbEasyTrayWindow-%ls-%lu", sid, app.receipt ? GetCurrentProcessId() : 0);
    (void)swprintf_s(mutex_name, 256, L"Local\\%ls", class_name); free(sid);
    HANDLE singleton = CreateMutexW(NULL, FALSE, mutex_name);
    if (!singleton) { free(app.pipe); free(app.receipt); return ERROR_ACCESS_DENIED; }
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        if (!app.background) for (unsigned i = 0; i < 20; ++i) {
            HWND existing = FindWindowW(class_name, NULL); if (existing) { PostMessageW(existing, OPEN_MESSAGE, 0, 0); break; } Sleep(50);
        }
        CloseHandle(singleton); free(app.pipe); free(app.receipt); return 0;
    }
    HRESULT com = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED); int result = 1;
    wchar_t *directory = NULL, *assets = NULL; sbw_error error = {0};
    app.cancel = CreateEventW(NULL, TRUE, FALSE, NULL); current = &app; if (!app.cancel) goto done;
    WNDCLASSEXW cls = {0}; cls.cbSize = sizeof cls; cls.lpfnWndProc = window_proc; cls.hInstance = instance; cls.lpszClassName = class_name;
    if (!RegisterClassExW(&cls)) goto done;
    taskbar_created = RegisterWindowMessageW(L"TaskbarCreated");
    /* Hidden top-level window only, for Explorer restart and session messages. */
    app.window = CreateWindowExW(WS_EX_TOOLWINDOW, class_name, L"sb-easy 托盘", WS_OVERLAPPED, 0, 0, 0, 0, NULL, NULL, instance, NULL);
    if (!app.window) goto done;
    directory = sbw_executable_directory(&error); assets = directory ? sbw_path_join(directory, L"ui") : NULL;
    if (!assets) goto done;
    app.web = sbw_local_web_start(assets, request_service, &app, &error);
    if (!app.web) { if (!app.receipt) MessageBoxW(NULL, L"无法启动本地网页，请检查安装文件和本机网络设置。", L"sb-easy", MB_OK | MB_ICONERROR); goto done; }
    if (app.receipt) { result = sbw_tray_smoke(app.web, app.receipt, app.offline); goto done; }
    app.url = sbw_tray_browser_url(sbw_local_web_port(app.web), sbw_local_web_token(app.web), &error); if (!app.url) goto done;
    add_tray(&app);
    if (!app.tray_added) { MessageBoxW(NULL, L"无法添加系统托盘图标，请重启资源管理器后重试。", L"sb-easy", MB_OK | MB_ICONERROR); goto done; }
    InitializeSRWLock(&app.lock);
    app.wake = CreateEventW(NULL, FALSE, TRUE, NULL);
    if (app.wake) app.worker = CreateThread(NULL, 0, tray_worker, &app, 0, NULL);
    if (!app.worker) {
        app.view.phase = L"快捷操作不可用，请打开网页";
        refresh_icon(&app, false);
    }
    if (!app.background) open_web(&app);
    MSG message; BOOL next;
    while ((next = GetMessageW(&message, NULL, 0, 0)) > 0) { TranslateMessage(&message); DispatchMessageW(&message); }
    result = next < 0 ? 1 : 0;
done:
    if (app.cancel) SetEvent(app.cancel);
    if (app.worker) { WaitForSingleObject(app.worker, INFINITE); CloseHandle(app.worker); }
    if (app.wake) CloseHandle(app.wake);
    if (app.web) sbw_local_web_stop(app.web);
    remove_tray(&app); if (app.window && IsWindow(app.window)) DestroyWindow(app.window);
    if (app.url) { SecureZeroMemory(app.url, wcslen(app.url) * sizeof *app.url); free(app.url); }
    if (app.cancel) CloseHandle(app.cancel);
    free(directory); free(assets); free(app.pipe); free(app.receipt); current = NULL;
    if (SUCCEEDED(com)) CoUninitialize();
    CloseHandle(singleton); return result;
}
