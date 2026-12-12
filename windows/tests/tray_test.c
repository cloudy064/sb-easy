#include "test_support.h"
#include "../ui-host/tray_bridge.h"
#include <shellapi.h>

static void test_notifications(void) {
    sbw_tray_input modern = {0}, legacy = {0};
    modern.version4 = true;
    const LPARAM select_icon = MAKELPARAM(NIN_SELECT, 1);
    CHECK(sbw_tray_notification(&modern, MAKELPARAM(WM_LBUTTONUP, 1), 0, 500) == SBW_TRAY_IGNORE);
    CHECK(sbw_tray_notification(&modern, select_icon, 0, 500) == SBW_TRAY_OPEN);
    CHECK(sbw_tray_notification(&modern, MAKELPARAM(WM_LBUTTONDBLCLK, 1), 100, 500) == SBW_TRAY_IGNORE);
    CHECK(sbw_tray_notification(&modern, select_icon, 110, 500) == SBW_TRAY_IGNORE);
    CHECK(sbw_tray_notification(&modern, MAKELPARAM(NIN_KEYSELECT, 1), 120, 500) == SBW_TRAY_OPEN);
    CHECK(sbw_tray_notification(&modern, MAKELPARAM(WM_RBUTTONUP, 1), 130, 500) == SBW_TRAY_IGNORE);
    CHECK(sbw_tray_notification(&modern, MAKELPARAM(WM_CONTEXTMENU, 1), 130, 500) == SBW_TRAY_MENU);
    CHECK(sbw_tray_notification(&modern, select_icon, 501, 500) == SBW_TRAY_OPEN);

    CHECK(sbw_tray_notification(&legacy, WM_LBUTTONUP, MAXDWORD - 10, 250) == SBW_TRAY_OPEN);
    CHECK(sbw_tray_notification(&legacy, WM_LBUTTONUP, 10, 250) == SBW_TRAY_IGNORE);
    CHECK(sbw_tray_notification(&legacy, WM_LBUTTONUP, 250, 250) == SBW_TRAY_OPEN);
    CHECK(sbw_tray_notification(&legacy, WM_RBUTTONUP, 300, 250) == SBW_TRAY_MENU);
    CHECK(sbw_tray_notification(&legacy, NIN_SELECT, 600, 250) == SBW_TRAY_IGNORE);
}

int main(void) {
    test_notifications();
    sbw_error error = {0};
    const char body[] = "{\"version\":1,\"id\":\"test\",\"method\":\"status.get\",\"params\":{}}";
    sbj *request = sbw_tray_request(body, sizeof body - 1, &error);
    CHECK(request && sbj_string_is(sbj_get(request, "method"), "status.get"));
    sbj_free(request);
    const char resolve[] = "{\"version\":1,\"id\":\"resolve\",\"method\":\"config.resolve\",\"params\":{\"keep_local\":true}}";
    request = sbw_tray_request(resolve, sizeof resolve - 1, &error);
    CHECK(request && sbj_string_is(sbj_get(request, "method"), "config.resolve"));
    CHECK(sbj_get_bool(sbj_get(request, "params"), "keep_local", false));
    sbj_free(request);
    const char tailscale[] = "{\"version\":1,\"id\":\"test\",\"method\":\"tailscale.status\",\"params\":{}}";
    request = sbw_tray_request(tailscale, sizeof tailscale - 1, &error);
    CHECK(request && sbj_string_is(sbj_get(request, "method"), "tailscale.status")); sbj_free(request);
    const char unknown[] = "{\"version\":1,\"id\":\"test\",\"method\":\"shell.execute\",\"params\":{}}";
    CHECK(!sbw_tray_request(unknown, sizeof unknown - 1, &error));
    CHECK(!strcmp(error.code, "NOT_IMPLEMENTED"));
    const char invalid[] = "{\"version\":2,\"id\":\"test\",\"method\":\"status.get\",\"params\":{}}";
    CHECK(!sbw_tray_request(invalid, sizeof invalid - 1, &error));
    CHECK(!sbw_tray_request(body, sizeof body, &error));
    char token[65]; memset(token, 'a', 64); token[64] = 0;
    wchar_t *url = sbw_tray_browser_url(23145, token, &error);
    CHECK(url && !wcsncmp(url, L"http://127.0.0.1:23145/#session=", wcslen(L"http://127.0.0.1:23145/#session=")));
    CHECK(!wcschr(url, L'?')); free(url);
    token[0] = '/'; CHECK(!sbw_tray_browser_url(23145, token, &error));
    CHECK(!sbw_tray_browser_url(0, token, &error));
    const wchar_t *plain[] = {L"sb-easy.exe"}, *background[] = {L"sb-easy.exe", L"--background"};
    const wchar_t *open[] = {L"sb-easy.exe", L"--open"}, *bad[] = {L"sb-easy.exe", L"https://evil.invalid"};
    bool silent = true;
    CHECK(sbw_tray_arguments(1, plain, &silent) && !silent);
    CHECK(sbw_tray_arguments(2, background, &silent) && silent);
    CHECK(sbw_tray_arguments(2, open, &silent) && !silent);
    CHECK(!sbw_tray_arguments(2, bad, &silent));
    puts("Tray notifications, RPC allowlist, fixed loopback URL and launch arguments passed.");
    return 0;
}
