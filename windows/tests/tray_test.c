#include "test_support.h"
#include "../ui-host/tray_bridge.h"
#include <shellapi.h>

static void test_notifications(void) {
    sbw_tray_input modern = {0}, legacy = {0};
    modern.version4 = true;
    CHECK(sbw_tray_notification(&modern, MAKELPARAM(NIN_BALLOONUSERCLICK, 1), 0, 500) == SBW_TRAY_OPEN);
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

typedef struct tray_service {
    bool running, offline, locked, reject, wrong_catalog, independent;
    bool replaced, inspect_denied, routing_warning;
    unsigned changes, inspections;
    const char *etag, *mode, *tag;
} tray_service;

static char *fixture_rpc(const char *body, size_t length, void *user) {
    tray_service *service = user;
    sbw_error error = {0};
    sbj *request = sbw_tray_request(body, length, &error);
    CHECK(request && sbj_string_is(sbj_get(request, "id"), "tray"));
    const char *method = sbj_get_str(request, "method", "");
    const sbj *params = sbj_get(request, "params");
    sbj *result = sbj_object(), *reply = sbj_object();
    bool ok = true;
    if (!strcmp(method, "status.get")) {
        if (service->offline) ok = false;
        sbj_set_bool(result, "core_running", service->running);
        sbj_set_bool(result, "connection_available", true);
        sbj_set_bool(result, "enrolled", !service->independent);
        sbj_set_str(result, "mode", service->independent ? "independent" : "managed");
        sbj_set_str(result, "phase", service->running ? "RUNNING" : "STOPPED");
    } else if (!strcmp(method, "config.summary")) {
        sbj_set_bool(result, "routing_live", service->running);
        sbj_set_str(result, "active_etag", service->etag);
        sbj *group = sbj_object(), *groups = sbj_array();
        sbj_set_str(group, "id", "default");
        sbj_set_str(group, "mode", service->mode);
        sbj_set_bool(group, "editable", !service->locked);
        sbj_set_str(group, "outbound", service->tag);
        sbj_arr_push(groups, group);
        sbj_set(result, "routing_groups", groups);
        sbj_set(result, "health", sbj_parse_cstr("{\"groups\":[{\"id\":\"default\",\"selected\":\"auto-live\"}]}"));
    } else if (!strcmp(method, "config.inspect")) {
        ++service->inspections;
        if (service->inspect_denied) ok = false;
        sbj_set_bool(result, "routing_warning", service->routing_warning);
        sbj *active = sbj_object();
        sbj_set_str(active, "etag", service->wrong_catalog ? "wrong" : service->etag);
        sbj_set(active, "nodes", sbj_parse_cstr(service->replaced ? "[{\"type\":\"vless\",\"tag\":\"new\"}]" :
            "[{\"type\":\"block\",\"tag\":\"block\"},"
            "{\"type\":\"selector\",\"tag\":\"sb-easy-local-default\"},{\"type\":\"direct\",\"tag\":\"direct\"},"
            "{\"type\":\"vless\",\"tag\":\"A&B\"},{\"type\":\"vless\",\"tag\":\"A&B\"},"
            "{\"type\":\"vless\",\"tag\":\"日本 01\"}]"));
        sbj_set(result, "active", active);
    } else {
        ++service->changes;
        if (service->reject) ok = false;
        else if (!strcmp(method, "routing.set")) {
            CHECK(sbj_string_is(sbj_get(params, "group"), "default"));
            if (sbj_string_is(sbj_get(params, "mode"), "node")) {
                CHECK(sbj_string_is(sbj_get(params, "node"), "A&B"));
                service->mode = "node"; service->tag = "A&B";
            } else {
                CHECK(sbj_string_is(sbj_get(params, "mode"), "server") && !sbj_get(params, "node"));
                service->mode = "server"; service->tag = "日本 01";
            }
        } else {
            CHECK(!strcmp(method, "connection.start") || !strcmp(method, "connection.stop"));
            CHECK(!sbj_obj_len(params));
            service->running = !strcmp(method, "connection.start");
        }
    }
    sbj_free(request);
    sbj_set_bool(reply, "ok", ok);
    sbj_set(reply, "result", result);
    char *raw = sbj_dump(reply, -1);
    sbj_free(reply);
    return raw;
}

static void test_controls(void) {
    tray_service service = {0};
    service.etag = "v1"; service.mode = "automatic"; service.tag = "initial";
    sbw_tray_view view = {0};
    sbw_tray_job job = {0};
    CHECK(!sbw_tray_run(&view, &job, fixture_rpc, &service));
    CHECK(view.stopped && view.can_start && !view.can_stop && !view.count);
    service.independent = true;
    job.command = SBW_TRAY_CONNECT;
    CHECK(!sbw_tray_run(&view, &job, fixture_rpc, &service));
    CHECK(view.running && view.can_stop && !view.can_start && view.automatic);
    CHECK(!strcmp(view.outbound, "auto-live") && view.count == 2 && !strcmp(view.nodes[1], "日本 01"));
    CHECK(service.changes == 1 && service.inspections == 1);
    CHECK(sbw_tray_run(&view, &job, fixture_rpc, &service) && service.changes == 1);

    job.command = SBW_TRAY_SELECT; job.automatic = true;
    strcpy_s(job.node, sizeof job.node, "A&B");
    strcpy_s(job.etag, sizeof job.etag, "stale");
    CHECK(sbw_tray_run(&view, &job, fixture_rpc, &service) && service.changes == 1);
    strcpy_s(job.etag, sizeof job.etag, "v1");
    service.reject = true;
    CHECK(sbw_tray_run(&view, &job, fixture_rpc, &service) && service.changes == 2);
    CHECK(view.automatic);
    service.reject = false;
    CHECK(!sbw_tray_run(&view, &job, fixture_rpc, &service));
    CHECK(!view.automatic && !view.inherited && !strcmp(view.outbound, "A&B"));
    job.command = SBW_TRAY_INHERIT; job.automatic = false;
    CHECK(!sbw_tray_run(&view, &job, fixture_rpc, &service));
    CHECK(view.inherited && !strcmp(view.outbound, "日本 01") && service.changes == 4);
    job.command = SBW_TRAY_SELECT;
    service.locked = true;
    CHECK(sbw_tray_run(&view, &job, fixture_rpc, &service) && !view.editable && !view.count);
    service.locked = false; service.wrong_catalog = true;
    CHECK(sbw_tray_run(&view, &job, fixture_rpc, &service) && !view.count && service.changes == 4);
    job.command = SBW_TRAY_DISCONNECT;
    CHECK(!sbw_tray_run(&view, &job, fixture_rpc, &service) && view.stopped && !*view.outbound);
    job.command = SBW_TRAY_CONNECT; service.offline = true;
    CHECK(sbw_tray_run(&view, &job, fixture_rpc, &service) && service.changes == 5);
    CHECK(!view.can_start && !view.can_stop && !view.running);

    wchar_t label[64];
    sbw_tray_label(label, 64, "local-12345678-1234-1234-1234-123456789abc/A&B\tTest", true);
    CHECK(!wcscmp(label, L"A&&B Test"));
    sbw_tray_label(label, 64, "A&B", false);
    CHECK(!wcscmp(label, L"A&B"));
    sbw_tray_label(label, 3, "A&", true);
    CHECK(!wcscmp(label, L"A"));
}

static void test_catalog_refresh(void) {
    tray_service service = {0};
    service.running = true;
    service.etag = "managed-v1"; service.mode = "node"; service.tag = "日本 01";
    sbw_tray_view view = {0};
    sbw_tray_job poll = {0}, job = {0};
    CHECK(!sbw_tray_run(&view, &poll, fixture_rpc, &service));
    CHECK(view.editable && view.count == 2);
    job.command = SBW_TRAY_SELECT;
    strcpy_s(job.etag, sizeof job.etag, view.etag);
    strcpy_s(job.node, sizeof job.node, view.nodes[0]);

    /* A local subscription can change while the menu is open, without
     * changing the managed profile's ETag. Never submit its removed tag. */
    service.replaced = true;
    CHECK(sbw_tray_run(&view, &job, fixture_rpc, &service));
    CHECK(!service.changes && view.count == 1 && !strcmp(view.nodes[0], "new"));
    service.replaced = false;
    CHECK(!sbw_tray_run(&view, &poll, fixture_rpc, &service));
    CHECK(view.count == 2 && !strcmp(view.nodes[0], "A&B"));

    job.command = SBW_TRAY_INHERIT;
    service.inspect_denied = true;
    CHECK(sbw_tray_run(&view, &job, fixture_rpc, &service));
    CHECK(!view.editable && !view.count && !service.changes);
    service.inspect_denied = false; service.routing_warning = true;
    CHECK(sbw_tray_run(&view, &job, fixture_rpc, &service));
    CHECK(!view.editable && !view.count && !service.changes);
    service.routing_warning = false; service.wrong_catalog = true;
    CHECK(sbw_tray_run(&view, &job, fixture_rpc, &service));
    CHECK(!view.editable && !view.count && !service.changes);
    service.wrong_catalog = false;
    CHECK(!sbw_tray_run(&view, &poll, fixture_rpc, &service));
    CHECK(view.editable && view.count == 2 && !service.changes);
}

static void test_reminders(void) {
    const int64_t now = 1800000000;
    sbj *subs = sbj_parse_cstr("[{\"metadata\":{\"available\":false,\"expires_at\":1}},"
                               "{\"metadata\":{\"available\":true,\"total_bytes\":100}}]");
    sbj *m = sbj_get(sbj_arr_at(subs, 1), "metadata");
    CHECK(!sbw_tray_subscription_warning(subs, now));
    sbj_set_int(m, "remaining_bytes", 11);
    sbj_set_int(m, "expires_at", now + 3 * 86400 + 1);
    CHECK(!sbw_tray_subscription_warning(subs, now));
    CHECK(sbw_tray_subscription_warning(subs, now + 1));
    sbj_set_int(m, "expires_at", 0);
    sbj_set_int(m, "remaining_bytes", 10);
    CHECK(sbw_tray_subscription_warning(subs, now));
    CHECK(sbw_tray_reminder_due(0, now) && !sbw_tray_reminder_due(now - 86399, now));
    CHECK(sbw_tray_reminder_due(now - 86400, now));
    sbj_free(subs);
}
int main(void) {
    test_reminders();
    test_notifications();
    test_controls();
    test_catalog_refresh();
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
    const char *diagnostics[] = {"diagnostics.preview", "diagnostics.upload"};
    for (size_t i = 0; i < sizeof diagnostics / sizeof diagnostics[0]; ++i) {
        char *json = sb_asprintf("{\"version\":1,\"id\":\"test\",\"method\":\"%s\",\"params\":{}}", diagnostics[i]);
        request = sbw_tray_request(json, strlen(json), &error); free(json);
        CHECK(request && sbj_string_is(sbj_get(request, "method"), diagnostics[i])); sbj_free(request);
    }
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
    puts("Tray controls, notifications, RPC allowlist, fixed loopback URL and launch arguments passed.");
    return 0;
}
