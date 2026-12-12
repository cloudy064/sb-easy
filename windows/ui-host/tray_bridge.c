#include "tray_bridge.h"
#include <shellapi.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <time.h>

sbw_tray_action sbw_tray_notification(sbw_tray_input *input, LPARAM notification,
                                      DWORD message_time, UINT double_click_time) {
    const UINT event = LOWORD(notification);
    /* A v4 gesture can send both the mouse-up and the corresponding shell
     * notification. Use raw mouse events only for legacy registrations. */
    if (event == NIN_BALLOONUSERCLICK) return SBW_TRAY_OPEN;
    if (input->version4) {
        if (event == WM_CONTEXTMENU) return SBW_TRAY_MENU;
        if (event == NIN_KEYSELECT) return SBW_TRAY_OPEN;
        if (event != NIN_SELECT) return SBW_TRAY_IGNORE;
    } else {
        if (event == WM_RBUTTONUP) return SBW_TRAY_MENU;
        if (event != WM_LBUTTONUP) return SBW_TRAY_IGNORE;
    }
    /* Open on the first click, even if launching the browser takes longer
     * than the double-click interval. Message timestamps wrap as DWORDs. */
    if (input->has_click && message_time - input->last_click <= double_click_time)
        return SBW_TRAY_IGNORE;
    input->has_click = true;
    input->last_click = message_time;
    return SBW_TRAY_OPEN;
}

sbj *sbw_tray_request(const char *body, size_t length, sbw_error *error) {
    static const char *methods[] = {
        "service.start", "protocol.hello", "status.get", "enrollment.status", "enrollment.apply",
        "updates.status", "updates.check", "updates.download", "updates.install", "updates.cancel", "updates.recover",
        "enrollment.forget", "config.summary", "config.refresh", "config.resolve", "config.validate", "config.inspect",
        "routing.gpt_default", "routing.gpt_server", "routing.gpt_node", "routing.set", "routing.group_save",
        "routing.group_remove", "routing.probe", "routing.delay", "routing.health.set", "routing.health.check",
        "routing.automatic.set", "preferences.export", "preferences.preview", "preferences.apply",
        "preferences.cloud.login", "preferences.cloud.mfa", "preferences.cloud.logout", "preferences.cloud.get",
        "preferences.cloud.put", "preferences.cloud.delete", "preferences.sync", "mode.set", "management.settings.get", "management.settings.set",
        "subscriptions.import", "subscriptions.refresh", "subscriptions.fetch", "subscriptions.save", "subscriptions.remove",
        "connection.start", "connection.stop", "runtime.snapshot", "runtime.summary", "tailscale.status", "traffic.snapshot", "traffic.clear", "logs.snapshot",
        "diagnostics.preview", "diagnostics.upload",
        "extensions.list", "extensions.change", "extensions.catalog", "extensions.catalog_update", "extensions.rollback",
        "extensions.install", "extensions.progress", "httpdebug.open", "httpdebug.export", "httpdebug.trust",
        "httpdebug.untrust", "httpdebug.start", "httpdebug.stop", "httpdebug.snapshot", "httpdebug.attach", "httpdebug.certificate",
        "capture.snapshot", "capture.validate", "capture.configure", "capture.rotate", "capture.read", "capture.delete", "capture.upload"
    };
    if (!body || !length || length > 1024U * 1024U || memchr(body, '\0', length)) {
        sbw_fail(error, "INVALID_REQUEST", "Invalid local web request.");
        return NULL;
    }
    sbj *request = sbw_json_parse(body, length, 32, error);
    if (!sbj_is_object(request) || !sbw_json_string(sbj_get(request, "id"), 128, false) ||
        !sbj_is_integer(sbj_get(request, "version")) || sbj_get_int(request, "version", 0) != 1 ||
        !sbw_json_string(sbj_get(request, "method"), 128, false) || !sbj_is_object(sbj_get(request, "params"))) {
        sbj_free(request);
        sbw_fail(error, "INVALID_REQUEST", "Invalid local web request.");
        return NULL;
    }
    for (size_t i = 0; i < sizeof methods / sizeof *methods; ++i)
        if (sbj_string_is(sbj_get(request, "method"), methods[i])) return request;
    sbj_free(request);
    sbw_fail(error, "NOT_IMPLEMENTED", "This operation is not available.");
    return NULL;
}

wchar_t *sbw_tray_browser_url(unsigned short port, const char *token, sbw_error *error) {
    if (!port || !token || strlen(token) != 64 || strspn(token, "0123456789abcdef") != 64) {
        sbw_fail(error, "INVALID_SESSION", "Invalid local web session.");
        return NULL;
    }
    char url[128];
    (void)sprintf_s(url, sizeof url, "http://127.0.0.1:%u/#session=%s", port, token);
    return sbw_wide(url, error);
}

bool sbw_tray_arguments(int count, const wchar_t *const *arguments, bool *background) {
    if (!arguments || !background || count < 1 || count > 2) return false;
    *background = false;
    if (count == 1 || !wcscmp(arguments[1], L"--open")) return true;
    if (!wcscmp(arguments[1], L"--background")) { *background = true; return true; }
    return false;
}

void sbw_tray_label(wchar_t *text, size_t capacity, const char *tag, bool menu) {
    if (!capacity) return;
    /* Local subscriptions prefix every tag with local-<UUID>/. */
    if (!strncmp(tag, "local-", 6) && strspn(tag + 6, "0123456789abcdef-") == 36 && tag[42] == '/' && tag[43])
        tag += 43;
    wchar_t *wide = sbw_wide(tag, NULL);
    size_t n = 0;
    for (size_t i = 0; wide && wide[i]; ++i) {
        wchar_t ch = wide[i];
        if (ch < 32 || (ch >= 0x202a && ch <= 0x202e) || (ch >= 0x2066 && ch <= 0x2069)) ch = L' ';
        bool pair = ch >= 0xd800 && ch <= 0xdbff;
        bool escape = menu && ch == L'&';
        if (n + (pair || escape ? 2U : 1U) >= capacity) break;
        text[n++] = ch;
        if (pair) text[n++] = wide[++i];
        if (escape) text[n++] = L'&';
    }
    text[n] = 0;
    free(wide);
}

/* Reuse the local web host's allowlist, request ID checks, verified service
 * pipe and cancellation. Never surface raw RPC responses in notifications. */
static sbj *tray_call(sbw_local_web_rpc rpc, void *user, const char *method, sbj *params) {
    sbj *request = sbj_object();
    sbj_set_int(request, "version", 1); sbj_set_str(request, "id", "tray");
    sbj_set_str(request, "method", method); sbj_set(request, "params", params ? params : sbj_object());
    char *body = sbj_dump(request, -1);
    sbj_free(request);
    char *raw = rpc(body, strlen(body), user);
    sbw_secret_free(body);
    sbj *reply = raw ? sbw_json_parse(raw, strlen(raw), 32, NULL) : NULL;
    sbw_secret_free(raw);
    sbj *result = sbj_get_bool(reply, "ok", false) ? sbj_take(reply, "result") : NULL;
    sbj_free(reply);
    return result;
}

static const sbj *default_group(const sbj *groups) {
    for (size_t i = 0; i < sbj_arr_len(groups); ++i) {
        const sbj *group = sbj_arr_at(groups, i);
        if (sbj_string_is(sbj_get(group, "id"), "default")) return group;
    }
    return NULL;
}
static bool copy_tag(char *dest, const sbj *tag) {
    if (!sbw_json_string(tag, SBW_TRAY_TAG - 1, false)) return false;
    memcpy(dest, tag->v.str.ptr, tag->v.str.len + 1);
    return true;
}
static bool has_node(const sbw_tray_view *view, const char *tag) {
    for (size_t i = 0; i < view->count; ++i) if (!strcmp(view->nodes[i], tag)) return true;
    return false;
}
static void read_nodes(sbw_tray_view *view, const sbj *catalog) {
    if (!sbj_string_is(sbj_get(catalog, "etag"), view->etag)) return;
    const sbj *nodes = sbj_get(catalog, "nodes");
    for (size_t i = 0; i < sbj_arr_len(nodes); ++i) {
        const sbj *node = sbj_arr_at(nodes, i);
        const char *type = sbj_get_str(node, "type", ""), *tag = sbj_get_str(node, "tag", "");
        if (!*type || !strcmp(type, "block") || !strcmp(type, "direct") ||
            !strncmp(tag, "sb-easy-local-", 14) || has_node(view, tag)) continue;
        if (view->count == SBW_TRAY_NODES) { view->more = true; break; }
        if (copy_tag(view->nodes[view->count], sbj_get(node, "tag"))) ++view->count;
    }
}
bool sbw_tray_subscription_warning(const sbj *sources, int64_t now) {
    for (size_t i = 0; i < sbj_arr_len(sources); ++i) {
        const sbj *metadata = sbj_get(sbj_arr_at(sources, i), "metadata");
        if (!sbj_get_bool(metadata, "available", false)) continue;
        int64_t expires = sbj_get_int(metadata, "expires_at", 0);
        int64_t total = sbj_get_int(metadata, "total_bytes", 0);
        int64_t remaining = sbj_get_int(metadata, "remaining_bytes", -1);
        if ((expires > 0 && expires <= now + 3 * 86400) ||
            (total > 0 && remaining >= 0 && remaining <= total / 10)) return true;
    }
    return false;
}
bool sbw_tray_reminder_due(int64_t last, int64_t now) {
    return now > 0 && (last <= 0 || now < last || now - last >= 86400);
}
static void read_status(sbw_tray_view *view, sbw_local_web_rpc rpc, void *user) {
    sbw_tray_view next = {0};
    sbj *status = tray_call(rpc, user, "status.get", NULL);
    const sbj *phase = sbj_get(status, "phase");
    bool running = sbj_get_bool(status, "core_running", false);
    bool stopped = sbj_string_is(phase, "STOPPED"), degraded = sbj_string_is(phase, "DEGRADED");
    next.running = running; next.stopped = stopped && !running;
    next.can_start = !running && (stopped || degraded) && sbj_get_bool(status, "connection_available", false) &&
        (sbj_get_bool(status, "enrolled", false) || sbj_string_is(sbj_get(status, "mode"), "independent"));
    next.can_stop = running || degraded || sbj_string_is(phase, "RUNNING");
    if (!status) next.phase = L"本地服务不可用";
    else if (degraded) next.phase = L"连接异常";
    else if (sbj_string_is(phase, "STARTING")) next.phase = L"正在连接";
    else if (sbj_string_is(phase, "STOPPING")) next.phase = L"正在断开";
    else if (sbj_string_is(phase, "ROLLING_BACK")) next.phase = L"正在恢复配置";
    else if (running) next.phase = L"已连接";
    else if (stopped) next.phase = next.can_start ? L"已断开" : L"请打开网页完成配置";
    else next.phase = L"服务状态未知";
    next.degraded = degraded;
    sbj_free(status);

    if (running || stopped || degraded) {
        sbj *config = tray_call(rpc, user, "config.summary", NULL);
        next.subscription_warning = sbw_tray_subscription_warning(
            sbj_get(sbj_get(config, "subscriptions"), "local"), (int64_t)time(NULL));
        const sbj *group = default_group(sbj_get(config, "routing_groups"));
        if (running && group && sbj_get_bool(config, "routing_live", false)) {
            const sbj *mode = sbj_get(group, "mode");
            next.automatic = sbj_string_is(mode, "automatic");
            next.inherited = sbj_string_is(mode, "server");
            const sbj *health = default_group(sbj_get(sbj_get(config, "health"), "groups"));
            if (!next.automatic || !copy_tag(next.outbound, sbj_get(health, "selected")))
                copy_tag(next.outbound, sbj_get(group, "outbound"));
            next.editable = sbj_get_bool(group, "editable", false) &&
                            copy_tag(next.etag, sbj_get(config, "active_etag"));
        }
        sbj_free(config);
        if (next.editable) {
            /* A managed ETag covers neither local subscriptions nor access
             * to the catalog. Refresh both on each poll and before a switch. */
            sbj *inspection = tray_call(rpc, user, "config.inspect", NULL);
            if (!sbj_get_bool(inspection, "routing_warning", false))
                read_nodes(&next, sbj_get(inspection, "active"));
            sbj_free(inspection);
            next.editable = next.count > 0;
        }
    }
    *view = next;
}

const wchar_t *sbw_tray_run(sbw_tray_view *view, const sbw_tray_job *job, sbw_local_web_rpc rpc, void *user) {
    read_status(view, rpc, user);
    if (job->command == SBW_TRAY_POLL) return NULL;
    bool connect = job->command == SBW_TRAY_CONNECT;
    bool route = job->command == SBW_TRAY_SELECT || job->command == SBW_TRAY_INHERIT;
    const char *method;
    sbj *params = NULL;
    if (route) {
        bool select_node = job->command == SBW_TRAY_SELECT;
        if (!view->editable || strcmp(view->etag, job->etag) || view->automatic != job->automatic ||
            (select_node && !has_node(view, job->node))) return L"可用出口已变化，请重新选择。";
        method = "routing.set";
        params = sbj_object();
        sbj_set_str(params, "group", "default");
        sbj_set_str(params, "mode", select_node ? "node" : "server");
        if (select_node) sbj_set_str(params, "node", job->node);
    } else {
        if (connect ? !view->can_start : job->command != SBW_TRAY_DISCONNECT || !view->can_stop)
            return L"连接状态已变化，请重试。";
        method = connect ? "connection.start" : "connection.stop";
    }
    sbj *reply = tray_call(rpc, user, method, params);
    bool ok = sbj_is_object(reply);
    sbj_free(reply);
    read_status(view, rpc, user);
    if (route) {
        bool matches = job->command == SBW_TRAY_INHERIT ? view->inherited :
            !view->inherited && !view->automatic && !strcmp(view->outbound, job->node);
        if (!ok || !matches) return L"未能确认默认出口已切换，请打开网页检查分流设置。";
    } else if (!ok || (connect ? !view->running : !view->stopped))
        return connect ? L"未能确认连接，请打开网页查看详情。" : L"未能确认断开，请打开网页查看详情。";
    return NULL;
}
