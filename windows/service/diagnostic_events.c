#include "diagnostic_events.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Keep separate space for lifecycle events. A burst of ordinary flows must
 * never hide the very restart that caused the burst. */
enum { CORE_ROWS = 39, FLOW_ROWS = 140, MAX_AGE_MS = 15 * 60 * 1000, SLOTS = 1024 };
typedef struct { uint64_t ms; char text[160]; } row;
typedef struct {
    unsigned id, serial;
    uint64_t started;
    const char *app, *route;
    bool ws;
} flow;

struct sbw_events {
    row core[CORE_ROWS], traffic[FLOW_ROWS];
    size_t next_core, next_traffic;
    flow flows[SLOTS];
    unsigned sequence;
};

sbw_events *sbw_events_new(void) { return sb_xcalloc(1, sizeof(sbw_events)); }
void sbw_events_clear(sbw_events *events) { memset(events, 0, sizeof *events); }

static bool starts(const char *s, const char *prefix) {
    return strncmp(s, prefix, strlen(prefix)) == 0;
}

/* Only literals can cross the boundary into the report. In particular, never
 * copy a remainder, error message, PID, tag, process path or raw flow ID. */
static const char *lifecycle(const char *s) {
    static const char *const known[] = {
        "connection.start begin", "connection.start ok", "connection.stop begin", "connection.stop ok",
        "core.activate manual-connect", "core.activate managed-config", "core.activate command-restart",
        "core.activate command-reload", "core.activate recovery", "core.activate local-settings",
        "core.activate rollback", "core.activate update-resume", "network.change keep-running",
        "core.probe-miss CORE_HEALTH_TIMEOUT", "core.probe-miss CORE_HEALTH_FAILED",
        "core.probe-recovered running", "core.loss CORE_HEALTH_IDENTITY", "core.loss CORE_HEALTH_EXITED",
        "core.loss CORE_HEALTH_TIMEOUT", "core.loss CORE_HEALTH_FAILED", "core.loss process-exit",
        "subscription.refresh apply", "routing.set ok", "routing.group_set ok", "diagnostics.incident marked"
    };
    if (starts(s, "core.launch run ")) return "core.launch run";
    if (starts(s, "core.stop forced=1 ")) return "core.stop forced";
    if (starts(s, "core.stop forced=0 signal_exit=0 ")) return "core.stop graceful";
    if (starts(s, "service logger-ready ")) return "service ready";
    for (size_t i = 0; i < sizeof known / sizeof *known; ++i)
        if (sb_streq(s, known[i])) return known[i];
    return starts(s, "core.loss ") ? "core.loss other" : NULL;
}

static const char *category(const char *path) {
    const char *name = strrchr(path, '\\');
    name = name ? name + 1 : path;
    if (!_stricmp(name, "ChatGPT.exe")) return "ChatGPT";
    if (!_stricmp(name, "codex.exe")) return "Codex";
    if (!_stricmp(name, "ssh.exe")) return "SSH";
    if (!_stricmp(name, "rustdesk.exe")) return "RustDesk";
    return NULL;
}

static const char *outcome(const char *msg, bool error) {
    if (starts(msg, "connection: connection upload finished")) return "upload-end";
    if (starts(msg, "connection: connection download finished")) return "download-end";
    if (!error && !starts(msg, "router: flow closed:")) return NULL;
    if (strstr(msg, "timeout") || strstr(msg, "deadline exceeded")) return "timeout";
    if (strstr(msg, "reset") || strstr(msg, "forcibly closed")) return "reset";
    if (strstr(msg, "canceled") || strstr(msg, "cancelled")) return "cancelled";
    if (strstr(msg, "EOF")) return "eof";
    return error ? "error" : "closed";
}

static void record_flow(sbw_events *e, const char *utc, uint64_t ms, const char *line) {
    const char *p = strstr(line, " [");
    if (!p) return;
    p += 2;
    if (*p < '0' || *p > '9') return;
    char *end = NULL;
    unsigned long id = strtoul(p, &end, 10);
    if (!id || end - p > 10 || *end != ' ') return;
    const char *msg = strstr(end, "] ");
    if (!msg) return;
    msg += 2;
    bool error = strstr(line, "ERROR [") != NULL;
    flow *f = &e->flows[id % SLOTS];
    bool tracked = f->id == id;
    if (starts(msg, "router: found process path: ")) {
        const char *app = category(msg + strlen("router: found process path: "));
        if (app) *f = (flow){.id = (unsigned)id, .started = ms, .app = app};
        else if (tracked) memset(f, 0, sizeof *f);
        return;
    }
    if (sb_streq(msg, "router: sniffed protocol: tls, domain: ws.chatgpt.com")) {
        if (!tracked) *f = (flow){.id = (unsigned)id, .started = ms};
        f->ws = true;
        return;
    }
    const char *event = outcome(msg, error);
    if (!event && (starts(msg, "outbound/") || starts(msg, "router: pre-match: forward "))) {
        if (!tracked || f->serial || (!strstr(msg, "forward tcp ") && !strstr(msg, "outbound connection to "))) return;
        event = "start";
    }
    if (!event || (!tracked && !error && !starts(msg, "router: flow closed:"))) return;
    flow unknown = {.started = ms};
    if (!tracked) f = &unknown;
    if (!f->serial) f->serial = ++e->sequence;
    if (strstr(msg, "outbound/direct[")) f->route = "direct";
    else if (strstr(msg, "outbound/wireguard[") || strstr(msg, "outbound/tailscale[")) f->route = "tunnel";
    else if (strstr(msg, "outbound/")) f->route = "proxy";
    row *r = &e->traffic[e->next_traffic];
    e->next_traffic = (e->next_traffic + 1) % FLOW_ROWS;
    r->ms = ms;
    snprintf(r->text, sizeof r->text, "%.24s flow=%u app=%s kind=%s route=%s event=%s age_ms=%llu",
             utc, f->serial, f->app ? f->app : "other", f->ws ? "ws" : "other",
             f->route ? f->route : "unknown", event, (unsigned long long)(ms - f->started));
}

void sbw_events_record(sbw_events *e, const char *utc, uint64_t ms, bool service, const char *line) {
    const char *event = NULL;
    if (service) event = lifecycle(line);
    else if (strstr(line, " INFO network: updated default interface ")) event = "interface observed";
    else if (strstr(line, " INFO network: updated network environment:")) event = "network observed";
    else if (strstr(line, " INFO sing-box started")) event = "core ready";
    else { record_flow(e, utc, ms, line); return; }
    if (!event) return;
    if (sb_streq(event, "core.launch run")) memset(e->flows, 0, sizeof e->flows);
    row *r = &e->core[e->next_core];
    e->next_core = (e->next_core + 1) % CORE_ROWS;
    r->ms = ms;
    snprintf(r->text, sizeof r->text, "%.24s %s", utc, event);
}

sbj *sbw_events_snapshot(const sbw_events *e, uint64_t ms) {
    sbj *lines = sbj_array();
    if (!e) return lines;
    const row *selected[CORE_ROWS + FLOW_ROWS];
    size_t a = 0, b = 0, count = 0;
    unsigned starts_count = 0, timeouts = 0, resets = 0, launches = 0;
    while (a < CORE_ROWS || b < FLOW_ROWS) {
        const row *c = &e->core[(a + e->next_core) % CORE_ROWS];
        const row *f = &e->traffic[(b + e->next_traffic) % FLOW_ROWS];
        const row *r;
        if (b == FLOW_ROWS || (a < CORE_ROWS && c->ms <= f->ms)) { r = c; ++a; }
        else { r = f; ++b; }
        if (!r->text[0] || ms - r->ms > MAX_AGE_MS) continue;
        selected[count++] = r;
        if (strstr(r->text, " event=start ")) ++starts_count;
        if (strstr(r->text, " event=timeout ")) ++timeouts;
        if (strstr(r->text, " event=reset ")) ++resets;
        if (strstr(r->text, " core.launch run")) ++launches;
    }
    char summary[128];
    snprintf(summary, sizeof summary, "recent starts=%u timeouts=%u resets=%u launches=%u",
             starts_count, timeouts, resets, launches);
    sbj_arr_push(lines, sbj_str(summary));
    for (size_t i = 0; i < count; ++i) sbj_arr_push(lines, sbj_str(selected[i]->text));
    return lines;
}
