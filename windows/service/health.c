#include "health.h"
#include <winhttp.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

struct sbw_health {
    sbj *groups, *policy, *targets, *results, *states;
    sbj *samples, *switches;
    DWORD pid;
    LONG network_generation;
    uint64_t next_ms;
    int64_t checked_at;
    size_t cursor;
    bool retry_soon, valid;
    unsigned phase; /* 0 idle, 1 probing, 2 selecting, 3 verifying, 4 restoring, 5 verifying restore */
    sbw_error error;
};

sbj *sbw_health_policy(const sbj *identity) {
    const sbj *saved = sbj_get(identity, "windows_health");
    if (saved) return sbj_clone(saved);
    sbj *policy = sbj_object();
    sbj_set_bool(policy, "enabled", true);
    sbj_set_str(policy, "probe_url", "https://www.gstatic.com/generate_204");
    sbj_set_int(policy, "interval_seconds", 180);
    sbj_set_int(policy, "timeout_millis", 5000);
    sbj_set_int(policy, "tolerance_millis", 100);
    sbj_set_str(policy, "selection", "failover");
    return policy;
}
static bool integer_range(const sbj *object, const char *key, int64_t low, int64_t high) {
    const sbj *value = sbj_get(object, key);
    return sbj_is_integer(value) && sbj_as_int(value, -1) >= low && sbj_as_int(value, -1) <= high;
}
static bool probe_url_valid(const sbj *value) {
    if (!sbw_json_string(value, 2048, false)) return false;
    const char *url = sbj_as_str(value, "");
    if (strncmp(url, "https://", 8) || strpbrk(url, "#\\")) return false;
    const char *authority_end = strpbrk(url + 8, "/?");
    const char *userinfo = strchr(url + 8, '@');
    if (userinfo && (!authority_end || userinfo < authority_end)) return false;
    for (const unsigned char *p = (const unsigned char *)url; *p; ++p) if (*p <= 32 || *p == 127) return false;
    wchar_t *wide = sbw_wide(url, NULL); if (!wide) return false;
    URL_COMPONENTS parts = {0}; parts.dwStructSize = sizeof parts;
    parts.dwHostNameLength = parts.dwUserNameLength = parts.dwPasswordLength = (DWORD)-1;
    bool valid = WinHttpCrackUrl(wide, 0, 0, &parts) && parts.nScheme == INTERNET_SCHEME_HTTPS &&
                 parts.dwHostNameLength && !parts.dwUserNameLength && !parts.dwPasswordLength;
    free(wide); return valid;
}
bool sbw_health_policy_valid(const sbj *policy) {
    const sbj *urls = sbj_get(policy, "group_probe_urls");
    if (urls) {
        if (!sbj_is_object(urls) || sbj_obj_len(urls) > 64) return false;
        for (size_t i = 0; i < sbj_obj_len(urls); ++i) {
            const char *id = sbj_obj_key(urls, i);
            size_t length = urls->v.obj.key_lens[i];
            if (!length || length > 64 || strspn(id, "abcdefghijklmnopqrstuvwxyz0123456789-") != length ||
                !probe_url_valid(sbj_obj_val(urls, i))) return false;
        }
    }
    return sbj_is_object(policy) && sbj_obj_len(policy) == (urls ? 7u : 6u) && sbj_is_bool(sbj_get(policy, "enabled")) &&
           probe_url_valid(sbj_get(policy, "probe_url")) && integer_range(policy, "interval_seconds", 30, 86400) &&
           integer_range(policy, "timeout_millis", 500, 30000) && integer_range(policy, "tolerance_millis", 0, 10000) &&
           (sbj_string_is(sbj_get(policy, "selection"), "failover") || sbj_string_is(sbj_get(policy, "selection"), "fastest"));
}
sbj *sbw_health_change(const sbj *identity, const sbj *policy, sbw_error *error) {
    if (!sbj_is_object(identity) || !sbw_health_policy_valid(policy)) {
        sbw_fail(error, "INVALID_REQUEST", "Use an HTTPS probe URL, a 30–86400 second interval, a 500–30000 ms timeout and a 0–10000 ms tolerance."); return NULL;
    }
    if (!sbj_get_bool(policy, "enabled", false)) {
        const sbj *routing = sbj_get(identity, "windows_routing");
        for (size_t i = 0; i < sbj_obj_len(routing); ++i)
            if (sbj_string_is(sbj_get(sbj_obj_val(routing, i), "mode"), "automatic")) {
                sbw_fail(error, "HEALTH_REQUIRED", "Choose a fixed node for every automatic group before disabling health checks."); return NULL;
            }
    }
    sbj *result = sbj_clone(identity); sbj_set(result, "windows_health", sbj_clone(policy)); return result;
}

static bool member(const sbj *values, const char *tag) {
    for (size_t i = 0; i < sbj_arr_len(values); ++i) if (sbj_string_is(sbj_arr_at(values, i), tag)) return true;
    return false;
}
/* Groups inheriting the same default URL share a probe. Explicit overrides
 * get their own result namespace. Probe URLs never enter result snapshots. */
static const char *probe_group(const sbj *policy, const sbj *group) {
    const char *id = sbj_get_str(group, "id", "");
    return sbj_has(sbj_get(policy, "group_probe_urls"), id) ? id : "";
}
static sbj *result_for(const sbj *results, const char *tag, const char *scope) {
    for (size_t i = 0; i < sbj_arr_len(results); ++i) {
        sbj *row = sbj_arr_at(results, i);
        if (sbj_string_is(sbj_get(row, "tag"), tag) && sb_streq(sbj_get_str(row, "group_id", ""), scope)) return row;
    }
    return NULL;
}
static int64_t latency(const sbj *results, const char *tag, const sbj *policy, const char *scope) {
    const sbj *result = result_for(results, tag, scope);
    int64_t delay = sbj_get_int(result, "delay_ms", -1);
    return sbj_get_bool(result, "success", false) && delay > 0 && delay <= sbj_get_int(policy, "timeout_millis", 0) ? delay : -1;
}
static const char *choose(const char *current, const sbj *candidates, const sbj *results,
                          const sbj *policy, const char *scope) {
    const char *best = NULL; int64_t best_delay = INT64_MAX;
    for (size_t i = 0; i < sbj_arr_len(candidates); ++i) {
        const char *candidate = sbj_as_str(sbj_arr_at(candidates, i), "");
        int64_t delay = latency(results, candidate, policy, scope);
        if (delay > 0 && delay < best_delay) { best = candidate; best_delay = delay; }
    }
    if (!best) return NULL;
    int64_t current_delay = current && member(candidates, current) ? latency(results, current, policy, scope) : -1;
    if (current_delay > 0 && (sbj_string_is(sbj_get(policy, "selection"), "failover") ||
        current_delay - best_delay <= sbj_get_int(policy, "tolerance_millis", 100))) return current;
    return best;
}
const char *sbw_health_choose(const char *current, const sbj *candidates, const sbj *results, const sbj *policy) {
    return choose(current, candidates, results, policy, "");
}
sbw_health *sbw_health_new(void) { return sb_xcalloc(1, sizeof(sbw_health)); }
void sbw_health_request(sbw_health *h) { if (h && !h->phase) h->next_ms = 0; }
void sbw_health_reset(sbw_health *health) {
    if (!health) return;
    sbj_free(health->groups); sbj_free(health->policy); sbj_free(health->targets);
    sbj_free(health->samples); sbj_free(health->switches);
    sbj_free(health->results); sbj_free(health->states); memset(health, 0, sizeof *health);
}
void sbw_health_free(sbw_health *health) { if (health) { sbw_health_reset(health); free(health); } }
static void finish(sbw_health *h, uint64_t now) {
    h->phase = 0; h->checked_at = (int64_t)time(NULL) * 1000;
    h->next_ms = now + (h->retry_soon ? 5000 : (uint64_t)sbj_get_int(h->policy, "interval_seconds", 180) * 1000);
    h->retry_soon = false;
}
/* This log is scoped to one service configuration and kept in memory.
 * Store only display tags and fixed outcomes, never probe URLs or errors. */
static void switch_outcome(sbw_health *h, const char *outcome) {
    if (h->phase >= 3) sbj_set_str(sbj_arr_at(h->switches, 0), "outcome", outcome);
}
static void record_switch(sbw_health *h, const sbj *group, const char *from, const char *to,
                          const char *reason, const char *outcome) {
    sbj *entry = sbj_object();
    sbj_set_int(entry, "at", (int64_t)time(NULL) * 1000);
    sbj_set_str(entry, "group_id", sbj_get_str(group, "id", ""));
    sbj_set_str(entry, "from", from);
    sbj_set_str(entry, "to", to);
    sbj_set_str(entry, "reason", reason);
    sbj_set_str(entry, "outcome", outcome);
    sbj_arr_insert(h->switches, 0, entry);
    if (sbj_arr_len(h->switches) > 20) sbj_arr_remove(h->switches, 20);
}
static bool cancelled(sbw_health *h, const sbw_error *error) {
    if (!sb_streq(error->code, "CANCELLED") && !sb_streq(error->code, "CORE_CANCELLED")) return false;
    switch_outcome(h, "interrupted");
    h->phase = 0; h->next_ms = 0; h->cursor = 0; h->retry_soon = false;
    sbj_free(h->results); h->results = sbj_array();
    sbj_free(h->states); h->states = sbj_array();
    memset(&h->error, 0, sizeof h->error); return true;
}
static const char *selected(const sbj *proxies, const sbj *group) {
    const sbj *proxy = sbj_get(sbj_get(proxies, "proxies"), sbj_get_str(group, "selector", ""));
    return sbj_get_str(proxy, "now", sbj_get_str(group, "outbound", ""));
}
static void add_target(sbw_health *h, const char *tag, const char *scope) {
    if (!*tag || result_for(h->targets, tag, scope)) return;
    sbj *target = sbj_object();
    sbj_set_str(target, "tag", tag);
    if (*scope) sbj_set_str(target, "group_id", scope);
    sbj_arr_push(h->targets, target);
}
static void begin_cycle(sbw_health *h, uint64_t now, const sbw_health_transport *transport) {
    sbj *proxies = NULL; sbw_error error = {0};
    if (transport->proxies(transport->context, &proxies, &error)) {
        sbj_free(proxies); if (cancelled(h, &error)) return;
        h->error = error; finish(h, now); return;
    }
    sbj_free(h->targets); h->targets = sbj_array(); sbj_free(h->results); h->results = sbj_array();
    sbj *previous = h->states; h->states = sbj_array(); memset(&h->error, 0, sizeof h->error);
    for (size_t i = 0; i < sbj_arr_len(h->groups); ++i) {
        const sbj *group = sbj_arr_at(h->groups, i);
        const char *current = selected(proxies, group);
        const char *scope = probe_group(h->policy, group);
        const sbj *prior = sbj_arr_at(previous, i);
        bool automatic = sbj_string_is(sbj_get(group, "mode"), "automatic");
        sbj *state = sbj_object(); sbj_set_str(state, "id", sbj_get_str(group, "id", ""));
        sbj_set_str(state, "selected", current); sbj_set_bool(state, "automatic", automatic);
        if (automatic && sbj_string_is(sbj_get(prior, "selected"), current))
            sbj_set_int(state, "failures", sbj_get_int(prior, "failures", 0));
        sbj_set_str(state, "error_code", ""); sbj_arr_push(h->states, state);
        if (automatic) {
            const sbj *candidates = sbj_get(group, "automatic_candidates");
            for (size_t j = 0; j < sbj_arr_len(candidates); ++j) {
                const char *tag = sbj_as_str(sbj_arr_at(candidates, j), "");
                add_target(h, tag, scope);
            }
        } else add_target(h, current, scope);
    }
    sbj_free(previous); sbj_free(proxies);
    if (sbj_arr_len(h->targets) > 256) {
        sbw_fail(&h->error, "HEALTH_NODE_LIMIT", "Too many health targets; reduce automatic candidate lists."); finish(h, now); return;
    }
    h->cursor = 0; h->phase = 1;
}
static bool probe_target(sbw_health *h, sbj *result, const sbw_health_transport *transport) {
    const char *url = sbj_get_str(sbj_get(h->policy, "group_probe_urls"), sbj_get_str(result, "group_id", ""),
                                  sbj_get_str(h->policy, "probe_url", ""));
    DWORD timeout = (DWORD)sbj_get_int(h->policy, "timeout_millis", 5000);
    int64_t delay = -1; sbw_error error = {0};
    int rc = transport->probe(transport->context, sbj_get_str(result, "tag", ""), url, timeout, &delay, &error);
    if (rc && cancelled(h, &error)) return false;
    bool success = !rc && delay > 0 && delay <= timeout;
    /* A null sample means that the core could not measure a delay.
     * Keep at most ten completed probes per node and URL scope. */
    const char *scope = sbj_get_str(result, "group_id", ""), *tag = sbj_get_str(result, "tag", "");
    sbj *by_node = sbj_get_or_object(h->samples, scope);
    sbj *samples = sbj_get(by_node, tag);
    if (!samples) { samples = sbj_array(); sbj_set(by_node, tag, samples); }
    sbj_arr_push(samples, success ? sbj_int(delay) : sbj_null());
    if (sbj_arr_len(samples) > 10) sbj_arr_remove(samples, 0);
    sbj_set(result, "samples", sbj_clone(samples));
    sbj_set_bool(result, "success", success);
    if (success) sbj_set_int(result, "delay_ms", delay); else sbj_set_null(result, "delay_ms");
    sbj_set_str(result, "error_code", success ? "" : error.code[0] ? error.code : "HEALTH_PROBE_FAILED");
    return true;
}
void sbw_health_step(sbw_health *h, const sbj *groups, const sbj *policy, DWORD pid,
                      LONG generation, uint64_t now, const sbw_health_transport *transport) {
    if (!h || !transport || !transport->proxies || !transport->probe || !transport->select) return;
    if (h->pid != pid || h->network_generation != generation || !sbj_equal(h->groups, groups) || !sbj_equal(h->policy, policy)) {
        switch_outcome(h, "interrupted");
        sbj *history = NULL;
        if (sbj_equal(h->groups, groups) && sbj_equal(h->policy, policy)) {
            history = h->switches;
            h->switches = NULL;
        }
        sbw_health_reset(h); h->pid = pid; h->network_generation = generation;
        h->switches = history ? history : sbj_array();
        h->samples = sbj_object();
        h->groups = sbj_clone(groups); h->policy = sbj_clone(policy);
        h->valid = sbw_health_policy_valid(policy);
        if (!h->valid) sbw_fail(&h->error, "HEALTH_POLICY_INVALID", "Saved health settings are invalid.");
    }
    if (!h->valid || !pid || !sbj_get_bool(policy, "enabled", false)) return;
    if (!h->phase) { if (now >= h->next_ms) begin_cycle(h, now, transport); return; }
    if (h->phase == 1) {
        if (h->cursor >= sbj_arr_len(h->targets)) { h->phase = 2; h->cursor = 0; return; }
        sbj *result = sbj_clone(sbj_arr_at(h->targets, h->cursor));
        if (!probe_target(h, result, transport)) { sbj_free(result); return; }
        sbj_arr_push(h->results, result); ++h->cursor; return;
    }
    if (h->cursor >= sbj_arr_len(h->groups)) { finish(h, now); return; }
    const sbj *group = sbj_arr_at(h->groups, h->cursor);
    sbj *state = sbj_arr_at(h->states, h->cursor);
    const char *scope = probe_group(policy, group);
    const char *expected = sbj_get_str(state, "selected", "");
    if (!sbj_get_bool(state, "automatic", false)) {
        if (latency(h->results, expected, policy, scope) < 0)
            sbj_set_str(state, "error_code", "FIXED_EXIT_UNHEALTHY");
        ++h->cursor; return;
    }
    sbj *proxies = NULL; sbw_error error = {0};
    if (transport->proxies(transport->context, &proxies, &error)) {
        sbj_free(proxies); if (cancelled(h, &error)) return;
        switch_outcome(h, "unconfirmed");
        sbj_set_str(state, "error_code", error.code[0] ? error.code : "HEALTH_SELECTION_UNAVAILABLE");
        h->phase = 2; ++h->cursor; return;
    }
    const char *current = selected(proxies, group);
    bool same = sb_streq(current, expected);
    sbj_set_str(state, "selected", current);
    const sbj *candidates = sbj_get(group, "automatic_candidates");
    const sbj *last = sbj_arr_at(h->switches, 0);
    const char *previous = sbj_get_str(last, "from", "");
    if (h->phase == 4) {
        /* Restore only when the old candidate passed this cycle and the
         * current selector still points at our own failed switch. */
        const sbj *live = sbj_get(sbj_get(proxies, "proxies"), sbj_get_str(group, "selector", ""));
        if (!same || !sbj_has(live, "now")) switch_outcome(h, "unconfirmed");
        else if (transport->select(transport->context, sbj_get_str(group, "selector", ""), previous, &error)) {
            if (cancelled(h, &error)) { sbj_free(proxies); return; }
            switch_outcome(h, "restore_failed");
            sbj_set_str(state, "error_code", "HEALTH_RESTORE_FAILED");
        } else {
            sbj_set_str(state, "selected", previous);
            switch_outcome(h, "restoring");
            h->phase = 5; sbj_free(proxies); return;
        }
        h->phase = 2;
    } else if (h->phase == 3 || h->phase == 5) {
        /* A selector write alone is not evidence that the new route works.
         * Read back the selection, then repeat this group's specific probe. */
        const sbj *live = sbj_get(sbj_get(proxies, "proxies"), sbj_get_str(group, "selector", ""));
        sbj *result = same && sbj_has(live, "now") ? result_for(h->results, current, scope) : NULL;
        if (result && !probe_target(h, result, transport)) { sbj_free(proxies); return; }
        bool verified = sbj_get_bool(result, "success", false);
        sbj_set_bool(state, "verified", verified);
        sbj_set_int(state, "failures", result && !verified ? 1 : 0);
        bool restoring = h->phase == 5;
        if (!result) switch_outcome(h, "unconfirmed");
        else if (verified) switch_outcome(h, restoring ? "restored" : "verified");
        else if (!restoring && member(candidates, previous) && latency(h->results, previous, policy, scope) > 0) {
            sbj_set_str(state, "error_code", "HEALTH_RESTORING");
            switch_outcome(h, "restoring");
            h->phase = 4; sbj_free(proxies); return;
        } else switch_outcome(h, restoring ? "restore_failed" : "verify_failed");
        sbj_set_str(state, "error_code", verified ? "" : restoring ? "HEALTH_RESTORE_FAILED" : "HEALTH_VERIFY_FAILED");
        h->phase = 2;
    } else if (!same) {
        /* A manual choice raced the probe. Never overwrite that selection. */
        sbj_set_int(state, "failures", 0);
        h->retry_soon = true;
    } else {
        bool failed = member(candidates, current) && latency(h->results, current, policy, scope) < 0;
        int failures = failed ? (sbj_get_int(state, "failures", 0) ? 2 : 1) : 0;
        sbj_set_int(state, "failures", failures);
        const char *choice = choose(current, candidates, h->results, policy, scope);
        if (!choice) sbj_set_str(state, "error_code", "AUTOMATIC_ALL_FAILED");
        else if (failures == 1) {
            sbj_set_str(state, "error_code", "HEALTH_RETRY_PENDING");
            h->retry_soon = true;
        } else if (!sb_streq(choice, current)) {
            int rc = transport->select(transport->context, sbj_get_str(group, "selector", ""), choice, &error);
            if (rc && cancelled(h, &error)) { sbj_free(proxies); return; }
            const char *reason = failed ? "failed" : member(candidates, current) ? "faster" : "outside_pool";
            record_switch(h, group, current, choice, reason, rc ? "switch_failed" : "checking");
            if (rc) sbj_set_str(state, "error_code", error.code[0] ? error.code : "HEALTH_SWITCH_FAILED");
            else {
                sbj_set_str(state, "selected", choice);
                sbj_set_str(state, "error_code", "HEALTH_VERIFY_PENDING");
                sbj_set_int(state, "failures", 0);
                h->phase = 3; sbj_free(proxies); return;
            }
        }
    }
    sbj_free(proxies); ++h->cursor;
}
sbj *sbw_health_snapshot(const sbw_health *h) {
    sbj *result = sbj_object();
    sbj_set_bool(result, "running", h && h->pid); sbj_set_bool(result, "checking", h && h->phase);
    sbj_set_int(result, "checked_at", h ? h->checked_at : 0);
    sbj_set_int(result, "completed", h ? (int64_t)sbj_arr_len(h->results) : 0);
    sbj_set_int(result, "total", h ? (int64_t)sbj_arr_len(h->targets) : 0);
    sbj_set_str(result, "error_code", h ? h->error.code : "");
    sbj_set(result, "results", h && h->results ? sbj_clone(h->results) : sbj_array());
    sbj_set(result, "switches", h && h->switches ? sbj_clone(h->switches) : sbj_array());
    sbj_set(result, "groups", h && h->states ? sbj_clone(h->states) : sbj_array());
    return result;
}
