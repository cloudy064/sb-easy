#include "sb/config_sync.h"
#include "sb/config_etag.h"
#include "sb/node_dns.h"
#include "sqlite_internal.h"
#include "text_index.h"
#include <time.h>

#define CONFIG_SYNC_LIMIT (1024u * 1024u)

sbj *sb_config_merge_patch(const sbj *base, const sbj *patch) {
    if (!sbj_is_object(patch)) return sbj_clone(patch);
    sbj *out = sbj_object();
    if (sbj_is_object(base)) {
        for (size_t i = 0; i < base->v.obj.len; ++i) {
            const char *key = base->v.obj.keys[i]; size_t len = base->v.obj.key_lens[i];
            if (!sbj_getn(patch, key, len)) sbj_setn(out, key, len, sbj_clone(base->v.obj.vals[i]));
        }
    }
    for (size_t i = 0; i < patch->v.obj.len; ++i) {
        const char *key = patch->v.obj.keys[i]; size_t len = patch->v.obj.key_lens[i];
        const sbj *value = patch->v.obj.vals[i];
        if (!sbj_is_null(value)) sbj_setn(out, key, len, sb_config_merge_patch(sbj_getn(base, key, len), value));
    }
    return out;
}

sbj *sb_config_merge_diff(const sbj *base, const sbj *effective) {
    if (!sbj_is_object(effective)) return sbj_clone(effective);
    sbj *out = sbj_object();
    if (sbj_is_object(base)) {
        for (size_t i = 0; i < base->v.obj.len; ++i) {
            const char *key = base->v.obj.keys[i]; size_t len = base->v.obj.key_lens[i];
            if (!sbj_getn(effective, key, len)) sbj_setn(out, key, len, sbj_null());
        }
    }
    for (size_t i = 0; i < effective->v.obj.len; ++i) {
        const char *key = effective->v.obj.keys[i]; size_t len = effective->v.obj.key_lens[i];
        const sbj *before = sbj_getn(base, key, len), *after = effective->v.obj.vals[i];
        if (!before || !sbj_equal(before, after)) sbj_setn(out, key, len, sb_config_merge_diff(before, after));
    }
    return out;
}

static int64_t source_locked(sqlite3 *db, sb_err *err) {
    sqlite3_stmt *st = sbq_prepare(db, "SELECT version FROM config_sync_clock WHERE id=1", err);
    if (!st) return -1;
    int row = sbq_step_row(st, err); int64_t version = row == 1 ? sbq_int(st, 0) : -1;
    sqlite3_finalize(st);
    if (!row) sb_fail(err, SB_ERR_GENERIC, "Configuration clock is missing");
    return version;
}
int64_t sb_config_sync_source_version(sb_database *db, sb_err *err) {
    sb_database_lock(db); int64_t version = source_locked(sb_database_handle(db), err);
    sb_database_unlock(db); return version;
}
int sb_config_sync_exists(sb_database *database, const char *host_id, sb_err *err) {
    sb_database_lock(database);
    sqlite3_stmt *st = sbq_prepare(sb_database_handle(database), "SELECT 1 FROM device_config_sync WHERE host_id=?", err);
    int row = -1;
    if (st) { sbq_bind_text(st, 1, host_id); row = sbq_step_row(st, err); sqlite3_finalize(st); }
    sb_database_unlock(database); return row;
}

static int64_t next_version(int64_t previous) {
    struct timespec now; clock_gettime(CLOCK_REALTIME, &now);
    int64_t ms = (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
    return ms > previous ? ms : previous + 1;
}
static char *serialize_object(const sbj *value, const char *name, sb_err *err) {
    if (!sbj_is_object(value)) {
        sb_fail(err, SB_ERR_VALIDATION, "%s must be a JSON object", name);
        return NULL;
    }
    if (sbj_validate_utf8(value, err) != 0) return NULL;
    char *text = sbj_dump(value, -1);
    if (strlen(text) <= CONFIG_SYNC_LIMIT) return text;
    free(text);
    sb_fail(err, SB_ERR_VALIDATION, "%s exceeds 1 MiB", name);
    return NULL;
}
/* Old device patches may contain whole endpoint/rule arrays copied from a
 * rendered config. Remove the retired hub's entries when reading such a
 * patch. Archived data and independently configured endpoints stay intact. */
static bool legacy_hub_tag(const char *tag) {
    const char prefix[] = "sb-easy-network", suffix[] = " group";
    if (!sb_starts_with(tag, prefix)) return false;
    tag += sizeof prefix - 1;
    while (sb_starts_with(tag, suffix)) tag += sizeof suffix - 1;
    return !*tag;
}

static bool contains_tag(const sbj *items, const char *tag) {
    const sbj *item;
    SBJ_ARR_FOREACH(items, i, item)
        if (sbj_string_is(sbj_get(item, "tag"), tag)) return true;
    return false;
}

static void remove_legacy_hub_from_patch(sbj *patch, const sbj *base, const char *address) {
    if (!address || !*address) return;
    sbj *endpoints = sbj_get(patch, "endpoints");
    size_t original = sbj_arr_len(endpoints);
    for (size_t i = original; i > 0; --i) {
        const sbj *endpoint = sbj_arr_at(endpoints, i - 1);
        if (sbj_string_is(sbj_get(endpoint, "type"), "wireguard") &&
            legacy_hub_tag(sbj_get_str(endpoint, "tag", "")) &&
            sbj_string_is(sbj_arr_at(sbj_get(endpoint, "address"), 0), address))
            sbj_arr_remove(endpoints, i - 1);
    }
    if (original && !sbj_arr_len(endpoints)) sbj_del(patch, "endpoints");

    /* A rules-only patch can refer to an old endpoint inherited from base.
     * Preserve a colliding user-defined outbound or endpoint with that tag. */
    const sbj *targets = sbj_has(patch, "endpoints") ? sbj_get(patch, "endpoints") : sbj_get(base, "endpoints");
    const sbj *outbounds = sbj_has(patch, "outbounds") ? sbj_get(patch, "outbounds") : sbj_get(base, "outbounds");
    sbj *route = sbj_get(patch, "route"), *rules = sbj_get(route, "rules");
    original = sbj_arr_len(rules);
    for (size_t i = original; i > 0; --i) {
        const sbj *rule = sbj_arr_at(rules, i - 1);
        const char *tag = sbj_get_str(rule, "outbound", "");
        if (legacy_hub_tag(tag) && sbj_obj_len(rule) == 2 && sbj_arr_len(sbj_get(rule, "ip_cidr")) == 1 &&
            !contains_tag(targets, tag) && !contains_tag(outbounds, tag))
            sbj_arr_remove(rules, i - 1);
    }
    if (original && !sbj_arr_len(rules)) sbj_del(route, "rules");
}

/* Whole-array patches remain authoritative. Give the editor a migration
 * preview without rewriting the stored patch or copying node credentials. */
static void node_dns_preview(sbj *state) {
    const sbj *config = sbj_get(state, "config");
    sb_err check = {0};
    if (sb_node_dns_validate_config(config, &check)) {
        sbj_set_str(state, "node_dns_warning", check.msg);
        return;
    }
    const sbj *overrides = sbj_get(sbj_get(state, "patch"), "outbounds");
    if (!sbj_is_array(overrides)) return;
    const sbj *original = sbj_get(sbj_get(state, "base"), "outbounds"), *node;
    sb_text_index index = sb_text_index_new(sbj_arr_len(original) + sbj_arr_len(overrides));
    SBJ_ARR_FOREACH(original, i, node) {
        const sbj *tag = sbj_get(node, "tag");
        if (sbj_is_string(tag) && sbj_has(node, "domain_resolver"))
            *sb_text_index_slot(index, tag->v.str.ptr, tag->v.str.len) = i + 1;
    }
    size_t missing = 0;
    SBJ_ARR_FOREACH(overrides, i, node) {
        const sbj *tag = sbj_get(node, "tag");
        if (!sbj_is_string(tag) || sbj_has(node, "domain_resolver")) continue;
        size_t pos = *sb_text_index_slot(index, tag->v.str.ptr, tag->v.str.len);
        if (pos && sbj_equal(sbj_get(node, "server"), sbj_get(sbj_arr_at(original, pos - 1), "server")))
            ++missing;
    }
    free(index.slots);
    if (missing) {
        sbj_set(state, "node_dns_overridden_count", sbj_uint(missing));
        sbj_set_str(state, "node_dns_warning",
                    "Device outbounds override node DNS bindings. Review outbounds and dns.servers together");
    }
}

static sbj *state_locked(sqlite3 *db, const char *host_id, const sbj *base,
                          int64_t source_version, sb_err *err) {
    sqlite3_stmt *st = sbq_prepare(db,
        "SELECT patch_version,patch,agent_settings,agent_settings_initialized,h.wg_address "
        "FROM device_config_sync s JOIN hosts h ON h.id=s.host_id WHERE s.host_id=?", err);
    if (!st) return NULL;
    sbq_bind_text(st, 1, host_id); int row = sbq_step_row(st, err); sbj *out = NULL;
    if (row == 1) {
        sbj *patch = sbj_parse_cstr((const char *)sqlite3_column_text(st, 1));
        sbj *settings = sbj_parse_cstr((const char *)sqlite3_column_text(st, 2));
        if (sbj_is_object(patch) && sbj_is_object(settings)) {
            remove_legacy_hub_from_patch(patch, base, (const char *)sqlite3_column_text(st, 4));
            out = sbj_object(); sbj_set_int(out, "base_version", source_version);
            sbj_set_int(out, "patch_version", sbq_int(st, 0));
            sbj_set_bool(out, "agent_settings_initialized", sbq_int(st, 3) != 0);
            sbj_set(out, "base", sbj_clone(base)); sbj_set(out, "config", sb_config_merge_patch(base, patch));
            sbj_set(out, "patch", patch); sbj_set(out, "agent_settings", settings);
            node_dns_preview(out);
        } else { sbj_free(patch); sbj_free(settings); sb_fail(err, SB_ERR_GENERIC, "Stored device configuration is invalid"); }
    } else if (!row) sb_fail(err, SB_ERR_NOT_FOUND, "Device configuration not initialized");
    sqlite3_finalize(st); return out;
}
static int snapshot_locked(sqlite3 *db, int64_t version, sb_err *err) {
    int64_t current = source_locked(db, err);
    if (current < 0) return -1;
    return current == version ? 0 : sb_fail(err, SB_ERR_CONFLICT, "Base configuration changed; fetch before saving");
}

sbj *sb_config_sync_get(sb_database *database, const char *host_id, const sbj *base,
                        const sbj *legacy, int64_t source_version, sb_err *err) {
    char *base_text = serialize_object(base, "Base configuration", err);
    if (!base_text) return NULL;
    char *fingerprint = sb_config_etag("", base_text, ""); free(base_text);
    if (!fingerprint) { sb_fail(err, SB_ERR_GENERIC, "Base configuration hash failed"); return NULL; }
    char *text = NULL;
    if (legacy && !sbj_equal(base, legacy)) {
        sbj *patch = sb_config_merge_diff(base, legacy);
        sbj *roundtrip = sb_config_merge_patch(base, patch);
        if (!sbj_equal(roundtrip, legacy)) {
            sbj_free(roundtrip); sbj_free(patch); free(fingerprint);
            sb_fail(err, SB_ERR_CONFLICT, "Legacy configuration contains literal null members that cannot be migrated losslessly"); return NULL;
        }
        sbj_free(roundtrip);
        text = sbj_dump(patch, -1); sbj_free(patch);
    }
    sbj *result = NULL; sqlite3 *db = sb_database_handle(database); sb_database_lock(database);
    if (sbq_begin(db, err) != 0) goto done;
    if (snapshot_locked(db, source_version, err) != 0) goto rollback;
    /* Runtime/platform inputs and renderer upgrades can
     * change rendered content without a SQL update. Advance the clock once
     * when this device observes such a change. SQL-triggered fanout already
     * advanced it and must not be advanced again for each device. */
    sqlite3_stmt *st = sbq_prepare(db, "SELECT base_fingerprint,base_seen_version FROM device_config_sync WHERE host_id=?", err);
    if (!st) goto rollback;
    sbq_bind_text(st, 1, host_id); int row = sbq_step_row(st, err);
    const char *previous = row == 1 ? (const char *)sqlite3_column_text(st, 0) : "";
    bool same_version = row == 1 && sbq_int(st, 1) == source_version;
    bool same_base = strcmp(previous, fingerprint) == 0;
    bool untracked_change = same_version && *previous && !same_base;
    sqlite3_finalize(st); if (row < 0) goto rollback;
    if (untracked_change) {
        source_version = next_version(source_version);
        st = sbq_prepare(db, "UPDATE config_sync_clock SET version=? WHERE id=1", err);
        if (!st) goto rollback;
        sbq_bind_int(st, 1, source_version); int rc = sbq_step_done(st, err); sqlite3_finalize(st); if (rc != 0) goto rollback;
    }
    if (!same_version || !same_base) {
        st = sbq_prepare(db, row ?
            "UPDATE device_config_sync SET base_fingerprint=?,base_seen_version=? WHERE host_id=?" :
            "INSERT INTO device_config_sync(base_fingerprint,base_seen_version,host_id,patch_version,patch) VALUES(?,?,?,?,?)", err);
        if (!st) goto rollback;
        sbq_bind_text(st, 1, fingerprint); sbq_bind_int(st, 2, source_version); sbq_bind_text(st, 3, host_id);
        if (!row) {
            sbq_bind_int(st, 4, text ? next_version(source_version) : 0);
            sbq_bind_text(st, 5, text ? text : "{}");
        }
        int rc = sbq_step_done(st, err); sqlite3_finalize(st); if (rc != 0) goto rollback;
    }
    result = state_locked(db, host_id, base, source_version, err);
    if (!result || sbq_commit(db, err) != 0) { sbj_free(result); result = NULL; goto rollback; }
    goto done;
rollback: sbq_rollback(db);
done: sb_database_unlock(database); free(text); free(fingerprint); return result;
}

sbj *sb_config_sync_put(sb_database *database, const char *host_id, const sbj *base,
                        int64_t source_version, int64_t expected_base_version,
                        int64_t expected_patch_version, const sbj *patch,
                        const sbj *agent_settings, sb_err *err) {
    char *patch_text = serialize_object(patch, "Patch", err);
    if (!patch_text) return NULL;
    char *settings_text = serialize_object(agent_settings, "Agent settings", err);
    if (!settings_text) { free(patch_text); return NULL; }
    if (source_version != expected_base_version || expected_patch_version < 0 || expected_patch_version == INT64_MAX) {
        free(patch_text); free(settings_text);
        sb_fail(err, SB_ERR_CONFLICT, "Configuration version changed; fetch before saving"); return NULL;
    }
    sbj *result = NULL; sqlite3 *db = sb_database_handle(database); sb_database_lock(database);
    if (sbq_begin(db, err) != 0) goto done;
    if (snapshot_locked(db, source_version, err) != 0) goto rollback;
    sqlite3_stmt *st = sbq_prepare(db, "SELECT patch_version,patch,agent_settings,agent_settings_initialized FROM device_config_sync WHERE host_id=?", err);
    if (!st) goto rollback;
    sbq_bind_text(st, 1, host_id); int row = sbq_step_row(st, err);
    int64_t previous = row == 1 ? sbq_int(st, 0) : -1;
    bool same = row == 1 && sbq_int(st, 3) != 0 && strcmp((const char *)sqlite3_column_text(st, 1), patch_text) == 0 &&
        strcmp((const char *)sqlite3_column_text(st, 2), settings_text) == 0;
    sqlite3_finalize(st); if (row < 0) goto rollback;
    if (previous != expected_patch_version) { sb_fail(err, SB_ERR_CONFLICT, "Device patch changed; fetch before saving"); goto rollback; }
    if (!same) {
        sbj *candidate = sb_config_merge_patch(base, patch);
        int invalid = sb_node_dns_validate_config(candidate, err);
        sbj_free(candidate);
        if (invalid) goto rollback;
        st = sbq_prepare(db, "UPDATE device_config_sync SET patch_version=?,patch=?,agent_settings=?,agent_settings_initialized=1 WHERE host_id=?", err);
        if (!st) goto rollback;
        sbq_bind_int(st, 1, next_version(previous > source_version ? previous : source_version));
        sbq_bind_text(st, 2, patch_text); sbq_bind_text(st, 3, settings_text); sbq_bind_text(st, 4, host_id);
        int rc = sbq_step_done(st, err); sqlite3_finalize(st); if (rc != 0) goto rollback;
    }
    result = state_locked(db, host_id, base, source_version, err);
    if (!result || sbq_commit(db, err) != 0) { sbj_free(result); result = NULL; goto rollback; }
    goto done;
rollback: sbq_rollback(db);
done: sb_database_unlock(database); free(patch_text); free(settings_text); return result;
}
