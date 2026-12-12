#include "sb/store.h"
#include "sqlite_internal.h"

/* The local host runs in-process. Remote hosts report heartbeats in UTC. */
#define HOST_ONLINE "(id = 'self' OR last_seen > datetime('now', '-60 seconds'))"

static sbj *dashboard_rows(sqlite3 *db, bool hosts, sb_err *err) {
    const char *sql = hosts
        ? "SELECT id, name, capabilities, last_seen, " HOST_ONLINE " FROM hosts "
          "ORDER BY last_seen DESC, created_at DESC, id LIMIT 8"
        : "SELECT id, tag, node_type, latency FROM proxy_nodes WHERE latency IS NOT NULL "
          "ORDER BY latency, node_type, tag LIMIT 8";
    sqlite3_stmt *st = sbq_prepare(db, sql, err);
    if (!st) return NULL;
    sbj *rows = sbj_array();
    int row;
    while ((row = sbq_step_row(st, err)) == 1) {
        sbj *item = sbj_object();
        sbj_set(item, "id", sbq_json_text(st, 0));
        if (hosts) {
            sbj *caps = sbj_parse_cstr((const char *)sqlite3_column_text(st, 2));
            sbj_set(item, "name", sbq_json_text(st, 1));
            sbj_set_str(item, "platform", sbj_get_str(caps, "platform", ""));
            sbj_set(item, "last_seen", sbq_json_text(st, 3));
            sbj_set_bool(item, "online", sbq_int(st, 4) != 0);
            sbj_free(caps);
        } else {
            sbj_set(item, "tag", sbq_json_text(st, 1));
            sbj_set(item, "node_type", sbq_json_text(st, 2));
            sbj_set_float(item, "latency", sqlite3_column_double(st, 3));
        }
        sbj_arr_push(rows, item);
    }
    sqlite3_finalize(st);
    if (row < 0) {
        sbj_free(rows);
        return NULL;
    }
    return rows;
}

sbj *sb_store_dashboard(sb_store *s, sb_err *err) {
    sb_database *db = sb_store_database(s);
    sb_database_lock(db);
    sqlite3 *h = sb_database_handle(db);
    sbj *summary = NULL;
    /* Keep the aggregate cursor open while reading both bounded previews.
     * No tokens, connection settings or subscription URLs enter the response. */
    sqlite3_stmt *counts = sbq_prepare(h,
        "SELECT COUNT(*), COUNT(DISTINCT node_type), "
        "(SELECT COUNT(*) FROM subscriptions), "
        "(SELECT COUNT(*) FROM subscriptions WHERE enabled <> 0), "
        "(SELECT COUNT(*) FROM hosts), "
        "(SELECT COUNT(*) FROM hosts WHERE " HOST_ONLINE "), "
        "COUNT(CASE WHEN latency < 200 THEN 1 END), "
        "COUNT(CASE WHEN latency >= 200 AND latency < 500 THEN 1 END), "
        "COUNT(CASE WHEN latency >= 500 THEN 1 END), "
        "COUNT(CASE WHEN latency IS NULL AND last_latency_test IS NOT NULL THEN 1 END), "
        "COUNT(CASE WHEN latency IS NULL AND last_latency_test IS NULL THEN 1 END) FROM proxy_nodes", err);
    if (!counts || sbq_step_row(counts, err) != 1) goto done;
    sbj *nodes = dashboard_rows(h, false, err);
    if (!nodes) goto done;
    sbj *hosts = dashboard_rows(h, true, err);
    if (!hosts) {
        sbj_free(nodes);
        goto done;
    }
    summary = sbj_object();
    sbj_set_int(summary, "node_count", sbq_int(counts, 0));
    sbj_set_int(summary, "protocol_count", sbq_int(counts, 1));
    sbj_set_int(summary, "subscription_count", sbq_int(counts, 2));
    sbj_set_int(summary, "enabled_subscription_count", sbq_int(counts, 3));
    sbj_set_int(summary, "device_count", sbq_int(counts, 4));
    sbj_set_int(summary, "online_device_count", sbq_int(counts, 5));
    sbj *latency = sbj_object();
    sbj_set_int(latency, "fast", sbq_int(counts, 6));
    sbj_set_int(latency, "normal", sbq_int(counts, 7));
    sbj_set_int(latency, "high", sbq_int(counts, 8));
    sbj_set_int(latency, "dead", sbq_int(counts, 9));
    sbj_set_int(latency, "untested", sbq_int(counts, 10));
    sbj_set(summary, "latency", latency);
    sbj_set(summary, "fastest_nodes", nodes);
    sbj_set(summary, "recent_devices", hosts);
done:
    sqlite3_finalize(counts);
    sb_database_unlock(db);
    return summary;
}
