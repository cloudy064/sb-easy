#include "sb/store.h"

#include <stdlib.h>
#include <string.h>

#include "sqlite_internal.h"

/* Borrow the original bytes. Neither a tag alone nor a string truncated at an
 * embedded NUL identifies a node in a device's effective configuration. */
typedef struct {
    const char *data;
    size_t len;
} source_text;

typedef struct {
    source_text tag, type, server;
    int64_t port;
} source_node;

static int compare_text(source_text a, source_text b) {
    if (a.len != b.len) return a.len < b.len ? -1 : 1;
    return memcmp(a.data, b.data, a.len);
}

static int compare_node(const void *left, const void *right) {
    const source_node *a = left, *b = right;
    int order = compare_text(a->tag, b->tag);
    if (!order) order = compare_text(a->type, b->type);
    if (!order) order = compare_text(a->server, b->server);
    if (order) return order;
    return (a->port > b->port) - (a->port < b->port);
}

static source_text json_text(const sbj *value) {
    return (source_text){value->v.str.ptr, value->v.str.len};
}

static source_text column_text(sqlite3_stmt *st, int column) {
    const char *text = (const char *)sqlite3_column_text(st, column);
    return (source_text){text, (size_t)sqlite3_column_bytes(st, column)};
}

static size_t index_outbounds(const sbj *outbounds, source_node *nodes) {
    size_t count = 0;
    const sbj *out;
    SBJ_ARR_FOREACH(outbounds, i, out) {
        const sbj *tag = sbj_get(out, "tag"), *type = sbj_get(out, "type");
        const sbj *server = sbj_get(out, "server");
        double port = sbj_get_double(out, "server_port", 0);
        if (!sbj_is_string(tag) || !sbj_is_string(type) || !sbj_is_string(server) ||
            !(port >= 1 && port <= 65535) || port != (int64_t)port) continue;
        nodes[count++] = (source_node){json_text(tag), json_text(type), json_text(server), (int64_t)port};
    }
    qsort(nodes, count, sizeof *nodes, compare_node);
    return count;
}

sbj *sb_store_subscription_sources(sb_store *s, const sbj *outbounds, sb_err *err) {
    source_node *nodes = sb_xcalloc(sbj_arr_len(outbounds), sizeof *nodes);
    size_t count = index_outbounds(outbounds, nodes);
    sbj *sources = sbj_array();
    if (!count) {
        free(nodes);
        return sources;
    }

    /* Preserve the subscription and node list order for stable response ETags.
     * Only select the fields needed to match and label a rendered node. */
    sb_database *db = sb_store_database(s);
    sb_database_lock(db);
    sqlite3_stmt *st = sbq_prepare(sb_database_handle(db),
        "SELECT p.tag, p.node_type, p.server, p.server_port, s.rowid, s.id, s.name "
        "FROM proxy_nodes p JOIN subscriptions s ON s.id = p.subscription_id "
        "ORDER BY s.name, s.rowid, p.node_type, p.tag", err);
    int row = st ? 0 : -1;
    int64_t current = 0;
    sbj *tags = NULL;
    while (st && (row = sbq_step_row(st, err)) == 1) {
        source_node node = {column_text(st, 0), column_text(st, 1), column_text(st, 2), sbq_int(st, 3)};
        if (!bsearch(&node, nodes, count, sizeof *nodes, compare_node)) continue;
        if (!tags || current != sbq_int(st, 4)) {
            current = sbq_int(st, 4);
            source_text name = column_text(st, 6);
            sbj *entry = sbj_object();
            sbj_set(entry, "id", sbj_str_take(sbq_text(st, 5)));
            sbj_set(entry, "name", sbj_strn(name.data, name.len));
            tags = sbj_array();
            sbj_set(entry, "tags", tags);
            sbj_arr_push(sources, entry);
        }
        sbj_arr_push(tags, sbj_strn(node.tag.data, node.tag.len));
    }
    sqlite3_finalize(st);
    sb_database_unlock(db);
    free(nodes);
    if (row < 0) {
        sbj_free(sources);
        return NULL;
    }
    return sources;
}
