/* Included by proxy_parser.c: the desktop/mobile C cores link this translation
 * unit, but not the server renderer, store or OS networking libraries. */
#include "sb/node_dns.h"

static const char *nd_ref(const sbj *ref) {
    const sbj *name = sbj_is_object(ref) ? sbj_get(ref, "server") : ref;
    return sbj_is_string(name) && strlen(name->v.str.ptr) == name->v.str.len
        ? name->v.str.ptr : "";
}

static sbj *nd_reference(const sbj *source, const char *tag) {
    if (!sbj_is_object(source)) return sbj_str(tag);
    sbj *ref = sbj_clone(source);
    sbj_set_str(ref, "server", tag);
    return ref;
}

static bool nd_domain(const char *host) {
    if (!*host || strchr(host, ':')) return false;
    return strspn(host, "0123456789.") != strlen(host);
}

static sbj *nd_named(const sbj *items, const char *name) {
    sbj *item;
    SBJ_ARR_FOREACH(items, i, item)
        if (sbj_string_is(sbj_get(item, "tag"), name)) return item;
    return NULL;
}

/* Only a concrete direct transport (and a direct bootstrap chain) can be
 * inferred from a website rule. A detoured service or FakeIP is never a hint. */
static bool nd_direct(const sbj *servers, const char *tag, const sbj *bootstrap, size_t *changes) {
    for (int depth = 0; depth < 8 && *tag; ++depth) {
        sbj *s = nd_named(servers, tag);
        if (!s || sbj_has(s, "detour")) return false;
        const char *type = sbj_get_str(s, "type", "");
        if (!strcmp(type, "local")) return true;
        if (strcmp(type, "tcp") && strcmp(type, "udp") && strcmp(type, "tls") &&
            strcmp(type, "https") && strcmp(type, "quic") && strcmp(type, "h3")) return false;
        const char *host = sbj_get_str(s, "server", "");
        if (!nd_domain(host)) return *host != 0;
        if (!sbj_has(s, "domain_resolver") && bootstrap &&
            nd_direct(servers, nd_ref(bootstrap), NULL, NULL)) {
            /* Only complete a missing tail with an independently verified
             * direct path. Never resolve a DNS server through itself. */
            sbj_set(s, "domain_resolver", sbj_clone(bootstrap));
            ++*changes;
            return true;
        }
        tag = nd_ref(sbj_get(s, "domain_resolver"));
    }
    return false;
}

static bool nd_match(const char *host, const sbj *pattern, bool suffix) {
    if (!sbj_is_string(pattern)) return false;
    size_t n = strlen(host), k = pattern->v.str.len;
    const char *p = pattern->v.str.ptr;
    if (n && host[n - 1] == '.') --n;
    if (k && p[k - 1] == '.') --k;
    bool child_only = suffix && k && *p == '.';
    if (child_only) { ++p; --k; }
    if (!k || n < k || !memchr(p, '.', k) || (n == k && child_only) ||
        (n > k && (!suffix || host[n - k - 1] != '.'))) return false;
    for (size_t i = 0; i < k; ++i) {
        unsigned char a = (unsigned char)host[n - k + i], b = (unsigned char)p[i];
        if (a >= 'A' && a <= 'Z') a += 'a' - 'A';
        if (b >= 'A' && b <= 'Z') b += 'a' - 'A';
        if (a != b) return false;
    }
    return true;
}

static const char *nd_profile(const sbj *dns, const char *host) {
    const sbj *rules = sbj_get(dns, "rules"), *rule;
    SBJ_ARR_FOREACH(rules, i, rule) {
        if ((sbj_has(rule, "action") && !sbj_string_is(sbj_get(rule, "action"), "route")) ||
            (sbj_has(rule, "type") && !sbj_string_is(sbj_get(rule, "type"), "default"))) continue;
        size_t expected = 1 + sbj_has(rule, "action") + sbj_has(rule, "type") +
                          sbj_has(rule, "domain") + sbj_has(rule, "domain_suffix");
        if (sbj_obj_len(rule) != expected || !sbj_is_string(sbj_get(rule, "server"))) continue;
        for (int suffix = 0; suffix <= 1; ++suffix) {
            const sbj *names = sbj_get(rule, suffix ? "domain_suffix" : "domain");
            size_t count = sbj_is_string(names) ? 1 : sbj_arr_len(names);
            for (size_t j = 0; j < count; ++j) {
                const sbj *pattern = sbj_is_string(names) ? names : sbj_arr_at(names, j);
                if (!nd_match(host, pattern, suffix != 0)) continue;
                return sbj_get_str(rule, "server", "");
            }
        }
    }
    return NULL;
}

/* Tags depend on normalized transport contents (including its resolved parent),
 * never a provider tag or a secret. Verify equality even on hash collisions. */
static const char *nd_intern(sbj *servers, sbj *server) {
    sbj_del(server, "tag");
    char *body = sbj_dump(server, -1);
    uint64_t hash = 1469598103934665603ULL;
    for (const unsigned char *p = (unsigned char *)body; *p; ++p)
        hash = (hash ^ *p) * 1099511628211ULL;
    free(body);
    for (size_t i = 0;; ++i) {
        char *tag = sb_asprintf("sb-node-dns-%016llx-%zu", (unsigned long long)hash, i);
        const sbj *previous = nd_named(servers, tag);
        sbj_set(server, "tag", sbj_str_take(tag));
        if (!previous) {
            sbj_arr_push(servers, server);
            return tag;
        }
        if (sbj_equal(previous, server)) {
            sbj_free(server);
            return sbj_get_str(previous, "tag", "");
        }
    }
}

/* Adding a second DNS transport removes sing-box's implicit single resolver.
 * Preserve that original choice. For a DNS-less config (e.g. the isolated
 * node probe), make the implicit system resolver explicit before appending. */
static sbj *nd_prepare_servers(sbj *config, sb_err *err) {
    sbj *dns = sbj_get_or_object(config, "dns"), *route = sbj_get_or_object(config, "route");
    if (!sbj_is_object(dns) || !sbj_is_object(route)) goto invalid;
    sbj *servers = sbj_get_or_array(dns, "servers");
    if (!sbj_is_array(servers)) goto invalid;
    if (!sbj_arr_len(servers)) {
        sbj *local = sbj_object();
        sbj_set_str(local, "type", "local");
        sbj_set_str(local, "tag", "sb-node-bootstrap");
        sbj_arr_push(servers, local);
    }
    if (!sbj_has(route, "default_domain_resolver") && sbj_arr_len(servers) == 1) {
        sbj *only = sbj_arr_at(servers, 0);
        if (!sbj_is_object(only)) goto invalid;
        if (!*sbj_get_str(only, "tag", "")) sbj_set_str(only, "tag", "sb-node-bootstrap");
        sbj_set_str(route, "default_domain_resolver", sbj_get_str(only, "tag", ""));
    }
    return servers;
invalid:
    sb_fail(err, SB_ERR_VALIDATION, "Node DNS requires a DNS server list and route object");
    return NULL;
}

static int nd_bind(sbj *config, sbj *node, const sbj *metadata, sb_err *err) {
    if (sb_validate_node_dns(metadata, err) != 0) return -1;
    sbj *servers = nd_prepare_servers(config, err);
    if (!servers) return -1;
    const sbj *chain = sbj_get(metadata, "servers");
    const char *parent = NULL;
    for (size_t i = sbj_arr_len(chain); i > 0; --i) {
        const sbj *source = sbj_arr_at(chain, i - 1);
        sbj *s = sbj_clone(source);
        if (parent) {
            sbj_set(s, "domain_resolver", nd_reference(sbj_get(source, "domain_resolver"), parent));
        } else if (nd_domain(sbj_get_str(s, "server", ""))) {
            const sbj *bootstrap = sbj_get(sbj_get(config, "route"), "default_domain_resolver");
            if (!nd_direct(servers, nd_ref(bootstrap), NULL, NULL)) {
                sbj_free(s);
                return sb_fail(err, SB_ERR_VALIDATION,
                               "Node DNS needs a direct bootstrap resolver. Check route.default_domain_resolver");
            }
            sbj_set(s, "domain_resolver", sbj_clone(bootstrap));
        }
        parent = nd_intern(servers, s);
    }
    sbj_set(node, "domain_resolver", nd_reference(sbj_get(metadata, "resolver"), parent));
    return 0;
}

typedef struct {
    const sbj *nodes, *servers, *fallback;
    unsigned char *state;
} nd_graph;

static int nd_visit(nd_graph *g, bool dns, size_t index, unsigned depth, sb_err *err);

static int nd_edge(nd_graph *g, bool dns, const char *tag, unsigned depth, sb_err *err) {
    const sbj *items = dns ? g->servers : g->nodes, *item;
    size_t match = SIZE_MAX;
    if (*tag) {
        SBJ_ARR_FOREACH(items, i, item) {
            if (!sbj_string_is(sbj_get(item, "tag"), tag)) continue;
            if (!dns) return nd_visit(g, false, i, depth + 1, err);
            if (match != SIZE_MAX)
                return sb_fail(err, SB_ERR_VALIDATION, "Duplicate node DNS resolver tag. Use distinct DNS tags");
            match = i;
        }
    }
    if (match != SIZE_MAX) return nd_visit(g, true, match, depth + 1, err);
    /* Detours can reference a platform endpoint outside the outbound list. */
    if (!dns) return 0;
    return sb_fail(err, SB_ERR_VALIDATION,
                   "Node DNS resolver not found. Restore its dns.servers entry or refresh the subscription");
}

/* A selector can change after startup, so check every possible member.
 * Do not follow ordinary application DNS rules as node dependencies. */
static int nd_visit(nd_graph *g, bool dns, size_t index, unsigned depth, sb_err *err) {
    unsigned char *state = g->state + index + (dns ? sbj_arr_len(g->nodes) : 0);
    if (*state == 2) return 0;
    if (*state == 1 || depth > 64)
        return sb_fail(err, SB_ERR_VALIDATION,
                       "Node DNS dependency loop or excessive depth. Use a direct bootstrap without a proxy detour");
    *state = 1;
    const sbj *item = sbj_arr_at(dns ? g->servers : g->nodes, index);
    if (dns && sbj_string_is(sbj_get(item, "type"), "fakeip"))
        return sb_fail(err, SB_ERR_VALIDATION, "Node DNS cannot use FakeIP. Use a direct bootstrap resolver");
    const char *detour = sbj_get_str(item, "detour", "");
    const sbj *ref = sbj_get(item, "domain_resolver");
    if (dns && !ref && !*detour && nd_domain(sbj_get_str(item, "server", "")))
        return sb_fail(err, SB_ERR_VALIDATION,
                       "Node DNS server hostname needs a direct bootstrap domain_resolver");
    if (!ref && !dns && !*detour && nd_domain(sbj_get_str(item, "server", ""))) {
        ref = g->fallback;
        /* sing-box also selects a lone server implicitly, even without a tag. */
        if (!ref && sbj_arr_len(g->servers) == 1 && nd_visit(g, true, 0, depth + 1, err)) return -1;
    }
    if (ref && nd_edge(g, true, nd_ref(ref), depth, err)) return -1;
    if (*detour && nd_edge(g, false, detour, depth, err)) return -1;
    if (!dns) {
        const sbj *members = sbj_get(item, "outbounds"), *member;
        SBJ_ARR_FOREACH(members, i, member)
            if (nd_edge(g, false, sbj_as_str(member, ""), depth, err)) return -1;
    }
    *state = 2;
    return 0;
}

int sb_node_dns_validate_config(const sbj *config, sb_err *err) {
    nd_graph g = {sbj_get(config, "outbounds"), sbj_get(sbj_get(config, "dns"), "servers"),
                  sbj_get(sbj_get(config, "route"), "default_domain_resolver"), NULL};
    size_t total = sbj_arr_len(g.nodes) + sbj_arr_len(g.servers);
    if (!total) return 0;
    g.state = sb_xcalloc(total, 1);
    int rc = 0;
    const sbj *node;
    SBJ_ARR_FOREACH(g.nodes, i, node) {
        if (!sbj_has(node, "domain_resolver") && !nd_domain(sbj_get_str(node, "server", ""))) continue;
        rc = nd_visit(&g, false, i, 0, err);
        if (rc) break;
    }
    free(g.state);
    return rc;
}

int sb_node_dns_apply_tracked(sbj *config, size_t *changes, sb_err *err) {
    sbj *nodes = sbj_get(config, "outbounds"), *node;
    SBJ_ARR_FOREACH(nodes, i, node) {
        const sbj *metadata = sbj_get(node, "_sb_node_dns");
        const char *host = sbj_get_str(node, "server", "");
        const sbj *dns = sbj_get(config, "dns");
        const sbj *fallback = sbj_get(sbj_get(config, "route"), "default_domain_resolver");
        if (sbj_has(node, "domain_resolver")) {
            nd_direct(sbj_get(dns, "servers"), nd_ref(sbj_get(node, "domain_resolver")), fallback, changes);
        } else if (!sbj_has(node, "detour") && nd_domain(host)) {
            if (metadata) {
                if (nd_bind(config, node, metadata, err) != 0) return -1;
            } else {
                const char *tag = nd_profile(dns, host);
                if (tag && nd_direct(sbj_get(dns, "servers"), tag, fallback, changes)) {
                    sbj_set_str(node, "domain_resolver", tag);
                    ++*changes;
                }
            }
        }
        if (sbj_del(node, "_sb_node_dns")) ++*changes;
    }
    return sb_node_dns_validate_config(config, err);
}

int sb_node_dns_apply(sbj *config, sb_err *err) {
    size_t changes = 0;
    return sb_node_dns_apply_tracked(config, &changes, err);
}
