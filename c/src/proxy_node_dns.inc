/* Shared by the server, Windows and Apple/Linux subscription importers.
 * Only retain the direct DNS chain selected for this node. In particular
 * never copy a provider's routing table, other subscriptions or detours. */
enum { PND_MAX_SERVERS = 256, PND_MAX_CHAIN = 8, PND_NAME_SIZE = 254 };

static bool pnd_text(const sbj *v, size_t max) {
    if (!sbj_is_string(v) || !v->v.str.len || v->v.str.len > max) return false;
    bool nonblank = false;
    for (size_t i = 0; i < v->v.str.len; ++i) {
        unsigned char c = (unsigned char)v->v.str.ptr[i];
        if (c < 32 || c == 127) return false;
        if (c != ' ') nonblank = true;
    }
    return nonblank;
}

/* DNS labels are matched case-insensitively and only at dot boundaries.
 * Reject numeric host spellings (including shortened IPv4 addresses). */
static bool pnd_domain(sv name, char *out) {
    if (name.n && name.p[name.n - 1] == '.') --name.n;
    if (!name.n || name.n >= PND_NAME_SIZE) return false;
    size_t label = 0;
    bool letter = false;
    for (size_t i = 0; i < name.n; ++i) {
        unsigned char c = (unsigned char)name.p[i];
        if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        if (c == '.') {
            if (i == label || name.p[i - 1] == '-') return false;
            label = i + 1;
            letter = false;
        } else {
            if (i - label >= 63 || (!is_alnum(c) && !(c == '-' && i > label))) return false;
            if (c >= 'a' && c <= 'z') letter = true;
        }
        out[i] = (char)c;
    }
    out[name.n] = 0;
    return label > 0 && letter && out[name.n - 1] != '-';
}

static bool pnd_host(const char *host) {
    unsigned char ip[16];
    if (inet_pton(AF_INET, host, ip) == 1) {
        return ip[0] && ip[0] != 10 && ip[0] != 127 && ip[0] < 224 &&
            !(ip[0] == 100 && (ip[1] & 192) == 64) && !(ip[0] == 169 && ip[1] == 254) &&
            !(ip[0] == 172 && (ip[1] & 240) == 16) && !(ip[0] == 192 && ip[1] == 168) &&
            !(ip[0] == 198 && (ip[1] & 254) == 18);
    }
    if (inet_pton(AF_INET6, host, ip) == 1)
        return (ip[0] & 224) == 32 && !(ip[0] == 32 && ip[1] == 2);
    char name[PND_NAME_SIZE];
    if (!pnd_domain(sv_of(host), name)) return false;
    const char *tld = strrchr(name, '.');
    return strcmp(tld, ".local") && strcmp(tld, ".localhost") && strcmp(tld, ".lan") &&
           strcmp(tld, ".internal") && strcmp(tld, ".arpa");
}

static bool pnd_resolver(const sbj *ref) {
    if (sbj_is_string(ref)) return pnd_text(ref, 128);
    if (!pnd_text(sbj_get(ref, "server"), 128)) return false;
    const char *key;
    const sbj *v;
    SBJ_OBJ_FOREACH(ref, i, key, v) {
        if (strlen(key) != ref->v.obj.key_lens[i]) return false;
        if (!strcmp(key, "server")) continue;
        if (!strcmp(key, "strategy")) {
            if (!sbj_string_is(v, "prefer_ipv4") && !sbj_string_is(v, "prefer_ipv6") &&
                !sbj_string_is(v, "ipv4_only") && !sbj_string_is(v, "ipv6_only") &&
                !sbj_string_is(v, "as_is")) return false;
        } else if (!strcmp(key, "disable_cache") || !strcmp(key, "disable_optimistic_cache")) {
            if (!sbj_is_bool(v)) return false;
        } else if (!strcmp(key, "rewrite_ttl")) {
            if (!sbj_is_integer(v)) return false;
            int64_t ttl = sbj_as_int(v, -1);
            if (ttl < 0 || ttl > UINT32_MAX) return false;
        } else if (!strcmp(key, "timeout")) {
            if (!pnd_text(v, 16)) return false;
            const char *s = v->v.str.ptr;
            size_t n = strspn(s, "0123456789");
            if (!n || (strcmp(s + n, "ms") && strcmp(s + n, "s") &&
                       strcmp(s + n, "m") && strcmp(s + n, "h"))) return false;
        } else return false;
    }
    return true;
}

static bool pnd_tls(const sbj *tls) {
    if (!sbj_is_object(tls)) return false;
    const char *key;
    const sbj *v;
    SBJ_OBJ_FOREACH(tls, i, key, v) {
        if (strlen(key) != tls->v.obj.key_lens[i]) return false;
        if (!strcmp(key, "enabled")) {
            if (!sbj_as_bool(v, false)) return false;
        } else if (!strcmp(key, "insecure")) {
            if (sbj_as_bool(v, true)) return false;
        } else if (!strcmp(key, "server_name")) {
            if (!pnd_text(v, PND_NAME_SIZE) || !pnd_host(v->v.str.ptr)) return false;
        } else return false;
    }
    return true;
}

static bool pnd_server(const sbj *server) {
    const sbj *type = sbj_get(server, "type"), *addr = sbj_get(server, "server");
    bool https = sbj_string_is(type, "https");
    bool secure = https || sbj_string_is(type, "tls");
    if (!secure && !sbj_string_is(type, "udp") && !sbj_string_is(type, "tcp")) return false;
    if (!pnd_text(addr, PND_NAME_SIZE) || !pnd_host(addr->v.str.ptr)) return false;
    const char *key;
    const sbj *v;
    SBJ_OBJ_FOREACH(server, i, key, v) {
        if (strlen(key) != server->v.obj.key_lens[i]) return false;
        if (!strcmp(key, "tag") || !strcmp(key, "type") || !strcmp(key, "server") ||
            !strcmp(key, "domain_resolver")) continue;
        if (!strcmp(key, "server_port")) {
            if (!sbj_is_integer(v)) return false;
            int64_t port = sbj_as_int(v, -1);
            if (port < 1 || port > 65535) return false;
        } else if (https && !strcmp(key, "path")) {
            if (!sbj_string_is(v, "/dns-query")) return false;
        } else if (secure && !strcmp(key, "tls")) {
            if (!pnd_tls(v)) return false;
        } else return false;
    }
    return true;
}

/* Follow only explicit references. A hostname without a reference is
 * bootstrapped by the runtime using its own trusted direct resolver. */
static int pnd_chain(const sbj *ref, const sbj *servers, sbj *output, sb_err *err) {
    const sbj *seen[PND_MAX_CHAIN];
    size_t count = 0;
    if (!ref || !sbj_is_array(servers) || sbj_arr_len(servers) > PND_MAX_SERVERS)
        return sb_fail(err, SB_ERR_VALIDATION, "Node DNS: source DNS server list is missing or exceeds 256 entries");
    while (ref) {
        if (!pnd_resolver(ref))
            return sb_fail(err, SB_ERR_VALIDATION, "Node DNS: invalid domain_resolver options");
        const sbj *tag = sbj_is_string(ref) ? ref : sbj_get(ref, "server");
        const sbj *server = NULL, *candidate;
        SBJ_ARR_FOREACH(servers, i, candidate) {
            if (!sbj_string_is(sbj_get(candidate, "tag"), tag->v.str.ptr)) continue;
            if (server) return sb_fail(err, SB_ERR_VALIDATION, "Node DNS: duplicate DNS server tag");
            server = candidate;
        }
        if (!server) return sb_fail(err, SB_ERR_VALIDATION, "Node DNS: domain_resolver missing from source DNS servers");
        for (size_t i = 0; i < count; ++i)
            if (seen[i] == server)
                return sb_fail(err, SB_ERR_VALIDATION, "Node DNS: dependency cycle. Use a direct bootstrap resolver");
        if (count == PND_MAX_CHAIN)
            return sb_fail(err, SB_ERR_VALIDATION, "Node DNS: dependency chain exceeds 8 servers");
        if (!output && sbj_arr_at(servers, count) != server)
            return sb_fail(err, SB_ERR_VALIDATION, "Node DNS: invalid dependency order");
        if (sbj_has(server, "detour"))
            return sb_fail(err, SB_ERR_VALIDATION, "Node DNS: a proxy detour may cause a dependency cycle. Use a direct resolver");
        if (!pnd_server(server))
            return sb_fail(err, SB_ERR_VALIDATION, "Node DNS: unsafe or unsupported server. Use a public direct resolver");
        seen[count++] = server;
        ref = sbj_get(server, "domain_resolver");
    }
    if (!output && count != sbj_arr_len(servers))
        return sb_fail(err, SB_ERR_VALIDATION, "Node DNS: unexpected unused servers");
    if (output)
        for (size_t i = 0; i < count; ++i) sbj_arr_push(output, sbj_clone(seen[i]));
    return 0;
}

int sb_validate_node_dns(const sbj *metadata, sb_err *err) {
    const sbj *servers = sbj_get(metadata, "servers");
    if (sbj_obj_len(metadata) != 2 || sbj_arr_len(servers) > PND_MAX_CHAIN)
        return sb_fail(err, SB_ERR_VALIDATION, "Node DNS: invalid metadata");
    return pnd_chain(sbj_get(metadata, "resolver"), servers, NULL, err);
}

static void pnd_store(sbj *config, const sbj *resolver, sbj *servers) {
    sbj *metadata = sbj_object();
    sbj_set(metadata, "resolver", sbj_clone(resolver));
    sbj_set(metadata, "servers", servers);
    sbj_set(config, "_sb_node_dns", metadata);
}

int sb_parse_node_dns_json(const sbj *root, const sbj *entry, sbj *protocol_config, sb_err *err) {
    const sbj *ref = sbj_get(entry, "domain_resolver");
    if (!ref) return 0;
    const sbj *servers = sbj_get(sbj_get(root, "dns"), "servers");
    sbj *chain = sbj_array();
    if (pnd_chain(ref, servers, chain, err) != 0) {
        sbj_free(chain);
        return -1;
    }
    pnd_store(protocol_config, ref, chain);
    return 0;
}

/* Only inspect scalars directly under these YAML fields. Do not expand
 * arbitrary anchors or import the rest of the provider's DNS document. */
static const ynode *pnd_field(const ynode *map, const char *key) {
    if (!map || map->kind != Y_MAP) return NULL;
    for (size_t i = 0; i + 1 < map->n; i += 2) {
        const ynode *k = map->items[i];
        if (k->kind == Y_SCALAR && sv_eq((sv){k->s, k->slen}, key)) return map->items[i + 1];
    }
    return NULL;
}

static sbj *pnd_address(const ynode *value) {
    if (value->kind == Y_SEQ) {
        if (!value->n || value->n > 16) return NULL;
        const ynode *first = value->items[0];
        if (first->kind != Y_SCALAR || first->slen > 512) return NULL;
        for (size_t i = 1; i < value->n; ++i) {
            const ynode *v = value->items[i];
            if (v->kind != Y_SCALAR || v->slen != first->slen || memcmp(v->s, first->s, v->slen))
                return NULL;
        }
        value = first;
    }
    if (value->kind != Y_SCALAR || value->slen > 512 || memchr(value->s, 0, value->slen)) return NULL;
    sv v = sv_trim((sv){value->s, value->slen});
    const char *type = "udp";
    uint16_t port = 53;
    if (sv_starts(v, "tcp://")) { type = "tcp"; v = sv_from(v, 6); }
    else if (sv_starts(v, "udp://")) v = sv_from(v, 6);
    else if (sv_starts(v, "tls://")) { type = "tls"; port = 853; v = sv_from(v, 6); }
    else if (sv_starts(v, "https://")) {
        type = "https"; port = 443; v = sv_from(v, 8);
        size_t path = sv_find(v, '/');
        if (path != NPOS && !sv_eq(sv_from(v, path), "/dns-query")) return NULL;
        v = sv_sub(v, 0, path);
    }
    str host = {0};
    if (!v.n || (v.p[0] != '[' && sv_find(v, ':') != sv_rfind(v, ':')) ||
        !parse_host_port(v, port, &host, &port)) return NULL;
    for (size_t i = 0; i < host.n; ++i)
        if (host.p[i] >= 'A' && host.p[i] <= 'Z') host.p[i] = (char)(host.p[i] + ('a' - 'A'));
    if (!pnd_host(host.p) || (v.p[0] == '[' && !strchr(host.p, ':'))) {
        str_free(&host);
        return NULL;
    }
    sbj *server = sbj_object();
    sbj_set_str(server, "type", type);
    sbj_set_str(server, "tag", "source");
    sbj_set(server, "server", sbj_take_str(&host));
    sbj_set_int(server, "server_port", port);
    if (!strcmp(type, "https")) sbj_set_str(server, "path", "/dns-query");
    return server;
}

/* Canonical keys point to the YAML value's position. Parse the endpoint
 * only when a node matches, so unrelated site resolvers remain untouched. */
static int pnd_patterns(const ynode *rules, sbj *index, sb_strvec *skipped, sb_err *err) {
    if (!rules || rules->kind == Y_NULL) return 0;
    if (rules->kind != Y_MAP || rules->n > PND_MAX_SERVERS * 2)
        return sb_fail(err, SB_ERR_VALIDATION, "Node DNS: policy must be a map of at most 256 patterns");
    bool unsupported = false;
    for (size_t i = 0; i + 1 < rules->n; i += 2) {
        const ynode *key = rules->items[i];
        if (key->kind != Y_SCALAR) { unsupported = true; continue; }
        sv raw = sv_trim((sv){key->s, key->slen});
        size_t prefix = (sv_starts(raw, "+.") || sv_starts(raw, "*.")) ? 2 : sv_starts(raw, ".");
        char pattern[PND_NAME_SIZE + 2];
        memcpy(pattern, raw.p, prefix);
        if (!pnd_domain(sv_from(raw, prefix), pattern + prefix)) { unsupported = true; continue; }
        if (sbj_has(index, pattern))
            return sb_fail(err, SB_ERR_VALIDATION, "Node DNS: duplicate policy pattern");
        sbj_set_int(index, pattern, (int64_t)i + 1);
    }
    if (unsupported && skipped)
        sb_strvec_push(skipped, "Clash DNS: skipped unsupported domain patterns; use exact names or suffixes");
    return 0;
}

static const ynode *pnd_choice(const ynode *rules, const sbj *index, const char *name) {
    /* Prefer an exact name, then the most specific matching suffix. */
    int64_t pos = sbj_get_int(index, name, -1);
    if (pos >= 0) return rules->items[pos];
    char key[PND_NAME_SIZE + 2];
    const char *suffix = name;
    for (size_t depth = 0; suffix; ++depth) {
        key[1] = '.';
        memcpy(key + 2, suffix, strlen(suffix) + 1);
        if (depth == 1) {
            key[0] = '*';
            pos = sbj_get_int(index, key, -1);
            if (pos >= 0) return rules->items[pos];
        }
        if (depth) {
            pos = sbj_get_int(index, key + 1, -1);
            if (pos >= 0) return rules->items[pos];
        }
        key[0] = '+';
        pos = sbj_get_int(index, key, -1);
        if (pos >= 0) return rules->items[pos];
        suffix = strchr(suffix, '.');
        if (suffix) ++suffix;
    }
    return NULL;
}

static int pnd_clash(const ynode *root, sb_parsed_node_vec *nodes, sb_strvec *skipped, sb_err *err) {
    const ynode *dns = pnd_field(root, "dns");
    const ynode *defaults = pnd_field(dns, "proxy-server-nameserver");
    if (defaults && (defaults->kind == Y_NULL || (defaults->kind == Y_SEQ && !defaults->n) ||
                     (defaults->kind == Y_SCALAR && !defaults->slen))) defaults = NULL;
    /* Mihomo activates proxy-server-nameserver-policy only when the
     * dedicated proxy resolver list is non-empty. */
    const ynode *rules = pnd_field(dns, defaults ? "proxy-server-nameserver-policy" : "nameserver-policy");
    if (!rules && !defaults) return 0;
    sbj *index = sbj_object();
    int rc = pnd_patterns(rules, index, skipped, err);
    for (size_t i = 0; rc == 0 && i < nodes->len; ++i) {
        sb_parsed_node *node = &nodes->items[i];
        char name[PND_NAME_SIZE];
        if (!pnd_domain((sv){node->server, node->server_len}, name)) continue;
        const ynode *choice = pnd_choice(rules, index, name);
        if (!choice) choice = defaults;
        if (!choice) continue;
        sbj *server = pnd_address(choice);
        if (!server) {
            rc = sb_fail(err, SB_ERR_VALIDATION,
                         "Node DNS: unsupported resolver for Clash entry %zu. Choose one public direct UDP, TCP, TLS or HTTPS resolver", i + 1);
            break;
        }
        sbj *servers = sbj_array();
        sbj_arr_push(servers, server);
        pnd_store(node->protocol_config, sbj_get(server, "tag"), servers);
    }
    sbj_free(index);
    return rc;
}
