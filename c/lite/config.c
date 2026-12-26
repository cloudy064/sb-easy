#include "lite.h"

#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* The center supplies routing intent. Only the physically provisioned local
 * policy can choose interfaces, listener addresses, files or executable code. */
static bool portable(const sbj* v, unsigned depth) {
    if (depth > 48)
        return false;
    if (sbj_is_string(v))
        return strlen(v->v.str.ptr) == v->v.str.len;
    const sbj* entry;
    SBJ_ARR_FOREACH(v, i, entry) {
        if (!portable(entry, depth + 1))
            return false;
    }
    const char* key;
    SBJ_OBJ_FOREACH(v, i, key, entry) {
        if (strlen(key) != v->v.obj.key_lens[i] || !portable(entry, depth + 1))
            return false;
        static const char* const denied[] = {
            "netns",       "network_namespace", "bind_interface", "routing_mark",
            "external_ui", "dhcp_lease_files",  "geoip",          "geosite",
            "plugin",      "plugin_opts"};
        size_t n = strlen(key);
        if (n >= 5 && !strcasecmp(key + n - 5, "_path") &&
            strcasecmp(key, "process_path"))
            return false;
        for (size_t j = 0; j < sizeof denied / sizeof *denied; ++j)
            if (!strcasecmp(key, denied[j]))
                return false;
        if (!strcasecmp(key, "path") && (sbj_string_is(sbj_get(v, "type"), "hosts") ||
                                         sbj_string_is(sbj_get(v, "type"), "local")))
            return false;
    }
    return true;
}

static sbj* inbound(const char* type, const char* tag, const char* listen, int port) {
    sbj* in = sbj_object();
    sbj_set_str(in, "type", type);
    sbj_set_str(in, "tag", tag);
    sbj_set_str(in, "listen", listen);
    sbj_set_int(in, "listen_port", port);
    return in;
}

static sbj* listeners(const lite_options* opt) {
    sbj* ins = sbj_array();
    sbj_arr_push(ins, inbound("mixed", "mixed-in", "127.0.0.1", opt->port));
    if (strcmp(opt->listen, "127.0.0.1")) {
        sbj* lan = inbound("mixed", "lite-lan", opt->listen, opt->port);
        sbj *users = sbj_array(), *user = sbj_object();
        sbj_set_str(user, "username", sbj_get_str(opt->document, "username", ""));
        sbj_set_str(user, "password", sbj_get_str(opt->document, "password", ""));
        sbj_arr_push(users, user);
        sbj_set(lan, "users", users);
        sbj_arr_push(ins, lan);
    }
    if (!strcmp(opt->ingress, "tun")) {
        sbj_arr_push(
            ins,
            sbj_parse_cstr(
                "{\"type\":\"tun\",\"tag\":\"tun-in\",\"interface_name\":\"sblite0\","
                "\"address\":[\"198.18.122.1/30\",\"fd73:6265:6173:7900::1/126\"],"
                "\"mtu\":1400,\"iproute2_table_index\":20953,\"stack\":\"system\","
                "\"dns_"
                "mode\":\"disabled\",\"auto_route\":false}"));
    } else if (!strcmp(opt->ingress, "tproxy")) {
        /* Only packets explicitly assigned by our ingress hooks may use
         * this listener. Do not expose a wildcard transparent port. */
        sbj_arr_push(ins, inbound("tproxy", "tun-in", "127.0.0.1", 17891));
        sbj_arr_push(ins, inbound("tproxy", "tun-in-v6", "::1", 17891));
    }
    return ins;
}

static const sbj* by_tag(const sbj* all, const char* tag) {
    const sbj* entry;
    SBJ_ARR_FOREACH(all, i, entry) {
        if (sbj_string_is(sbj_get(entry, "tag"), tag))
            return entry;
    }
    return NULL;
}

static bool contains(const sbj* array, const sbj* value) {
    const sbj* item;
    SBJ_ARR_FOREACH(array, i, item) {
        if (sbj_equal(item, value))
            return true;
    }
    return false;
}

static void dual_stack_rules(sbj* rules) {
    sbj* rule;
    SBJ_ARR_FOREACH(rules, i, rule) {
        sbj* tags = sbj_get(rule, "inbound");
        if (sbj_string_is(tags, "tun-in")) {
            sbj_set(rule, "inbound", sbj_parse_cstr("[\"tun-in\",\"tun-in-v6\"]"));
        } else if (sbj_is_array(tags)) {
            bool v4 = false, v6 = false;
            const sbj* entry;
            SBJ_ARR_FOREACH(tags, j, entry) {
                if (sbj_string_is(entry, "tun-in"))
                    v4 = true;
                if (sbj_string_is(entry, "tun-in-v6"))
                    v6 = true;
            }
            if (v4 && !v6)
                sbj_arr_push(tags, sbj_str("tun-in-v6"));
        }
        dual_stack_rules(sbj_get(rule, "rules"));
    }
}

const char* lite_mode(const sbj* state) {
    return sbj_get_str(sbj_get(sbj_get(state, "agent_settings"), "lite"), "mode",
                       "rules");
}

static bool select_nodes(sbj* all, const sbj* settings, const lite_options* opt) {
    const sbj* choices = sbj_get(settings, "selector_selections");
    if (choices && !sbj_is_object(choices))
        return false;
    const char* name;
    const sbj* choice;
    SBJ_OBJ_FOREACH(choices, i, name, choice) {
        const sbj* group = by_tag(all, name);
        if (!sbj_string_is(sbj_get(group, "type"), "selector") ||
            !sbj_is_string(choice) || !contains(sbj_get(group, "outbounds"), choice))
            return false;
    }
    sbj* item;
    SBJ_ARR_FOREACH(all, i, item) {
        const char* tag = sbj_get_str(item, "tag", NULL);
        if (!tag || !*tag || strlen(tag) > 240)
            return false;
        if (sbj_string_is(sbj_get(item, "type"), "selector")) {
            choice = sbj_get(choices, tag);
            if (choice)
                sbj_set(item, "default", sbj_clone(choice));
            else if (!sbj_get(item, "default") &&
                     sbj_arr_len(sbj_get(item, "outbounds")))
                sbj_set(item, "default",
                        sbj_clone(sbj_arr_at(sbj_get(item, "outbounds"), 0)));
        } else if (sbj_string_is(sbj_get(item, "type"), "urltest") &&
                   !strcmp(tag, "auto")) {
            /* The mobile template's 24 hour interval is too slow for a gateway. */
            sbj_set_str(item, "interval", "3m");
            sbj_set_str(item, "idle_timeout", "15m");
            if (opt->probe)
                sbj_set_str(item, "url", opt->probe);
        }
    }
    return true;
}

sbj* lite_compile(const lite_options* opt, const sbj* state) {
    const sbj *src = sbj_get(state, "config"),
              *settings = sbj_get(state, "agent_settings");
    const sbj* lite = sbj_get(settings, "lite");
    if (!sbj_is_object(src) || !sbj_is_object(settings) ||
        (lite && !sbj_is_object(lite)) ||
        (sbj_get(lite, "mode") && !sbj_is_string(sbj_get(lite, "mode"))) ||
        !portable(settings, 0) || sbj_arr_len(sbj_get(src, "endpoints")) ||
        sbj_arr_len(sbj_get(src, "services")) ||
        sbj_arr_len(sbj_get(src, "network_namespaces")))
        return NULL;
    const char* mode = lite_mode(state);
    bool bypass = !strcmp(mode, "direct");
    if (!bypass && strcmp(mode, "rules") && strcmp(mode, "proxy"))
        return NULL;
    sbj* cfg = sbj_object();
    const char* keys[] = {"route", "dns", "outbounds"};
    for (size_t i = 0; i < 3; ++i) {
        const sbj* v = sbj_get(src, keys[i]);
        if (v && !portable(v, 0))
            goto fail;
        /* Direct mode still validates the original tree, but never copies
         * thousands of proxy credentials just to immediately discard them. */
        if (v && !(bypass && !strcmp(keys[i], "outbounds")))
            sbj_set(cfg, keys[i], sbj_clone(v));
    }
    const sbj* out = sbj_get(src, "outbounds");
    if (!sbj_arr_len(out) ||
        (!bypass && !select_nodes(sbj_get(cfg, "outbounds"), settings, opt)))
        goto fail;
    sbj* route = sbj_get_or_object(cfg, "route");
    if (!sbj_is_object(route))
        goto fail;
    /* The kernel rules select only ingress clients. Device-originated sockets
     * retain the OS default route across mobile uplink changes. */
    sbj_del(route, "auto_detect_interface");
    sbj_del(route, "default_interface");
    sbj_del(route, "default_mark");
    const sbj* rule;
    SBJ_ARR_FOREACH(sbj_get(route, "rule_set"), i, rule) {
        if (sbj_string_is(sbj_get(rule, "type"), "inline"))
            continue;
        if (!sbj_string_is(sbj_get(rule, "type"), "remote") ||
            !lite_url(sbj_get_str(rule, "url", NULL)))
            goto fail;
    }
    sbj* dns = sbj_get(cfg, "dns");
    if (!dns) {
        dns = sbj_parse_cstr("{\"servers\":[{\"type\":\"local\",\"tag\":\"local\"}]}");
        sbj_set(cfg, "dns", dns);
    }
    if (!sbj_is_object(dns))
        goto fail;
    sbj_del(dns, "independent_cache");
    if (strcmp(mode, "rules")) {
        const char* target = "direct";
        if (bypass) {
            if (!sbj_string_is(sbj_get(by_tag(out, target), "type"), "direct"))
                goto fail;
            /* Keep the user's selector choices in the snapshot for later.
             * A direct-only boot must not probe proxy nodes or download rules. */
            sbj_set(cfg, "outbounds",
                    sbj_parse_cstr("[{\"type\":\"direct\",\"tag\":\"direct\"}]"));
            sbj_del(route, "rule_set");
            sbj_del(dns, "rules");
            sbj* server;
            SBJ_ARR_FOREACH(sbj_get(dns, "servers"), i, server) {
                sbj_del(server, "detour");
            }
        } else {
            target = sbj_get_str(route, "final", "");
            if (!*target || !strcmp(target, "direct"))
                target = by_tag(out, "Proxy") ? "Proxy" : "auto";
            const sbj* selected = by_tag(out, target);
            if (!selected || sbj_string_is(sbj_get(selected, "type"), "direct"))
                goto fail;
        }
        char* copy = sb_strdup(target);
        sbj_set(route, "final", sbj_str_take(copy));
        sbj_set(route, "rules", sbj_array());
    }
    sbj* rules = sbj_get_or_array(route, "rules");
    if (!sbj_is_array(rules))
        goto fail;
    if (!strcmp(opt->ingress, "tproxy")) {
        dual_stack_rules(rules);
        dual_stack_rules(sbj_get(dns, "rules"));
    }
    sbj_arr_insert(rules, 0,
                   sbj_parse_cstr("{\"port\":[53],\"action\":\"hijack-dns\"}"));
    sbj_set(cfg, "inbounds", listeners(opt));
    sbj_set(cfg, "log", sbj_parse_cstr("{\"disabled\":true}"));
    sbj_set(cfg, "experimental",
            sbj_parse_cstr("{\"cache_file\":{\"enabled\":true,\"path\":\"rules.db\","
                           "\"store_fakeip\":true}}"));
    return cfg;
fail:
    sbj_free(cfg);
    return NULL;
}
