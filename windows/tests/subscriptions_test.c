#include "test_support.h"
#include "../service/subscriptions.h"
#include "../service/routing.h"
#include "../service/independent.h"
#include "../service/preferences.h"

static void node_dns(void) {
    sbw_error error = {0};
    const char yaml[] =
        "dns:\n  nameserver-policy:\n    '+.nodes.test': tcp://resolver.example.test:8053\n"
        "proxies:\n  - {name: edge, type: http, server: a.nodes.test, port: 1080}\n"
        "  - {name: other, type: http, server: a.other.test, port: 1080}\n";
    sbj *params = sbj_object(), *empty = sbw_independent_identity();
    sbj_set_str(params, "name", "Test source");
    sbj_set_str(params, "body", yaml);
    sbj *identity = sbw_subscriptions_import(empty, params, NULL, &error);
    CHECK(identity);
    sbj *snapshot = sbw_independent_snapshot(identity, &error);
    CHECK(snapshot && !strstr(sbj_get_str(snapshot, "content", ""), "resolver.example.test"));
    sbj *result = sbw_routing_apply(snapshot, identity, true, &error);
    CHECK(result && !strstr(sbj_get_str(result, "content", ""), "_sb_node_dns"));
    sbj *cfg = sbj_parse_cstr(sbj_get_str(result, "content", ""));
    const sbj *nodes = sbj_get(cfg, "outbounds"), *servers = sbj_get(sbj_get(cfg, "dns"), "servers");
    const sbj *ref = sbj_get(sbj_arr_at(nodes, 1), "domain_resolver");
    CHECK(sbj_is_string(ref) && !sbj_has(sbj_arr_at(nodes, 2), "domain_resolver"));
    CHECK(sbj_string_is(sbj_get(sbj_get(cfg, "route"), "default_domain_resolver"), "local-bootstrap-dns"));
    const sbj *special = NULL;
    for (size_t i = 0; i < sbj_arr_len(servers); ++i) {
        const sbj *s = sbj_arr_at(servers, i);
        if (sbj_equal(sbj_get(s, "tag"), ref)) special = s;
    }
    CHECK(sbj_string_is(sbj_get(special, "server"), "resolver.example.test"));
    CHECK(sbj_string_is(sbj_get(special, "domain_resolver"), "local-bootstrap-dns"));
    CHECK(!sbj_has(special, "detour"));
    sbj_free(cfg);
    sbj_free(result);
    sbj *summary = sbw_subscriptions_summary(snapshot, identity);
    char *text = sbj_dump(summary, -1);
    CHECK(!strstr(text, "resolver.example.test") && !strstr(text, "_sb_node_dns"));
    sbj_free(summary);
    free(text);

    sbj *portable = sbw_preferences_portable(identity, false, &error);
    sbj *restored = sbw_preferences_merge(empty, portable, &error);
    CHECK(restored);
    sbj *same = sbw_independent_snapshot(restored, &error);
    CHECK(same && sbj_equal(sbj_get(snapshot, "etag"), sbj_get(same, "etag")));
    sbj_free(same);
    sbj_free(restored);
    sbj *sub = sbj_arr_at(sbj_get(sbj_get(portable, "preferences"), "local_subscriptions"), 0);
    sbj *metadata = sbj_get(sbj_arr_at(sbj_get(sub, "nodes"), 0), "_sb_node_dns");
    sbj *server = sbj_arr_at(sbj_get(metadata, "servers"), 0);
    sbj_set_str(server, "server", "127.0.0.1");
    CHECK(!sbw_preferences_merge(empty, portable, &error));
    sbj_set_str(server, "server", "changed.example.test");
    restored = sbw_preferences_merge(empty, portable, &error);
    CHECK(restored);
    sbj *changed = sbw_independent_snapshot(restored, &error);
    CHECK(changed && !sbj_equal(sbj_get(snapshot, "etag"), sbj_get(changed, "etag")));
    sbj_free(changed);
    sbj_free(restored);
    sbj_free(portable);
    sbj_free(snapshot);
    sbj_free(identity);
    sbj_free(params);
    sbj_free(empty);

    const char json[] =
        "{\"dns\":{\"servers\":[{\"type\":\"tcp\",\"tag\":\"source\",\"server\":\"resolver.example.test\"}]},"
        "\"outbounds\":[{\"type\":\"http\",\"tag\":\"edge\",\"server\":\"a.nodes.test\",\"server_port\":1080,"
        "\"domain_resolver\":{\"server\":\"source\",\"strategy\":\"ipv4_only\"},"
        "\"_sb_node_dns\":{\"resolver\":\"forged\"}}]}";
    sbj *parsed = sbw_subscription_parse(json, strlen(json), &error);
    const sbj *node = sbj_arr_at(sbj_get(parsed, "nodes"), 0);
    const sbj *resolver = sbj_get(sbj_get(node, "_sb_node_dns"), "resolver");
    CHECK(parsed && !sbj_has(node, "domain_resolver"));
    CHECK(sbj_string_is(sbj_get(resolver, "server"), "source"));
    CHECK(sbj_string_is(sbj_get(resolver, "strategy"), "ipv4_only"));
    sbj_free(parsed);
    const char missing[] = "[{\"type\":\"http\",\"tag\":\"edge\",\"server\":\"a.nodes.test\","
                           "\"server_port\":1080,\"domain_resolver\":\"unrelated\"}]";
    CHECK(!sbw_subscription_parse(missing, strlen(missing), &error));
    CHECK(!strcmp(error.code, "NODE_DNS_INVALID") && !strstr(error.message, "unrelated"));
}

int main(void) {
    node_dns();
    sbw_error error={0};sbj *identity=sbj_object();
    sbj *params=sbj_parse_cstr("{\"name\":\"Travel\",\"url\":\"https://example.invalid/?token=PRIVATE_SUB_TOKEN\",\"nodes\":[{\"type\":\"http\",\"tag\":\"same\",\"server\":\"127.0.0.1\",\"server_port\":8080,\"password\":\"PRIVATE_NODE_PASSWORD\"}]}");
    sbj *next=sbw_subscriptions_change(identity,params,false,&error);CHECK(next);
    CHECK(!sbj_get(identity,"local_subscriptions"));
    sbj *source=sbj_object();sbj_set_str(source,"content","{\"outbounds\":[{\"tag\":\"same\",\"type\":\"direct\"}],\"route\":{\"final\":\"same\"}}");
    sbj *runtime=sbw_routing_apply(source,next,false,&error);CHECK(runtime);
    sbj *config=sbj_parse_cstr(sbj_get_str(runtime,"content",""));CHECK(sbj_arr_len(sbj_get(config,"outbounds"))==2);
    const char *tag=sbj_get_str(sbj_arr_at(sbj_get(config,"outbounds"),1),"tag","");CHECK(!strncmp(tag,"local-",6));
    sbj *summary=sbw_subscriptions_summary(source,next);char *public_json=sbj_dump(summary,-1);
    CHECK(strstr(public_json,"Travel") && !strstr(public_json,"PRIVATE_") && !strstr(public_json,"example.invalid"));free(public_json);
    char *id=sb_strdup(sbj_get_str(sbj_arr_at(sbj_get(next,"local_subscriptions"),0),"id",""));
    sbj_set_str(params,"id",id);sbj_del(params,"url");
    sbj *updated=sbw_subscriptions_change(next,params,false,&error);CHECK(updated);
    CHECK(sbj_string_is(sbj_get(sbj_arr_at(sbj_get(updated,"local_subscriptions"),0),"url"),"https://example.invalid/?token=PRIVATE_SUB_TOKEN"));
    sbj *remove=sbj_object();sbj_set_str(remove,"id",id);sbj *removed=sbw_subscriptions_change(updated,remove,true,&error);CHECK(removed && !sbj_arr_len(sbj_get(removed,"local_subscriptions")));
    sbj *node=sbj_arr_at(sbj_get(params,"nodes"),0);sbj_set_str(node,"type","direct");CHECK(!sbw_subscriptions_change(next,params,false,&error));
    sbj_set_str(node,"type","http");sbj_set_str(node,"detour","same");CHECK(!sbw_subscriptions_change(next,params,false,&error));
    free(id);sbj_free(identity);sbj_free(params);sbj_free(next);sbj_free(updated);sbj_free(removed);sbj_free(remove);sbj_free(source);sbj_free(runtime);sbj_free(config);sbj_free(summary);
    puts("Subscription isolation, redaction, stable IDs, update and deletion passed.");return 0;
}
