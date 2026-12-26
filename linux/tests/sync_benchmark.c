#include "desktop.h"
#include <stdio.h>
#include <stdlib.h>

/* Three warmups, then milliseconds per pending check averaged over 20 checks. */
int main(void) {
    sbj *p = sbl_new_profile("sync-benchmark");
    sbj *subs = sbj_get(p, "subscriptions");
    for (int i = 0; i < 4; ++i) {
        sbj *sub = sbj_object(), *nodes = sbj_array();
        sbj_set(sub, "nodes", nodes);
        sbj_arr_push(subs, sub);
        for (int j = 0; j < 256; ++j) {
            char tag[32];
            snprintf(tag, sizeof tag, "endpoint-%d-%d", i, j);
            sbj *node = sbj_object();
            sbj_set_str(node, "tag", tag);
            sbj_set_str(node, "type", "http");
            sbj_set_int(node, "server_port", 8080);
            sbj_set_str(node, "server", "server.test");
            sbj_arr_push(nodes, node);
        }
    }
    sbj *sync = sbj_get_or_object(p, "config_sync");
    sbj *agent = sbj_get_or_object(sync, "agent_settings");
    sbj *prefs = sbj_get_or_object(agent, "linux_preferences");
    sbj_set(prefs, "subscriptions", sbj_clone(subs));
    for (int i = 0; i < 18; ++i) {
        gint64 start = g_get_monotonic_time();
        for (int j = 0; j < 20; ++j)
            if (sbl_sync_pending(p)) abort();
        if (i > 2) printf("%.3f\n", (g_get_monotonic_time() - start) / 20000.0);
    }
    sbj_set_int(sbj_arr_at(sbj_get(sbj_arr_at(subs, 3), "nodes"), 255), "server_port", 8000);
    if (!sbl_sync_pending(p)) abort();
    sbj_free(p);
}
