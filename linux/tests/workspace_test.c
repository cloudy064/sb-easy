#include "workspace.h"
#include <stdlib.h>
#include <string.h>

/* Only display fields and currently available choices belong in the WebView. */
static sbj* render(sbl_workspace* ui, const sbl_presentation* state) {
    char* text = sbl_document(ui, state);
    g_assert_null(strstr(text, "private.invalid"));
    g_assert_null(strstr(text, "profile-internal"));
    g_assert_null(strstr(text, "sensitive-field"));
    sbj* doc = sbj_parse_cstr(text);
    free(text);
    g_assert_true(sbj_is_array(sbj_get(doc, "rows")));
    g_assert_true(sbj_string_is(sbj_get(doc, "mode"), "workspace"));
    return doc;
}
static const sbl_choice* action(sbl_workspace* ui, sbj* item) {
    return g_hash_table_lookup(ui->choices, sbj_get_str(item, "id", ""));
}
int main(void) {
    sbl_workspace ui = {0};
    sbj* view = sbj_parse_cstr(
        "{\"selected_id\":\"profile-internal\",\"profiles\":[{"
        "\"id\":\"profile-internal\",\"name\":\"Home\",\"mode\":\"independent\","
        "\"nodes\":[{\"tag\":\"Alpha\",\"type\":\"http\"}],"
        "\"subscriptions\":[{\"name\":\"https://private.invalid\",\"id\":\"local\","
        "\"remote\":true,\"last_error\":\"sensitive-field\"}]}],"
        "\"runtime\":{\"telemetry\":{\"connections\":[{\"metadata\":{\"host\":"
        "\"private.invalid\"}}]}}}");
    sbl_presentation state = {
        .view = view, .up = "0 B/s", .down = "0 B/s", .total = "0 B"};
    sbj_free(render(&ui, &state));
    g_assert_cmpuint(g_hash_table_size(ui.choices), ==, 0);
    sbj_set_bool(view, "opened", true);
    sbj* doc = render(&ui, &state);
    sbj* connect_button = sbj_get(sbj_get(doc, "hero"), "action");
    g_assert_cmpint(action(&ui, connect_button)->action, ==, SBL_CONNECT);
    state.connecting = state.busy = true;
    sbj* pending = render(&ui, &state);
    g_assert_null(action(&ui, connect_button));
    g_assert_cmpint(action(&ui, sbj_get(sbj_get(pending, "hero"), "action"))->action,
                    ==, SBL_DISCONNECT);
    g_assert_cmpuint(g_hash_table_size(ui.choices), ==, 1);
    state.connecting = state.busy = false;
    sbj_free(pending);
    sbj_free(doc);
    ui.page = PROXIES;
    doc = render(&ui, &state);
    sbj* first = sbj_arr_at(sbj_get(doc, "rows"), 0);
    g_assert_cmpstr(action(&ui, first)->y, ==, "Alpha");
    g_assert_cmpstr(action(&ui, first)->x, ==, SBL_DEFAULT);
    for (ui.page = SUBSCRIPTIONS; ui.page <= SETTINGS; ui.page++) {
        sbj* tab = render(&ui, &state);
        g_assert_null(action(&ui, first));
        g_assert_cmpuint(sbj_arr_len(sbj_get(tab, "tabs")), ==, 7);
        sbj_free(tab);
    }
    sbj_free(doc);
    ui.page = PROXIES;
    sbj* runtime = sbj_get(view, "runtime");
    sbj_set_bool(runtime, "running", true);
    sbj_set(runtime, "groups",
            sbj_parse_cstr("{\"proxies\":{\"Auto\":{\"type\":\"URLTest\",\"all\":["
                           "\"Beta\"],\"now\":\"Beta\"}}}"));
    ui.group = g_strdup("Auto");
    doc = render(&ui, &state);
    sbj* row = sbj_arr_at(sbj_get(doc, "rows"), 0);
    g_assert_true(sbj_get_bool(row, "disabled", false));
    g_assert_null(action(&ui, row));
    g_assert_cmpstr(sbj_get_str(doc, "selected", ""), ==, sbj_get_str(row, "id", ""));
    sbj_free(doc);
    sbl_workspace_free(&ui);
    sbj_free(view);
    return 0;
}
