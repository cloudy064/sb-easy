#include "nsh.h"
#include <string.h>
#include <webkit2/webkit2.h>

#define FRAME "sbnsh://runtime/frame.html"
typedef struct {
    WebKitWebView* web;
    sbl_choice_fn select;
    void* user;
    char* pending;
    guint timeout;
    bool loaded, sending, ready, failed;
} player;

static void resource(WebKitURISchemeRequest* request, gpointer unused) {
    (void)unused;
    const char *uri = webkit_uri_scheme_request_get_uri(request),
               *path = webkit_uri_scheme_request_get_path(request);
    GInputStream* stream = NULL;
    if (g_str_has_prefix(uri, "sbnsh://runtime/") && path && !strstr(path, "..") &&
        !strchr(path, '%') && !strchr(path, '\\')) {
        char* name = g_strconcat("/io/sbeasy/ui", path, NULL);
        stream = g_resources_open_stream(name, G_RESOURCE_LOOKUP_FLAGS_NONE, NULL);
        g_free(name);
    }
    if (!stream) {
        GError* error =
            g_error_new_literal(G_IO_ERROR, G_IO_ERROR_NOT_FOUND, "Missing UI asset");
        webkit_uri_scheme_request_finish_error(request, error);
        g_error_free(error);
        return;
    }
    WebKitURISchemeResponse* response = webkit_uri_scheme_response_new(stream, -1);
    webkit_uri_scheme_response_set_content_type(
        response, g_str_has_suffix(path, ".js")     ? "text/javascript"
                  : g_str_has_suffix(path, ".html") ? "text/html; charset=utf-8"
                  : g_str_has_suffix(path, ".ttf")  ? "font/ttf"
                  : g_str_has_suffix(path, ".wasm") ? "application/wasm"
                                                    : "application/octet-stream");
    SoupMessageHeaders* headers =
        soup_message_headers_new(SOUP_MESSAGE_HEADERS_RESPONSE);
    soup_message_headers_append(
        headers, "Content-Security-Policy",
        "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; "
        "img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; base-uri "
        "'none'; form-action 'none'");
    webkit_uri_scheme_response_set_http_headers(response, headers);
    webkit_uri_scheme_request_finish_with_response(request, response);
    g_object_unref(response);
    g_object_unref(stream);
}

static gboolean navigation(WebKitWebView* web, WebKitPolicyDecision* decision,
                           WebKitPolicyDecisionType type, gpointer data) {
    (void)web;
    (void)data;
    if (type == WEBKIT_POLICY_DECISION_TYPE_RESPONSE)
        return FALSE;
    WebKitNavigationAction* action =
        webkit_navigation_policy_decision_get_navigation_action(
            WEBKIT_NAVIGATION_POLICY_DECISION(decision));
    const char* dest =
        webkit_uri_request_get_uri(webkit_navigation_action_get_request(action));
    if (type == WEBKIT_POLICY_DECISION_TYPE_NAVIGATION_ACTION &&
        !g_strcmp0(dest, FRAME))
        return FALSE;
    webkit_policy_decision_ignore(decision);
    return TRUE;
}

static void failed(player* p) {
    if (!p->failed) {
        p->failed = true;
        g_clear_handle_id(&p->timeout, g_source_remove);
        p->select(NULL, p->user);
    }
}
static gboolean deadline(gpointer data) {
    player* p = data;
    p->timeout = 0;
    failed(p);
    return G_SOURCE_REMOVE;
}
static void terminated(WebKitWebView* web, WebKitWebProcessTerminationReason reason,
                       gpointer data) {
    (void)web;
    (void)reason;
    failed(data);
}
static void receive(WebKitUserContentManager* manager, WebKitJavascriptResult* message,
                    gpointer data) {
    (void)manager;
    player* p = data;
    JSCValue* result = webkit_javascript_result_get_js_value(message);
    if (!p->ready || p->failed || g_strcmp0(webkit_web_view_get_uri(p->web), FRAME) ||
        !jsc_value_is_string(result))
        return;
    char* id = jsc_value_to_string(result);
    if (id && strlen(id) == 64)
        p->select(id, p->user);
    g_free(id);
}

static void send_latest(player* p);
static void sent(GObject* web, GAsyncResult* task, gpointer data) {
    player* p = data;
    GError* error = NULL;
    JSCValue* result = webkit_web_view_call_async_javascript_function_finish(
        WEBKIT_WEB_VIEW(web), task, &error);
    p->sending = false;
    g_clear_handle_id(&p->timeout, g_source_remove);
    if (!result || !jsc_value_to_boolean(result)) {
#ifdef SBL_UI_TEST
        g_printerr("NSH player failed: %s\n", error ? error->message : "no result");
#endif
        failed(p);
    } else {
        p->ready = true;
        send_latest(p);
    }
    g_clear_error(&error);
    g_clear_object(&result);
}
static void send_latest(player* p) {
    if (!p->loaded || !p->pending || p->failed || p->sending)
        return;
    p->sending = true;
    if (!p->timeout)
        p->timeout = g_timeout_add_seconds(20, deadline, p);
    GVariantDict args;
    g_variant_dict_init(&args, NULL);
    g_variant_dict_insert(&args, "json", "s", p->pending);
    g_clear_pointer(&p->pending, g_free);
    GVariant* parameters = g_variant_ref_sink(g_variant_dict_end(&args));
    /* Never interpolate label text, node tags, or any other data into JS. */
    webkit_web_view_call_async_javascript_function(
        p->web,
        "const page = JSON.parse(json);"
        "if (!window.player) {"
        "if (!window.startDirectory) await import('sbnsh://runtime/frame.js');"
        "window.player = await window.startDirectory(page, id => "
        "window.webkit.messageHandlers.sbEasy.postMessage(id));"
        "} else { window.player.hostEvent('snapshot', page); } return true;",
        -1, parameters, NULL, NULL, NULL, sent, p);
    g_variant_unref(parameters);
}
static void load(WebKitWebView* web, WebKitLoadEvent event, gpointer data) {
    player* p = data;
    if (event == WEBKIT_LOAD_FINISHED &&
        !g_strcmp0(webkit_web_view_get_uri(web), FRAME)) {
        p->loaded = true;
        send_latest(p);
    }
}
static void release(gpointer data) {
    player* p = data;
    g_clear_handle_id(&p->timeout, g_source_remove);
    g_free(p->pending);
    g_free(p);
}
GtkWidget* sbl_nsh_new(sbl_choice_fn select, void* user) {
    WebKitWebContext* context = webkit_web_context_new_ephemeral();
    webkit_web_context_register_uri_scheme(context, "sbnsh", resource, NULL, NULL);
    WebKitSecurityManager* security = webkit_web_context_get_security_manager(context);
    webkit_security_manager_register_uri_scheme_as_secure(security, "sbnsh");
    webkit_security_manager_register_uri_scheme_as_cors_enabled(security, "sbnsh");
    GtkWidget* view = webkit_web_view_new_with_context(context);
    g_object_unref(context);
    player* p = g_new0(player, 1);
    p->web = WEBKIT_WEB_VIEW(view);
    p->select = select;
    p->user = user;
    g_object_set_data_full(G_OBJECT(view), "player", p, release);
    WebKitUserContentManager* manager =
        webkit_web_view_get_user_content_manager(p->web);
    g_signal_connect(manager, "script-message-received::sbEasy", G_CALLBACK(receive),
                     p);
    webkit_user_content_manager_register_script_message_handler(manager, "sbEasy");
    g_signal_connect(view, "decide-policy", G_CALLBACK(navigation), p);
    g_signal_connect(view, "load-changed", G_CALLBACK(load), p);
    g_signal_connect(view, "web-process-terminated", G_CALLBACK(terminated), p);
    g_signal_connect_swapped(view, "context-menu", G_CALLBACK(gtk_true), NULL);
    p->timeout = g_timeout_add_seconds(20, deadline, p);
    webkit_web_view_load_uri(p->web, FRAME);
    return view;
}
void sbl_nsh_update(GtkWidget* view, const char* json) {
    player* p = g_object_get_data(G_OBJECT(view), "player");
    g_free(p->pending);
    p->pending = g_strdup(json);
    send_latest(p);
}

#ifdef SBL_UI_TEST
bool sbl_nsh_ready(GtkWidget* view) {
    player* p = g_object_get_data(G_OBJECT(view), "player");
    return p->ready && !p->sending && !p->failed;
}
void sbl_nsh_press_connection(GtkWidget* view) {
    webkit_web_view_evaluate_javascript(
        WEBKIT_WEB_VIEW(view),
        "document.querySelector('[aria-label=\"连接\"], "
        "[aria-label=\"断开连接\"]')?.click();",
        -1, NULL, NULL, NULL, NULL, NULL);
}
#endif
