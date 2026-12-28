#include <winsock2.h>
#include <ws2tcpip.h>
#include "../service/runtime_config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "%s:%d: %s (%s)\n", __FILE__, __LINE__, #condition, error.code); goto done; \
} } while (0)

typedef struct fake_api {
    SOCKET listener;
    HANDLE stop;
    HANDLE thread;
    HANDLE received;
    unsigned short port;
    const char *secret;
    const char *response;
    bool auth_ok;
} fake_api;

static DWORD WINAPI api_thread(void *value) {
    fake_api *api = value;
    SOCKET peer = INVALID_SOCKET;
    while (WaitForSingleObject(api->stop, 0) == WAIT_TIMEOUT) {
        fd_set readable;
        FD_ZERO(&readable); FD_SET(api->listener, &readable);
        struct timeval interval = {0, 20000};
        if (select(0, &readable, NULL, NULL, &interval) > 0) {
            peer = accept(api->listener, NULL, NULL);
            break;
        }
    }
    if (peer == INVALID_SOCKET) return 0;
    DWORD timeout = 500;
    setsockopt(peer, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout, sizeof(timeout));
    char request[2048] = {0};
    size_t used = 0;
    while (used < sizeof(request) - 1) {
        int size = recv(peer, request + used, (int)(sizeof(request) - 1 - used), 0);
        if (size <= 0) break;
        used += (size_t)size;
        request[used] = '\0';
        if (strstr(request, "\r\n\r\n")) break;
    }
    char expected[100];
    (void)sprintf_s(expected, sizeof(expected), "Authorization: Bearer %s\r\n", api->secret);
    api->auth_ok = !strncmp(request, "GET /version HTTP/1.0\r\n", 23) && strstr(request, expected) != NULL;
    SetEvent(api->received);
    if (api->response) {
        size_t sent = 0, length = strlen(api->response);
        while (sent < length) {
            int size = send(peer, api->response + sent, (int)(length - sent), 0);
            if (size <= 0) break;
            sent += (size_t)size;
        }
    } else (void)WaitForSingleObject(api->stop, 3000);
    shutdown(peer, SD_BOTH); closesocket(peer);
    return 0;
}

static bool api_start(fake_api *api, const char *secret, const char *response) {
    memset(api, 0, sizeof(*api));
    api->listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    api->secret = secret; api->response = response;
    if (api->listener == INVALID_SOCKET) return false;
    BOOL exclusive = TRUE;
    struct sockaddr_in address = {0};
    address.sin_family = AF_INET; address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int length = sizeof(address);
    if (setsockopt(api->listener, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&exclusive, sizeof(exclusive)) ||
        bind(api->listener, (const struct sockaddr *)&address, sizeof(address)) || listen(api->listener, 1) ||
        getsockname(api->listener, (struct sockaddr *)&address, &length)) return false;
    api->port = ntohs(address.sin_port);
    api->stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    api->received = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!api->stop || !api->received) return false;
    api->thread = CreateThread(NULL, 0, api_thread, api, 0, NULL);
    return api->thread != NULL;
}

static void api_stop(fake_api *api) {
    if (api->stop) SetEvent(api->stop);
    if (api->thread) { (void)WaitForSingleObject(api->thread, 4000); CloseHandle(api->thread); }
    if (api->stop) CloseHandle(api->stop);
    if (api->received) CloseHandle(api->received);
    if (api->listener != INVALID_SOCKET) closesocket(api->listener);
    memset(api, 0, sizeof(*api)); api->listener = INVALID_SOCKET;
}

static DWORD WINAPI cancel_after_request(void *value) {
    fake_api *api = value;
    if (WaitForSingleObject(api->received, 2000) == WAIT_OBJECT_0) SetEvent(api->stop);
    return 0;
}

static bool rejected(const char *text, const char *code) {
    sbw_runtime_config config = {0};
    sbw_error error = {0};
    bool ok = sbw_runtime_config_prepare(text, strlen(text), "https://control.example/prefix", &config, &error) != 0 &&
        !strcmp(error.code, code) && !config.json && !config.secret;
    sbw_runtime_config_free(&config);
    return ok;
}

static HANDLE independent_process(DWORD *pid) {
    wchar_t path[32768];
    DWORD size = GetModuleFileNameW(NULL, path, (DWORD)(sizeof(path) / sizeof(*path)));
    if (!size || size >= sizeof(path) / sizeof(*path)) return NULL;
    size_t capacity = wcslen(path) + 20;
    wchar_t *command = sb_xcalloc(capacity, sizeof(*command));
    (void)_snwprintf_s(command, capacity, _TRUNCATE, L"\"%ls\" --wait", path);
    STARTUPINFOW startup = {0}; PROCESS_INFORMATION process = {0}; startup.cb = sizeof(startup);
    bool started = CreateProcessW(path, command, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &startup, &process) != FALSE;
    free(command);
    if (!started) return NULL;
    CloseHandle(process.hThread); *pid = process.dwProcessId;
    return process.hProcess;
}

int wmain(int argc, wchar_t **argv) {
    if (argc == 2 && !wcscmp(argv[1], L"--wait")) { Sleep(INFINITE); return 0; }
    sbw_error error = {0};
    sbw_runtime_config config = {0}, other = {0};
    sbj *value = NULL;
    fake_api api = {0}; api.listener = INVALID_SOCKET;
    HANDLE cancel = NULL, canceller = NULL, unrelated = NULL;
    char *large_response = NULL;
    WSADATA startup;
    bool sockets = WSAStartup(MAKEWORD(2, 2), &startup) == 0;
    int result = 1;
    CHECK(sockets);
    const char node_dns[] =
        "{\"outbounds\":[{\"type\":\"http\",\"tag\":\"edge\",\"server\":\"edge.nodes.test\","
        "\"server_port\":1080,\"domain_resolver\":{\"server\":\"special\",\"strategy\":\"ipv4_only\"}}],"
        "\"dns\":{\"servers\":[{\"tag\":\"boot\",\"type\":\"udp\",\"server\":\"192.0.2.1\"},"
        "{\"tag\":\"special\",\"type\":\"tcp\",\"server\":\"resolver.example.test\",\"domain_resolver\":\"boot\"}]},"
        "\"route\":{\"final\":\"edge\",\"default_domain_resolver\":\"boot\"}}";
    CHECK(!sbw_runtime_config_prepare(node_dns, strlen(node_dns), "", &other, &error));
    value = sbj_parse_cstr(other.json);
    const sbj *resolver = sbj_get(sbj_arr_at(sbj_get(value, "outbounds"), 0), "domain_resolver");
    CHECK(sbj_string_is(sbj_get(resolver, "server"), "special"));
    CHECK(sbj_string_is(sbj_get(resolver, "strategy"), "ipv4_only"));
    CHECK(sbj_string_is(sbj_get(sbj_get(value, "route"), "default_domain_resolver"), "boot"));
    sbj_free(value); value = NULL; sbw_runtime_config_free(&other);
    CHECK(rejected("{\"outbounds\":[{\"tag\":\"edge\",\"type\":\"http\",\"server\":\"edge.nodes.test\","
                   "\"server_port\":1080,\"domain_resolver\":\"loop\"}],\"dns\":{\"servers\":["
                   "{\"tag\":\"loop\",\"type\":\"tcp\",\"server\":\"192.0.2.1\",\"detour\":\"edge\"}]}}",
                   "NODE_DNS_INVALID"));
    value = sbw_runtime_ipv6_status(&other, false);
    CHECK(sbj_is_bool(sbj_get(value, "checked")) && !sbj_get_bool(value, "tun_route", true));
    CHECK(sbj_string_is(sbj_get(value, "node_support"), "untested"));
    sbj_free(value); value = NULL;
    const char dual[] = "{\"inbounds\":[{\"type\":\"tun\",\"address\":[\"172.19.0.1/30\",\"fd71:5be:a5e::1/126\"],\"auto_route\":true,\"strict_route\":true}],\"dns\":{\"strategy\":\"prefer_ipv4\"}}";
    CHECK(sbw_runtime_config_prepare(dual, strlen(dual), "https://control.example", &other, &error) == 0);
    CHECK(other.has_tun && other.auto_route && strstr(other.json, "fd71:5be:a5e::1/126"));
    CHECK(strstr(other.json, "prefer_ipv4") && strstr(dual, "fd71:5be:a5e::1/126"));
    sbw_runtime_config_free(&other);
    const char wg[] = "{\"endpoints\":[{\"type\":\"wireguard\",\"tag\":\"network\",\"system\":true,\"name\":\"wg0\",\"address\":[\"10.59.32.3/32\"],\"private_key\":\"fixture-key\",\"peers\":[{\"address\":\"vpn.example.test\",\"allowed_ips\":[\"10.59.32.0/24\"],\"public_key\":\"fixture-public\"}]}],\"route\":{\"rules\":[{\"ip_cidr\":[\"10.59.32.0/24\"],\"outbound\":\"network\"}]}}";
    CHECK(sbw_runtime_config_prepare(wg, strlen(wg), "https://panel.example.test", &other, &error) == 0);
    value = sbj_parse_cstr(other.json);
    const sbj *endpoint = sbj_arr_at(sbj_get(value, "endpoints"), 0);
    CHECK(!sbj_get_bool(endpoint, "system", true) && !sbj_has(endpoint, "name"));
    CHECK(sb_streq(sbj_get_str(endpoint, "private_key", ""), "fixture-key"));
    CHECK(sb_streq(sbj_as_str(sbj_arr_at(sbj_get(endpoint, "address"), 0), ""), "10.59.32.3/32"));
    CHECK(sb_streq(sbj_get_str(sbj_arr_at(sbj_get(sbj_get(value, "route"), "rules"), 2), "outbound", ""), "network"));
    sbj_free(value); value = NULL; sbw_runtime_config_free(&other);
    const char ts[] = "{\"endpoints\":[{\"type\":\"tailscale\",\"tag\":\"sb-easy-tailscale\",\"auth_key\":\"fixture-auth\",\"state_directory\":\"C:/remote/state\",\"system_interface\":true,\"taildrop_directory\":\"C:/remote/drop\",\"ssh_server\":{\"enabled\":true}}],\"route\":{\"rules\":[{\"ip_cidr\":[\"100.64.0.0/10\"],\"outbound\":\"sb-easy-tailscale\"}]}}";
    CHECK(sbw_runtime_config_prepare(ts, strlen(ts), "https://panel.example.test", &other, &error) == 0);
    value = sbj_parse_cstr(other.json);
    const sbj *tailscale = sbj_arr_at(sbj_get(value, "endpoints"), 0);
    const char *state_path = sbj_get_str(tailscale, "state_directory", "");
    CHECK(!strncmp(state_path, "tailscale/", 10) && strlen(state_path) == 74);
    CHECK(!strstr(other.json, "C:/remote") && !sbj_get_bool(tailscale, "system_interface", true));
    CHECK(!sbj_has(tailscale, "taildrop_directory") && !sbj_has(tailscale, "ssh_server"));
    CHECK(sbj_string_is(sbj_get(tailscale, "auth_key"), "fixture-auth"));
    CHECK(strstr(other.json, "100.64.0.0/10"));
    CHECK(other.tailscale_port && other.tailscale_port != other.port && other.tailscale_port != other.probe_port);
    CHECK(other.tailscale_secret && strlen(other.tailscale_secret) == 64 && strcmp(other.tailscale_secret, other.secret));
    const sbj *status_api = sbj_arr_at(sbj_get(value, "services"), 0);
    CHECK(sbj_arr_len(sbj_get(value, "services")) == 1);
    CHECK(sbj_string_is(sbj_get(status_api, "type"), "api"));
    CHECK(sbj_string_is(sbj_get(status_api, "listen"), "127.0.0.1"));
    CHECK(sbj_get_int(status_api, "listen_port", 0) == other.tailscale_port);
    CHECK(sbj_string_is(sbj_get(status_api, "secret"), other.tailscale_secret));
    sbj_free(value); value = NULL; sbw_runtime_config_free(&other);
    CHECK(!other.tailscale_secret && !other.tailscale_port);
    const char probes[] = "{\"outbounds\":[{\"type\":\"socks\",\"tag\":\"leaf\",\"server\":\"127.0.0.1\",\"server_port\":1080},"
                          "{\"type\":\"selector\",\"tag\":\"sb-easy-local-default\",\"outbounds\":[\"leaf\"]}]}";
    sbj *groups = sbj_parse_cstr("[{\"id\":\"default\",\"editable\":true,\"mode\":\"automatic\","
                                 "\"selector\":\"sb-easy-local-default\",\"automatic_candidates\":[\"leaf\",\"missing\"]},"
                                 "{\"id\":\"fixed\",\"editable\":true,\"mode\":\"node\",\"selector\":\"sb-easy-local-default\"}]");
    int prepared = sbw_runtime_config_prepare_groups(probes, strlen(probes), "", groups, &other, &error);
    sbj_free(groups);
    CHECK(prepared == 0);
    value = sbj_parse_cstr(other.json);
    const sbj *members = sbj_get(other.probe_users, "default");
    CHECK(sbj_obj_len(other.probe_users) == 1 && sbj_obj_len(members) == 1 && !sbj_has(members, "missing"));
    const sbj *r = sbj_arr_at(sbj_get(sbj_get(value, "route"), "rules"), 0);
    const sbj *logins = sbj_get(sbj_arr_at(sbj_get(value, "inbounds"), 0), "users");
    CHECK(sbj_arr_len(logins) == 2 && sbj_string_is(sbj_get(r, "inbound"), SBW_PROBE_INBOUND));
    CHECK(sbj_string_is(sbj_get(r, "outbound"), "leaf") && sbj_equal(sbj_get(r, "auth_user"), sbj_get(members, "leaf")));
    CHECK(sbj_equal(sbj_get(r, "auth_user"), sbj_get(sbj_arr_at(logins, 1), "username")));
    CHECK(!sbj_equal(sbj_get(r, "auth_user"), sbj_get(sbj_arr_at(logins, 0), "username")));
    sbj_free(value); value = NULL; sbw_runtime_config_free(&other);

    const char candidate[] = "{\"mode\":\"fixture\",\"inbounds\":[{\"type\":\"tun\",\"address\":[\"172.30.0.1/30\"],\"auto_route\":false,\"strict_route\":true,\"auto_redirect\":true,\"include_uid\":[1000]}],\"outbounds\":[{\"type\":\"direct\",\"tag\":\"direct\",\"bind_interface\":\"eth0\"}],\"route\":{\"default_interface\":\"eth0\",\"rules\":[{\"outbound\":\"direct\"}]},\"log\":{\"output\":\"C:/sensitive/log\"},\"ntp\":{\"enabled\":true},\"experimental\":{\"cache_file\":{\"enabled\":true,\"path\":\"C:/sensitive/db\"},\"debug\":{},\"clash_api\":{\"external_controller\":\"0.0.0.0:9090\",\"secret\":\"old-secret\",\"external_ui\":\"C:/sensitive/ui\",\"external_ui_download_url\":\"https://bad.example/ui.zip\"}}}";
    CHECK(sbw_runtime_config_prepare(candidate, strlen(candidate), "https://control.example/prefix", &config, &error) == 0);
    CHECK(config.has_tun && !config.auto_route && !wcscmp(config.interface_name, L"sb-easy"));
    CHECK(strlen(config.secret) == 64 && config.port && strstr(candidate, "old-secret"));
    CHECK(!config.tailscale_port && !config.tailscale_secret);
    value = sbw_json_parse(config.json, strlen(config.json), 40, NULL);
    CHECK(sbj_is_object(value) && !strcmp(sbj_get_str(value, "mode", ""), "fixture"));
    CHECK(!strstr(config.json, "sensitive") && !strstr(config.json, "old-secret") && !strstr(config.json, "bad.example"));
    sbj *tun = sbj_arr_at(sbj_get(value, "inbounds"), 0);
    CHECK(!sbj_get_bool(tun, "auto_route", true) && sbj_get_bool(tun, "strict_route", false));
    CHECK(!sbj_has(tun, "auto_redirect") && !sbj_has(tun, "include_uid"));
    sbj *route = sbj_get(value, "route"), *rules = sbj_get(route, "rules");
    CHECK(sbj_get_bool(route, "auto_detect_interface", false) && !sbj_has(route, "default_interface"));
    CHECK(sbj_arr_len(rules) == 3 && sbj_string_is(sbj_get(sbj_arr_at(rules,0),"type"),"logical"));
    const sbj *guard=sbj_get(sbj_arr_at(rules,0),"rules");
    CHECK(sbj_has(sbj_arr_at(guard,0),"process_name"));
    CHECK(sbj_string_is(sbj_get(sbj_arr_at(guard,1),"inbound"),SBW_PROBE_INBOUND) && sbj_get_bool(sbj_arr_at(guard,1),"invert",false));
    CHECK(config.probe_port && config.probe_port!=config.port && strlen(config.probe_secret)==64 && strcmp(config.secret,config.probe_secret));
    const sbj *diagnostic=sbj_arr_at(sbj_get(value,"inbounds"),1);
    CHECK(sbj_string_is(sbj_get(diagnostic,"listen"),"127.0.0.1") && sbj_string_is(sbj_get(diagnostic,"tag"),SBW_PROBE_INBOUND));
    CHECK(sbj_string_is(sbj_get(sbj_arr_at(sbj_get(diagnostic,"users"),0),"password"),config.probe_secret));
    CHECK(sbj_string_is(sbj_arr_at(sbj_get(sbj_arr_at(rules, 1), "domain"), 0), "control.example"));
    CHECK(sbj_string_is(sbj_get(sbj_get(value, "log"), "level"), "debug") && !sbj_has(sbj_get(value, "log"), "output") && !sbj_has(value, "ntp"));
    sbj_free(value); value = NULL;
    CHECK(sbw_runtime_config_prepare("{}", 2, "http://[::1]:8080/", &other, &error) == 0);
    CHECK(!other.has_tun && !other.auto_route && !other.interface_name && strcmp(config.secret, other.secret));
    CHECK(strstr(other.json, "::1/128"));
    sbw_runtime_config_free(&other);
    const char remote_rules[] = "{\"route\":{\"rule_set\":[{\"type\":\"remote\",\"tag\":\"test\",\"format\":\"source\",\"url\":\"https://example.invalid/rules\"}]}}";
    CHECK(sbw_runtime_config_prepare(remote_rules, strlen(remote_rules), "https://control.example/", &other, &error) == 0);
    CHECK(other.remote_rule_sets && strstr(other.json, "rule-set-cache.db"));
    sbw_runtime_config_free(&other);
    const char isolated[] = "{\"inbounds\":[{\"type\":\"tun\",\"interface_name\":\"sb-easy-test_42\",\"auto_route\":true}]}";
    CHECK(sbw_runtime_config_prepare(isolated, strlen(isolated), "https://192.0.2.1/", &other, &error) == 0);
    CHECK(other.has_tun && other.auto_route && !wcscmp(other.interface_name, L"sb-easy-test_42") && strstr(other.json, "192.0.2.1/32"));
    sbw_runtime_config_free(&other);
    CHECK(rejected("{\"inbounds\":[{\"type\":\"http\",\"tag\":\"sb-easy-diagnostic\"}]}", "RUNTIME_CONFIG_UNSUPPORTED"));
    CHECK(rejected("{\"inbounds\":[{\"type\":\"tun\"},{\"type\":\"tun\"}]}", "RUNTIME_CONFIG_UNSUPPORTED"));
    CHECK(rejected("{\"inbounds\":[{\"type\":\"tun\",\"platform\":{}}]}", "RUNTIME_CONFIG_UNSUPPORTED"));
    CHECK(rejected("{\"inbounds\":[{\"type\":\"tun\",\"interface_name\":\"bad/name\"}]}", "RUNTIME_CONFIG_UNSUPPORTED"));
    CHECK(rejected("{\"inbounds\":[{\"type\":\"tun\",\"auto_route\":\"false\"}]}", "RUNTIME_CONFIG_INVALID"));
    CHECK(rejected("{\"route\":{\"rule_set\":[{\"type\":\"local\",\"path\":\"private.txt\"}]}}", "RUNTIME_CONFIG_UNSUPPORTED"));
    CHECK(rejected("{\"outbounds\":[{\"type\":\"shadowsocks\",\"plugin\":\"cmd.exe\"}]}", "RUNTIME_CONFIG_UNSUPPORTED"));
    CHECK(rejected("{\"outbounds\":[{\"type\":\"trojan\",\"tls\":{\"certificate_path\":\"private.txt\"}}]}", "RUNTIME_CONFIG_UNSUPPORTED"));
    CHECK(rejected("{\"outbounds\":[{\"type\":\"trojan\",\"tls\":{\"ech\":{\"config_path\":\"private.txt\"}}}]}", "RUNTIME_CONFIG_UNSUPPORTED"));
    CHECK(rejected("{\"dns\":{\"servers\":[{\"type\":\"hosts\",\"path\":\"private.txt\"}]}}", "RUNTIME_CONFIG_UNSUPPORTED"));
    CHECK(rejected("{\"log\\u0000extra\":{}}", "RUNTIME_CONFIG_INVALID"));

    const char healthy[] = "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{\"version\":\"sing-box 1.13.12\",\"meta\":true}";
    CHECK(api_start(&api, config.secret, healthy)); config.port = api.port;
    CHECK(sbw_runtime_config_health(&config, GetCurrentProcessId(), NULL, 2000, &error) == 0);
    CHECK(api.auth_ok); api_stop(&api);
    CHECK(api_start(&api, config.secret, "HTTP/1.0 302 Found\r\nLocation: https://unrelated.invalid/\r\n\r\n")); config.port = api.port;
    CHECK(sbw_runtime_config_health(&config, GetCurrentProcessId(), NULL, 1000, &error) != 0 && !strcmp(error.code, "CORE_HEALTH_FAILED"));
    api_stop(&api);
    CHECK(api_start(&api, config.secret, "HTTP/1.0 200 OK\r\n\r\n{\"version\":\"SECRET_BODY_DO_NOT_EXPOSE\"}")); config.port = api.port;
    CHECK(sbw_runtime_config_health(&config, GetCurrentProcessId(), NULL, 1000, &error) != 0 && !strstr(error.message, "SECRET_BODY"));
    api_stop(&api);
    large_response = sb_xcalloc(20001, 1); memset(large_response, 'x', 20000);
    CHECK(api_start(&api, config.secret, large_response)); config.port = api.port;
    CHECK(sbw_runtime_config_health(&config, GetCurrentProcessId(), NULL, 1000, &error) != 0);
    api_stop(&api);
    CHECK(api_start(&api, config.secret, NULL)); config.port = api.port;
    ULONGLONG before = GetTickCount64();
    CHECK(sbw_runtime_config_health(&config, GetCurrentProcessId(), NULL, 100, &error) != 0 && !strcmp(error.code, "CORE_HEALTH_TIMEOUT"));
    CHECK(GetTickCount64() - before < 500); api_stop(&api);
    CHECK(api_start(&api, config.secret, NULL)); config.port = api.port;
    canceller = CreateThread(NULL, 0, cancel_after_request, &api, 0, NULL); CHECK(canceller);
    CHECK(sbw_runtime_config_health(&config, GetCurrentProcessId(), api.stop, 2000, &error) != 0 && !strcmp(error.code, "CORE_CANCELLED"));
    CHECK(WaitForSingleObject(canceller, 2000) == WAIT_OBJECT_0); CloseHandle(canceller); canceller = NULL; api_stop(&api);
    cancel = CreateEventW(NULL, TRUE, TRUE, NULL); CHECK(cancel);
    CHECK(sbw_runtime_config_health(&config, GetCurrentProcessId(), cancel, 1000, &error) != 0 && !strcmp(error.code, "CORE_CANCELLED"));
    DWORD unrelated_pid = 0;
    unrelated = independent_process(&unrelated_pid); CHECK(unrelated);
    CHECK(api_start(&api, config.secret, healthy)); config.port = api.port;
    CHECK(sbw_runtime_config_health(&config, unrelated_pid, NULL, 1000, &error) != 0 && !strcmp(error.code, "CORE_HEALTH_IDENTITY"));
    CHECK(WaitForSingleObject(api.received, 0) == WAIT_TIMEOUT); api_stop(&api);
    before = GetTickCount64();
    CHECK(sbw_runtime_config_health(&config, GetCurrentProcessId(), NULL, 100, &error) != 0 && !strcmp(error.code, "CORE_HEALTH_TIMEOUT"));
    CHECK(GetTickCount64() - before < 500);
    result = 0;
    puts("runtime_config_test: passed (fake loopback only; no TUN or routes)");
done:
    if (canceller) { if (api.received) SetEvent(api.received); (void)WaitForSingleObject(canceller, 2500); CloseHandle(canceller); }
    api_stop(&api);
    if (cancel) CloseHandle(cancel);
    if (unrelated) { TerminateProcess(unrelated, 0); (void)WaitForSingleObject(unrelated, 2000); CloseHandle(unrelated); }
    free(large_response); sbj_free(value);
    sbw_runtime_config_free(&config); sbw_runtime_config_free(&other);
    if (sockets) WSACleanup();
    return result;
}
