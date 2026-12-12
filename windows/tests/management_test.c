#include "test_support.h"
#include <wchar.h>

typedef struct management_fixture {
    test_data storage; /* test_support callbacks expect this as the first member. */
    sbj *commands, *last_status, *last_ack, *last_telemetry, *diagnostic;
    unsigned reports, polls, acknowledgements, telemetry, uploads;
    bool fail_ack, offline;
    HANDLE reported;
} management_fixture;
static int report_status(void *context, const sbj *identity, const sbj *status, HANDLE cancel, sbw_error *error) {
    (void)identity; (void)cancel; (void)error;
    management_fixture *data = context;
    ++data->reports; sbj_free(data->last_status); data->last_status = sbj_clone(status);
    if (data->reported) SetEvent(data->reported);
    return 0;
}
static int commands(void *context, const sbj *identity, HANDLE cancel, sbj **out, sbw_error *error) {
    (void)identity; (void)cancel; (void)error;
    management_fixture *data = context; ++data->polls; *out = sbj_clone(data->commands); return 0;
}
static int acknowledge(void *context, const sbj *identity, const char *id, const sbj *receipt, HANDLE cancel, sbw_error *error) {
    (void)identity; (void)cancel; CHECK(id && *id);
    management_fixture *data = context;
    ++data->acknowledgements; sbj_free(data->last_ack); data->last_ack = sbj_clone(receipt);
    return data->fail_ack ? sbw_fail(error, "http_error", "The command acknowledgement could not be delivered.") : 0;
}
static int telemetry(void *context, const sbj *identity, const sbj *snapshot, HANDLE cancel, sbw_error *error) {
    (void)identity; (void)cancel; (void)error;
    management_fixture *data = context;
    ++data->telemetry; sbj_free(data->last_telemetry); data->last_telemetry = sbj_clone(snapshot); return 0;
}
static const char diagnostic_id[] = "01234567-89ab-4def-8abc-0123456789ab";
static int upload_diagnostics(void *context, const sbj *identity, const sbj *report,
                              HANDLE cancel, sbj **report_id, sbw_error *error) {
    (void)cancel;
    management_fixture *data = context;
    CHECK(sbj_obj_len(identity) == 2 && sbj_string_is(sbj_get(identity, "agent_token"), "private-agent-token-never-returned"));
    CHECK(sbj_equal(sbj_get(identity, "server"), sbj_get(sbj_get(data->storage.saved, "identity"), "server")));
    test_redacted(report);
    char *json = sbj_dump(report, -1);
    CHECK(!strstr(json, "example.test") && !strstr(json, "192.0.2.") && !strstr(json, "device-1"));
    CHECK(!strstr(json, "Managed profile") && !strstr(json, "profile-1") && !strstr(json, "server_origin"));
    free(json);
    CHECK(sbj_obj_len(report) == 8 && sbj_string_is(sbj_get(sbj_get(report, "device"), "platform"), "windows"));
    CHECK(sbj_string_is(sbj_get(report, "app_version"), SB_EASY_VERSION));
    CHECK(sbj_string_is(sbj_get(report, "core_version"), SB_EASY_CORE_VERSION));
    CHECK(sbj_get_int(report, "runtime_log_count", -1) == (int64_t)sbj_arr_len(sbj_get(report, "logs")));
    ++data->uploads; sbj_free(data->diagnostic); data->diagnostic = sbj_clone(report);
    if (data->offline) return sbw_fail(error, "timeout", "Device is offline.");
    *report_id = sbj_str(diagnostic_id);
    return 0;
}
static sbw_controller *controller_new(management_fixture *data) {
    sbw_control_plane *remote = sb_xcalloc(1, sizeof *remote); sbw_store *store = sb_xcalloc(1, sizeof *store);
    remote->context = data; remote->enroll = test_enroll; remote->fetch_config = test_fetch;
    remote->report_status = report_status; remote->pending_commands = commands;
    remote->acknowledge_command = acknowledge; remote->report_telemetry = telemetry;
    remote->upload_diagnostics = upload_diagnostics;
    store->context = data; store->load = test_load; store->save = test_save; store->clear = test_clear;
    sbw_controller *controller = sbw_controller_new(remote, store, NULL, NULL); CHECK(controller); return controller;
}
static void fixture_init(management_fixture *data) {
    memset(data, 0, sizeof *data); test_data_init(&data->storage);
    sbj_set_str(data->storage.download, "content", "{}"); data->commands = sbj_array();
}
static void fixture_free(management_fixture *data) {
    test_data_free(&data->storage); sbj_free(data->commands); sbj_free(data->last_status);
    sbj_free(data->last_ack); sbj_free(data->last_telemetry); sbj_free(data->diagnostic);
    if (data->reported) CloseHandle(data->reported);
}
static sbj *call(sbw_controller *controller, const char *method, const char *json) {
    sbj *params = sbj_parse_cstr(json ? json : "{}"); sbw_error error = {0};
    sbj *result = sbw_controller_dispatch(controller, method, params, true, &error); sbj_free(params);
    if (!result) fprintf(stderr, "%s: %s: %s\n", method, error.code, error.message);
    CHECK(result); test_redacted(result); return result;
}
static void enroll(sbw_controller *controller) {
    sbj *params = test_enrollment(); sbw_error error = {0};
    sbj *result = sbw_controller_dispatch(controller, "enrollment.apply", params, true, &error);
    CHECK(result); sbj_free(result); sbj_free(params);
}
static void reject_diagnostic(sbw_controller *controller, const char *method, sbj *params, bool authorized, const char *code) {
    sbw_error error = {0};
    CHECK(!sbw_controller_dispatch(controller, method, params, authorized, &error));
    CHECK(sb_streq(error.code, code));
}
static void diagnostic_consent(void) {
    management_fixture data; fixture_init(&data); sbw_controller *controller = controller_new(&data);
    sbj *empty = sbj_object(), *params = sbj_parse_cstr("{\"confirm\":true,\"allow_http\":false,"
        "\"server_origin\":\"http://192.0.2.1:51821/panel\",\"host_id\":\"device-1\",\"reason\":\"manual\"}");
    CHECK(sbw_is_mutating_method("diagnostics.upload"));
    reject_diagnostic(controller, "diagnostics.preview", empty, true, "NOT_ENROLLED");
    reject_diagnostic(controller, "diagnostics.upload", params, true, "NOT_ENROLLED");
    sbj *result = call(controller, "enrollment.apply", "{\"uri\":\"sbeasy://enroll?server=http%3A%2F%2F192.0.2.1%3A51821%2Fpanel"
        "&code=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}");
    sbj_free(result);
    reject_diagnostic(controller, "diagnostics.preview", empty, false, "FORBIDDEN");
    reject_diagnostic(controller, "diagnostics.preview", params, true, "INVALID_REQUEST");
    reject_diagnostic(controller, "diagnostics.upload", params, false, "FORBIDDEN");
    reject_diagnostic(controller, "diagnostics.upload", params, true, "DIAGNOSTICS_HTTP_CONFIRMATION");
    sbj_set_bool(params, "allow_http", true); sbj_set_bool(params, "confirm", false);
    reject_diagnostic(controller, "diagnostics.upload", params, true, "INVALID_REQUEST");
    sbj_set_bool(params, "confirm", true); sbj_set_str(params, "reason", "other");
    reject_diagnostic(controller, "diagnostics.upload", params, true, "INVALID_REQUEST");
    sbj_set_str(params, "reason", "manual"); sbj_set(params, "logs", sbj_array());
    reject_diagnostic(controller, "diagnostics.upload", params, true, "INVALID_REQUEST");
    sbj_del(params, "logs"); sbj_set_str(params, "host_id", "device-2");
    reject_diagnostic(controller, "diagnostics.upload", params, true, "DIAGNOSTICS_TARGET_CHANGED");
    sbj_set_str(params, "host_id", "device-1"); sbj_set_str(params, "server_origin", "http://192.0.2.1:51821");
    reject_diagnostic(controller, "diagnostics.upload", params, true, "DIAGNOSTICS_TARGET_CHANGED");
    result = call(controller, "diagnostics.preview", NULL);
    CHECK(sbj_obj_len(result) == 1 && sbj_is_array(sbj_get(result, "logs")) && !data.uploads); sbj_free(result);
    sbj_set_str(params, "server_origin", "http://192.0.2.1:51821/panel");
    sbw_error error = {0};
    result = sbw_controller_dispatch(controller, "diagnostics.upload", params, true, &error);
    CHECK(data.uploads == 1 && sbj_obj_len(result) == 2 && sbj_string_is(sbj_get(result, "report_id"), diagnostic_id));
    CHECK(sbj_get_int(result, "event_count", -1) == 0 && sbj_string_is(sbj_get(data.diagnostic, "reason"), "manual"));
    sbj_free(result);
    result = call(controller, "mode.set", "{\"mode\":\"independent\"}"); sbj_free(result);
    reject_diagnostic(controller, "diagnostics.preview", empty, true, "NOT_ENROLLED");
    reject_diagnostic(controller, "diagnostics.upload", params, true, "NOT_ENROLLED");
    CHECK(data.uploads == 1);
    sbj_free(empty); sbj_free(params); sbw_controller_free(controller); fixture_free(&data);
}
static void add_command(management_fixture *data, const char *id, const char *name) {
    sbj_free(data->commands); data->commands = sbj_array(); sbj *command = sbj_object();
    sbj_set_str(command, "id", id); sbj_set_str(command, "command", name); sbj_arr_push(data->commands, command);
}
static void settings_and_commands(void) {
    management_fixture data; fixture_init(&data); sbw_controller *controller = controller_new(&data);
    sbj *params = sbj_parse_cstr("{\"auto_connect\":true}"); sbw_error error = {0};
    CHECK(!sbw_controller_dispatch(controller, "management.settings.set", params, false, &error));
    CHECK(sb_streq(error.code, "FORBIDDEN")); sbj_free(params);
    sbj *result = call(controller, "management.settings.set", "{\"auto_connect\":true,\"sync_interval_seconds\":15}");
    CHECK(sbj_get_bool(result, "auto_connect", false)); sbj_free(result);
    sbw_controller_free(controller); controller = controller_new(&data);
    result = call(controller, "status.get", NULL);
    CHECK(!sbj_get_bool(result, "enrolled", true));
    CHECK(sbj_get_bool(sbj_get(result, "management"), "auto_connect", false)); sbj_free(result);
    params = sbj_parse_cstr("{\"sync_interval_seconds\":1}");
    CHECK(!sbw_controller_dispatch(controller, "management.settings.set", params, true, &error));
    CHECK(sb_streq(error.code, "INVALID_REQUEST")); sbj_free(params);
    params = sbj_parse_cstr("{\"manual_disconnect\":false}");
    CHECK(!sbw_controller_dispatch(controller, "management.settings.set", params, true, &error)); sbj_free(params);
    enroll(controller);
    uint64_t now = GetTickCount64() + 100;
    sbw_controller_background_tick(controller, now);
    CHECK(data.storage.downloads == 1 && data.reports == 1 && data.polls == 1 && data.telemetry == 1);
    CHECK(!sbj_get_bool(data.last_status, "singbox_running", true));
    CHECK(sbj_get_int(data.last_telemetry, "conn_count", -1) == 0);
    CHECK(!sbj_has(data.last_telemetry, "connections") && !sbj_has(data.last_telemetry, "logs"));
    data.storage.fail_fetch = true;
    sbw_controller_background_tick(controller, now += 15000);
    CHECK(data.reports == 2 && sbw_json_string(sbj_get(data.last_status, "last_error"), 256, false));
    data.storage.fail_fetch = false;
    add_command(&data, "reload-1", "reload"); data.fail_ack = true;
    unsigned before = data.storage.downloads;
    sbw_controller_background_tick(controller, now += 15000);
    CHECK(data.storage.downloads == before + 2 && data.acknowledgements == 1);
    CHECK(sbj_string_is(sbj_get(data.last_ack, "status"), "done"));
    /* A failed ACK and a service restart must not replay reload. */
    sbw_controller_free(controller); controller = controller_new(&data); data.fail_ack = false;
    before = data.storage.downloads;
    sbw_controller_background_tick(controller, now += 15000);
    CHECK(data.storage.downloads == before + 1 && data.acknowledgements == 2);
    CHECK(sbj_string_is(sbj_get(data.last_ack, "status"), "done"));
    result = call(controller, "connection.stop", NULL); sbj_free(result);
    add_command(&data, "restart-1", "restart");
    sbw_controller_background_tick(controller, now += 15000);
    CHECK(sbj_string_is(sbj_get(data.last_ack, "status"), "failed"));
    CHECK(strstr(sbj_get_str(data.last_ack, "result", ""), "disconnected"));
    sbw_controller_free(controller); controller = controller_new(&data);
    result = call(controller, "management.settings.get", NULL);
    CHECK(!sbj_get_bool(result, "desired_connected", true) && sbj_get_bool(result, "manual_disconnect", false)); sbj_free(result);
    /* Recovered pending journal entries are explicitly failed, never replayed. */
    sbw_controller_free(controller);
    sbj *receipts = sbj_array(), *pending = sbj_object();
    sbj_set_str(pending, "id", "uncertain-1"); sbj_set_str(pending, "status", "pending");
    sbj_set_str(pending, "result", "Interrupted command."); sbj_arr_push(receipts, pending);
    sbj_set(data.storage.saved, "command_receipts", receipts); add_command(&data, "uncertain-1", "reload");
    controller = controller_new(&data); before = data.storage.downloads;
    sbw_controller_background_tick(controller, now += 15000);
    CHECK(data.storage.downloads == before + 1 && sbj_string_is(sbj_get(data.last_ack, "status"), "failed"));
    /* The actual thread reports with no UI and no installed core. */
    sbw_controller_free(controller); controller = controller_new(&data);
    data.reported = CreateEventW(NULL, TRUE, FALSE, NULL); CHECK(data.reported);
    CHECK(sbw_controller_start_background(controller, &error) == 0);
    CHECK(WaitForSingleObject(data.reported, 3000) == WAIT_OBJECT_0);
    result = call(controller, "management.settings.get", NULL); CHECK(sbj_get_bool(result, "worker_running", false)); sbj_free(result);
    sbw_controller_free(controller); fixture_free(&data);
}
static sbw_core *attach_core(sbw_controller *controller, const wchar_t *fixture, const wchar_t *directory) {
    sbw_core_options options = {fixture, directory, 3000, 2000}; sbw_error error = {0};
    sbw_core *core = sbw_core_new(&options, &error);
    if (!core) fprintf(stderr, "%s: %s\n", error.code, error.message);
    CHECK(core); sbw_controller_set_core(controller, core, NULL); return core;
}
static sbw_core_status process_status(sbw_core *core) {
    sbw_core_status status = {0}; sbw_error error = {0};
    uint64_t deadline = GetTickCount64() + 1000;
    while (sbw_core_poll(core, &status, &error) != 0) {
        CHECK(sb_streq(error.code, "CORE_BUSY") && GetTickCount64() < deadline); Sleep(5);
    }
    return status;
}
static size_t event_count(sbw_core *core, const char *name) {
    sbj *snapshot = sbw_core_logs(core);
    const sbj *lines = sbj_get(snapshot, "lines");
    size_t count = 0;
    for (size_t i = 0; i < sbj_arr_len(lines); ++i)
        if (strstr(sbj_as_str(sbj_arr_at(lines, i), ""), name)) ++count;
    sbj_free(snapshot);
    return count;
}
static void connection_management(const wchar_t *fixture) {
    wchar_t temporary[32768], name[128]; CHECK(GetTempPathW(32768, temporary));
    swprintf_s(name, 128, L"sb-easy-management-%lu-%llu", GetCurrentProcessId(), (unsigned long long)GetTickCount64());
    wchar_t *directory = sbw_path_join(temporary, name);
    management_fixture data; fixture_init(&data); sbw_controller *controller = controller_new(&data);
    enroll(controller); sbw_core *core = attach_core(controller, fixture, directory);
    sbj *result = call(controller, "management.settings.set", "{\"auto_connect\":true,\"telemetry_enabled\":false,\"sync_interval_seconds\":15}"); sbj_free(result);
    result = call(controller, "config.refresh", NULL); sbj_free(result);
    result = call(controller, "connection.start", NULL); CHECK(sbj_get_bool(result, "core_running", false)); sbj_free(result);
    uint64_t now = GetTickCount64() + 100;
    DWORD initial_pid = process_status(core).process_id; CHECK(initial_pid);
    sbj_set_str(data.storage.download, "etag", "revision-2");
    sbj_set_str(data.storage.download, "content", "{\"revision\":2}");
    sbw_controller_background_tick(controller, now);
    result = call(controller, "status.get", NULL);
    CHECK(sbj_string_is(sbj_get(sbj_get(result, "config"), "active_etag"), "revision-2")); sbj_free(result);
    DWORD second_pid = process_status(core).process_id; CHECK(second_pid && second_pid != initial_pid);
    /* Interface churn and a later resume both use the same notification path. */
    size_t activations = event_count(core, "core.activate");
    CHECK(activations == 2); /* Initial start and revision-2. */
    sbw_controller_network_changed(controller);
    sbw_controller_background_tick(controller, now += 10);
    sbw_controller_network_changed(controller);
    sbw_controller_background_tick(controller, now += 1000);
    sbw_controller_background_tick(controller, now += 1001);
    CHECK(event_count(core, "network.change") == 0);
    CHECK(process_status(core).process_id == second_pid);
    sbw_controller_background_tick(controller, now += 1000);
    CHECK(event_count(core, "network.change") == 1);
    CHECK(process_status(core).process_id == second_pid);
    sbw_controller_network_changed(controller);
    sbw_controller_background_tick(controller, now += 3000);
    sbw_controller_background_tick(controller, now += 5000);
    CHECK(event_count(core, "network.change") == 2);
    CHECK(event_count(core, "core.activate") == activations);
    CHECK(process_status(core).process_id == second_pid);
    /* Invalid candidate remains observable without replacing healthy bytes. */
    sbj_set_str(data.storage.download, "etag", "bad-3");
    sbj_set_str(data.storage.download, "content", "{\"mode\":\"check_fail\"}");
    sbw_controller_background_tick(controller, now += 15000);
    CHECK(process_status(core).process_id == second_pid);
    CHECK(sbw_json_string(sbj_get(data.last_status, "last_error"), 256, false));
    sbw_controller_background_tick(controller, now += 15000);
    CHECK(process_status(core).process_id == second_pid);
    CHECK(sbw_json_string(sbj_get(data.last_status, "last_error"), 256, false));
    /* Terminate only our fixture process. Recovery uses last-good revision-2. */
    HANDLE process = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, second_pid); CHECK(process);
    CHECK(TerminateProcess(process, 23)); CHECK(WaitForSingleObject(process, 2000) == WAIT_OBJECT_0); CloseHandle(process);
    sbw_controller_poll(controller);
    sbw_core_status exited = process_status(core);
    CHECK(!exited.process_running && exited.has_exit_code && exited.exit_code == 23);
    sbw_controller_network_changed(controller);
    sbw_controller_background_tick(controller, now += 15000);
    result = call(controller, "status.get", NULL);
    CHECK(sbj_get_bool(result, "core_running", false));
    CHECK(sbj_string_is(sbj_get(sbj_get(result, "config"), "active_etag"), "revision-2")); sbj_free(result);
    DWORD recovered_pid = process_status(core).process_id;
    CHECK(recovered_pid && recovered_pid != second_pid);
    CHECK(event_count(core, "core.activate") == activations + 1);
    sbw_controller_background_tick(controller, now += 2001);
    CHECK(process_status(core).process_id == recovered_pid);
    /* Last-good carries local rollback metadata. A matching server revision
     * after the rejected candidate must not cause a second activation. */
    unsigned downloads = data.storage.downloads;
    sbj_set_str(data.storage.download, "etag", "revision-2");
    sbj_set_str(data.storage.download, "content", "{\"revision\":2}");
    sbw_controller_background_tick(controller, now += 15000);
    CHECK(data.storage.downloads == downloads + 1);
    CHECK(process_status(core).process_id == recovered_pid);
    CHECK(event_count(core, "core.activate") == activations + 1);
    result = call(controller, "connection.stop", NULL); sbj_free(result);
    sbw_controller_network_changed(controller);
    sbw_controller_background_tick(controller, now += 15000);
    sbw_controller_network_changed(controller);
    sbw_controller_background_tick(controller, now += 1000);
    sbw_controller_background_tick(controller, now += 2001);
    CHECK(!process_status(core).process_running);
    CHECK(event_count(core, "core.activate") == activations + 1);
    sbw_controller_free(controller); controller = controller_new(&data); core = attach_core(controller, fixture, directory);
    sbw_controller_background_tick(controller, now += 15000);
    CHECK(!process_status(core).process_running);
    result = call(controller, "management.settings.get", NULL);
    CHECK(sbj_get_bool(result, "auto_connect", false) && !sbj_get_bool(result, "desired_connected", true)); sbj_free(result);
    sbj_set_str(data.storage.download, "etag", "good-4"); sbj_set_str(data.storage.download, "content", "{}");
    result = call(controller, "config.refresh", NULL); sbj_free(result);
    result = call(controller, "connection.start", NULL); sbj_free(result);
    sbw_controller_free(controller); controller = controller_new(&data); core = attach_core(controller, fixture, directory);
    sbw_controller_background_tick(controller, now += 15000);
    CHECK(process_status(core).process_running);
    /* A user marking a drop while offline can share it on the next upload. */
    sbj *params = sbj_parse_cstr("{\"confirm\":true,\"allow_http\":false,\"server_origin\":\"https://example.test/panel\","
                                 "\"host_id\":\"device-1\",\"reason\":\"incident\"}");
    data.offline = true;
    reject_diagnostic(controller, "diagnostics.upload", params, true, "timeout");
    CHECK(sbj_string_is(sbj_get(data.diagnostic, "reason"), "incident"));
    result = call(controller, "diagnostics.preview", NULL);
    char *preview = sbj_dump(result, -1); CHECK(strstr(preview, "diagnostics.incident marked")); free(preview); sbj_free(result);
    data.offline = false; sbj_set_str(params, "reason", "session");
    sbw_error error = {0};
    result = sbw_controller_dispatch(controller, "diagnostics.upload", params, true, &error); sbj_free(params);
    CHECK(data.uploads == 2 && sbj_string_is(sbj_get(result, "report_id"), diagnostic_id));
    CHECK(sbj_get_int(result, "event_count", -1) > 0 && sbj_string_is(sbj_get(data.diagnostic, "reason"), "session"));
    CHECK(sbj_get_bool(sbj_get(data.diagnostic, "network"), "core_running", false)); sbj_free(result);
    result = call(controller, "connection.stop", NULL); sbj_free(result);
    result = call(controller, "enrollment.forget", NULL); sbj_free(result);
    enroll(controller);
    result = call(controller, "diagnostics.preview", NULL);
    preview = sbj_dump(result, -1); CHECK(!strstr(preview, "diagnostics.incident")); free(preview); sbj_free(result);
    sbw_controller_free(controller); fixture_free(&data);
    test_remove_diagnostics(directory);
    wchar_t *lock = sbw_path_join(directory, L"state.lock"); CHECK(DeleteFileW(lock)); free(lock);
    wchar_t *traffic = sbw_path_join(directory, L"device-state.dat"); DeleteFileW(traffic); free(traffic);
    CHECK(RemoveDirectoryW(directory)); free(directory);
}
int wmain(int argc, wchar_t **argv) {
    int helper = sbw_core_signal_helper(argc, argv); if (helper >= 0) return helper;
    CHECK(argc == 2);
    diagnostic_consent(); settings_and_commands(); connection_management(argv[1]);
    puts("Background settings, sync, status, telemetry privacy, durable ACKs, auto-connect, network changes, recovery and manual-disconnect tests passed.");
    return 0;
}
