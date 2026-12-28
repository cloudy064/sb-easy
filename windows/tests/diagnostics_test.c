#include "test_support.h"
#include "../service/diagnostics.h"
#include "../service/diagnostic_events.h"

static void test_events(void) {
    sbw_events *e = sbw_events_new();
    const char *utc = "2026-01-02T03:04:05.006Z";
    sbw_events_record(e, utc, 100, true, "core.launch run pid=1234");
    sbw_events_record(e, utc, 101, true, "core.activate manual-connect");
    sbw_events_record(e, utc, 102, true, "core.activate forged-credential");
    sbw_events_record(e, utc, 103, false, " INFO [45621 0ms] router: found process path: C:\\private\\ChatGPT.exe");
    sbw_events_record(e, utc, 104, false, " DEBUG [45621 1ms] router: sniffed protocol: tls, domain: ws.chatgpt.com");
    sbw_events_record(e, utc, 105, false, " INFO [45621 2ms] outbound/shadowsocks[private]: outbound connection to 192.0.2.1:443");
    sbw_events_record(e, utc, 106, false, " INFO [842 0ms] router: found process path: C:\\private\\ssh.exe");
    sbw_events_record(e, utc, 107, false, " INFO [842 1ms] router: pre-match: forward tcp connection via outbound/wireguard[private]");
    sbw_events_record(e, utc, 110, false, " DEBUG [45621 7ms] connection: connection upload finished");
    sbw_events_record(e, utc, 111, false, " ERROR [831 8ms] connection: outbound/direct[private]: 192.0.2.4 i/o timeout");
    sbw_events_record(e, utc, 60851, false, " DEBUG [842 1m0s] router: flow closed: connection reset, upload 123 kB");
    sbw_events_record(e, utc, 60852, true, "diagnostics.incident marked");
    sbj *rows = sbw_events_snapshot(e, 60853);
    char *text = sbj_dump(rows, -1);
    CHECK(strstr(text, "recent starts=2 timeouts=1 resets=1 launches=1"));
    CHECK(strstr(text, "core.activate manual-connect") && strstr(text, "diagnostics.incident marked"));
    CHECK(strstr(text, "flow=1 app=ChatGPT kind=ws route=proxy event=upload-end age_ms=7"));
    CHECK(strstr(text, "flow=2 app=SSH kind=other route=tunnel event=reset age_ms=60745"));
    CHECK(strstr(text, "app=other kind=other route=direct event=timeout"));
    CHECK(!strstr(text, "private") && !strstr(text, "45621") && !strstr(text, "credential"));
    CHECK(!strstr(text, "192.0.") && !strstr(text, ".exe") && !strstr(text, "pid") && !strstr(text, ".com"));
    sbj_free(rows); free(text);
    for (unsigned i = 0; i < 300; ++i)
        sbw_events_record(e, utc, 61000 + i, false, " ERROR [87 0ms] connection: private");
    rows = sbw_events_snapshot(e, 62000); text = sbj_dump(rows, -1);
    CHECK(sbj_arr_len(rows) == 144 && strstr(text, "core.launch run") && strstr(text, "diagnostics.incident marked"));
    sbj_free(rows); free(text);
    rows = sbw_events_snapshot(e, 1000000); CHECK(sbj_arr_len(rows) == 1); sbj_free(rows);
    sbw_events_clear(e);
    sbw_events_record(e, utc, 1001010, false, " DEBUG [842 12s] connection: connection download finished");
    rows = sbw_events_snapshot(e, 1001010); CHECK(sbj_arr_len(rows) == 1); sbj_free(rows);
    free(e);
}

static void test_node_dns_diagnostics(void) {
    sbj *config = sbj_parse_cstr("{\"outbounds\":[{\"server\":\"one.nodes.test\"}]}");
    const char *errors[][2] = {
        {"empty result", "NODE_DNS_EMPTY"}, {"REFUSED", "NODE_DNS_REFUSED"},
        {"context deadline exceeded", "NODE_DNS_TIMEOUT"},
        {"connection refused", "NODE_DNS_FAILED"}
    };
    for (size_t i = 0; i < sizeof(errors) / sizeof(errors[0]); ++i) {
        char *line = sb_asprintf("ERROR [81 1ms] dns: lookup failed for ONE.nodes.test.: %s", errors[i][0]);
        char *safe = sbw_diagnostics_redact(line, config);
        CHECK(strstr(safe, "[81 1ms] dns: ") && strstr(safe, errors[i][1]));
        CHECK(strstr(safe, "domain_resolver") && !strstr(safe, "nodes.test"));
        free(safe); free(line);
    }
    const char *site = "dns: lookup failed for site.one.nodes.test: empty result";
    char *safe = sbw_diagnostics_redact(site, config);
    CHECK(!strcmp(safe, site)); free(safe);
    sbj_free(config);
}

int main(void) {
    test_events();
    test_node_dns_diagnostics();
    const char json[] = "{\"outbounds\":[{\"password\":\"fixture-private-value\",\"username\":\"alice-sensitive\",\"tls\":{\"private_key\":\"hidden-key-value\"}}],\"experimental\":{\"clash_api\":{\"secret\":\"fixture-api-value\"}}}";
    sbj *config = sbj_parse_cstr(json);
    char *safe = sbw_diagnostics_redact("dial alice-sensitive fixture-private-value fixture-api-value hidden-key-value: i/o timeout", config);
    CHECK(!strstr(safe, "sensitive") && !strstr(safe, "fixture-") && !strstr(safe, "secret-key"));
    CHECK(strstr(safe, "i/o timeout")); free(safe);
    safe = sbw_diagnostics_redact("Authorization: Basic unknown-credential", config);
    CHECK(!strstr(safe, "unknown-credential")); free(safe);
    safe = sbw_diagnostics_redact("auth_key=unknown-tailnet-credential", config);
    CHECK(!strstr(safe, "unknown-tailnet-credential")); free(safe);
    safe = sbw_diagnostics_redact("failed with tskey-auth-fixture-key", config);
    CHECK(!strstr(safe, "tskey-auth-fixture-key")); free(safe);
    safe = sbw_diagnostics_redact("GET https://example.com/path?code=one-time-value", config);
    CHECK(!strstr(safe, "one-time-value") && strstr(safe, "example.com")); free(safe);
    safe = sbw_diagnostics_redact("DNS api.openai.com outbound/http[Tokyo]: unexpected status: 407", config);
    CHECK(strstr(safe, "api.openai.com") && strstr(safe, "407")); free(safe); sbj_free(config);
    wchar_t temp[MAX_PATH], directory[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, temp) && GetTempFileNameW(temp, L"sbd", 0, directory));
    CHECK(DeleteFileW(directory) && CreateDirectoryW(directory, NULL));
    sbw_diagnostics *log = sbw_diagnostics_new(directory);
    HANDLE reader, writer; CHECK(CreatePipe(&reader, &writer, NULL, 0));
    sbw_log_stream *capture = sbw_diagnostics_capture(log, reader, json); CHECK(capture);
    DWORD written;
    const char first[] = "DNS api.openai.com fixture-private-";
    const char last[] = "value i/o timeout\n";
    CHECK(WriteFile(writer, first, sizeof first - 1, &written, NULL));
    CHECK(WriteFile(writer, last, sizeof last - 1, &written, NULL));
    CloseHandle(writer); sbw_diagnostics_finish(capture);
    sbj *recent = sbw_diagnostics_snapshot(log); char *encoded = sbj_dump(recent, -1);
    CHECK(strstr(encoded, "api.openai.com") && !strstr(encoded, "fixture-private"));
    free(encoded); sbj_free(recent); sbw_diagnostics_free(log);
    wchar_t *path = sbw_path_join(directory, L"diagnostic-0.log");
    FILE *file = NULL; CHECK(!_wfopen_s(&file, path, L"rb") && file);
    char data[4096] = {0}; CHECK(fread(data, 1, sizeof data - 1, file) > 0); fclose(file);
    CHECK(strstr(data, "api.openai.com") && strstr(data, "i/o timeout") && !strstr(data, "fixture-private"));
    /* Retention is bounded, and survives opening the logger again. */
    log = sbw_diagnostics_new(directory);
    char bulk[16000]; memset(bulk, 'x', sizeof bulk - 1); bulk[sizeof bulk - 1] = 0;
    for (int i = 0; i < 1200; ++i) sbw_diagnostics_event(log, "rotation", bulk);
    recent = sbw_diagnostics_snapshot(log);
    CHECK(sbj_arr_len(sbj_get(recent, "lines")) == 200); sbj_free(recent);
    sbw_diagnostics_free(log);
    for (int i = 0; i < 4; ++i) {
        wchar_t name[40]; swprintf_s(name, 40, L"diagnostic-%d.log", i);
        wchar_t *item = sbw_path_join(directory, name); WIN32_FILE_ATTRIBUTE_DATA attr;
        CHECK(GetFileAttributesExW(item, GetFileExInfoStandard, &attr));
        CHECK(!attr.nFileSizeHigh && attr.nFileSizeLow <= 4U * 1024U * 1024U);
        CHECK(DeleteFileW(item)); free(item);
    }
    CHECK(RemoveDirectoryW(directory)); free(path);
    puts("Diagnostics redaction, split pipe lines, persistence and bounded rotation passed."); return 0;
}
