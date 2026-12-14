/* sb-easy agent control-plane client (C++ agent_client.hpp). */
#ifndef SB_AGENT_CLIENT_H
#define SB_AGENT_CLIENT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "sb/json.h"
#include "sb/util.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const char *server;  /* borrowed */
    const char *token;   /* borrowed */
    int64_t timeout_ms;  /* C++ default 15000; must be positive */
} sb_agent_client_options;

typedef struct {
    bool modified;
    char *etag;
    char *body;        /* "" when not modified */
    char *rule_source; /* "profile" when the header is absent */
} sb_agent_config_response;
void sb_agent_config_response_free(sb_agent_config_response *r);

typedef struct {
    const char *server; /* borrowed */
    const char *code;   /* borrowed */
    const sbj *device;  /* borrowed; must be an object (NULL -> {}) */
    int64_t timeout_ms; /* C++ default 15000; must be positive */
} sb_device_enrollment_options;

typedef struct {
    char *server;
    char *host_id;
    char *host_name;
    char *token;
    char *profile_id;
    char *profile_name;
    size_t host_name_len, profile_name_len;
} sb_device_credential;
void sb_device_credential_free(sb_device_credential *c);

/* Redeem the same single-use device enrollment code used by the Android app.
 * The returned bearer token is the device's long-lived internal credential and
 * should be persisted locally instead of exposed in installation commands. */
int sb_enroll_device(const sb_device_enrollment_options *options, sb_device_credential *out,
                     sb_err *err);

typedef struct {
    char *id;
    char *command;
} sb_agent_command;

typedef struct {
    sb_agent_command *items;
    size_t len, cap;
} sb_agent_command_vec;
void sb_agent_command_vec_free(sb_agent_command_vec *v);

typedef struct sb_agent_client sb_agent_client;

/* SB_ERR_VALIDATION for a bad server URL, empty token or bad timeout. */
sb_agent_client *sb_agent_client_new(const sb_agent_client_options *options, sb_err *err);
void sb_agent_client_free(sb_agent_client *client);
/* Disabled by default. Only an actual runtime owner should enable reporting;
 * this can never enable support in an external build or an archive without
 * the complete embedded proxy API. */
void sb_agent_client_proxy_capability(sb_agent_client *client, bool enabled);

/* etag may be NULL. */
int sb_agent_client_poll_config(sb_agent_client *client, const char *etag,
                                sb_agent_config_response *out, sb_err *err);
/* Server-owned default + device patch state; PUT carries observed timestamp
 * versions and returns SB_ERR_CONFLICT on HTTP 409. Caller owns result. */
sbj *sb_agent_client_config_state(sb_agent_client *client, const sbj *update, sb_err *err);
/* Read-only projection for Lite. On 304, *out is NULL. Otherwise the caller
 * owns the returned config + agent_settings + revision ETag object. */
int sb_agent_client_poll_runtime(sb_agent_client *client, const char *etag, sbj **out, sb_err *err);
int sb_agent_client_report_device(sb_agent_client *client, const sbj *body, sb_err *err);
int sb_agent_client_pending_commands(sb_agent_client *client, sb_agent_command_vec *out,
                                     sb_err *err);
/* result may be NULL (JSON null). */
int sb_agent_client_acknowledge_command(sb_agent_client *client, const char *id, bool success,
                                        const char *result, sb_err *err);
/* running: NULL -> null; etag: NULL -> null. */
int sb_agent_client_report_status(sb_agent_client *client, const char *version,
                                  const bool *running, const char *etag, sb_err *err);
/* failure must be a public, redacted summary, never raw logs or command output. */
int sb_agent_client_report_status_ex(sb_agent_client *client, const char *version,
                                     const bool *running, const char *etag, const char *failure, sb_err *err);
/* Raw, bounded lease request transport. It sends these exact bytes with no
 * redirects, caps the total network deadline at 5 seconds and response at
 * 4 MiB. The caller owns identity/sequence validation and frees *response. */
int sb_agent_client_proxy_exchange(sb_agent_client *client, const char *request, size_t length,
    char **response, size_t *response_length, sb_err *err);
int sb_agent_client_report_telemetry(sb_agent_client *client, const sbj *telemetry,
                                     sb_err *err);
/* Stores the server's "updated" count in *updated. */
int sb_agent_client_report_proxy_latencies(sb_agent_client *client, const sbj *results,
                                           size_t *updated, sb_err *err);

#ifdef __cplusplus
}
#endif

#endif
