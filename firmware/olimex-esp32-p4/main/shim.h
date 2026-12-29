#ifndef VERISURE_SHIM_H
#define VERISURE_SHIM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "cJSON.h"

#define SHIM_VERSION "0.2.3"
#define MAX_SITES 4
#define MAX_PLUGS 16
#define MAX_CONFIG 32768
#define TOKEN_SIZE 129
#define REVISION_SIZE 65

typedef struct {
    int status;
    const char *code;
} shim_error;

typedef enum {
    STATE_UNKNOWN, STATE_DISARMED, STATE_HOME, STATE_AWAY, STATE_OFF, STATE_ON,
} device_state;

typedef struct {
    device_state state;
    int64_t observed_at;
    bool write_ready;
} observation;

typedef struct {
    const char *alias;
    const char *id;
    bool on;
    bool off;
} shim_plug;

typedef struct {
    const char *installation;
    const char *token;
    uint16_t port;
    const char *arm_pin;
    const char *arm_mode;
    bool arm;
    bool prompt_pin;
    bool telemetry;
    size_t plug_count;
    shim_plug plugs[MAX_PLUGS];
} shim_policy;

typedef struct {
    const char *username;
    const char *password;
    const char *certificate;
    const char *private_key;
    const char *hostname;
    bool display;
    size_t site_count;
    shim_policy sites[MAX_SITES];
    cJSON *document;
} shim_config;

typedef struct {
    observation alarm;
    observation plugs[MAX_PLUGS];
} shim_snapshot;

typedef enum {
    ROUTE_NONE, ROUTE_CAPABILITIES, ROUTE_STATE, ROUTE_ALARM, ROUTE_PLUG,
    ROUTE_ARM, ROUTE_PLUG_ON, ROUTE_PLUG_OFF,
} shim_route;

typedef struct {
    shim_route route;
    size_t plug;
} shim_request;

bool shim_config_parse(shim_config *config, const char *json, size_t length);
void shim_config_destroy(shim_config *config);
void shim_revision(const shim_policy *policy, char revision[REVISION_SIZE]);
bool shim_authorized(const char *authorization, const char *token);
bool shim_pin_valid(const char *pin);
shim_request shim_route_for(const shim_policy *policy, const char *path, bool post);
const char *shim_alarm_value(device_state state);
cJSON *shim_capabilities(const shim_policy *policy, const char *revision);
cJSON *shim_state(const shim_policy *policy, const shim_snapshot *snapshot, int64_t now);
/* Call under the cache lock. No provider calls or storage operations here. */
void shim_suspend_writes(shim_snapshot *snapshot);
observation shim_write_begin(shim_snapshot *snapshot, shim_request request);
void shim_write_submitted(shim_snapshot *snapshot, shim_request request);
void shim_write_finish(shim_snapshot *snapshot, shim_request request, observation prior,
                       shim_error error, bool submitted, const cJSON *result, int64_t now, bool pending);
cJSON *shim_value(device_state state, bool command, bool changed);
cJSON *shim_error_json(const char *code);

#endif
