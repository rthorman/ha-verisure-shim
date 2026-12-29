#ifndef VERISURE_H
#define VERISURE_H

#include "shim.h"

typedef enum { COOKIE_ALL, COOKIE_REFRESH, COOKIE_TRUST, COOKIE_NONE } cookie_filter;

/* Zero is a transport failure. Negative values are permanent response errors. */
enum { CLOUD_INVALID = -1, CLOUD_TOO_LARGE = -2 };

typedef struct {
    int status;
    unsigned retry_after;
    char *body;
} cloud_response;

typedef struct {
    void *context;
    cloud_response (*request)(void *context, unsigned origin, const char *path, bool post,
                              bool credentials, cookie_filter filter, bool capture, const char *json,
                              int64_t deadline_ms);
    bool (*stage)(void *context, bool enroll);
    bool (*finish)(void *context, bool commit);
    int64_t (*clock)(void *context);
    int64_t (*monotonic)(void *context);
    void (*delay)(void *context, unsigned ms);
    bool (*pending)(void *context, const char *installation, const char *id,
                    int64_t *deadline, bool save);
} cloud_io;

typedef struct {
    cloud_io io;
    const char *username;
    unsigned origin;
    int64_t refresh_at;
    int64_t backoff_until;
    unsigned backoff;
    bool enrolled;
    bool awaiting_mfa;
} cloud_account;

typedef struct {
    bool verified;
    char kind[81];
    char location[81];
    bool location_null;
} approved_device;

typedef struct {
    cloud_account *account;
    const shim_policy *policy;
    int64_t next_arm;
    int64_t next_plug[MAX_PLUGS];
    int64_t pending_until[MAX_PLUGS + 1];
    approved_device approvals[MAX_PLUGS];
} verisure_site;

/* Absolute monotonic deadlines include time spent waiting for the account.
   connected is checked until submission. A submitted write always reconciles. */
typedef struct {
    int64_t deadline_ms;
    bool (*connected)(void *context);
    void *context;
    void (*on_submit)(void *context);
} command_window;

shim_error verisure_enroll(cloud_account *account, const char *code);
shim_error verisure_poll(verisure_site *site, shim_snapshot *snapshot);
shim_error verisure_poll_budget(verisure_site *site, shim_snapshot *snapshot, unsigned budget_ms);
shim_error verisure_execute_window(verisure_site *site, shim_request request, const char *pin,
                                   cJSON **result, bool *submitted, const command_window *window);
shim_error verisure_execute(verisure_site *site, shim_request request, const char *pin,
                            cJSON **result, bool *submitted);
cJSON *verisure_telemetry(verisure_site *site);
cJSON *verisure_inventory(verisure_site *site, shim_error *error);

#endif
