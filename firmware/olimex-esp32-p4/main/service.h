#ifndef VERISURE_SERVICE_H
#define VERISURE_SERVICE_H

#include "shim.h"

typedef struct {
    const char *authorization;
    const char *revision;
    const char *pin;
} request_headers;

bool service_headers(const char *data, size_t length, unsigned count, request_headers *out);

/* Times in this scheduler are monotonic milliseconds. */
typedef struct {
    size_t count;
    int64_t due[MAX_SITES];
    int64_t telemetry[MAX_SITES];
    int64_t retry_at;
    size_t retry_site;
    unsigned failures;
} poll_schedule;

typedef enum { IDLE, SNAPSHOT, RETRY, TELEMETRY } poll_kind;
typedef struct { poll_kind kind; size_t site; } poll_job;

void schedule_start(poll_schedule *schedule, const shim_config *config, int64_t now);
poll_job schedule_next(poll_schedule *schedule, int64_t now, int64_t refresh_at, int64_t backoff_until);
void schedule_finish(poll_schedule *schedule, poll_job job, int64_t start, int64_t end, bool transient);

#endif
