#include "service.h"

#include <string.h>
#include <strings.h>

/* Input is the HTTP server's bounded list of NUL-terminated header lines.
   Never accept the first value of an ambiguous credential or a truncated PIN. */
bool service_headers(const char *data, size_t length, unsigned count, request_headers *out)
{
    *out = (request_headers){0};
    if (!data || !count) return false;
    const char *limit = data + length;
    bool content_length = false;
    while (count--) {
        while (data < limit && !*data) ++data;
        const char *end = memchr(data, 0, limit - data);
        if (!end || strpbrk(data, "\r\n")) return false;
        const char *colon = strchr(data, ':');
        if (!colon || colon == data || strcspn(data, " \t") < (size_t)(colon - data)) return false;
        const char *value = colon + 1;
        while (*value == ' ' || *value == '\t') ++value;
        const char **field = NULL;
        size_t n = colon - data;
#define HEADER(name) (n == sizeof(name) - 1 && !strncasecmp(data, name, n))
        if (HEADER("Authorization")) field = &out->authorization;
        else if (HEADER("If-Match")) field = &out->revision;
        else if (HEADER("X-Verisure-Arm-Pin")) field = &out->pin;
        else if (HEADER("Transfer-Encoding")) return false;
        else if (HEADER("Content-Length")) {
            if (content_length || strcmp(value, "0")) return false;
            content_length = true;
        }
#undef HEADER
        if (field) {
            if (*field) return false;
            *field = value;
        }
        data = end + 1;
    }
    return true;
}

#define INTERVAL 60000
#define RETRY_BUDGET 8000

void schedule_start(poll_schedule *s, const shim_config *config, int64_t now)
{
    *s = (poll_schedule){.count = config->site_count};
    for (size_t i = 0; i < s->count; ++i) {
        s->due[i] = now + i * INTERVAL / s->count;
        s->telemetry[i] = config->sites[i].telemetry ? s->due[i] + 2000 : INT64_MAX;
    }
}

static size_t earliest(const int64_t *due, size_t count)
{
    size_t first = 0;
    for (size_t i = 1; i < count; ++i) if (due[i] < due[first]) first = i;
    return first;
}

poll_job schedule_next(poll_schedule *s, int64_t now, int64_t refresh_at, int64_t backoff_until)
{
    if (now < backoff_until) {
        s->retry_at = 0;
        for (size_t i = 0; i < s->count; ++i) {
            int64_t resume = backoff_until + i * INTERVAL / s->count;
            if (s->due[i] < resume) s->due[i] = resume;
            if (s->telemetry[i] < resume + 2000) s->telemetry[i] = resume + 2000;
        }
        return (poll_job){IDLE, 0};
    }
    size_t i = earliest(s->due, s->count);
    if (s->retry_at && now >= s->retry_at) {
        s->retry_at = 0;
        if (now + RETRY_BUDGET <= s->due[i] && now + RETRY_BUDGET < refresh_at) {
            return (poll_job){RETRY, s->retry_site};
        }
    }
    if (now >= s->due[i]) return (poll_job){SNAPSHOT, i};
    if (s->retry_at || s->failures >= 2) return (poll_job){IDLE, 0};
    size_t sensor = earliest(s->telemetry, s->count);
    if (now >= s->telemetry[sensor]) return (poll_job){TELEMETRY, sensor};
    return (poll_job){IDLE, 0};
}

void schedule_finish(poll_schedule *s, poll_job job, int64_t start, int64_t end, bool transient)
{
    if (job.kind == TELEMETRY) {
        s->telemetry[job.site] = end + 45000;
        return;
    }
    if (job.kind == SNAPSHOT) {
        s->due[job.site] = (start + INTERVAL <= end ? end : start) + INTERVAL;
    }
    s->retry_at = 0;
    if (!transient) {
        s->failures = 0;
    } else if (!s->failures) {
        s->failures = 1;
        s->retry_at = end + 4000;
        s->retry_site = job.site;
    } else {
        /* After repeated failures, probe the installation waiting longest first. */
        if (s->failures < 4) ++s->failures;
        int64_t next = end + (INTERVAL << (s->failures - 2));
        int64_t ordered[MAX_SITES];
        for (size_t i = 0; i < s->count; ++i) {
            size_t index = earliest(s->due, s->count);
            ordered[index] = next + i * INTERVAL / s->count;
            s->due[index] = INT64_MAX;
        }
        memcpy(s->due, ordered, s->count * sizeof(*ordered));
    }
}
