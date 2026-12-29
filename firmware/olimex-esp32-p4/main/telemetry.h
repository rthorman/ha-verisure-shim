#ifndef VERISURE_TELEMETRY_H
#define VERISURE_TELEMETRY_H

#include "shim.h"

typedef struct {
    cJSON *groups[5];
} telemetry_cache;

/* A missing or malformed group retains its identities with null readings.
   A valid empty group retires them. The caller owns the returned snapshot. */
void telemetry_refresh(telemetry_cache *cache, const char *installation, const cJSON *data, int64_t now);
cJSON *telemetry_current(const telemetry_cache *cache);
void telemetry_destroy(telemetry_cache *cache);

#endif
