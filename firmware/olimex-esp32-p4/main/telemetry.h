#ifndef VERISURE_TELEMETRY_H
#define VERISURE_TELEMETRY_H

#include "shim.h"

cJSON *telemetry_project(const char *installation, const cJSON *data, int64_t now);

#endif
