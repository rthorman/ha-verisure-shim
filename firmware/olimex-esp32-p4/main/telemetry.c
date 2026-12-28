#include "telemetry.h"

#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#ifdef ESP_PLATFORM
#include "mbedtls/md.h"
#else
#include <openssl/evp.h>
#endif

static const cJSON *field(const cJSON *value, const char *key)
{
    return cJSON_GetObjectItemCaseSensitive(value, key);
}

static const char *text(const cJSON *value, const char *key)
{
    return cJSON_GetStringValue(field(value, key));
}

static int64_t timestamp(const char *value)
{
    int year, month, day, hour, minute, second, consumed = 0;
    if (!value || sscanf(value, "%4d-%2d-%2dT%2d:%2d:%2d%n", &year, &month, &day,
                         &hour, &minute, &second, &consumed) != 6 || consumed != 19 ||
        year < 1970 || year > 9999 || month < 1 || month > 12 || day < 1 ||
        hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 59) {
        return 0;
    }
    static const int cumulative[] = {0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334, 365};
    bool leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    if (day > cumulative[month] - cumulative[month - 1] + (month == 2 && leap)) return 0;
    const char *zone = value + consumed;
    if (*zone == '.') {
        ++zone;
        size_t digits = strspn(zone, "0123456789");
        if (!digits) return 0;
        zone += digits;
    }
    int offset = 0;
    if (strcmp(zone, "Z")) {
        int hours, minutes, read = 0;
        if ((*zone != '+' && *zone != '-') || sscanf(zone + 1, "%2d:%2d%n", &hours, &minutes, &read) != 2 ||
            read != 5 || zone[6] || hours < 0 || hours > 23 || minutes < 0 || minutes > 59) return 0;
        offset = (hours * 60 + minutes) * 60 * (*zone == '-' ? -1 : 1);
    }
    int previous = year - 1;
    int64_t days = (year - 1970) * 365 + (previous / 4 - 492) - (previous / 100 - 19) +
                   (previous / 400 - 4) + cumulative[month - 1] + (month > 2 && leap) + day - 1;
    int64_t stamp = days * 86400 + hour * 3600 + minute * 60 + second - offset;
    return stamp > 0 && stamp < 253402300800 ? stamp : 0;
}

static bool device_key(char key[25], const char *installation, const char *group, const char *id)
{
    char input[288];
    int length = snprintf(input, sizeof(input), "%s%c%s%c%s", installation, 0, group, 0, id);
    if (length < 0 || (size_t)length >= sizeof(input)) return false;
    unsigned char digest[32];
#ifdef ESP_PLATFORM
    if (mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), (const unsigned char *)input,
                   (size_t)length, digest)) return false;
#else
    if (!EVP_Digest(input, (size_t)length, digest, NULL, EVP_sha256(), NULL)) return false;
#endif
    for (size_t i = 0; i < 12; ++i) snprintf(key + i * 2, 3, "%02x", digest[i]);
    return true;
}

static void display_name(char output[81], const char *source)
{
    size_t pos = 0;
    bool separator = false;
    for (const unsigned char *p = (const unsigned char *)source; p && *p && pos < 80;) {
        if (isspace(*p)) {
            separator = pos > 0;
            ++p;
            continue;
        }
        size_t width = *p < 0x80 ? 1 : *p < 0xe0 ? 2 : *p < 0xf0 ? 3 : 4;
        if (pos + width + separator > 80 || memchr(p, 0, width) != NULL) break;
        if (separator) output[pos++] = ' ';
        memcpy(output + pos, p, width);
        pos += width;
        p += width;
        separator = false;
    }
    output[pos] = 0;
}

static cJSON *bounded(const cJSON *value, double low, double high)
{
    if (!cJSON_IsNumber(value) || !isfinite(value->valuedouble) ||
        value->valuedouble < low || value->valuedouble > high) return cJSON_CreateNull();
    return cJSON_CreateNumber(value->valuedouble);
}

static cJSON *contact(const char *value, bool lock)
{
    if (!value) return cJSON_CreateNull();
    if (lock) {
        if (!strcmp(value, "UNLOCKED") || !strcmp(value, "UNLOCK")) return cJSON_CreateTrue();
        if (!strcmp(value, "LOCKED") || !strcmp(value, "LOCK")) return cJSON_CreateFalse();
    } else {
        if (!strcmp(value, "OPEN")) return cJSON_CreateTrue();
        if (!strcmp(value, "CLOSED") || !strcmp(value, "CLOSE")) return cJSON_CreateFalse();
    }
    return cJSON_CreateNull();
}

static cJSON *boolean(const cJSON *value)
{
    return cJSON_IsBool(value) ? cJSON_CreateBool(cJSON_IsTrue(value)) : cJSON_CreateNull();
}

static void reading(cJSON *readings, const char *key, const char *name, const char *kind,
                    cJSON *value, int64_t now, int64_t reported)
{
    char id[48];
    snprintf(id, sizeof(id), "%s-%s", kind, key);
    cJSON *existing = cJSON_GetObjectItemCaseSensitive(readings, id);
    if (existing) {
        cJSON_Delete(value);
        if (!cJSON_IsNull(existing)) cJSON_ReplaceItemInObjectCaseSensitive(readings, id, cJSON_CreateNull());
        return;
    }
    cJSON *entry = cJSON_AddObjectToObject(readings, id);
    cJSON_AddStringToObject(entry, "kind", kind);
    cJSON_AddStringToObject(entry, "device", key);
    cJSON_AddStringToObject(entry, "name", name);
    if (!cJSON_AddItemToObject(entry, "value", value)) cJSON_Delete(value);
    cJSON_AddNumberToObject(entry, "observed_at", (double)now);
    if (reported) cJSON_AddNumberToObject(entry, "reported_at", (double)reported);
    else cJSON_AddNullToObject(entry, "reported_at");
}

static int64_t capture_time(const cJSON *row)
{
    const cJSON *image = field(field(row, "latestCameraSeries"), "image");
    if (cJSON_IsObject(image)) return timestamp(text(image, "captureTime"));
    int64_t latest = 0;
    const cJSON *frame;
    cJSON_ArrayForEach(frame, image) {
        int64_t stamp = timestamp(text(frame, "captureTime"));
        if (stamp > latest) latest = stamp;
    }
    return latest;
}

typedef enum { CLIMATE, CONTACT, LOCK, BROADBAND, CAMERA } feed;

static void project_row(cJSON *readings, const cJSON *row, const char *installation,
                        const char *group, feed source, size_t position, int64_t now)
{
    const cJSON *device = field(row, "device");
    const char *id = source == BROADBAND ? "panel-broadband" : text(device, "deviceLabel");
    char key[25], name[81];
    if (!id || !*id || strlen(id) > 128 || !device_key(key, installation, group, id)) return;
    if (source == BROADBAND) {
        strcpy(name, "Verisure panel");
    } else {
        display_name(name, text(row, "area"));
        if (!*name) display_name(name, text(device, "area"));
        if (!*name) display_name(name, text(field(device, "gui"), "label"));
        if (!*name || !strcmp(name, id)) {
            const char *fallback[] = {"Climate sensor", "Contact", "Lock", "Panel", "Camera"};
            snprintf(name, sizeof(name), "%s %zu", fallback[source], position);
        }
    }
    switch (source) {
    case CLIMATE:
        reading(readings, key, name, "temperature", bounded(field(row, "temperatureValue"), -100, 150),
                now, timestamp(text(row, "temperatureTimestamp")));
        if (cJSON_IsTrue(field(row, "humidityEnabled"))) {
            reading(readings, key, name, "humidity", bounded(field(row, "humidityValue"), 0, 100),
                    now, timestamp(text(row, "humidityTimestamp")));
        }
        break;
    case CONTACT: {
        const char *type = text(row, "type");
        const char *kind = type && !strcasecmp(type, "DOOR") ? "door" :
                           type && !strcasecmp(type, "WINDOW") ? "window" : "opening";
        reading(readings, key, name, kind, contact(text(row, "state"), false), now,
                timestamp(text(row, "reportTime")));
        break;
    }
    case LOCK: {
        int64_t at = timestamp(text(row, "eventTime"));
        reading(readings, key, name, "unlocked", contact(text(row, "lockStatus"), true), now, at);
        reading(readings, key, name, "opening", contact(text(row, "doorState"), false), now, at);
        break;
    }
    case BROADBAND:
        reading(readings, key, name, "connectivity", boolean(field(row, "isBroadbandConnected")), now,
                timestamp(text(row, "testDate")));
        break;
    case CAMERA: {
        int64_t latest = capture_time(row);
        reading(readings, key, name, "camera-configured", boolean(field(row, "initiallyConfigured")), now, 0);
        reading(readings, key, name, "camera-capture",
                latest ? cJSON_CreateNumber((double)latest) : cJSON_CreateNull(), now, 0);
        break;
    }
    }
}

cJSON *telemetry_project(const char *installation, const cJSON *data, int64_t now)
{
    if (!cJSON_IsObject(data)) return NULL;
    static const char *const groups[] = {"climates", "doorWindows", "smartLocks", "broadband", "cameras"};
    cJSON *readings = cJSON_CreateObject();
    for (unsigned source = 0; source < sizeof(groups) / sizeof(*groups); ++source) {
        const char *group = groups[source];
        const cJSON *rows = field(data, group);
        if (source == BROADBAND) {
            if (cJSON_IsObject(rows)) project_row(readings, rows, installation, group, source, 1, now);
        } else if (cJSON_IsArray(rows)) {
            const cJSON *row;
            size_t position = 0;
            cJSON_ArrayForEach(row, rows) {
                ++position;
                if (position > 64) break;
                if (cJSON_IsObject(row)) project_row(readings, row, installation, group, source, position, now);
            }
        }
    }
    return readings;
}
