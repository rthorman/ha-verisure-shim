#include "shim.h"
#include "telemetry.h"

#include <assert.h>
#include <string.h>

static const cJSON *field(const cJSON *object, const char *name)
{
    return cJSON_GetObjectItemCaseSensitive(object, name);
}

static void check_write_lifecycle(void)
{
    const shim_policy policy = {.arm = true, .arm_mode = "home", .plug_count = 1,
                                .plugs = {{.alias = "office", .on = true}}};
    const shim_request plug = {ROUTE_PLUG_ON, 0}, arm = {ROUTE_ARM, 0};
    shim_snapshot snapshot = {.alarm = {STATE_DISARMED, 100, true}, .plugs = {{STATE_OFF, 100, true}}};
    cJSON *caps = shim_capabilities(&policy, "test-revision");
    assert(!strcmp(cJSON_GetStringValue(field(caps, "server_version")), SHIM_VERSION));
    cJSON_Delete(caps);

    observation prior = shim_write_begin(&snapshot, plug);
    assert(prior.write_ready && !snapshot.plugs[0].write_ready && snapshot.alarm.write_ready);
    shim_write_finish(&snapshot, plug, prior, (shim_error){502, "verisure_unavailable"},
                      false, NULL, 150, false);
    assert(snapshot.plugs[0].state == STATE_OFF && snapshot.plugs[0].observed_at == 100);
    assert(!snapshot.plugs[0].write_ready);
    cJSON *body = shim_state(&policy, &snapshot, 190);
    const cJSON *entry = field(field(body, "plugs"), "office");
    assert(cJSON_IsFalse(field(entry, "state")) && cJSON_IsFalse(field(entry, "write_ready")));
    cJSON_Delete(body);
    body = shim_state(&policy, &snapshot, 191);
    entry = field(field(body, "plugs"), "office");
    assert(cJSON_IsNull(field(entry, "state")) && cJSON_IsNull(field(entry, "observed_at")));
    cJSON_Delete(body);

    snapshot.plugs[0] = prior;
    prior = shim_write_begin(&snapshot, plug);
    shim_write_submitted(&snapshot, plug);
    assert(snapshot.plugs[0].observed_at == 0 && snapshot.alarm.write_ready);
    shim_write_finish(&snapshot, plug, prior, (shim_error){403, "provider_rejected"},
                      true, NULL, 151, false);
    assert(snapshot.plugs[0].observed_at == 100 && snapshot.plugs[0].write_ready);

    prior = shim_write_begin(&snapshot, plug);
    shim_write_submitted(&snapshot, plug);
    shim_write_finish(&snapshot, plug, prior, (shim_error){503, "command_unconfirmed"},
                      true, NULL, 152, true);
    assert(snapshot.plugs[0].state == STATE_UNKNOWN && snapshot.plugs[0].observed_at == 0);

    /* A confirmed state survives a journal cleanup failure. The write gate stays closed. */
    prior = shim_write_begin(&snapshot, plug);
    shim_write_submitted(&snapshot, plug);
    cJSON *result = shim_value(STATE_ON, true, true);
    shim_write_finish(&snapshot, plug, prior, (shim_error){0}, true, result, 300, true);
    assert(snapshot.plugs[0].state == STATE_ON && snapshot.plugs[0].observed_at == 300);
    assert(!snapshot.plugs[0].write_ready);
    cJSON_Delete(result);

    prior = shim_write_begin(&snapshot, arm);
    shim_write_finish(&snapshot, arm, prior, (shim_error){429, "arm_cooldown"},
                      false, NULL, 301, false);
    assert(snapshot.alarm.write_ready && snapshot.alarm.observed_at == 100);
    prior = shim_write_begin(&snapshot, arm);
    result = shim_value(STATE_HOME, true, false);
    shim_write_finish(&snapshot, arm, prior, (shim_error){0}, false, result, 302, false);
    cJSON_Delete(result);
    assert(snapshot.alarm.state == STATE_HOME && snapshot.alarm.observed_at == 302);
    assert(snapshot.alarm.write_ready && !snapshot.plugs[0].write_ready);

    shim_snapshot deferred = snapshot;
    shim_suspend_writes(&deferred);
    assert(!deferred.alarm.write_ready && deferred.alarm.state == STATE_HOME);
    assert(snapshot.alarm.write_ready);
}

static void check_telemetry_cache(void)
{
    static const char *temperature = "temperature-b18931ffcca2c6220aa9c5cc";
    telemetry_cache cache = {0};
    cJSON *data = cJSON_Parse(
        "{\"climates\":[{\"device\":{\"deviceLabel\":\"TEST 1234\",\"area\":\"  Kök  \"},"
        "\"temperatureValue\":21.5,\"temperatureTimestamp\":\"2026-12-18T08:00:00+01:00\"}],"
        "\"broadband\":{\"isBroadbandConnected\":false},"
        "\"cameras\":[{\"device\":{\"deviceLabel\":\"CAM1\"},\"latestCameraSeries\":{"
        "\"image\":{\"captureTime\":\"2026-12-18T07:00:00Z\",\"url\":\"private\"}}}]}");
    assert(data);
    telemetry_refresh(&cache, "first", data, 500);
    cJSON_Delete(data);
    cJSON *first = telemetry_current(&cache);
    assert(cJSON_GetArraySize(first) == 4);
    const cJSON *reading = field(first, temperature);
    assert(cJSON_GetNumberValue(field(reading, "value")) == 21.5);
    assert(cJSON_GetNumberValue(field(reading, "reported_at")) == 1797577200);
    assert(!strcmp(cJSON_GetStringValue(field(reading, "name")), "Kök"));
    char *json = cJSON_PrintUnformatted(first);
    assert(json && !strstr(json, "TEST 1234") && !strstr(json, "private"));
    cJSON_free(json);

    data = cJSON_Parse("{\"cameras\":[],\"climates\":[null],\"broadband\":{\"isBroadbandConnected\":true}}");
    telemetry_refresh(&cache, "first", data, 510);
    cJSON_Delete(data);
    cJSON *second = telemetry_current(&cache);
    assert(cJSON_GetArraySize(second) == 2);
    assert(cJSON_GetNumberValue(field(reading, "observed_at")) == 500);
    cJSON_Delete(first);
    reading = field(second, temperature);
    assert(cJSON_IsNull(field(reading, "observed_at")) && cJSON_IsNull(field(reading, "value")));
    assert(cJSON_IsNull(field(reading, "reported_at")));
    cJSON_Delete(second);

    telemetry_refresh(&cache, "first", NULL, 520);
    cJSON *failed = telemetry_current(&cache);
    assert(cJSON_GetArraySize(failed) == 2);
    cJSON_ArrayForEach(reading, failed) {
        assert(cJSON_IsNull(field(reading, "value")) && cJSON_IsNull(field(reading, "observed_at")));
    }
    cJSON_Delete(failed);
    data = cJSON_Parse("{\"climates\":[{\"device\":{\"deviceLabel\":\"DUP\"}},"
                       "{\"device\":{\"deviceLabel\":\"DUP\"}},{\"device\":{\"deviceLabel\":\"  \"}}]}");
    telemetry_refresh(&cache, "first", data, 530);
    cJSON_Delete(data);
    cJSON *duplicates = telemetry_current(&cache);
    assert(cJSON_GetArraySize(duplicates) == 1 && !field(duplicates, temperature));
    cJSON_Delete(duplicates);
    telemetry_destroy(&cache);
}

void test_cache(void)
{
    check_write_lifecycle();
    check_telemetry_cache();
}
