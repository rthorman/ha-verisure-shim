#include "shim.h"
#include "verisure.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    int64_t now;
    int64_t monotonic;
    int64_t pending;
    int mutations;
    bool lose_reply;
    bool plug_on;
    bool armed;
    bool safe;
    bool storage;
    bool refresh_rejected;
    bool trusted_login;
} fixture;

static cloud_response reply(int status, const char *body)
{
    size_t size = strlen(body) + 1;
    char *copy = malloc(size);
    assert(copy);
    memcpy(copy, body, size);
    return (cloud_response){.status = status, .body = copy};
}

static cloud_response request(void *context, unsigned origin, const char *path, bool post,
                              bool credentials, cookie_filter filter, bool capture, const char *json)
{
    fixture *fixture = context;
    assert(origin == 0);
    if (!strcmp(path, "/auth/login")) {
        assert(post && credentials && capture);
        if (filter == COOKIE_TRUST) {
            assert(fixture->refresh_rejected);
            fixture->trusted_login = true;
            return reply(200, "{}");
        }
        assert(filter == COOKIE_NONE);
        return reply(200, "{\"stepUpToken\":true}");
    }
    if (!strcmp(path, "/auth/mfa?type=phone") || !strcmp(path, "/auth/trust")) {
        assert(post && capture && filter == COOKIE_ALL);
        return reply(200, "{}");
    }
    if (!strcmp(path, "/auth/mfa/validate")) {
        assert(post && capture && strstr(json, "123456"));
        return reply(200, "{}");
    }
    if (!strcmp(path, "/auth/token")) {
        assert(!post && !credentials && filter == COOKIE_REFRESH && capture);
        if (fixture->refresh_rejected && !fixture->trusted_login) return reply(401, "{}");
        return reply(200, "{}");
    }
    assert(post && !credentials && !capture && filter == COOKIE_ALL);
    assert(!strcmp(path, "/graphql"));
    cJSON *operations = cJSON_Parse(json);
    assert(cJSON_IsArray(operations));
    cJSON *operation = cJSON_GetArrayItem(operations, 0);
    const char *name = cJSON_GetStringValue(cJSON_GetObjectItem(operation, "operationName"));
    assert(name);
    cloud_response result;
    if (!strcmp(name, "fetchAllInstallations")) {
        const cJSON *variables = cJSON_GetObjectItem(operation, "variables");
        assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItem(variables, "email")), "test@example.invalid"));
        result = reply(200, "[{\"data\":{\"account\":{\"installations\":[{\"giid\":\"first\"}]}}}]");
    } else if (!strcmp(name, "UpdateState")) {
        assert(fixture->pending > fixture->now);
        ++fixture->mutations;
        if (fixture->lose_reply) result = (cloud_response){0};
        else {
            fixture->plug_on = true;
            result = reply(200, "[{\"data\":{\"SmartPlugSetState\":true}}]");
        }
    } else if (!strcmp(name, "armHome")) {
        assert(fixture->pending > fixture->now);
        const cJSON *variables = cJSON_GetObjectItem(operation, "variables");
        assert(cJSON_IsFalse(cJSON_GetObjectItem(variables, "forceArm")));
        assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItem(variables, "code")), "1234"));
        ++fixture->mutations;
        fixture->armed = true;
        result = reply(200, "[{\"data\":{\"armStateArmHome\":\"transaction\"}}]");
    } else if (!strcmp(name, "pollArmState")) {
        result = reply(200, "[{\"data\":{\"installation\":{\"armStateChangePollResult\":{\"result\":\"OK\"}}}}]");
    } else {
        const char *alarm = fixture->armed ? "ARMED_HOME" : "DISARMED";
        char alarm_body[128];
        snprintf(alarm_body, sizeof(alarm_body), "{\"data\":{\"installation\":{\"armState\":{\"statusType\":\"%s\"}}}}", alarm);
        char plug_body[256];
        snprintf(plug_body, sizeof(plug_body), "{\"data\":{\"installation\":{\"smartplugs\":[{"
                 "\"device\":{\"deviceLabel\":\"ABCD 1234\",\"area\":\"Office\",\"__typename\":\"Plug\"},"
                 "\"currentState\":\"%s\",\"isHazardous\":%s}]}}}",
                 fixture->plug_on ? "ON" : "OFF", fixture->safe ? "false" : "true");
        char body[400];
        if (cJSON_GetArraySize(operations) == 2) snprintf(body, sizeof(body), "[%s,%s]", alarm_body, plug_body);
        else snprintf(body, sizeof(body), "[%s]", !strcmp(name, "ArmState") ? alarm_body : plug_body);
        result = reply(200, body);
    }
    cJSON_Delete(operations);
    return result;
}

static bool begin(void *context, bool enroll)
{
    (void)context;
    (void)enroll;
    return true;
}

static bool finish(void *context, bool commit)
{
    (void)context;
    (void)commit;
    return true;
}

static bool pending(void *context, const char *installation, const char *id,
                    int64_t *deadline, bool save)
{
    fixture *fixture = context;
    (void)id;
    assert(!strcmp(installation, "first"));
    if (!fixture->storage) return false;
    if (save) fixture->pending = *deadline;
    else *deadline = fixture->pending;
    return true;
}

static int64_t seconds(void *context)
{
    return ((fixture *)context)->now;
}

static int64_t monotonic(void *context)
{
    return ((fixture *)context)->monotonic;
}

static void delay(void *context, unsigned ms)
{
    assert(ms == 1000);
    ++((fixture *)context)->now;
    ++((fixture *)context)->monotonic;
}

static void print_json(cJSON *json)
{
    char *value = cJSON_PrintUnformatted(json);
    assert(value);
    puts(value);
    cJSON_free(value);
    cJSON_Delete(json);
}

int main(void)
{
    static const char config[] =
        "{\"username\":\"test@example.invalid\",\"password\":\"development\","
        "\"certificate\":\"sample\",\"private_key\":\"sample\",\"hostname\":\"test-p4\",\"sites\":["
        "{\"installation\":\"first\",\"port\":8443,\"token\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
        "\"arm_mode\":\"home\",\"allow_arm\":true,\"arm_pin_from_request\":true,"
        "\"plugs\":{\"office\":{\"device_id\":\"ABCD 1234\",\"allow_on\":true}}},"
        "{\"installation\":\"second\",\"port\":8444,\"token\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"}]}";
    shim_config settings;
    assert(shim_config_parse(&settings, config, sizeof(config)));
    assert(settings.site_count == 2);
    const shim_policy *policy = &settings.sites[0];
    assert(shim_route_for(policy, "/v1/alarm/disarm", true).route == ROUTE_NONE);
    assert(shim_route_for(policy, "/v1/plugs/%6ffice/on", true).route == ROUTE_NONE);
    assert(shim_route_for(policy, "/v1/plugs/office/off", true).route == ROUTE_NONE);
    assert(shim_route_for(&settings.sites[1], "/v1/alarm/arm", true).route == ROUTE_NONE);
    assert(!shim_authorized("Bearer bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", policy->token));
    assert(shim_authorized("Bearer aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", policy->token));
    char revision[REVISION_SIZE];
    shim_revision(policy, revision);
    assert(strlen(revision) == 64);

    fixture remote = {.now = 1760000000, .monotonic = 1200, .storage = true, .safe = true};
    cloud_account account = {.username = settings.username,
        .io = {&remote, request, begin, finish, seconds, monotonic, delay, pending}};
    verisure_site site = {.account = &account, .policy = policy};
    shim_snapshot snapshot = {0};
    assert(verisure_poll(&site, &snapshot).status == 503);
    assert(!strcmp(verisure_enroll(&account, NULL).code, "mfa_required"));
    assert(!verisure_enroll(&account, "123456").status);
    account.refresh_at = 0;
    remote.refresh_rejected = true;
    assert(!verisure_poll(&site, &snapshot).status);
    assert(remote.trusted_login);
    assert(snapshot.alarm.state == STATE_DISARMED && snapshot.plugs[0].state == STATE_OFF);
    assert(!snapshot.plugs[0].write_ready);
    print_json(shim_capabilities(policy, revision));
    print_json(shim_state(policy, &snapshot, remote.now));
    print_json(shim_state(policy, &snapshot, remote.now + 91));

    cJSON *body = NULL;
    bool submitted;
    shim_request turn_on = shim_route_for(policy, "/v1/plugs/office/on", true);
    assert(!strcmp(verisure_execute(&site, turn_on, NULL, &body, &submitted).code, "plug_identity_unverified"));
    assert(!submitted && remote.mutations == 0);
    site.approvals[0] = (approved_device){.verified = true, .kind = "Plug", .location = "Office"};
    remote.safe = false;
    assert(!strcmp(verisure_execute(&site, turn_on, NULL, &body, &submitted).code, "plug_write_safety_unverified"));
    assert(!submitted && remote.mutations == 0);
    remote.safe = true;
    remote.storage = false;
    assert(!strcmp(verisure_execute(&site, turn_on, NULL, &body, &submitted).code, "awaiting_reconciliation"));
    assert(!submitted && remote.mutations == 0);
    remote.storage = true;
    remote.lose_reply = true;
    assert(!strcmp(verisure_execute(&site, turn_on, NULL, &body, &submitted).code, "command_unconfirmed"));
    assert(submitted && remote.mutations == 1);
    remote.now += 500;
    assert(!strcmp(verisure_execute(&site, turn_on, NULL, &body, &submitted).code, "awaiting_reconciliation"));
    /* Reboot loses monotonic state. A fast wall clock cannot release the recorded write. */
    remote.monotonic = 2;
    site.pending_until[0] = 0;
    site.next_plug[0] = 0;
    account.refresh_at = 0;
    assert(!strcmp(verisure_execute(&site, turn_on, NULL, &body, &submitted).code, "awaiting_reconciliation"));
    assert(!submitted && remote.mutations == 1);
    remote.now += 121;
    remote.monotonic += 121;
    remote.lose_reply = false;
    assert(!verisure_execute(&site, turn_on, NULL, &body, &submitted).status);
    assert(submitted && remote.mutations == 2 && remote.pending == 0);
    print_json(body);
    body = NULL;
    assert(!verisure_execute(&site, turn_on, NULL, &body, &submitted).status);
    assert(!submitted && remote.mutations == 2);
    cJSON_Delete(body);
    body = NULL;
    shim_request arm = shim_route_for(policy, "/v1/alarm/arm", true);
    assert(!strcmp(verisure_execute(&site, arm, NULL, &body, &submitted).code, "arm_pin_required"));
    assert(!verisure_execute(&site, arm, "1234", &body, &submitted).status);
    assert(submitted && remote.mutations == 3 && remote.pending == 0);
    print_json(body);
    shim_config_destroy(&settings);
}
