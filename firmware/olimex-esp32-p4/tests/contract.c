#include "shim.h"
#include "service.h"
#include "verisure.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    int64_t now;
    int64_t monotonic;
    int64_t pending;
    int mutations, reads, submissions, filtered, transient;
    unsigned origins;
    bool partial_batch, bad_inventory, throttle_write, throttle_read;
    bool disconnected, disconnect_on_save, leave_after_submit, expire_on_save;
    bool fail_cleanup, moved_after_write, slow_read;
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
                              bool credentials, cookie_filter filter, bool capture, const char *json,
                              int64_t deadline_ms)
{
    fixture *fixture = context;
    assert(origin <= 1 && deadline_ms > fixture->monotonic * 1000);
    fixture->origins |= 1U << origin;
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
        if (fixture->throttle_write) result = reply(200, "[{\"errors\":[{\"message\":\"rate limit\"}]}]");
        else if (fixture->lose_reply) result = (cloud_response){0};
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
        ++fixture->reads;
        if (fixture->slow_read) {
            fixture->now += 2;
            fixture->monotonic += 2;
        }
        if (strstr(json, "deviceLabels:")) {
            ++fixture->filtered;
            const cJSON *variables = cJSON_GetObjectItem(operation, "variables");
            assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItem(variables, "deviceLabel")), "ABCD 1234"));
        }
        if (fixture->transient || fixture->throttle_read || fixture->bad_inventory) {
            cJSON_Delete(operations);
            if (fixture->throttle_read) {
                result = reply(429, "{}");
                result.retry_after = 120;
                return result;
            }
            if (fixture->bad_inventory) {
                return reply(200, "{\"data\":{\"installation\":{\"smartplugs\":[],\"smartplugs\":[]}}}");
            }
            --fixture->transient;
            return reply(200, "[{\"errors\":[{\"message\":\"SYS_00004\"}]}]");
        }
        const char *alarm = fixture->armed ? "ARMED_HOME" : "DISARMED";
        char alarm_body[128];
        snprintf(alarm_body, sizeof(alarm_body), "{\"data\":{\"installation\":{\"armState\":{\"statusType\":\"%s\"}}}}", alarm);
        char plug_body[256];
        snprintf(plug_body, sizeof(plug_body), "{\"data\":{\"installation\":{\"smartplugs\":[{"
                 "\"device\":{\"deviceLabel\":\"ABCD 1234\",\"area\":\"%s\",\"__typename\":\"Plug\"},"
                 "\"currentState\":\"%s\",\"isHazardous\":%s}]}}}",
                 fixture->moved_after_write && fixture->mutations ? "Other" : "Office",
                 fixture->plug_on ? "ON" : "OFF", fixture->safe ? "false" : "true");
        if (fixture->partial_batch) strcpy(plug_body, "{\"errors\":[{\"message\":\"SYS_00004\"}]}");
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
    if (save && !*deadline && fixture->fail_cleanup) return false;
    if (save && *deadline && fixture->disconnect_on_save) fixture->disconnected = true;
    if (save && *deadline && fixture->expire_on_save) fixture->monotonic += 20;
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
    assert(ms == 1000 || ms == 2000);
    ((fixture *)context)->now += ms / 1000;
    ((fixture *)context)->monotonic += ms / 1000;
}

static void print_json(cJSON *json)
{
    char *value = cJSON_PrintUnformatted(json);
    assert(value);
    puts(value);
    cJSON_free(value);
    cJSON_Delete(json);
}

void test_cache(void);

static void test_service(void)
{
    request_headers out;
#define CHECK_HEADERS(lines, count) service_headers(lines, sizeof(lines), count, &out)
    assert(CHECK_HEADERS("Host: test\0\0Authorization: Bearer abc\0\0If-Match: \"test\"\0"
                         "Content-Length: 0\0X-Verisure-Arm-Pin: 1234", 5));
    assert(!strcmp(out.authorization, "Bearer abc") && !strcmp(out.pin, "1234"));
    assert(!strcmp(out.revision, "\"test\""));
    assert(!CHECK_HEADERS("Authorization: a\0authorization: b", 2));
    assert(!CHECK_HEADERS("If-Match: a\0if-match: a", 2));
    assert(!CHECK_HEADERS("X-Verisure-Arm-Pin: 1234\0X-Verisure-Arm-Pin:", 2));
    assert(!CHECK_HEADERS("Transfer-Encoding:", 1));
    assert(!CHECK_HEADERS("Content-Length: 00", 1));
    assert(!CHECK_HEADERS("Host: test", 2));
    assert(!service_headers("Host: test", 10, 1, &out));
#undef CHECK_HEADERS

    shim_config config = {.site_count = 2, .sites = {{.telemetry = true}}};
    poll_schedule s;
    schedule_start(&s, &config, 0);
    poll_job job = schedule_next(&s, 0, 480000, 0);
    assert(job.kind == SNAPSHOT && job.site == 0);
    schedule_finish(&s, job, 0, 1000, true);
    assert(schedule_next(&s, 4000, 480000, 0).kind == IDLE);
    job = schedule_next(&s, 5000, 480000, 0);
    assert(job.kind == RETRY && job.site == 0);
    schedule_finish(&s, job, 5000, 7000, true);
    assert(schedule_next(&s, 66000, 480000, 0).kind == IDLE);
    job = schedule_next(&s, 67000, 480000, 0);
    assert(job.kind == SNAPSHOT && job.site == 1);
    schedule_finish(&s, job, 67000, 68000, false);
    assert(schedule_next(&s, 68000, 480000, 0).kind == TELEMETRY);
    assert(schedule_next(&s, 97000, 480000, 100000).kind == IDLE);
    assert(schedule_next(&s, 100000, 480000, 100000).kind == SNAPSHOT);
    assert(s.due[1] == 130000 && s.telemetry[0] == 102000);
    schedule_start(&s, &config, 0);
    schedule_finish(&s, (poll_job){SNAPSHOT, 0}, 0, 20000, true);
    assert(schedule_next(&s, 24000, 480000, 0).kind != RETRY);
    assert(schedule_next(&s, 30000, 480000, 0).site == 1);
}

static bool still_connected(void *context)
{
    return !((fixture *)context)->disconnected;
}

static void mark_submitted(void *context)
{
    fixture *remote = context;
    assert(remote->mutations == 0 && remote->pending > remote->now);
    assert(!remote->disconnected);
    ++remote->submissions;
    if (remote->leave_after_submit) remote->disconnected = true;
}

static void test_command_window(const shim_policy *policy)
{
    const shim_request action = {ROUTE_PLUG_ON, 0};
    for (int scenario = 0; scenario < 12; ++scenario) {
        fixture remote = {.now = 1760000000, .monotonic = 1200, .storage = true, .safe = true};
        cloud_account account = {.enrolled = true, .refresh_at = 1600,
            .io = {&remote, request, begin, finish, seconds, monotonic, delay, pending}};
        verisure_site site = {.account = &account, .policy = policy,
            .approvals = {{.verified = true, .kind = "Plug", .location = "Office"}}};
        command_window window = {
            .deadline_ms = remote.monotonic * 1000 + 19000, /* 8 s already queued. */
            .connected = still_connected, .context = &remote, .on_submit = mark_submitted,
        };
        bool submitted;
        cJSON *body = NULL;
        switch (scenario) {
        case 0: remote.transient = 2; remote.leave_after_submit = true; break;
        case 1: remote.transient = 6; break;
        case 2: remote.disconnect_on_save = true; break;
        case 3: remote.expire_on_save = true; break;
        case 4: remote.moved_after_write = true; break;
        case 5: remote.throttle_write = true; break;
        case 6: remote.fail_cleanup = true; break;
        case 7: remote.bad_inventory = true; break;
        case 8: remote.transient = 4; break;
        case 9: remote.throttle_read = true; break;
        case 10: remote.pending = remote.now + 1; remote.slow_read = true; break;
        case 11: remote.partial_batch = true; break;
        }
        if (remote.partial_batch) {
            shim_snapshot snapshot = {.plugs = {{STATE_ON, remote.now - 10, true}}};
            assert(!verisure_poll(&site, &snapshot).status);
            assert(snapshot.alarm.state == STATE_DISARMED && snapshot.alarm.observed_at == remote.now);
            assert(snapshot.plugs[0].state == STATE_ON && snapshot.plugs[0].observed_at == remote.now - 10);
            assert(!snapshot.plugs[0].write_ready);
            continue;
        }
        shim_error error = verisure_execute_window(&site, action, NULL, &body, &submitted, &window);
        assert(remote.mutations == remote.submissions && remote.mutations == (int)submitted);
        switch (scenario) {
        case 0:
        case 8:
            assert(!error.status && submitted && remote.pending == 0);
            assert(remote.filtered == (scenario == 0 ? 1 : 2) && remote.origins == 3);
            assert(cJSON_IsTrue(cJSON_GetObjectItem(body, "on")));
            break;
        case 1:
            assert(remote.filtered == 2 && remote.reads == 6 && !submitted);
            assert(!strcmp(error.code, "verisure_unavailable"));
            break;
        case 2:
        case 3:
            assert(!submitted && remote.pending == 0);
            assert(!strcmp(error.code, scenario == 2 ? "incomplete_request" : "verisure_unavailable"));
            break;
        case 4:
            assert(submitted && remote.pending && !strcmp(error.code, "plug_command_unconfirmed"));
            break;
        case 5:
            assert(submitted && remote.pending && !strcmp(error.code, "command_unconfirmed"));
            assert(error.status == 503 && account.backoff_until > remote.monotonic);
            break;
        case 6:
            assert(!error.status && submitted && remote.pending && site.pending_until[0]);
            break;
        case 7:
            assert(!submitted && remote.reads == 1 && !strcmp(error.code, "verisure_response_invalid"));
            break;
        case 9:
            assert(!submitted && remote.reads == 1 && !strcmp(error.code, "verisure_backoff"));
            assert(account.backoff_until >= remote.monotonic + 120);
            break;
        case 10:
            assert(!submitted && remote.pending && !strcmp(error.code, "awaiting_reconciliation"));
            break;
        }
        cJSON_Delete(body);
    }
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
    test_cache();
    test_service();
    test_command_window(&settings.sites[0]);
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
