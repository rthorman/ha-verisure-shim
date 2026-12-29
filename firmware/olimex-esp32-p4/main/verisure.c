#include "verisure.h"

#include <stdlib.h>
#include <string.h>
#include <strings.h>

#ifdef ESP_PLATFORM
#include "esp_timer.h"
#endif

#define QUERY_MS 10000
#define POLL_MS 25000
#define PLUG_PREFLIGHT_MS 22000
#define PLUG_CONFIRM_MS 12000
#define ARM_CONFIRM_MS 18000

/* Verisure wire operations follow vsure 2.10.2 (MIT, Per Sandstrom). */
static const char alarm_query[] =
    "query ArmState($giid: String!) {installation(giid: $giid) {armState {statusType}}}";
static const char plugs_query[] =
    "query SmartPlug($giid: String!) {installation(giid: $giid) "
    "{smartplugs {device {deviceLabel area __typename} currentState isHazardous}}}";
static const char plug_query[] =
    "query SmartPlug($giid: String!, $deviceLabel: String!) {installation(giid: $giid) "
    "{smartplugs(filter: {deviceLabels: [$deviceLabel]}) "
    "{device {deviceLabel area __typename} currentState isHazardous}}}";
static const char plug_mutation[] =
    "mutation UpdateState($giid: String!, $deviceLabel: String!, $state: Boolean!) "
    "{SmartPlugSetState(giid: $giid, input: [{deviceLabel: $deviceLabel, state: $state}])}";
static const char arm_away_mutation[] =
    "mutation armAway($giid: String!, $code: String!, $forceArm: Boolean) "
    "{armStateArmAway(giid: $giid, code: $code, forceArm: $forceArm)}";
static const char arm_home_mutation[] =
    "mutation armHome($giid: String!, $code: String!, $forceArm: Boolean) "
    "{armStateArmHome(giid: $giid, code: $code, forceArm: $forceArm)}";
static const char arm_poll_query[] =
    "query pollArmState($giid: String!, $transactionId: String, $futureState: ArmStateStatusTypes!) "
    "{installation(giid: $giid) {armStateChangePollResult(transactionId: $transactionId, "
    "futureState: $futureState) {result}}}";

static const shim_error ok = {0, NULL};
static const shim_error unavailable = {502, "verisure_unavailable"};
static const shim_error invalid = {502, "verisure_response_invalid"};
static const shim_error storage_error = {500, "internal_error"};
static const shim_error journal_error = {503, "command_state_unavailable"};
static const shim_error pending_error = {409, "awaiting_reconciliation"};
static const shim_error backoff_error = {503, "verisure_backoff"};
static const shim_error authentication = {503, "verisure_authentication_failed"};
static const shim_error enrollment = {503, "verisure_enrollment_required"};
static const shim_error unconfirmed = {502, "command_unconfirmed"};
static const shim_error throttled_write = {503, "command_unconfirmed"};
static const shim_error rejected = {403, "provider_rejected"};

static const cJSON *item(const cJSON *object, const char *key)
{
    return cJSON_GetObjectItemCaseSensitive(object, key);
}

static const char *string_at(const cJSON *object, const char *key)
{
    return cJSON_GetStringValue(item(object, key));
}

static bool equals(const char *value, const char *expected)
{
    return value && !strcmp(value, expected);
}

static bool contains_case(const char *text, const char *needle)
{
    size_t length = strlen(needle);
    for (; text && *text; ++text) {
        if (!strncasecmp(text, needle, length)) return true;
    }
    return false;
}

static bool throttled(const char *body)
{
    const char *const terms[] = {"aut_00021", "acc_00002", "toomanystepuptokens", "too many step up tokens",
                                 "request limit", "rate limit", "too many requests"};
    for (size_t i = 0; i < sizeof(terms) / sizeof(*terms); ++i) {
        if (contains_case(body, terms[i])) return true;
    }
    return false;
}

static int64_t now_ms(const cloud_account *account)
{
#ifdef ESP_PLATFORM
    (void)account;
    return esp_timer_get_time() / 1000;
#else
    return account->io.monotonic(account->io.context) * 1000;
#endif
}

static int64_t earlier(int64_t a, int64_t b)
{
    return a < b ? a : b;
}

static shim_error check_window(const cloud_account *account, const command_window *window)
{
    if (!window) return ok;
    if (window->connected && !window->connected(window->context)) {
        return (shim_error){400, "incomplete_request"};
    }
    return now_ms(account) < window->deadline_ms ? ok : unavailable;
}

static void back_off(cloud_account *account, unsigned delay)
{
    unsigned current = account->backoff ? account->backoff : 60;
    int64_t until = (now_ms(account) + 999) / 1000 + (delay > current ? delay : current);
    if (until > account->backoff_until) account->backoff_until = until;
    account->backoff = current < 450 ? current * 2 : 900;
}

static shim_error check_status(cloud_account *account, const cloud_response *response)
{
    if (response->status == 429 || (response->status == 503 && response->retry_after) ||
        (response->status != 200 && throttled(response->body))) {
        back_off(account, response->retry_after);
        return backoff_error;
    }
    if (response->status == 401 || response->status == 403) return authentication;
    if (response->status == 200) return ok;
    if (response->status == CLOUD_TOO_LARGE) return (shim_error){502, "verisure_response_too_large"};
    if (response->status == CLOUD_INVALID) return invalid;
    if (response->status == 0 || response->status >= 500) return unavailable;
    return (shim_error){502, "verisure_http_error"};
}

static shim_error auth_exchange(cloud_account *account, const char *path, bool post,
                                bool credentials, cookie_filter filter, const char *body, bool *mfa,
                                int64_t deadline_ms)
{
    if (now_ms(account) >= deadline_ms) return unavailable;
    cloud_response response = account->io.request(account->io.context, account->origin, path, post,
                                                 credentials, filter, true, body, deadline_ms);
    shim_error error = check_status(account, &response);
    if (!error.status && now_ms(account) >= deadline_ms) error = unavailable;
    if (mfa) *mfa = !error.status && response.body && strstr(response.body, "stepUpToken");
    free(response.body);
    return error;
}

static cJSON *operation(const char *name, const char *query, const char *installation, cJSON **variables)
{
    cJSON *value = cJSON_CreateObject();
    *variables = cJSON_AddObjectToObject(value, "variables");
    if (!*variables || !cJSON_AddStringToObject(value, "operationName", name) ||
        !cJSON_AddStringToObject(value, "query", query) ||
        (installation && !cJSON_AddStringToObject(*variables, "giid", installation))) {
        cJSON_Delete(value);
        *variables = NULL;
        return NULL;
    }
    return value;
}

/* Require each operation to be a named query before allowing origin failover.
   The caller builds the entire query locally, only variables contain user data. */
static bool valid_operations(const cJSON *operations, bool mutation)
{
    if (!cJSON_IsArray(operations) || !operations->child || (mutation && operations->child->next)) {
        return false;
    }
    const char *prefix = mutation ? "mutation " : "query ";
    const cJSON *entry;
    cJSON_ArrayForEach(entry, operations) {
        const char *name = string_at(entry, "operationName");
        const char *query = string_at(entry, "query");
        if (!name || !*name || !query || strncmp(query, prefix, strlen(prefix))) return false;
        query += strlen(prefix);
        if (strncmp(query, name, strlen(name)) || query[strlen(name)] != '(') return false;
    }
    return true;
}

/* cJSON permits duplicate keys. Ambiguous identities, safety flags and
   provider results must never reach write admission or confirmation. */
static bool unique_fields(const cJSON *value)
{
    const cJSON *field;
    unsigned count = 0;
    cJSON_ArrayForEach(field, value) {
        if (cJSON_IsObject(value)) {
            if (++count > 128) return false;
            for (const cJSON *prior = value->child; prior != field; prior = prior->next) {
                if (!strcmp(prior->string, field->string)) return false;
            }
        }
        if (field->child && !unique_fields(field)) return false;
    }
    return true;
}

static shim_error envelope_error(const cJSON *envelope)
{
    const cJSON *errors = item(envelope, "errors");
    if (!errors || cJSON_IsNull(errors) || (cJSON_IsArray(errors) && !errors->child)) return ok;
    char *details = cJSON_PrintUnformatted(errors);
    if (!details) return storage_error;
    shim_error error = throttled(details) ? backoff_error :
                       strstr(details, "SYS_00004") ? unavailable : (shim_error){502, "verisure_rejected"};
    cJSON_free(details);
    return error;
}

static cJSON *parse_reply(const char *body, int count)
{
    if (!body || strstr(body, "\\u0000")) return NULL;
    cJSON *reply = cJSON_ParseWithOpts(body, NULL, true);
    if (count == 1 && cJSON_IsObject(reply)) {
        cJSON *wrapper = cJSON_CreateArray();
        if (!cJSON_AddItemToArray(wrapper, reply)) {
            cJSON_Delete(wrapper);
            cJSON_Delete(reply);
            return NULL;
        }
        reply = wrapper;
    }
    if (!cJSON_IsArray(reply) || cJSON_GetArraySize(reply) != count || !unique_fields(reply)) {
        cJSON_Delete(reply);
        return NULL;
    }
    return reply;
}

static cJSON *graph(cloud_account *account, cJSON *operations, bool mutation, int64_t deadline_ms,
                    shim_error *error)
{
    int count = cJSON_GetArraySize(operations);
    char *body = valid_operations(operations, mutation) ? cJSON_PrintUnformatted(operations) : NULL;
    cJSON_Delete(operations);
    if (!body) {
        *error = mutation ? unconfirmed : storage_error;
        return NULL;
    }
    *error = unavailable;
    cJSON *reply = NULL;
    unsigned origin = account->origin;
    for (unsigned attempt = 0; attempt < (mutation ? 1U : 2U); ++attempt, origin ^= 1U) {
        int64_t start = now_ms(account);
        if (start >= deadline_ms) break;
        int64_t until = deadline_ms;
        if (!attempt && !mutation) until -= earlier(5000, (deadline_ms - start) / 2);
        cloud_response response = account->io.request(account->io.context, origin, "/graphql", true,
                                                     false, COOKIE_ALL, false, body, until);
        *error = check_status(account, &response);
        if (error->code == authentication.code && !mutation) {
            account->refresh_at = 0;
            back_off(account, 0);
        }
        if (!error->status) {
            reply = parse_reply(response.body, count);
            if (!reply) {
                *error = invalid;
            } else {
                bool all_transient = true, limited = false;
                const cJSON *envelope;
                cJSON_ArrayForEach(envelope, reply) {
                    shim_error problem = envelope_error(envelope);
                    all_transient &= problem.code == unavailable.code;
                    limited |= problem.code == backoff_error.code;
                }
                if (limited) back_off(account, response.retry_after);
                if (limited && mutation) *error = backoff_error;
                else if ((!mutation && all_transient) || now_ms(account) >= until) {
                    *error = limited ? backoff_error : unavailable;
                }
                if (error->status) {
                    cJSON_Delete(reply);
                    reply = NULL;
                }
            }
        }
        free(response.body);
        if (reply) {
            account->origin = origin;
            break;
        }
        if (error->code != unavailable.code) break;
    }
    memset(body, 0, strlen(body));
    cJSON_free(body);
    if (mutation && !reply) {
        *error = error->code == authentication.code ? rejected :
                 error->code == backoff_error.code ? throttled_write : unconfirmed;
    }
    return reply;
}

static const cJSON *data_for(const cJSON *reply, int index, shim_error *error)
{
    const cJSON *envelope = cJSON_GetArrayItem(reply, index);
    *error = envelope_error(envelope);
    if (error->status) return NULL;
    const cJSON *data = item(envelope, "data");
    if (!cJSON_IsObject(data)) {
        *error = invalid;
        return NULL;
    }
    return data;
}

static cJSON *single_operation(cJSON *entry)
{
    cJSON *operations = cJSON_CreateArray();
    if (!cJSON_AddItemToArray(operations, entry)) {
        cJSON_Delete(entry);
        cJSON_Delete(operations);
        return NULL;
    }
    return operations;
}

static shim_error check_enrollment(cloud_account *account, int64_t deadline_ms)
{
    /* A successful authenticated GraphQL read distinguishes an MFA challenge from a usable session. */
    cJSON *variables;
    cJSON *query = operation("fetchAllInstallations",
        "query fetchAllInstallations($email: String!) {account(email: $email) {installations {giid alias}}}",
        NULL, &variables);
    if (!query || !cJSON_AddStringToObject(variables, "email", account->username)) {
        cJSON_Delete(query);
        return storage_error;
    }
    shim_error error;
    cJSON *reply = graph(account, single_operation(query), false, deadline_ms, &error);
    if (reply) {
        const cJSON *data = data_for(reply, 0, &error);
        const cJSON *entries = item(item(data, "account"), "installations");
        if (!error.status && !cJSON_IsArray(entries)) error = authentication;
        const cJSON *entry;
        cJSON_ArrayForEach(entry, entries) {
            const char *id = string_at(entry, "giid");
            if (!id || !*id) error = invalid;
        }
    }
    cJSON_Delete(reply);
    return error;
}

shim_error verisure_enroll(cloud_account *account, const char *code)
{
    if (account->io.monotonic(account->io.context) < account->backoff_until) return backoff_error;
    shim_error error;
    if (!code) {
        if (account->awaiting_mfa) account->io.finish(account->io.context, false);
        account->awaiting_mfa = false;
        if (!account->io.stage(account->io.context, true)) return storage_error;
        bool mfa = false;
        error = auth_exchange(account, "/auth/login", true, true, COOKIE_NONE, NULL, &mfa, now_ms(account) + QUERY_MS);
        if (!error.status && mfa) {
            error = auth_exchange(account, "/auth/mfa?type=phone", true, false, COOKIE_ALL, NULL, NULL,
                                  now_ms(account) + QUERY_MS);
            if (error.code == unavailable.code) {
                error = auth_exchange(account, "/auth/mfa?type=email", true, false, COOKIE_ALL, NULL, NULL,
                                      now_ms(account) + QUERY_MS);
            }
            if (!error.status) {
                account->awaiting_mfa = true;
                return (shim_error){409, "mfa_required"};
            }
        }
    } else {
        if (!account->awaiting_mfa || !shim_pin_valid(code)) return enrollment;
        account->awaiting_mfa = false;
        cJSON *payload = cJSON_CreateObject();
        char *body = cJSON_AddStringToObject(payload, "token", code) ? cJSON_PrintUnformatted(payload) : NULL;
        cJSON_Delete(payload);
        error = body ? auth_exchange(account, "/auth/mfa/validate", true, false, COOKIE_ALL, body, NULL,
                                     now_ms(account) + QUERY_MS) : storage_error;
        if (body) memset(body, 0, strlen(body));
        cJSON_free(body);
        if (!error.status) {
            error = auth_exchange(account, "/auth/trust", true, false, COOKIE_ALL, NULL, NULL,
                                  now_ms(account) + QUERY_MS);
        }
    }
    if (!error.status) error = check_enrollment(account, now_ms(account) + QUERY_MS);
    if (!account->io.finish(account->io.context, !error.status)) return storage_error;
    if (!error.status) {
        account->enrolled = true;
        account->refresh_at = account->io.monotonic(account->io.context) + 480;
        account->backoff = 0;
    }
    return error;
}

static shim_error prepare(cloud_account *account, int64_t deadline_ms)
{
    int64_t now = account->io.monotonic(account->io.context);
    if (account->awaiting_mfa || !account->enrolled) return enrollment;
    if (now < account->backoff_until) return backoff_error;
    if (account->refresh_at && now < account->refresh_at) return ok;
    account->refresh_at = 0;
    if (!account->io.stage(account->io.context, false)) return storage_error;
    shim_error error = auth_exchange(account, "/auth/token", false, false, COOKIE_REFRESH, NULL, NULL,
                                     earlier(now_ms(account) + 6000, deadline_ms));
    if (error.code == authentication.code) {
        if (!account->io.finish(account->io.context, false) ||
            !account->io.stage(account->io.context, false)) return storage_error;
        bool mfa = false;
        error = auth_exchange(account, "/auth/login", true, true, COOKIE_TRUST, NULL, &mfa,
                              earlier(now_ms(account) + 6000, deadline_ms));
        if (!error.status) {
            error = mfa ? enrollment : check_enrollment(account, earlier(now_ms(account) + QUERY_MS, deadline_ms));
        }
    }
    if (!account->io.finish(account->io.context, !error.status)) return storage_error;
    now = account->io.monotonic(account->io.context);
    if (!error.status) account->refresh_at = now + 480;
    else if ((error.code == authentication.code || error.code == enrollment.code) &&
             now >= account->backoff_until) back_off(account, 0);
    return error;
}

static device_state alarm_state(const cJSON *installation)
{
    const char *status = string_at(item(installation, "armState"), "statusType");
    if (equals(status, "DISARMED")) return STATE_DISARMED;
    if (equals(status, "ARMED_HOME")) return STATE_HOME;
    if (equals(status, "ARMED_AWAY")) return STATE_AWAY;
    return STATE_UNKNOWN;
}

static device_state plug_state(const cJSON *plug)
{
    const char *status = string_at(plug, "currentState");
    if (equals(status, "ON")) return STATE_ON;
    if (equals(status, "OFF")) return STATE_OFF;
    return STATE_UNKNOWN;
}

static bool valid_inventory(const cJSON *list)
{
    if (!cJSON_IsArray(list)) return false;
    const cJSON *entry;
    unsigned count = 0;
    cJSON_ArrayForEach(entry, list) {
        const cJSON *device = item(entry, "device");
        const char *label = string_at(device, "deviceLabel");
        if (++count > 512 || !cJSON_IsObject(entry) || !cJSON_IsObject(device) || !label || !*label) {
            return false;
        }
        for (const cJSON *prior = list->child; prior != entry; prior = prior->next) {
            if (equals(string_at(item(prior, "device"), "deviceLabel"), label)) return false;
        }
    }
    return true;
}

static const cJSON *find_plug(const cJSON *list, const char *id)
{
    const cJSON *entry;
    cJSON_ArrayForEach(entry, list) {
        if (equals(string_at(item(entry, "device"), "deviceLabel"), id)) return entry;
    }
    return NULL;
}

static bool plug_matches(const cJSON *value, const approved_device *approval)
{
    const cJSON *device = item(value, "device");
    const cJSON *area = item(device, "area");
    return approval->verified && approval->kind[0] && cJSON_IsFalse(item(value, "isHazardous")) &&
           equals(string_at(device, "__typename"), approval->kind) &&
           (approval->location_null ? cJSON_IsNull(area) : equals(cJSON_GetStringValue(area), approval->location));
}

typedef struct {
    int64_t monotonic;
    int64_t wall;
} read_start;

static read_start before_read(const cloud_io *io)
{
    return (read_start){io->monotonic(io->context), io->clock(io->context)};
}

static bool set_pending(verisure_site *site, const char *id, int64_t until)
{
    cloud_io *io = &site->account->io;
    return io->pending(io->context, site->policy->installation, id, &until, true);
}

static void clear_pending(verisure_site *site, const char *id, size_t index)
{
    if (set_pending(site, id, 0)) site->pending_until[index] = 0;
}

static shim_error reconcile(verisure_site *site, const char *id, size_t index, read_start started)
{
    cloud_io *io = &site->account->io;
    int64_t until = 0;
    if (!io->pending(io->context, site->policy->installation, id, &until, false) ||
        until < 0 || until >= 253402300800 || started.monotonic < site->pending_until[index]) {
        return pending_error;
    }
    /* A reboot loses monotonic history. Only a verified read started after
       the quiet period can reconcile a journaled attempt, even if SNTP jumped. */
    if (until && (started.monotonic < 120 || started.wall < until)) return pending_error;
    if (until && !set_pending(site, id, 0)) return journal_error;
    site->pending_until[index] = 0;
    return ok;
}

static bool preserve(shim_error error)
{
    return error.code == unavailable.code || error.code == backoff_error.code;
}

shim_error verisure_poll_budget(verisure_site *site, shim_snapshot *snapshot, unsigned budget_ms)
{
    cloud_account *account = site->account;
    int64_t deadline = now_ms(account) + budget_ms;
    shim_error error = prepare(account, deadline);
    cJSON *reply = NULL;
    read_start started = before_read(&account->io);
    if (!error.status) {
        cJSON *variables;
        cJSON *operations = single_operation(operation("ArmState", alarm_query, site->policy->installation, &variables));
        if (site->policy->plug_count) {
            cJSON *entry = operation("SmartPlug", plugs_query, site->policy->installation, &variables);
            if (!cJSON_AddItemToArray(operations, entry)) {
                cJSON_Delete(entry);
                cJSON_Delete(operations);
                operations = NULL;
            }
        }
        reply = graph(account, operations, false, deadline, &error);
    }
    if (!reply) {
        if (preserve(error)) shim_suspend_writes(snapshot);
        else *snapshot = (shim_snapshot){0};
        return error;
    }
    int64_t now = account->io.clock(account->io.context);
    const cJSON *data = data_for(reply, 0, &error);
    bool limit = error.code == backoff_error.code;
    const cJSON *installation = item(data, "installation");
    if (cJSON_IsObject(item(installation, "armState"))) {
        device_state state = alarm_state(installation);
        snapshot->alarm = (observation){state, now, state != STATE_UNKNOWN && site->policy->arm &&
                                       !reconcile(site, NULL, MAX_PLUGS, started).status};
    } else if (preserve(error)) {
        snapshot->alarm.write_ready = false;
    } else {
        snapshot->alarm = (observation){0};
    }
    if (site->policy->plug_count) {
        data = data_for(reply, 1, &error);
        const cJSON *list = item(item(data, "installation"), "smartplugs");
        limit |= error.code == backoff_error.code;
        bool valid = valid_inventory(list);
        for (size_t i = 0; i < site->policy->plug_count; ++i) {
            const shim_plug *plug = &site->policy->plugs[i];
            const cJSON *value = valid ? find_plug(list, plug->id) : NULL;
            if (preserve(error)) snapshot->plugs[i].write_ready = false;
            else if (!value) snapshot->plugs[i] = (observation){0};
            else {
                device_state state = plug_state(value);
                snapshot->plugs[i] = (observation){state, now, state != STATE_UNKNOWN &&
                    (plug->on || plug->off) && plug_matches(value, &site->approvals[i]) &&
                    !reconcile(site, plug->id, i, started).status};
            }
        }
    }
    if (limit) shim_suspend_writes(snapshot);
    else account->backoff = 0;
    cJSON_Delete(reply);
    return limit ? backoff_error : ok;
}

shim_error verisure_poll(verisure_site *site, shim_snapshot *snapshot)
{
    return verisure_poll_budget(site, snapshot, POLL_MS);
}

static cJSON *read_site(verisure_site *site, const char *name, const char *query,
                       const char *label, int64_t deadline_ms, shim_error *error)
{
    cJSON *variables;
    cJSON *entry = operation(name, query, site->policy->installation, &variables);
    if (label && (!entry || !cJSON_AddStringToObject(variables, "deviceLabel", label))) {
        cJSON_Delete(entry);
        *error = storage_error;
        return NULL;
    }
    cJSON *reply = graph(site->account, single_operation(entry), false, deadline_ms, error);
    const cJSON *data = reply ? data_for(reply, 0, error) : NULL;
    cJSON *installation = cJSON_DetachItemFromObjectCaseSensitive((cJSON *)data, "installation");
    cJSON_Delete(reply);
    if (!cJSON_IsObject(installation)) {
        if (!error->status) *error = invalid;
        cJSON_Delete(installation);
        return NULL;
    }
    return installation;
}

cJSON *verisure_telemetry(verisure_site *site)
{
    static const char query[] = "query ShimTelemetry($giid: String!) {installation(giid: $giid) {"
        "climates {device {deviceLabel area gui {label}} temperatureValue temperatureTimestamp "
        "humidityEnabled humidityValue humidityTimestamp} "
        "doorWindows {device {deviceLabel area gui {label}} area type state reportTime} "
        "smartLocks {device {deviceLabel area gui {label}} lockStatus doorState eventTime} "
        "broadband {isBroadbandConnected testDate} "
        "cameras(allCameras: true) {device {deviceLabel area gui {label}} initiallyConfigured "
        "latestCameraSeries {image {captureTime}}}}}";
    if (prepare(site->account, now_ms(site->account) + QUERY_MS).status) return NULL;
    cJSON *variables;
    cJSON *op = operation("ShimTelemetry", query, site->policy->installation, &variables);
    shim_error error;
    cJSON *reply = graph(site->account, single_operation(op), false, now_ms(site->account) + QUERY_MS, &error);
    const cJSON *envelope = cJSON_GetArrayItem(reply, 0);
    cJSON *data = cJSON_Duplicate(item(item(envelope, "data"), "installation"), true);
    cJSON_Delete(reply);
    return data;
}

cJSON *verisure_inventory(verisure_site *site, shim_error *error)
{
    *error = prepare(site->account, now_ms(site->account) + QUERY_MS);
    if (error->status) return NULL;
    cJSON *data = read_site(site, "SmartPlug", plugs_query, NULL, now_ms(site->account) + QUERY_MS, error);
    cJSON *list = cJSON_DetachItemFromObjectCaseSensitive(data, "smartplugs");
    cJSON_Delete(data);
    if (!valid_inventory(list)) {
        if (!error->status) *error = invalid;
        cJSON_Delete(list);
        return NULL;
    }
    return list;
}

static shim_error read_alarm(verisure_site *site, int64_t deadline, device_state *state)
{
    shim_error error;
    cJSON *data = read_site(site, "ArmState", alarm_query, NULL,
                            earlier(deadline, now_ms(site->account) + QUERY_MS), &error);
    if (!data) return error;
    *state = alarm_state(data);
    cJSON_Delete(data);
    return *state == STATE_UNKNOWN ? (shim_error){502, "alarm_state_unknown"} : ok;
}

static shim_error read_plug(verisure_site *site, size_t index, device_state *state, bool require_safe,
                            int64_t deadline, const command_window *window)
{
    cloud_account *account = site->account;
    const char *id = site->policy->plugs[index].id;
    /* Only the preflight can recover via a filtered read. Both direct reads
       and confirmation must use the full inventory. Each query may fail over
       once and all attempts share the same absolute deadline. */
    for (unsigned attempt = 0; attempt < (window ? 3U : 1U); ++attempt) {
        shim_error error = check_window(account, window);
        if (error.status) return error;
        if (now_ms(account) + attempt * 1000 >= deadline) break;
        if (attempt) {
            account->io.delay(account->io.context, attempt * 1000);
            error = check_window(account, window);
            if (error.status) return error;
        }
        bool filtered = attempt == 1;
        cJSON *data = read_site(site, "SmartPlug", filtered ? plug_query : plugs_query,
                                filtered ? id : NULL, earlier(deadline, now_ms(account) + QUERY_MS), &error);
        if (!data) {
            if (error.code == unavailable.code) continue;
            return error;
        }
        const cJSON *list = item(data, "smartplugs");
        const cJSON *entry = find_plug(list, id);
        if (now_ms(account) >= deadline) error = unavailable;
        else if (!valid_inventory(list)) error = invalid;
        else if (!entry) error = (shim_error){502, "plug_unavailable"};
        else if ((*state = plug_state(entry)) == STATE_UNKNOWN) error = (shim_error){502, "plug_state_unknown"};
        else if (require_safe && !cJSON_IsFalse(item(entry, "isHazardous"))) {
            error = (shim_error){403, "plug_write_safety_unverified"};
        } else if (require_safe && !plug_matches(entry, &site->approvals[index])) {
            error = (shim_error){403, "plug_identity_unverified"};
        }
        cJSON_Delete(data);
        return error;
    }
    return unavailable;
}

static shim_error confirm_arm(verisure_site *site, const char *transaction, device_state target)
{
    cloud_account *account = site->account;
    int64_t deadline = now_ms(account) + ARM_CONFIRM_MS;
    while (now_ms(account) + 1000 < deadline) {
        account->io.delay(account->io.context, 1000);
        if (now_ms(account) >= deadline) break;
        cJSON *variables;
        cJSON *entry = operation("pollArmState", arm_poll_query, site->policy->installation, &variables);
        if (!entry || !cJSON_AddStringToObject(variables, "transactionId", transaction) ||
            !cJSON_AddStringToObject(variables, "futureState", shim_alarm_value(target))) {
            cJSON_Delete(entry);
            break;
        }
        shim_error error;
        cJSON *reply = graph(account, single_operation(entry), false, earlier(deadline, now_ms(account) + QUERY_MS),
                             &error);
        const cJSON *data = reply ? data_for(reply, 0, &error) : NULL;
        const cJSON *installation = item(data, "installation");
        const cJSON *poll = item(installation, "armStateChangePollResult");
        const cJSON *result = item(poll, "result");
        bool denied = equals(cJSON_GetStringValue(result), "DENIED") ||
                      equals(cJSON_GetStringValue(result), "REJECTED");
        bool confirmed = equals(cJSON_GetStringValue(result), "OK");
        bool pending = cJSON_IsObject(installation) && (!poll || cJSON_IsNull(poll) ||
                       (cJSON_IsObject(poll) && (!result || cJSON_IsNull(result))));
        cJSON_Delete(reply);
        if (error.status || now_ms(account) >= deadline) break;
        if (denied) return rejected;
        if (confirmed) {
            device_state state;
            error = read_alarm(site, deadline, &state);
            if (!error.status && state == target && now_ms(account) < deadline) return ok;
            break;
        }
        if (!pending) break;
    }
    return (shim_error){502, "arm_command_unconfirmed"};
}

static shim_error confirm_plug(verisure_site *site, size_t index, device_state target)
{
    cloud_account *account = site->account;
    int64_t deadline = now_ms(account) + PLUG_CONFIRM_MS;
    for (unsigned i = 0; i < 4 && now_ms(account) + 1000 < deadline; ++i) {
        account->io.delay(account->io.context, 1000);
        device_state state;
        shim_error error = read_plug(site, index, &state, true, deadline, NULL);
        if (error.code == unavailable.code) continue;
        if (error.status) break;
        if (state == target && now_ms(account) < deadline) return ok;
    }
    return (shim_error){502, "plug_command_unconfirmed"};
}

static cJSON *mutation_for(const shim_policy *policy, const shim_plug *plug, device_state target, const char *pin)
{
    cJSON *variables;
    const bool away = target == STATE_AWAY;
    cJSON *entry = plug ? operation("UpdateState", plug_mutation, policy->installation, &variables) :
        operation(away ? "armAway" : "armHome", away ? arm_away_mutation : arm_home_mutation,
                  policy->installation, &variables);
    if (!entry) return NULL;
    bool complete = plug ?
        cJSON_AddStringToObject(variables, "deviceLabel", plug->id) &&
        cJSON_AddBoolToObject(variables, "state", target == STATE_ON) :
        cJSON_AddStringToObject(variables, "code", policy->prompt_pin ? pin : policy->arm_pin) &&
        cJSON_AddBoolToObject(variables, "forceArm", false);
    if (!complete) {
        cJSON_Delete(entry);
        return NULL;
    }
    return single_operation(entry);
}

static shim_error submit_once(verisure_site *site, size_t index, device_state target, cJSON *operations)
{
    const bool alarm = index == MAX_PLUGS;
    cloud_account *account = site->account;
    shim_error error;
    cJSON *reply = graph(account, operations, true, now_ms(account) + (alarm ? 14000 : 6000), &error);
    if (reply && alarm) {
        /* A transaction ID permits read-back even alongside a GraphQL warning. */
        const cJSON *data = item(cJSON_GetArrayItem(reply, 0), "data");
        const char *transaction = string_at(data, target == STATE_AWAY ? "armStateArmAway" : "armStateArmHome");
        error = transaction && *transaction ? confirm_arm(site, transaction, target) :
                                               (shim_error){502, "arm_command_unconfirmed"};
    } else if (reply) {
        const cJSON *data = data_for(reply, 0, &error);
        const cJSON *accepted = item(data, "SmartPlugSetState");
        if (error.status) error = unconfirmed;
        else if (cJSON_IsFalse(accepted)) error = rejected;
        else if (accepted) error = confirm_plug(site, index, target);
        else error = (shim_error){502, "plug_command_unconfirmed"};
    }
    cJSON_Delete(reply);
    if (error.status && error.code != rejected.code &&
        account->io.monotonic(account->io.context) < account->backoff_until) {
        return throttled_write;
    }
    return error;
}

shim_error verisure_execute_window(verisure_site *site, shim_request request, const char *pin,
                                   cJSON **result, bool *submitted, const command_window *window)
{
    *result = NULL;
    *submitted = false;
    cloud_account *account = site->account;
    const shim_policy *policy = site->policy;
    const bool alarm = request.route == ROUTE_ALARM || request.route == ROUTE_ARM;
    const bool write = request.route == ROUTE_ARM || request.route == ROUTE_PLUG_ON ||
                       request.route == ROUTE_PLUG_OFF;
    if (!alarm && ((!write && request.route != ROUTE_PLUG) || request.plug >= policy->plug_count)) {
        return (shim_error){404, "unknown_route"};
    }
    const shim_plug *plug = alarm ? NULL : &policy->plugs[request.plug];
    if (write && (alarm ? !policy->arm : request.route == ROUTE_PLUG_ON ? !plug->on : !plug->off)) {
        return (shim_error){403, "policy_denied"};
    }
    if (write && alarm && !shim_pin_valid(policy->prompt_pin ? pin : policy->arm_pin)) {
        return (shim_error){400, "arm_pin_required"};
    }
    command_window local = {.deadline_ms = now_ms(account) + (alarm ? 15000 : 27000)};
    if (!write) window = NULL;
    else if (!window) window = &local;

    shim_error error = check_window(account, window);
    if (error.status) return error;
    error = prepare(account, window ? window->deadline_ms : now_ms(account) + QUERY_MS);
    if (error.status) return error;
    error = check_window(account, window);
    if (error.status) return error;
    read_start started = before_read(&account->io);
    device_state state;
    int64_t deadline = now_ms(account) + (write && plug ? PLUG_PREFLIGHT_MS : QUERY_MS);
    if (window) deadline = earlier(deadline, window->deadline_ms);
    error = alarm ? read_alarm(site, deadline, &state) :
                    read_plug(site, request.plug, &state, write, deadline, window);
    if (error.status) return error;
    if (!write) {
        *result = shim_value(state, false, false);
        return ok;
    }
    error = check_window(account, window);
    if (error.status) return error;
    const char *id = plug ? plug->id : NULL;
    size_t index = plug ? request.plug : MAX_PLUGS;
    device_state target = alarm ? (equals(policy->arm_mode, "away") ? STATE_AWAY : STATE_HOME) :
                                  (request.route == ROUTE_PLUG_ON ? STATE_ON : STATE_OFF);
    error = reconcile(site, id, index, started);
    if (error.status) return error;
    if (state == target) {
        *result = shim_value(state, true, false);
        return ok;
    }
    if (alarm && state != STATE_DISARMED) return (shim_error){409, "alarm_not_disarmed"};
    int64_t *cooldown = alarm ? &site->next_arm : &site->next_plug[request.plug];
    if (account->io.monotonic(account->io.context) < *cooldown) {
        return (shim_error){429, alarm ? "arm_cooldown" : "plug_cooldown"};
    }

    cJSON *operations = mutation_for(policy, plug, target, pin);
    if (!operations) return storage_error;
    error = check_window(account, window);
    if (!error.status) {
        if (!set_pending(site, id, account->io.clock(account->io.context) + 120)) {
            error = journal_error;
        } else {
            site->pending_until[index] = (now_ms(account) + 999) / 1000 + 120;
            /* NVS commit can outlast the client or its deadline. After this
               point the worker owns the result, regardless of disconnection. */
            error = check_window(account, window);
            if (error.status) clear_pending(site, id, index);
        }
    }
    if (error.status) {
        cJSON_Delete(operations);
        return error;
    }
    *cooldown = (now_ms(account) + 999) / 1000 + (alarm ? 60 : 15);
    *submitted = true;
    if (window->on_submit) window->on_submit(window->context);
    error = submit_once(site, index, target, operations);
    if (!error.status || error.code == rejected.code) clear_pending(site, id, index);
    if (!error.status) *result = shim_value(target, true, true);
    return error;
}

shim_error verisure_execute(verisure_site *site, shim_request request, const char *pin,
                            cJSON **result, bool *submitted)
{
    return verisure_execute_window(site, request, pin, result, submitted, NULL);
}
