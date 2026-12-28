#include "verisure.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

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
static const shim_error backoff_error = {503, "verisure_backoff"};
static const shim_error authentication = {503, "verisure_authentication_failed"};
static const shim_error enrollment = {503, "verisure_enrollment_required"};
static const shim_error unconfirmed = {502, "command_unconfirmed"};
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

static void back_off(cloud_account *account, unsigned delay)
{
    unsigned current = account->backoff ? account->backoff : 60;
    account->backoff_until = account->io.monotonic(account->io.context) + (delay > current ? delay : current);
    account->backoff = current < 450 ? current * 2 : 900;
}

static cloud_response exchange(cloud_account *account, unsigned origin, const char *path, bool post,
                               bool credentials, cookie_filter filter, bool capture, const char *json)
{
    return account->io.request(account->io.context, origin, path, post, credentials, filter, capture, json);
}

static shim_error check_status(cloud_account *account, const cloud_response *response)
{
    if (response->status == 429 || (response->status == 503 && response->retry_after) ||
        (response->status != 200 && throttled(response->body))) {
        back_off(account, response->retry_after);
        return backoff_error;
    }
    if (response->status == 401 || response->status == 403) return authentication;
    return response->status == 200 ? ok : unavailable;
}

static shim_error auth_exchange(cloud_account *account, const char *path, bool post,
                                bool credentials, cookie_filter filter, const char *body, bool *mfa)
{
    cloud_response response = exchange(account, account->origin, path, post, credentials, filter, true, body);
    shim_error error = check_status(account, &response);
    if (mfa) *mfa = !error.status && response.body && strstr(response.body, "stepUpToken");
    free(response.body);
    return error;
}

static cJSON *operation(const char *name, const char *query, const char *installation, cJSON **variables)
{
    cJSON *value = cJSON_CreateObject();
    cJSON_AddStringToObject(value, "operationName", name);
    cJSON_AddStringToObject(value, "query", query);
    *variables = cJSON_AddObjectToObject(value, "variables");
    cJSON_AddStringToObject(*variables, "giid", installation);
    return value;
}

static cJSON *graph(cloud_account *account, cJSON *operations, bool mutation, shim_error *error)
{
    int count = cJSON_GetArraySize(operations);
    char *body = cJSON_PrintUnformatted(operations);
    cJSON_Delete(operations);
    *error = storage_error;
    if (!body || !count) {
        cJSON_free(body);
        return NULL;
    }
    cJSON *reply = NULL;
    unsigned origin = account->origin;
    for (unsigned attempt = 0; attempt < (mutation ? 1U : 2U); ++attempt, origin ^= 1U) {
        cloud_response response = exchange(account, origin, "/graphql", true, false, COOKIE_ALL, false, body);
        *error = check_status(account, &response);
        if (!error->status && response.body) {
            reply = cJSON_ParseWithOpts(response.body, NULL, true);
            if (count == 1 && cJSON_IsObject(reply)) {
                cJSON *wrapper = cJSON_CreateArray();
                if (cJSON_AddItemToArray(wrapper, reply)) {
                    reply = wrapper;
                } else {
                    cJSON_Delete(wrapper);
                }
            }
            if (!cJSON_IsArray(reply) || cJSON_GetArraySize(reply) != count) {
                cJSON_Delete(reply);
                reply = NULL;
                *error = invalid;
            } else if (strstr(response.body, "SYS_00004") && !mutation &&
                       !item(cJSON_GetArrayItem(reply, 0), "data")) {
                cJSON_Delete(reply);
                reply = NULL;
                *error = unavailable;
            }
        } else if (!error->status) {
            *error = invalid;
        }
        free(response.body);
        if (reply) {
            account->origin = origin;
            break;
        }
        if (error->code != unavailable.code || (response.status > 0 && response.status < 500 && response.status != 200)) {
            break;
        }
    }
    memset(body, 0, strlen(body));
    cJSON_free(body);
    if (mutation && !reply && error->code != backoff_error.code) {
        *error = error->code == authentication.code ? rejected : unconfirmed;
    }
    return reply;
}

static const cJSON *data_for(cloud_account *account, const cJSON *reply, int index, shim_error *error)
{
    const cJSON *envelope = cJSON_GetArrayItem(reply, index);
    const cJSON *errors = item(envelope, "errors");
    const cJSON *data = item(envelope, "data");
    if (errors && !cJSON_IsNull(errors) && !(cJSON_IsArray(errors) && !cJSON_GetArraySize(errors))) {
        char *details = cJSON_PrintUnformatted(errors);
        bool limit = throttled(details);
        cJSON_free(details);
        if (limit) {
            back_off(account, 0);
            *error = backoff_error;
        } else {
            *error = (shim_error){502, "verisure_rejected"};
        }
        return NULL;
    }
    if (!cJSON_IsObject(data)) {
        *error = invalid;
        return NULL;
    }
    *error = ok;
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

static shim_error check_enrollment(cloud_account *account)
{
    /* A successful authenticated GraphQL read distinguishes an MFA challenge from a usable session. */
    cJSON *variables;
    cJSON *query = operation("fetchAllInstallations",
        "query fetchAllInstallations($email: String!) {account(email: $email) {installations {giid alias}}}",
        "", &variables);
    cJSON_DeleteItemFromObjectCaseSensitive(variables, "giid");
    cJSON_AddStringToObject(variables, "email", account->username);
    shim_error error;
    cJSON *reply = graph(account, single_operation(query), false, &error);
    if (reply && !cJSON_IsArray(item(item(data_for(account, reply, 0, &error), "account"), "installations"))) {
        error = authentication;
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
        error = auth_exchange(account, "/auth/login", true, true, COOKIE_NONE, NULL, &mfa);
        if (!error.status && mfa) {
            error = auth_exchange(account, "/auth/mfa?type=phone", true, false, COOKIE_ALL, NULL, NULL);
            if (error.code == unavailable.code) {
                error = auth_exchange(account, "/auth/mfa?type=email", true, false, COOKIE_ALL, NULL, NULL);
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
        cJSON_AddStringToObject(payload, "token", code);
        char *body = cJSON_PrintUnformatted(payload);
        cJSON_Delete(payload);
        error = body ? auth_exchange(account, "/auth/mfa/validate", true, false, COOKIE_ALL, body, NULL) :
                       storage_error;
        if (body) memset(body, 0, strlen(body));
        cJSON_free(body);
        if (!error.status) error = auth_exchange(account, "/auth/trust", true, false, COOKIE_ALL, NULL, NULL);
    }
    if (!error.status) error = check_enrollment(account);
    if (!account->io.finish(account->io.context, !error.status)) return storage_error;
    if (!error.status) {
        account->enrolled = true;
        account->refresh_at = account->io.monotonic(account->io.context) + 480;
        account->backoff = 0;
    }
    return error;
}

static shim_error prepare(cloud_account *account)
{
    int64_t now = account->io.monotonic(account->io.context);
    if (account->awaiting_mfa || !account->enrolled) return enrollment;
    if (now < account->backoff_until) return backoff_error;
    if (account->refresh_at && now < account->refresh_at) return ok;
    if (!account->io.stage(account->io.context, false)) return storage_error;
    shim_error error = auth_exchange(account, "/auth/token", false, false, COOKIE_REFRESH, NULL, NULL);
    if (error.code == authentication.code) {
        account->io.finish(account->io.context, false);
        if (!account->io.stage(account->io.context, false)) return storage_error;
        bool mfa = false;
        error = auth_exchange(account, "/auth/login", true, true, COOKIE_TRUST, NULL, &mfa);
        if (!error.status) error = mfa ? enrollment : check_enrollment(account);
    }
    if (!account->io.finish(account->io.context, !error.status)) return storage_error;
    if (!error.status) account->refresh_at = now + 480;
    else if (error.code == authentication.code || error.code == enrollment.code) back_off(account, 0);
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

static const cJSON *find_plug(const cJSON *list, const char *id)
{
    const cJSON *found = NULL;
    const cJSON *i;
    if (!cJSON_IsArray(list)) return NULL;
    cJSON_ArrayForEach(i, list) {
        if (equals(string_at(item(i, "device"), "deviceLabel"), id)) {
            if (found) return NULL;
            found = i;
        }
    }
    return found;
}

static bool plug_matches(const cJSON *value, const approved_device *approval)
{
    const cJSON *device = item(value, "device");
    const cJSON *area = item(device, "area");
    return approval->verified && cJSON_IsFalse(item(value, "isHazardous")) &&
           equals(string_at(device, "__typename"), approval->kind) &&
           (approval->location_null ? cJSON_IsNull(area) : equals(cJSON_GetStringValue(area), approval->location));
}

static bool pending_ready(verisure_site *site, const char *id, size_t index)
{
    cloud_io *io = &site->account->io;
    int64_t until = 0;
    int64_t now = io->monotonic(io->context);
    if (!io->pending(io->context, site->policy->installation, id, &until, false) ||
        until < 0 || until >= 253402300800 || now < site->pending_until[index]) {
        return false;
    }
    /* A reboot loses monotonic history. Give a stored attempt a full delay
       after boot, even when the network has moved the wall clock forward. */
    return !until || (now >= 120 && io->clock(io->context) >= until);
}

shim_error verisure_poll(verisure_site *site, shim_snapshot *snapshot)
{
    cloud_account *account = site->account;
    shim_error error = prepare(account);
    if (error.status) return error;
    cJSON *variables;
    cJSON *operations = single_operation(operation("ArmState", alarm_query, site->policy->installation, &variables));
    if (site->policy->plug_count) {
        cJSON_AddItemToArray(operations, operation("SmartPlug", plugs_query, site->policy->installation, &variables));
    }
    cJSON *reply = graph(account, operations, false, &error);
    if (!reply) {
        if (error.code == authentication.code) {
            account->refresh_at = 0;
            back_off(account, 0);
        }
        return error;
    }
    int64_t now = account->io.clock(account->io.context);
    bool limit = false;
    const cJSON *data = data_for(account, reply, 0, &error);
    if (data) {
        snapshot->alarm = (observation){alarm_state(item(data, "installation")), now,
                                       site->policy->arm && pending_ready(site, NULL, MAX_PLUGS)};
    } else if (error.code == backoff_error.code) {
        snapshot->alarm.write_ready = false;
        limit = true;
    } else {
        snapshot->alarm = (observation){0};
    }
    if (site->policy->plug_count) {
        data = data_for(account, reply, 1, &error);
        const cJSON *list = item(item(data, "installation"), "smartplugs");
        bool plug_limit = error.code == backoff_error.code;
        limit |= plug_limit;
        for (size_t i = 0; i < site->policy->plug_count; ++i) {
            const shim_plug *plug = &site->policy->plugs[i];
            const cJSON *value = find_plug(list, plug->id);
            if (plug_limit) snapshot->plugs[i].write_ready = false;
            else if (!value) snapshot->plugs[i] = (observation){0};
            else snapshot->plugs[i] = (observation){plug_state(value), now, (plug->on || plug->off) &&
                                                   plug_matches(value, &site->approvals[i]) &&
                                                   pending_ready(site, plug->id, i)};
        }
    }
    if (!limit) account->backoff = 0;
    cJSON_Delete(reply);
    return limit ? backoff_error : ok;
}

static cJSON *read_site(verisure_site *site, const char *name, const char *query,
                       const char *label, shim_error *error)
{
    cJSON *variables;
    cJSON *entry = operation(name, query, site->policy->installation, &variables);
    if (label) cJSON_AddStringToObject(variables, "deviceLabel", label);
    cJSON *reply = graph(site->account, single_operation(entry), false, error);
    const cJSON *data = reply ? data_for(site->account, reply, 0, error) : NULL;
    cJSON *installation = cJSON_Duplicate(item(data, "installation"), true);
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
    if (prepare(site->account).status) return NULL;
    cJSON *variables;
    cJSON *op = operation("ShimTelemetry", query, site->policy->installation, &variables);
    shim_error error;
    cJSON *reply = graph(site->account, single_operation(op), false, &error);
    const cJSON *envelope = cJSON_GetArrayItem(reply, 0);
    cJSON *data = cJSON_Duplicate(item(item(envelope, "data"), "installation"), true);
    cJSON_Delete(reply);
    return data;
}

cJSON *verisure_inventory(verisure_site *site, shim_error *error)
{
    *error = prepare(site->account);
    if (error->status) return NULL;
    cJSON *data = read_site(site, "SmartPlug", plugs_query, NULL, error);
    cJSON *list = cJSON_DetachItemFromObjectCaseSensitive(data, "smartplugs");
    cJSON_Delete(data);
    if (!cJSON_IsArray(list)) {
        if (!error->status) *error = invalid;
        cJSON_Delete(list);
        return NULL;
    }
    return list;
}

static shim_error live_state(verisure_site *site, const shim_plug *plug, device_state *state,
                             cJSON **result)
{
    shim_error error;
    cJSON *data = plug ? read_site(site, "SmartPlug", plug_query, plug->id, &error) :
                          read_site(site, "ArmState", alarm_query, NULL, &error);
    if (!data) return error;
    if (!plug) {
        *state = alarm_state(data);
        cJSON_Delete(data);
        return *state == STATE_UNKNOWN ? (shim_error){502, "alarm_state_unknown"} : ok;
    }
    const cJSON *list = item(data, "smartplugs");
    const cJSON *value = cJSON_GetArraySize(list) == 1 ? find_plug(list, plug->id) : NULL;
    *state = plug_state(value);
    if (result && value) *result = cJSON_Duplicate(value, true);
    cJSON_Delete(data);
    if (!value) return (shim_error){502, "plug_unavailable"};
    return *state == STATE_UNKNOWN ? (shim_error){502, "plug_state_unknown"} : ok;
}

static bool set_pending(verisure_site *site, const char *id, int64_t until)
{
    cloud_io *io = &site->account->io;
    return io->pending(io->context, site->policy->installation, id, &until, true);
}

static shim_error confirm_arm(verisure_site *site, const char *transaction, device_state target)
{
    cloud_account *account = site->account;
    int64_t deadline = account->io.monotonic(account->io.context) + 18;
    while (account->io.monotonic(account->io.context) < deadline) {
        account->io.delay(account->io.context, 1000);
        cJSON *variables;
        cJSON *entry = operation("pollArmState", arm_poll_query, site->policy->installation, &variables);
        cJSON_AddStringToObject(variables, "transactionId", transaction);
        cJSON_AddStringToObject(variables, "futureState", shim_alarm_value(target));
        shim_error error;
        cJSON *reply = graph(account, single_operation(entry), false, &error);
        const cJSON *data = reply ? data_for(account, reply, 0, &error) : NULL;
        const cJSON *result = item(item(item(data, "installation"), "armStateChangePollResult"), "result");
        bool denied = equals(cJSON_GetStringValue(result), "DENIED") ||
                      equals(cJSON_GetStringValue(result), "REJECTED");
        bool confirmed = equals(cJSON_GetStringValue(result), "OK");
        bool pending = !result || cJSON_IsNull(result);
        cJSON_Delete(reply);
        if (error.status) break;
        if (denied) return rejected;
        if (confirmed) {
            device_state state;
            error = live_state(site, NULL, &state, NULL);
            if (!error.status && state == target) return ok;
            break;
        }
        if (!pending) break;
    }
    return (shim_error){502, "arm_command_unconfirmed"};
}

static shim_error confirm_plug(verisure_site *site, const shim_plug *plug, device_state target)
{
    cloud_io *io = &site->account->io;
    for (unsigned i = 0; i < 4; ++i) {
        io->delay(io->context, 1000);
        device_state state;
        shim_error error = live_state(site, plug, &state, NULL);
        if (error.status) break;
        if (state == target) return ok;
    }
    return (shim_error){502, "plug_command_unconfirmed"};
}

shim_error verisure_execute(verisure_site *site, shim_request request, const char *pin,
                            cJSON **result, bool *submitted)
{
    *submitted = false;
    cloud_account *account = site->account;
    const shim_policy *policy = site->policy;
    const bool alarm = request.route == ROUTE_ALARM || request.route == ROUTE_ARM;
    const bool write = request.route == ROUTE_ARM || request.route == ROUTE_PLUG_ON ||
                       request.route == ROUTE_PLUG_OFF;
    const shim_plug *plug = alarm ? NULL : &policy->plugs[request.plug];
    if (write && (alarm ? !policy->arm : request.route == ROUTE_PLUG_ON ? !plug->on : !plug->off)) {
        return (shim_error){403, "policy_denied"};
    }
    if (write && alarm && !shim_pin_valid(policy->prompt_pin ? pin : policy->arm_pin)) {
        return (shim_error){400, "arm_pin_required"};
    }
    shim_error error = prepare(account);
    if (error.status) return error;
    device_state state;
    cJSON *record = NULL;
    error = live_state(site, plug, &state, write && plug ? &record : NULL);
    if (error.status) {
        cJSON_Delete(record);
        return error;
    }
    if (!write) {
        *result = shim_value(state, false, false);
        return ok;
    }
    if (plug && !plug_matches(record, &site->approvals[request.plug])) {
        bool safe = cJSON_IsFalse(item(record, "isHazardous"));
        cJSON_Delete(record);
        return (shim_error){403, safe ? "plug_identity_unverified" : "plug_write_safety_unverified"};
    }
    cJSON_Delete(record);
    const char *id = plug ? plug->id : NULL;
    size_t pending_index = plug ? request.plug : MAX_PLUGS;
    const bool away = equals(policy->arm_mode, "away");
    device_state target = alarm ? (away ? STATE_AWAY : STATE_HOME) :
                                  (request.route == ROUTE_PLUG_ON ? STATE_ON : STATE_OFF);
    int64_t now = account->io.monotonic(account->io.context);
    if (!pending_ready(site, id, pending_index)) return (shim_error){409, "awaiting_reconciliation"};
    if (state == target) {
        *result = shim_value(state, true, false);
        return ok;
    }
    if (alarm && state != STATE_DISARMED) return (shim_error){409, "alarm_not_disarmed"};
    int64_t *cooldown = alarm ? &site->next_arm : &site->next_plug[request.plug];
    if (now < *cooldown) return (shim_error){429, alarm ? "arm_cooldown" : "plug_cooldown"};
    if (!set_pending(site, id, account->io.clock(account->io.context) + 120)) return storage_error;
    site->pending_until[pending_index] = now + 120;
    *cooldown = now + (alarm ? 60 : 15);
    *submitted = true;

    cJSON *variables;
    cJSON *entry = alarm ? operation(away ? "armAway" : "armHome",
        away ? arm_away_mutation : arm_home_mutation, policy->installation, &variables) :
        operation("UpdateState", plug_mutation, policy->installation, &variables);
    if (alarm) {
        cJSON_AddStringToObject(variables, "code", policy->prompt_pin ? pin : policy->arm_pin);
        cJSON_AddBoolToObject(variables, "forceArm", false);
    } else {
        cJSON_AddStringToObject(variables, "deviceLabel", plug->id);
        cJSON_AddBoolToObject(variables, "state", target == STATE_ON);
    }
    cJSON *reply = graph(account, single_operation(entry), true, &error);
    if (reply && alarm) {
        const cJSON *data = item(cJSON_GetArrayItem(reply, 0), "data");
        const char *transaction = string_at(data, away ? "armStateArmAway" : "armStateArmHome");
        error = transaction && *transaction ? confirm_arm(site, transaction, target) :
                                               (shim_error){502, "arm_command_unconfirmed"};
    } else if (reply) {
        const cJSON *data = data_for(account, reply, 0, &error);
        const cJSON *accepted = item(data, "SmartPlugSetState");
        if (cJSON_IsFalse(accepted)) error = rejected;
        else if (accepted) error = confirm_plug(site, plug, target);
        else error = (shim_error){502, "plug_command_unconfirmed"};
    }
    cJSON_Delete(reply);
    if (!error.status || error.code == rejected.code) {
        if (!set_pending(site, id, 0)) return unconfirmed;
        site->pending_until[pending_index] = 0;
    }
    if (!error.status) *result = shim_value(target, true, true);
    return error;
}
