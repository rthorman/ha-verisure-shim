#include "shim.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef ESP_PLATFORM
#include "mbedtls/md.h"
#else
#include <openssl/hmac.h>
#endif

static const char *string_at(const cJSON *object, const char *key)
{
    return cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(object, key));
}

static bool alnum_ascii(char ch)
{
    return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9');
}

static bool name_valid(const char *value, size_t min, size_t max, const char *extra, bool lowercase)
{
    size_t length = value ? strlen(value) : 0;
    if (length < min || length > max) {
        return false;
    }
    for (size_t i = 0; i < length; ++i) {
        char ch = value[i];
        if ((!alnum_ascii(ch) && !strchr(extra, ch)) || (lowercase && ch >= 'A' && ch <= 'Z')) {
            return false;
        }
    }
    return true;
}

static bool alias_valid(const char *alias)
{
    return name_valid(alias, 1, 63, "-", true) && alnum_ascii(alias[0]);
}

static bool identifier_valid(const char *id, bool plug)
{
    if (name_valid(id, 1, 128, ":_.-", false) && alnum_ascii(id[0])) {
        return true;
    }
    if (!plug || !id || strlen(id) != 9 || id[4] != ' ') {
        return false;
    }
    for (size_t i = 0; i < 9; ++i) {
        if (i != 4 && !alnum_ascii(id[i])) {
            return false;
        }
    }
    return true;
}

bool shim_pin_valid(const char *pin)
{
    return pin && strlen(pin) >= 4 && strlen(pin) <= 8 && pin[strspn(pin, "0123456789")] == '\0';
}

static bool optional_flag(const cJSON *object, const char *key, bool *result)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(object, key);
    *result = cJSON_IsTrue(item);
    return !item || cJSON_IsBool(item);
}

static bool only_keys(const cJSON *object, const char *const *keys, size_t count)
{
    if (!cJSON_IsObject(object)) {
        return false;
    }
    const cJSON *item;
    cJSON_ArrayForEach(item, object) {
        size_t index = 0;
        while (index < count && strcmp(item->string, keys[index])) {
            ++index;
        }
        if (index == count || cJSON_GetObjectItemCaseSensitive(object, item->string) != item) {
            return false;
        }
    }
    return true;
}

static bool read_plugs(shim_policy *policy, const cJSON *plugs)
{
    if (!plugs) {
        return true;
    }
    if (!cJSON_IsObject(plugs) || cJSON_GetArraySize(plugs) > MAX_PLUGS) {
        return false;
    }
    const cJSON *entry;
    cJSON_ArrayForEach(entry, plugs) {
        const char *const keys[] = {"device_id", "allow_on", "allow_off"};
        shim_plug plug = {.alias = entry->string, .id = string_at(entry, "device_id")};
        if (!alias_valid(plug.alias) || !identifier_valid(plug.id, true) ||
            !only_keys(entry, keys, 3) || !optional_flag(entry, "allow_on", &plug.on) ||
            !optional_flag(entry, "allow_off", &plug.off)) {
            return false;
        }
        for (size_t i = 0; i < policy->plug_count; ++i) {
            if (!strcmp(policy->plugs[i].id, plug.id) || !strcmp(policy->plugs[i].alias, plug.alias)) {
                return false;
            }
        }
        policy->plugs[policy->plug_count++] = plug;
    }
    return true;
}

static bool read_site(shim_policy *policy, const cJSON *site)
{
    const char *const keys[] = {"installation", "token", "port", "plugs", "allow_arm",
                                "arm_pin", "arm_mode", "arm_pin_from_request", "telemetry"};
    if (!only_keys(site, keys, sizeof(keys) / sizeof(*keys))) {
        return false;
    }
    policy->installation = string_at(site, "installation");
    policy->token = string_at(site, "token");
    policy->arm_pin = string_at(site, "arm_pin");
    policy->arm_mode = string_at(site, "arm_mode");
    const cJSON *port = cJSON_GetObjectItemCaseSensitive(site, "port");
    if (!identifier_valid(policy->installation, false) ||
        !name_valid(policy->token, 43, 128, "_-", false) ||
        !cJSON_IsNumber(port) || port->valuedouble != port->valueint ||
        port->valueint < 1024 || port->valueint > 65535 ||
        !optional_flag(site, "allow_arm", &policy->arm) ||
        !optional_flag(site, "telemetry", &policy->telemetry) ||
        !optional_flag(site, "arm_pin_from_request", &policy->prompt_pin) ||
        (cJSON_GetObjectItemCaseSensitive(site, "arm_pin") && !policy->arm_pin) ||
        (cJSON_GetObjectItemCaseSensitive(site, "arm_mode") && !policy->arm_mode)) {
        return false;
    }
    policy->port = port->valueint;
    if (!policy->arm_mode) {
        policy->arm_mode = "away";
    }
    if (strcmp(policy->arm_mode, "away") && strcmp(policy->arm_mode, "home")) {
        return false;
    }
    bool stored_pin = policy->arm_pin && *policy->arm_pin;
    if (policy->prompt_pin ? !policy->arm || stored_pin :
        (policy->arm || stored_pin) && !shim_pin_valid(policy->arm_pin)) {
        return false;
    }
    return read_plugs(policy, cJSON_GetObjectItemCaseSensitive(site, "plugs"));
}

static bool nonempty(const char *value, size_t max)
{
    return value && *value && strlen(value) <= max;
}

static bool read_config(shim_config *config)
{
    const char *const keys[] = {"username", "password", "certificate", "private_key", "hostname", "sites", "display"};
    const cJSON *root = config->document;
    if (!only_keys(root, keys, 7) || !optional_flag(root, "display", &config->display)) {
        return false;
    }
    config->username = string_at(root, "username");
    config->password = string_at(root, "password");
    config->certificate = string_at(root, "certificate");
    config->private_key = string_at(root, "private_key");
    config->hostname = string_at(root, "hostname");
    const cJSON *sites = cJSON_GetObjectItemCaseSensitive(root, "sites");
    if (!nonempty(config->username, 254) || strchr(config->username, ':') ||
        !nonempty(config->password, 512) || !nonempty(config->certificate, 12288) ||
        !nonempty(config->private_key, 8192) || !alias_valid(config->hostname) ||
        !cJSON_IsArray(sites) || cJSON_GetArraySize(sites) < 1 || cJSON_GetArraySize(sites) > MAX_SITES) {
        return false;
    }
    const cJSON *site;
    cJSON_ArrayForEach(site, sites) {
        shim_policy *policy = &config->sites[config->site_count];
        if (!read_site(policy, site)) {
            return false;
        }
        for (size_t i = 0; i < config->site_count; ++i) {
            const shim_policy *previous = &config->sites[i];
            if (previous->port == policy->port || !strcmp(previous->token, policy->token) ||
                !strcmp(previous->installation, policy->installation)) {
                return false;
            }
        }
        ++config->site_count;
    }
    return true;
}

bool shim_config_parse(shim_config *config, const char *json, size_t length)
{
    *config = (shim_config){0};
    if (!length || length > MAX_CONFIG || json[length - 1] || memchr(json, 0, length - 1) ||
        strstr(json, "\\u0000")) {
        return false;
    }
    config->document = cJSON_ParseWithLengthOpts(json, length, NULL, true);
    if (!read_config(config)) {
        shim_config_destroy(config);
        return false;
    }
    return true;
}

void shim_config_destroy(shim_config *config)
{
    cJSON_Delete(config->document);
    *config = (shim_config){0};
}

static int compare_plug_alias(const void *first, const void *second)
{
    const shim_plug *const *a = first;
    const shim_plug *const *b = second;
    return strcmp((*a)->alias, (*b)->alias);
}

void shim_revision(const shim_policy *policy, char revision[REVISION_SIZE])
{
    revision[0] = 0;
    cJSON *description = cJSON_CreateArray();
    if (!description ||
        !cJSON_AddItemToArray(description, cJSON_CreateString(policy->installation)) ||
        !cJSON_AddItemToArray(description, cJSON_CreateBool(policy->arm)) ||
        !cJSON_AddItemToArray(description, cJSON_CreateString(policy->arm_mode))) {
        cJSON_Delete(description);
        return;
    }
    cJSON *plugs = cJSON_CreateArray();
    if (!cJSON_AddItemToArray(description, plugs)) {
        cJSON_Delete(plugs);
        cJSON_Delete(description);
        return;
    }
    const shim_plug *ordered[MAX_PLUGS];
    for (size_t i = 0; i < policy->plug_count; ++i) {
        ordered[i] = &policy->plugs[i];
    }
    qsort(ordered, policy->plug_count, sizeof(*ordered), compare_plug_alias);
    for (size_t i = 0; i < policy->plug_count; ++i) {
        const shim_plug *plug = ordered[i];
        cJSON *entry = cJSON_CreateArray();
        if (!cJSON_AddItemToArray(plugs, entry) ||
            !cJSON_AddItemToArray(entry, cJSON_CreateString(plug->alias)) ||
            !cJSON_AddItemToArray(entry, cJSON_CreateString(plug->id)) ||
            !cJSON_AddItemToArray(entry, cJSON_CreateBool(plug->on)) ||
            !cJSON_AddItemToArray(entry, cJSON_CreateBool(plug->off))) {
            cJSON_Delete(description);
            return;
        }
    }
    if (policy->prompt_pin &&
        !cJSON_AddItemToArray(description, cJSON_CreateString("arm_pin_from_request"))) {
        cJSON_Delete(description);
        return;
    }
    char *serialized = cJSON_PrintUnformatted(description);
    cJSON_Delete(description);
    if (!serialized) {
        return;
    }
    char key[TOKEN_SIZE + 7];
    snprintf(key, sizeof(key), "Bearer %s", policy->token);
    unsigned char digest[32];
#ifdef ESP_PLATFORM
    bool ok = mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                              (const unsigned char *)key, strlen(key),
                              (const unsigned char *)serialized, strlen(serialized), digest) == 0;
#else
    bool ok = HMAC(EVP_sha256(), key, (int)strlen(key), (const unsigned char *)serialized,
                   strlen(serialized), digest, NULL) != NULL;
#endif
    cJSON_free(serialized);
    if (ok) {
        for (size_t i = 0; i < sizeof(digest); ++i) {
            snprintf(revision + i * 2, 3, "%02x", digest[i]);
        }
    }
}

bool shim_authorized(const char *authorization, const char *token)
{
    static const char prefix[] = "Bearer ";
    if (!authorization || strlen(authorization) != sizeof(prefix) - 1 + strlen(token) ||
        strncmp(authorization, prefix, sizeof(prefix) - 1)) {
        return false;
    }
    unsigned char mismatch = 0;
    for (size_t i = 0; token[i]; ++i) {
        mismatch |= (unsigned char)token[i] ^ (unsigned char)authorization[i + sizeof(prefix) - 1];
    }
    return mismatch == 0;
}

shim_request shim_route_for(const shim_policy *policy, const char *path, bool post)
{
    if (!post) {
        if (!strcmp(path, "/v1/capabilities")) return (shim_request){ROUTE_CAPABILITIES, 0};
        if (!strcmp(path, "/v1/state")) return (shim_request){ROUTE_STATE, 0};
        if (!strcmp(path, "/v1/alarm")) return (shim_request){ROUTE_ALARM, 0};
    } else if (policy->arm && !strcmp(path, "/v1/alarm/arm")) {
        return (shim_request){ROUTE_ARM, 0};
    }
    static const char prefix[] = "/v1/plugs/";
    if (strncmp(path, prefix, sizeof(prefix) - 1)) {
        return (shim_request){0};
    }
    const char *name = path + sizeof(prefix) - 1;
    const size_t alias_length = strcspn(name, "/");
    for (size_t i = 0; i < policy->plug_count; ++i) {
        const shim_plug *plug = &policy->plugs[i];
        if (strlen(plug->alias) != alias_length || strncmp(name, plug->alias, alias_length)) {
            continue;
        }
        const char *suffix = name + alias_length;
        if (!post && !*suffix) return (shim_request){ROUTE_PLUG, i};
        if (post && plug->on && !strcmp(suffix, "/on")) return (shim_request){ROUTE_PLUG_ON, i};
        if (post && plug->off && !strcmp(suffix, "/off")) return (shim_request){ROUTE_PLUG_OFF, i};
        break;
    }
    return (shim_request){0};
}

const char *shim_alarm_value(device_state state)
{
    switch (state) {
    case STATE_DISARMED: return "DISARMED";
    case STATE_HOME: return "ARMED_HOME";
    case STATE_AWAY: return "ARMED_AWAY";
    default: return NULL;
    }
}

cJSON *shim_capabilities(const shim_policy *policy, const char *revision)
{
    cJSON *value = cJSON_CreateObject();
    cJSON_AddNumberToObject(value, "version", 1);
    cJSON_AddStringToObject(value, "server_version", SHIM_VERSION);
    cJSON_AddBoolToObject(value, "cached_state", true);
    cJSON_AddStringToObject(value, "policy_revision", revision);
    cJSON *alarm = cJSON_AddObjectToObject(value, "alarm");
    cJSON_AddStringToObject(alarm, "state_type", "arm_state");
    if (policy->arm) {
        cJSON_AddStringToObject(alarm, "arm_mode", policy->arm_mode);
        if (policy->prompt_pin) cJSON_AddBoolToObject(alarm, "pin_required", true);
    } else {
        cJSON_AddNullToObject(alarm, "arm_mode");
    }
    cJSON *plugs = cJSON_AddObjectToObject(value, "plugs");
    for (size_t i = 0; i < policy->plug_count; ++i) {
        const shim_plug *plug = &policy->plugs[i];
        cJSON *item = cJSON_AddObjectToObject(plugs, plug->alias);
        cJSON_AddStringToObject(item, "state_type", "boolean");
        cJSON_AddBoolToObject(item, "on", plug->on);
        cJSON_AddBoolToObject(item, "off", plug->off);
    }
    return value;
}

static cJSON *state_value(device_state state)
{
    if (state == STATE_UNKNOWN) return cJSON_CreateNull();
    if (state == STATE_ON || state == STATE_OFF) return cJSON_CreateBool(state == STATE_ON);
    return cJSON_CreateString(shim_alarm_value(state));
}

static cJSON *observation_json(observation item, int64_t now)
{
    cJSON *value = cJSON_CreateObject();
    bool fresh = item.observed_at > 0 && now - item.observed_at <= 90 && item.observed_at - now <= 5;
    cJSON_AddStringToObject(value, "availability", !fresh ? "unavailable" :
                           item.state == STATE_UNKNOWN ? "unknown" : "available");
    cJSON_AddItemToObject(value, "state", state_value(fresh ? item.state : STATE_UNKNOWN));
    cJSON_AddItemToObject(value, "observed_at",
                          fresh ? cJSON_CreateNumber((double)item.observed_at) : cJSON_CreateNull());
    cJSON_AddBoolToObject(value, "write_ready", fresh && item.state != STATE_UNKNOWN && item.write_ready);
    return value;
}

cJSON *shim_state(const shim_policy *policy, const shim_snapshot *snapshot, int64_t now)
{
    cJSON *value = cJSON_CreateObject();
    cJSON_AddNumberToObject(value, "version", 1);
    cJSON_AddNullToObject(value, "retry_after");
    cJSON_AddItemToObject(value, "alarm", observation_json(snapshot->alarm, now));
    cJSON *plugs = cJSON_AddObjectToObject(value, "plugs");
    for (size_t i = 0; i < policy->plug_count; ++i) {
        cJSON_AddItemToObject(plugs, policy->plugs[i].alias, observation_json(snapshot->plugs[i], now));
    }
    return value;
}

void shim_suspend_writes(shim_snapshot *snapshot)
{
    snapshot->alarm.write_ready = false;
    for (size_t i = 0; i < MAX_PLUGS; ++i) snapshot->plugs[i].write_ready = false;
}

/* The route and target have already been checked against this site's policy. */
static observation *write_target(shim_snapshot *snapshot, shim_request request)
{
    return request.route == ROUTE_ARM ? &snapshot->alarm : &snapshot->plugs[request.plug];
}

observation shim_write_begin(shim_snapshot *snapshot, shim_request request)
{
    observation *target = write_target(snapshot, request);
    observation prior = *target;
    target->write_ready = false;
    return prior;
}

void shim_write_submitted(shim_snapshot *snapshot, shim_request request)
{
    /* A submitted command may change the state even if the reply is lost. */
    *write_target(snapshot, request) = (observation){0};
}

static device_state confirmed_state(shim_request request, const cJSON *result)
{
    if (!cJSON_IsBool(cJSON_GetObjectItemCaseSensitive(result, "changed"))) return STATE_UNKNOWN;
    if (request.route == ROUTE_ARM) {
        const char *state = string_at(result, "state");
        if (state && !strcmp(state, "ARMED_HOME")) return STATE_HOME;
        if (state && !strcmp(state, "ARMED_AWAY")) return STATE_AWAY;
    } else {
        const cJSON *on = cJSON_GetObjectItemCaseSensitive(result, "on");
        if (request.route == ROUTE_PLUG_ON && cJSON_IsTrue(on)) return STATE_ON;
        if (request.route == ROUTE_PLUG_OFF && cJSON_IsFalse(on)) return STATE_OFF;
    }
    return STATE_UNKNOWN;
}

void shim_write_finish(shim_snapshot *snapshot, shim_request request, observation prior,
                       shim_error error, bool submitted, const cJSON *result, int64_t now, bool pending)
{
    observation *target = write_target(snapshot, request);
    if (!error.status) {
        device_state state = confirmed_state(request, result);
        *target = state == STATE_UNKNOWN ? (observation){0} : (observation){state, now, !pending};
        return;
    }
    bool rejected = !strcmp(error.code, "provider_rejected");
    if (submitted && !rejected) {
        *target = (observation){0};
        return;
    }
    /* Preserve the original timestamp. A failed preflight requires another
       qualified observation before HA may offer the control again. */
    bool restore = rejected || !strcmp(error.code, "incomplete_request") ||
                   !strcmp(error.code, "arm_cooldown") || !strcmp(error.code, "plug_cooldown");
    *target = prior;
    target->write_ready = prior.write_ready && restore && !pending;
}

cJSON *shim_value(device_state state, bool command, bool changed)
{
    cJSON *value = cJSON_CreateObject();
    cJSON_AddItemToObject(value, state == STATE_ON || state == STATE_OFF ? "on" : "state", state_value(state));
    if (command) cJSON_AddBoolToObject(value, "changed", changed);
    return value;
}

cJSON *shim_error_json(const char *code)
{
    cJSON *value = cJSON_CreateObject();
    cJSON_AddStringToObject(value, "error", code);
    return value;
}
