#include "transport.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include "esp_crt_bundle.h"
#include "esp_http_client.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "mbedtls/md.h"

#define MAX_REPLY (256 * 1024)

static const char *const origins[] = {
    "https://automation01.verisure.com", "https://automation02.verisure.com",
};

typedef struct {
    cloud_response response;
    size_t length;
    size_t capacity;
    unsigned origin;
    cloud_cookie *captured;
    bool failed;
    bool too_large;
} transfer;

static bool cookie_string(const char *text, bool name)
{
    if (!text || !*text) return false;
    for (; *text; ++text) {
        unsigned char ch = *text;
        if (ch <= 32 || ch >= 127 || strchr(name ? "()<>@,;:\\\"/[]?={}" : "\";,\\", ch)) return false;
    }
    return true;
}

static void set_cookie(transfer *state, const char *header)
{
    const char *end = strchr(header, ';');
    if (!end) end = header + strlen(header);
    const char *equals = memchr(header, '=', (size_t)(end - header));
    if (!equals || equals == header || equals - header >= sizeof(((cloud_cookie *)0)->name) ||
        end - equals - 1 >= sizeof(((cloud_cookie *)0)->value)) {
        return;
    }
    cloud_cookie candidate = {.origins = 1U << state->origin};
    memcpy(candidate.name, header, (size_t)(equals - header));
    memcpy(candidate.value, equals + 1, (size_t)(end - equals - 1));
    if (!cookie_string(candidate.name, true) ||
        (*candidate.value && !cookie_string(candidate.value, false))) {
        return;
    }
    for (const char *attribute = *end ? end + 1 : end; *attribute;) {
        attribute += strspn(attribute, " \t");
        size_t length = strcspn(attribute, ";");
        if (length == 9 && !strncasecmp(attribute, "max-age=0", length)) candidate.value[0] = 0;
        if (length > 7 && !strncasecmp(attribute, "domain=", 7)) {
            const char *domain = attribute + 7;
            if (*domain == '.') ++domain;
            size_t domain_length = (size_t)(attribute + length - domain);
            if (domain_length == strlen("verisure.com") && !strncasecmp(domain, "verisure.com", domain_length)) {
                candidate.origins = 3;
            } else {
                const char *host = origins[state->origin] + strlen("https://");
                if (domain_length != strlen(host) || strncasecmp(domain, host, domain_length)) return;
            }
        }
        attribute += length;
        if (*attribute) ++attribute;
    }
    cloud_cookie *available = NULL;
    for (size_t i = 0; i < MAX_COOKIES; ++i) {
        cloud_cookie *stored = &state->captured[i];
        if (!stored->name[0] && !available) available = stored;
        if (!strcmp(stored->name, candidate.name) && stored->origins == candidate.origins) {
            available = stored;
            break;
        }
    }
    if (available) *available = candidate.value[0] ? candidate : (cloud_cookie){0};
    else if (candidate.value[0]) state->failed = true;
}

static unsigned retry_after(const char *value)
{
    /* Zero is reserved for absent or invalid Retry-After headers. */
    if (*value && strlen(value) <= 9 && !value[strspn(value, "0123456789")]) {
        unsigned seconds = (unsigned)strtoul(value, NULL, 10);
        return seconds ? seconds : 1;
    }
    /* The board keeps its local clock in UTC. Handle IMF-fixdate headers. */
    struct tm when = {0};
    const char *end = strptime(value, "%a, %d %b %Y %H:%M:%S GMT", &when);
    if (!end || *end) return 0;
    int64_t seconds = mktime(&when) - time(NULL);
    if (seconds <= 0) return 1;
    return seconds > 999999999 ? 999999999 : (unsigned)seconds;
}

static esp_err_t on_event(esp_http_client_event_t *event)
{
    transfer *state = event->user_data;
    if (event->event_id == HTTP_EVENT_ON_HEADER) {
        if (state->captured && !strcasecmp(event->header_key, "Set-Cookie")) {
            set_cookie(state, event->header_value);
        } else if (!strcasecmp(event->header_key, "Retry-After")) {
            state->response.retry_after = retry_after(event->header_value);
        } else if (!strcasecmp(event->header_key, "Content-Encoding") &&
                   strcasecmp(event->header_value, "identity")) {
            state->failed = true;
        }
    } else if (event->event_id == HTTP_EVENT_ON_DATA) {
        size_t needed = state->length + (size_t)event->data_len + 1;
        if (needed > MAX_REPLY + 1) state->failed = state->too_large = true;
        if (!state->failed && needed > state->capacity) {
            size_t capacity = state->capacity ? state->capacity * 2 : 2048;
            if (capacity < needed) capacity = needed;
            if (capacity > MAX_REPLY + 1) capacity = MAX_REPLY + 1;
            char *enlarged = realloc(state->response.body, capacity);
            if (!enlarged) state->failed = true;
            else {
                state->response.body = enlarged;
                state->capacity = capacity;
            }
        }
        if (!state->failed) {
            memcpy(state->response.body + state->length, event->data, (size_t)event->data_len);
            state->length += (size_t)event->data_len;
            state->response.body[state->length] = 0;
        }
    }
    return state->failed ? ESP_FAIL : ESP_OK;
}

static char *cookie_header(board_transport *transport, unsigned origin, cookie_filter filter)
{
    char *header = calloc(1, MAX_COOKIES * (sizeof(cloud_cookie) + 2));
    if (!header) return NULL;
    if (filter == COOKIE_NONE) return header;
    cloud_cookie *cookies = transport->staging ? transport->staged : transport->cookies;
    char *position = header;
    for (size_t i = 0; i < MAX_COOKIES; ++i) {
        const cloud_cookie *cookie = &cookies[i];
        if (!(cookie->origins & (1U << origin)) || !cookie->value[0] ||
            (filter == COOKIE_TRUST && strncmp(cookie->name, "vs-trust", 8)) ||
            (filter == COOKIE_REFRESH && strcmp(cookie->name, "vid") && strcmp(cookie->name, "vs-refresh"))) {
            continue;
        }
        position += sprintf(position, "%s%s=%s", position == header ? "" : "; ", cookie->name, cookie->value);
    }
    return header;
}

static int timeout_ms(int64_t deadline, int cap)
{
    int64_t left = deadline - esp_timer_get_time() / 1000;
    return left <= 0 ? 0 : left < cap ? (int)left : cap;
}

static bool limit_socket(esp_http_client_handle_t client, int64_t deadline, int cap)
{
    int timeout = timeout_ms(deadline, cap);
    return timeout && esp_http_client_set_timeout_ms(client, timeout) == ESP_OK;
}

static cloud_response request(void *context, unsigned origin, const char *path, bool post,
                              bool credentials, cookie_filter filter, bool capture, const char *json,
                              int64_t deadline_ms)
{
    board_transport *transport = context;
    int timeout = timeout_ms(deadline_ms, 5000);
    if (!timeout) return (cloud_response){0};
    char url[128];
    snprintf(url, sizeof(url), "%s%s", origins[origin], path);
    char *cookies = cookie_header(transport, origin, filter);
    if (!cookies) return (cloud_response){0};

    transfer state = {.origin = origin, .captured = capture && transport->staging ? transport->staged : NULL};
    esp_http_client_config_t options = {
        .url = url, .method = post ? HTTP_METHOD_POST : HTTP_METHOD_GET,
        .username = credentials ? transport->config->username : NULL,
        .password = credentials ? transport->config->password : NULL,
        .auth_type = credentials ? HTTP_AUTH_TYPE_BASIC : HTTP_AUTH_TYPE_NONE,
        .crt_bundle_attach = esp_crt_bundle_attach,
        .disable_auto_redirect = true, .max_authorization_retries = -1,
        .timeout_ms = timeout, .event_handler = on_event, .user_data = &state,
    };
    esp_http_client_handle_t client = esp_http_client_init(&options);
    if (client) {
        esp_err_t setup = esp_http_client_set_header(client, "APPLICATION_ID", "PS_PYTHON");
        setup |= esp_http_client_set_header(client, "Accept", "application/json");
        setup |= esp_http_client_set_header(client, "Accept-Encoding", "identity");
        if (*cookies) setup |= esp_http_client_set_header(client, "Cookie", cookies);
        int length = json ? (int)strlen(json) : 0;
        if (json) setup |= esp_http_client_set_header(client, "Content-Type", "application/json");
        /* The high-level perform API can resend authentication. Use one
           open/write sequence, with the remaining budget at each step. */
        bool opened = setup == ESP_OK && esp_http_client_open(client, length) == ESP_OK;
        bool sent = opened && (!length || (limit_socket(client, deadline_ms, 5000) &&
                                           esp_http_client_write(client, json, length) == length));
        int64_t expected = sent && limit_socket(client, deadline_ms, 15000) ?
                           esp_http_client_fetch_headers(client) : -1;
        if (expected >= 0) {
            int status = esp_http_client_get_status_code(client);
            if (status == 429 || (status == 503 && state.response.retry_after)) {
                state.response.status = status;
            } else if (expected > MAX_REPLY || state.too_large) {
                state.response.status = CLOUD_TOO_LARGE;
            } else {
                char drain[64];
                while (!state.failed && !esp_http_client_is_complete_data_received(client)) {
                    if (!limit_socket(client, deadline_ms, 2000) ||
                        esp_http_client_read(client, drain, sizeof(drain)) <= 0) break;
                }
                if (state.too_large) state.response.status = CLOUD_TOO_LARGE;
                else if (state.failed || (state.response.body && memchr(state.response.body, 0, state.length))) {
                    state.response.status = CLOUD_INVALID;
                } else if (timeout_ms(deadline_ms, 1) && esp_http_client_is_complete_data_received(client)) {
                    state.response.status = status;
                } else if (status >= 300 && status < 500) {
                    /* A truncated denial cannot prove rejection or justify failover. */
                    state.response.status = CLOUD_INVALID;
                }
            }
        }
        if (state.response.status <= 0) {
            free(state.response.body);
            state.response.body = NULL;
        }
        esp_http_client_cleanup(client);
    }
    memset(cookies, 0, strlen(cookies));
    free(cookies);
    return state.response;
}

bool board_restore_session(board_transport *transport)
{
    size_t length = sizeof(transport->cookies);
    if (nvs_get_blob(transport->nvs, "cloud_session", transport->cookies, &length) != ESP_OK ||
        length != sizeof(transport->cookies)) {
        memset(transport->cookies, 0, sizeof(transport->cookies));
        return false;
    }
    for (size_t i = 0; i < MAX_COOKIES; ++i) {
        cloud_cookie *cookie = &transport->cookies[i];
        if (cookie->origins > 3 || !memchr(cookie->name, 0, sizeof(cookie->name)) ||
            !memchr(cookie->value, 0, sizeof(cookie->value)) ||
            (cookie->origins && (!cookie_string(cookie->name, true) || !cookie_string(cookie->value, false)))) {
            memset(transport->cookies, 0, sizeof(transport->cookies));
            return false;
        }
    }
    return true;
}

static bool stage(void *context, bool enroll)
{
    board_transport *transport = context;
    if (transport->staging) return false;
    if (enroll) memset(transport->staged, 0, sizeof(transport->staged));
    else memcpy(transport->staged, transport->cookies, sizeof(transport->staged));
    transport->staging = true;
    return true;
}

static bool finish(void *context, bool commit)
{
    board_transport *transport = context;
    bool success = true;
    if (commit && memcmp(transport->cookies, transport->staged, sizeof(transport->cookies))) {
        success = nvs_set_blob(transport->nvs, "cloud_session", transport->staged, sizeof(transport->staged)) == ESP_OK &&
                  nvs_commit(transport->nvs) == ESP_OK;
        if (success) memcpy(transport->cookies, transport->staged, sizeof(transport->cookies));
    }
    memset(transport->staged, 0, sizeof(transport->staged));
    transport->staging = false;
    return success;
}

bool board_key(char output[16], char prefix, const char *installation, const char *device)
{
    char input[260];
    int length = snprintf(input, sizeof(input), "%s/%s", installation, device ? device : "");
    unsigned char digest[32];
    if (length < 0 || (size_t)length >= sizeof(input) ||
        mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                   (const unsigned char *)input, (size_t)length, digest)) {
        return false;
    }
    output[0] = prefix;
    for (size_t i = 0; i < 7; ++i) snprintf(output + 1 + i * 2, 3, "%02x", digest[i]);
    return true;
}

static bool pending(void *context, const char *installation, const char *id,
                    int64_t *deadline, bool save)
{
    board_transport *transport = context;
    char key[16];
    if (!board_key(key, 'p', installation, id)) return false;
    if (save) {
        esp_err_t error = *deadline ? nvs_set_i64(transport->nvs, key, *deadline) :
                                     nvs_erase_key(transport->nvs, key);
        return (error == ESP_OK || (!*deadline && error == ESP_ERR_NVS_NOT_FOUND)) &&
               nvs_commit(transport->nvs) == ESP_OK;
    }
    esp_err_t error = nvs_get_i64(transport->nvs, key, deadline);
    if (error == ESP_ERR_NVS_NOT_FOUND) *deadline = 0;
    return error == ESP_OK || error == ESP_ERR_NVS_NOT_FOUND;
}

static int64_t clock_seconds(void *context)
{
    return time(NULL);
}

static int64_t monotonic_seconds(void *context)
{
    (void)context;
    return esp_timer_get_time() / 1000000;
}

static void delay_ms(void *context, unsigned ms)
{
    vTaskDelay(pdMS_TO_TICKS(ms));
}

cloud_io board_cloud_io(board_transport *transport)
{
    return (cloud_io){transport, request, stage, finish, clock_seconds, monotonic_seconds, delay_ms, pending};
}
