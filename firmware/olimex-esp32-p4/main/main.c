#include "shim.h"
#include "panel.h"
#include "panel_settings.h"
#include "telemetry.h"
#include "transport.h"
#include "verisure.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "driver/usb_serial_jtag.h"
#include "esp_check.h"
#include "esp_efuse.h"
#include "esp_eth.h"
#include "esp_eth_mac_esp.h"
#include "esp_event.h"
#include "esp_https_server.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_netif_sntp.h"
#include "esp_random.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "mbedtls/md.h"
#include "mbedtls/pk.h"
#include "mbedtls/x509_crt.h"
#include "nvs_flash.h"

#define HAS_IP BIT0
#define CLOCK_SET BIT1

#if !CONFIG_NVS_ENCRYPTION || !CONFIG_NVS_SEC_KEY_PROTECT_USING_HMAC || CONFIG_NVS_SEC_HMAC_EFUSE_KEY_ID != 0
#error "The USB provisioning profile requires HMAC-encrypted NVS using key block 0"
#endif

static const char *TAG = "verisure-shim";

typedef struct {
    verisure_site cloud;
    shim_snapshot snapshot;
    cJSON *sensors;
    char revision[REVISION_SIZE];
} site_service;

static shim_config settings;
static board_transport transport;
static cloud_account account;
static site_service services[MAX_SITES];
static nvs_handle_t state;
static SemaphoreHandle_t cloud_lock;
static SemaphoreHandle_t cache_lock;
static EventGroupHandle_t network;
static bool configured;
static panel_mode boot_panel_mode;
static atomic_uint poll_checks;

static bool clock_ready(void)
{
    return (xEventGroupGetBits(network) & (HAS_IP | CLOCK_SET)) == (HAS_IP | CLOCK_SET);
}

static void time_synced(struct timeval *unused)
{
    (void)unused;
    xEventGroupSetBits(network, CLOCK_SET);
}

static void network_event(void *context, esp_event_base_t base, int32_t event, void *data)
{
    (void)context;
    if (base == IP_EVENT && event == IP_EVENT_ETH_GOT_IP) {
        const ip_event_got_ip_t *ip = data;
        ESP_LOGI(TAG, "Ethernet IP " IPSTR, IP2STR(&ip->ip_info.ip));
        xEventGroupSetBits(network, HAS_IP);
    } else if ((base == ETH_EVENT && (event == ETHERNET_EVENT_DISCONNECTED || event == ETHERNET_EVENT_STOP)) ||
               (base == IP_EVENT && event == IP_EVENT_ETH_LOST_IP)) {
        xEventGroupClearBits(network, HAS_IP);
    }
}

static void start_ethernet(void)
{
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_config_t defaults = ESP_NETIF_DEFAULT_ETH();
    esp_netif_t *netif = esp_netif_new(&defaults);
    ESP_ERROR_CHECK(netif ? ESP_OK : ESP_ERR_NO_MEM);

    eth_mac_config_t mac_cfg = ETH_MAC_DEFAULT_CONFIG();
    eth_esp32_emac_config_t emac = ETH_ESP32_EMAC_DEFAULT_CONFIG();
    emac.smi_gpio.mdc_num = 31;
    emac.smi_gpio.mdio_num = 52;
    emac.clock_config.rmii.clock_mode = EMAC_CLK_EXT_IN;
    emac.clock_config.rmii.clock_gpio = 50;
    eth_phy_config_t phy_cfg = ETH_PHY_DEFAULT_CONFIG();
    phy_cfg.phy_addr = 1;
    phy_cfg.reset_gpio_num = 51;
    esp_eth_mac_t *mac = esp_eth_mac_new_esp32(&emac, &mac_cfg);
    esp_eth_phy_t *phy = esp_eth_phy_new_ip101(&phy_cfg);
    ESP_ERROR_CHECK(mac && phy ? ESP_OK : ESP_ERR_NO_MEM);
    esp_eth_config_t config = ETH_DEFAULT_CONFIG(mac, phy);
    esp_eth_handle_t ethernet = NULL;
    ESP_ERROR_CHECK(esp_eth_driver_install(&config, &ethernet));
    ESP_ERROR_CHECK(esp_netif_attach(netif, esp_eth_new_netif_glue(ethernet)));
    ESP_ERROR_CHECK(esp_netif_set_hostname(netif, settings.hostname));
    ESP_ERROR_CHECK(esp_event_handler_register(ETH_EVENT, ESP_EVENT_ANY_ID, network_event, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_ETH_GOT_IP, network_event, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_ETH_LOST_IP, network_event, NULL));

    esp_sntp_config_t sntp = ESP_NETIF_SNTP_DEFAULT_CONFIG("pool.ntp.org");
    sntp.sync_cb = time_synced;
    ESP_ERROR_CHECK(esp_netif_sntp_init(&sntp));
    ESP_ERROR_CHECK(esp_eth_start(ethernet));
}

static const char *status_line(int code)
{
    switch (code) {
    case 200: return "200 OK";
    case 400: return "400 Bad Request";
    case 401: return "401 Unauthorized";
    case 403: return "403 Forbidden";
    case 404: return "404 Not Found";
    case 409: return "409 Conflict";
    case 412: return "412 Precondition Failed";
    case 429: return "429 Too Many Requests";
    case 502: return "502 Bad Gateway";
    case 503: return "503 Service Unavailable";
    default: return "500 Internal Server Error";
    }
}

static esp_err_t json_response(httpd_req_t *req, shim_error error, cJSON *value)
{
    if (!value) {
        if (!error.status) error = (shim_error){500, "internal_error"};
        value = shim_error_json(error.code);
    }
    char *body = cJSON_PrintUnformatted(value);
    cJSON_Delete(value);
    if (!body) return httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, NULL);
    httpd_resp_set_status(req, status_line(error.status ? error.status : 200));
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    if (error.status == 401) httpd_resp_set_hdr(req, "WWW-Authenticate", "Bearer");
    if (error.status == 429 || error.status == 503) {
        httpd_resp_set_hdr(req, "Retry-After", !strcmp(error.code, "arm_cooldown") ? "60" : "30");
    }
    esp_err_t result = httpd_resp_sendstr(req, body);
    cJSON_free(body);
    return result;
}

static esp_err_t route(httpd_req_t *req)
{
    site_service *site = req->user_ctx;
    const shim_policy *policy = site->cloud.policy;
    const bool post = req->method == HTTP_POST;
    char auth[TOKEN_SIZE + 7];
    if (httpd_req_get_hdr_value_str(req, "Authorization", auth, sizeof(auth)) != ESP_OK ||
        !shim_authorized(auth, policy->token)) {
        return json_response(req, (shim_error){401, "unauthorized"}, NULL);
    }
    if (req->content_len || strchr(req->uri, '?') ||
        httpd_req_get_hdr_value_len(req, "Transfer-Encoding")) {
        return json_response(req, (shim_error){400, "request_must_have_no_parameters"}, NULL);
    }
    shim_request request = shim_route_for(policy, req->uri, post);
    if (!request.route) return json_response(req, (shim_error){404, "unknown_route"}, NULL);
    char pin[9] = {0};
    if (post) {
        char match[REVISION_SIZE + 2], expected[REVISION_SIZE + 2];
        snprintf(expected, sizeof(expected), "\"%s\"", site->revision);
        if (httpd_req_get_hdr_value_str(req, "If-Match", match, sizeof(match)) != ESP_OK ||
            strcmp(match, expected)) {
            return json_response(req, (shim_error){412, "policy_changed"}, NULL);
        }
    }
    if (post && request.route == ROUTE_ARM && policy->prompt_pin) {
        if (httpd_req_get_hdr_value_str(req, "X-Verisure-Arm-Pin", pin, sizeof(pin)) != ESP_OK ||
            !shim_pin_valid(pin)) {
            return json_response(req, (shim_error){400, "arm_pin_required"}, NULL);
        }
    } else if (httpd_req_get_hdr_value_len(req, "X-Verisure-Arm-Pin")) {
        return json_response(req, (shim_error){400, "request_must_have_no_parameters"}, NULL);
    }
    cJSON *result = NULL;
    shim_error error = {0};
    if (request.route == ROUTE_CAPABILITIES) {
        result = shim_capabilities(policy, site->revision);
    } else if (request.route == ROUTE_STATE) {
        xSemaphoreTake(cache_lock, portMAX_DELAY);
        shim_snapshot snapshot = site->snapshot;
        cJSON *sensors = cJSON_Duplicate(site->sensors, true);
        xSemaphoreGive(cache_lock);
        result = shim_state(policy, &snapshot, time(NULL));
        if (sensors && !cJSON_AddItemToObject(result, "sensors", sensors)) cJSON_Delete(sensors);
    } else if (!clock_ready()) {
        error = (shim_error){503, "verisure_unavailable"};
    } else if (xSemaphoreTake(cloud_lock, 0) != pdTRUE) {
        error = (shim_error){503, "busy"};
    } else {
        if (post) {
            xSemaphoreTake(cache_lock, portMAX_DELAY);
            observation *target = request.route == ROUTE_ARM ? &site->snapshot.alarm :
                                                              &site->snapshot.plugs[request.plug];
            *target = (observation){0};
            xSemaphoreGive(cache_lock);
        }
        bool submitted = false;
        error = verisure_execute(&site->cloud, request, pin, &result, &submitted);
        (void)submitted;
        if (post) {
            ESP_LOGI(TAG, "Write on port %u route %d result %s", (unsigned)policy->port,
                     (int)request.route, error.status ? error.code : "confirmed");
        }
        xSemaphoreGive(cloud_lock);
    }
    memset(pin, 0, sizeof(pin));
    return json_response(req, error, result);
}

static void start_https(size_t index)
{
    httpd_handle_t server = NULL;
    httpd_ssl_config_t options = HTTPD_SSL_CONFIG_DEFAULT();
    options.port_secure = settings.sites[index].port;
    options.httpd.ctrl_port = 32768 + index;
    options.httpd.max_open_sockets = 2;
    options.httpd.stack_size = 14336;
    options.httpd.recv_wait_timeout = 4;
    options.httpd.send_wait_timeout = 4;
    options.httpd.uri_match_fn = httpd_uri_match_wildcard;
    options.servercert = (const unsigned char *)settings.certificate;
    options.servercert_len = strlen(settings.certificate) + 1;
    options.prvtkey_pem = (const unsigned char *)settings.private_key;
    options.prvtkey_len = strlen(settings.private_key) + 1;
    ESP_ERROR_CHECK(httpd_ssl_start(&server, &options));
    httpd_uri_t handler = {.uri = "/*", .method = HTTP_GET, .handler = route, .user_ctx = &services[index]};
    ESP_ERROR_CHECK(httpd_register_uri_handler(server, &handler));
    handler.method = HTTP_POST;
    ESP_ERROR_CHECK(httpd_register_uri_handler(server, &handler));
}

static void poll(void *unused)
{
    (void)unused;
    for (;;) {
        xEventGroupWaitBits(network, HAS_IP | CLOCK_SET, pdFALSE, pdTRUE, portMAX_DELAY);
        for (size_t i = 0; i < settings.site_count && clock_ready(); ++i) {
            if (xSemaphoreTake(cloud_lock, pdMS_TO_TICKS(700)) != pdTRUE) continue;
            xSemaphoreTake(cache_lock, portMAX_DELAY);
            shim_snapshot snapshot = services[i].snapshot;
            xSemaphoreGive(cache_lock);
            shim_error error = verisure_poll(&services[i].cloud, &snapshot);
            atomic_fetch_add(&poll_checks, 1);
            if (error.status) {
                snapshot.alarm.write_ready = false;
                for (size_t p = 0; p < settings.sites[i].plug_count; ++p) snapshot.plugs[p].write_ready = false;
                ESP_LOGI(TAG, "Poll on port %u returned %s", (unsigned)settings.sites[i].port, error.code);
            }
            cJSON *sensors = NULL;
            if (settings.sites[i].telemetry && !error.status) {
                cJSON *raw = verisure_telemetry(&services[i].cloud);
                sensors = telemetry_project(settings.sites[i].installation, raw, time(NULL));
                cJSON_Delete(raw);
            }
            xSemaphoreTake(cache_lock, portMAX_DELAY);
            services[i].snapshot = snapshot;
            if (sensors) {
                cJSON_Delete(services[i].sensors);
                services[i].sensors = sensors;
            }
            xSemaphoreGive(cache_lock);
            xSemaphoreGive(cloud_lock);
        }
        vTaskDelay(pdMS_TO_TICKS(60000));
    }
}

static int random_bytes(void *context, unsigned char *output, size_t length)
{
    (void)context;
    esp_fill_random(output, length);
    return 0;
}

static bool check_certificate(shim_config *config)
{
    mbedtls_x509_crt chain;
    mbedtls_pk_context key;
    mbedtls_x509_crt_init(&chain);
    mbedtls_pk_init(&key);
    bool valid = mbedtls_x509_crt_parse(&chain, (const unsigned char *)config->certificate,
                                       strlen(config->certificate) + 1) == 0 &&
                 mbedtls_pk_parse_key(&key, (const unsigned char *)config->private_key,
                                      strlen(config->private_key) + 1, NULL, 0,
                                      random_bytes, NULL) == 0 &&
                 mbedtls_pk_check_pair(&chain.pk, &key, random_bytes, NULL) == 0;
    mbedtls_pk_free(&key);
    mbedtls_x509_crt_free(&chain);
    return valid;
}

static bool usb_read(void *data, size_t length)
{
    unsigned char *position = data;
    while (length) {
        int count = usb_serial_jtag_read_bytes(position, length, pdMS_TO_TICKS(3000));
        if (count < 1) return false;
        position += count;
        length -= (size_t)count;
    }
    return true;
}

static void usb_output(const char *text)
{
    /* A line prefix lets the local CLI ignore ESP-IDF boot and diagnostic output. */
    printf("SHIM %s\n", text);
    fflush(stdout);
}

static bool save_config(size_t length)
{
    if (length < 1 || length >= MAX_CONFIG) return false;
    char *text = calloc(length + 1, 1);
    shim_config *candidate = calloc(1, sizeof(*candidate));
    if (!text || !candidate) {
        free(text);
        free(candidate);
        return false;
    }
    bool valid = usb_read(text, length) && shim_config_parse(candidate, text, length + 1) &&
                 check_certificate(candidate);
    if (valid && xSemaphoreTake(cloud_lock, pdMS_TO_TICKS(1500)) == pdTRUE) {
        /* Erase a stale account session before making new credentials active. Keep pending writes. */
        esp_err_t result = nvs_erase_key(state, "cloud_session");
        valid = (result == ESP_OK || result == ESP_ERR_NVS_NOT_FOUND) && nvs_commit(state) == ESP_OK &&
                nvs_set_blob(state, "settings", text, length + 1) == ESP_OK && nvs_commit(state) == ESP_OK;
        if (!valid) xSemaphoreGive(cloud_lock);
    } else {
        valid = false;
    }
    shim_config_destroy(candidate);
    free(candidate);
    memset(text, 0, length);
    free(text);
    return valid;
}

typedef struct {
    char id[129];
    approved_device approval;
} stored_approval;

typedef struct {
    char revision[REVISION_SIZE];
    char username[255];
    stored_approval plugs[MAX_PLUGS];
} approvals_record;

static void restore_approval(site_service *site)
{
    const shim_policy *policy = site->cloud.policy;
    char key[16];
    if (!board_key(key, 'a', policy->installation, NULL)) return;
    size_t size = sizeof(approvals_record);
    approvals_record *saved = malloc(size);
    if (!saved) return;
    if (nvs_get_blob(state, key, saved, &size) == ESP_OK && size == sizeof(*saved) &&
        !memcmp(saved->revision, site->revision, REVISION_SIZE) &&
        memchr(saved->username, 0, sizeof(saved->username)) && !strcmp(saved->username, settings.username)) {
        for (size_t i = 0; i < policy->plug_count; ++i) {
            for (size_t j = 0; j < MAX_PLUGS; ++j) {
                const stored_approval *entry = &saved->plugs[j];
                if (memchr(entry->id, 0, sizeof(entry->id)) && !strcmp(entry->id, policy->plugs[i].id) &&
                    memchr(entry->approval.kind, 0, sizeof(entry->approval.kind)) &&
                    memchr(entry->approval.location, 0, sizeof(entry->approval.location))) {
                    site->cloud.approvals[i] = entry->approval;
                    break;
                }
            }
        }
    }
    free(saved);
}

static const cJSON *review_device(const cJSON *inventory, const char *id)
{
    const cJSON *found = NULL;
    const cJSON *row;
    cJSON_ArrayForEach(row, inventory) {
        const cJSON *device = cJSON_GetObjectItemCaseSensitive(row, "device");
        const char *label = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(device, "deviceLabel"));
        if (label && !strcmp(label, id)) {
            if (found) return NULL;
            found = row;
        }
    }
    return found;
}

static void inventory_command(site_service *site, const char *revision)
{
    shim_error error;
    cJSON *inventory = verisure_inventory(&site->cloud, &error);
    if (!inventory) {
        usb_output(error.code);
        return;
    }
    const shim_policy *policy = site->cloud.policy;
    cJSON *report = cJSON_CreateObject();
    cJSON *rows = cJSON_AddObjectToObject(report, "configured");
    approved_device approvals[MAX_PLUGS] = {0};
    bool complete = true;
    for (size_t i = 0; i < policy->plug_count; ++i) {
        const cJSON *entry = review_device(inventory, policy->plugs[i].id);
        const cJSON *device = cJSON_GetObjectItemCaseSensitive(entry, "device");
        const cJSON *kind = cJSON_GetObjectItemCaseSensitive(device, "__typename");
        const cJSON *area = cJSON_GetObjectItemCaseSensitive(device, "area");
        const cJSON *hazard = cJSON_GetObjectItemCaseSensitive(entry, "isHazardous");
        cJSON *row = cJSON_AddObjectToObject(rows, policy->plugs[i].alias);
        cJSON_AddStringToObject(row, "id", policy->plugs[i].id);
        cJSON_AddBoolToObject(row, "found", entry != NULL);
        cJSON_AddItemToObject(row, "kind", cJSON_IsString(kind) ? cJSON_Duplicate(kind, false) : cJSON_CreateNull());
        cJSON_AddItemToObject(row, "location", cJSON_IsString(area) ? cJSON_Duplicate(area, false) : cJSON_CreateNull());
        cJSON_AddItemToObject(row, "hazardous", cJSON_IsBool(hazard) ? cJSON_Duplicate(hazard, false) : cJSON_CreateNull());
        const char *kind_name = cJSON_GetStringValue(kind);
        const char *location = cJSON_GetStringValue(area);
        complete &= entry != NULL;
        if (entry && cJSON_IsFalse(hazard) && kind_name && *kind_name &&
            strlen(kind_name) < sizeof(approvals[i].kind) && (cJSON_IsNull(area) ||
            (location && strlen(location) < sizeof(approvals[i].location)))) {
            approvals[i].verified = true;
            approvals[i].location_null = cJSON_IsNull(area);
            strcpy(approvals[i].kind, kind_name);
            if (location) strcpy(approvals[i].location, location);
        }
    }
    cJSON_Delete(inventory);
    char *body = cJSON_PrintUnformatted(report);
    unsigned char digest[32];
    char expected[REVISION_SIZE];
    if (!body || mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                            (const unsigned char *)body, strlen(body), digest)) {
        cJSON_free(body);
        cJSON_Delete(report);
        usb_output("internal_error");
        return;
    }
    cJSON_free(body);
    for (size_t i = 0; i < sizeof(digest); ++i) snprintf(expected + i * 2, 3, "%02x", digest[i]);
    if (revision) {
        char key[16];
        approvals_record *saved = calloc(1, sizeof(*saved));
        bool persisted = false;
        if (saved && complete && !strcmp(revision, expected) &&
            board_key(key, 'a', policy->installation, NULL)) {
            memcpy(saved->revision, site->revision, REVISION_SIZE);
            strcpy(saved->username, settings.username);
            for (size_t i = 0; i < policy->plug_count; ++i) {
                strcpy(saved->plugs[i].id, policy->plugs[i].id);
                saved->plugs[i].approval = approvals[i];
            }
            persisted = nvs_set_blob(state, key, saved, sizeof(*saved)) == ESP_OK && nvs_commit(state) == ESP_OK;
        }
        free(saved);
        if (strcmp(revision, expected)) usb_output("inventory_changed");
        else if (!complete) usb_output("configured_devices_missing");
        else if (!persisted) usb_output("internal_error");
        else {
            memcpy(site->cloud.approvals, approvals, sizeof(approvals));
            usb_output("approved");
        }
    } else {
        cJSON_AddStringToObject(report, "revision", expected);
        char *response = cJSON_PrintUnformatted(report);
        usb_output(response ? response : "internal_error");
        cJSON_free(response);
    }
    cJSON_Delete(report);
}

static void usb_command(char *line)
{
    size_t length = 0;
    char tail;
    if (sscanf(line, "configure %zu%c", &length, &tail) == 1) {
        bool saved = save_config(length);
        usb_output(saved ? "configured" : "configuration_rejected");
        if (saved) {
            vTaskDelay(pdMS_TO_TICKS(250));
            esp_restart();
        }
        return;
    }
    if (!strcmp(line, "status")) {
        usb_output(!configured ? "unconfigured" : !clock_ready() ? "waiting_for_network_time" : "ready");
        return;
    }
    if (panel_usb_command(state, boot_panel_mode, line)) return;
    if (!configured || !clock_ready() || xSemaphoreTake(cloud_lock, 0) != pdTRUE) {
        usb_output("unavailable");
        return;
    }
    if (!strcmp(line, "enroll") || !strncmp(line, "mfa ", 4)) {
        shim_error error = verisure_enroll(&account, line[0] == 'm' ? line + 4 : NULL);
        usb_output(error.status ? error.code : "enrolled");
    } else {
        unsigned port;
        char revision[REVISION_SIZE];
        bool review = sscanf(line, "inventory %u%c", &port, &tail) == 1;
        bool approve = !review && sscanf(line, "approve %u %64[0-9a-f]%c", &port, revision, &tail) == 2 &&
                       strlen(revision) == 64;
        bool handled = false;
        for (size_t i = 0; (review || approve) && i < settings.site_count; ++i) {
            if (settings.sites[i].port == port) {
                inventory_command(&services[i], approve ? revision : NULL);
                handled = true;
                break;
            }
        }
        if (!handled) usb_output("unknown_command");
    }
    xSemaphoreGive(cloud_lock);
}

static void usb_task(void *unused)
{
    (void)unused;
    char line[128];
    size_t length = 0;
    bool overlong = false;
    for (;;) {
        unsigned char ch;
        if (!usb_read(&ch, 1)) {
            length = 0;
            overlong = false;
            continue;
        }
        if (ch == '\n') {
            line[length] = 0;
            if (overlong) usb_output("invalid_command");
            else if (length) usb_command(line);
            memset(line, 0, sizeof(line));
            length = 0;
            overlong = false;
        } else if (ch < 32 || ch > 126 || length == sizeof(line) - 1) {
            overlong = true;
        } else {
            line[length++] = (char)ch;
        }
    }
}

static bool load_settings(void)
{
    size_t size = 0;
    if (nvs_get_blob(state, "settings", NULL, &size) != ESP_OK || !size || size > MAX_CONFIG) {
        return false;
    }
    char *text = malloc(size);
    if (!text) return false;
    bool valid = nvs_get_blob(state, "settings", text, &size) == ESP_OK &&
                 shim_config_parse(&settings, text, size) && check_certificate(&settings);
    memset(text, 0, size);
    free(text);
    return valid;
}

static panel_sample panel_status(void)
{
    panel_sample sample = {.health = PANEL_SETUP, .total = (unsigned)settings.site_count,
                           .checks = atomic_load(&poll_checks)};
    if (!configured) return sample;
    if (!(xEventGroupGetBits(network) & HAS_IP)) {
        sample.health = PANEL_NO_LINK;
        return sample;
    }
    if (!clock_ready()) {
        sample.health = PANEL_WAIT_TIME;
        return sample;
    }
    xSemaphoreTake(cache_lock, portMAX_DELAY);
    const int64_t now = time(NULL);
    for (size_t i = 0; i < settings.site_count; ++i) {
        const observation alarm = services[i].snapshot.alarm;
        if (alarm.state != STATE_UNKNOWN && alarm.observed_at > 0 &&
            now - alarm.observed_at <= 90 && alarm.observed_at - now <= 5) ++sample.ready;
    }
    xSemaphoreGive(cache_lock);
    sample.health = sample.ready == sample.total ? PANEL_READY :
                    sample.checks ? PANEL_DEGRADED : PANEL_WAIT_SERVICE;
    return sample;
}

void app_main(void)
{
    cloud_lock = xSemaphoreCreateMutex();
    cache_lock = xSemaphoreCreateMutex();
    network = xEventGroupCreate();
    ESP_ERROR_CHECK(cloud_lock && cache_lock && network ? ESP_OK : ESP_ERR_NO_MEM);

    /* Require intentional USB provisioning. Calling nvs_flash_init on a blank key
       block under the HMAC scheme can program that block automatically. */
    if (esp_efuse_get_key_purpose(EFUSE_BLK_KEY0) != ESP_EFUSE_KEY_PURPOSE_HMAC_UP ||
        !esp_efuse_get_key_dis_read(EFUSE_BLK_KEY0) ||
        !esp_efuse_get_key_dis_write(EFUSE_BLK_KEY0) ||
        !esp_efuse_get_keypurpose_dis_write(EFUSE_BLK_KEY0)) {
        ESP_LOGE(TAG, "Encrypted storage key is not provisioned in eFuse key block 0");
        return;
    }
    ESP_ERROR_CHECK(nvs_flash_init());
    ESP_ERROR_CHECK(nvs_open("verisure", NVS_READWRITE, &state));
    configured = load_settings();
    boot_panel_mode = panel_load_mode(state, configured && settings.display ? PANEL_TWO_BUTTONS : PANEL_HEADLESS);
    usb_serial_jtag_driver_config_t usb = USB_SERIAL_JTAG_DRIVER_CONFIG_DEFAULT();
    usb.rx_buffer_size = 2048;
    ESP_ERROR_CHECK(usb_serial_jtag_driver_install(&usb));
    if (configured) {
        transport.config = &settings;
        transport.nvs = state;
        account.io = board_cloud_io(&transport);
        account.username = settings.username;
        account.enrolled = board_restore_session(&transport);
        for (size_t i = 0; i < settings.site_count; ++i) {
            services[i].cloud = (verisure_site){.account = &account, .policy = &settings.sites[i]};
            shim_revision(&settings.sites[i], services[i].revision);
            ESP_ERROR_CHECK(services[i].revision[0] ? ESP_OK : ESP_FAIL);
            restore_approval(&services[i]);
        }
        start_ethernet();
        for (size_t i = 0; i < settings.site_count; ++i) start_https(i);
        ESP_ERROR_CHECK(xTaskCreate(poll, "verisure-cloud", 14336, NULL, 4, NULL) == pdPASS ? ESP_OK : ESP_FAIL);
    } else {
        ESP_LOGI(TAG, "Waiting for configuration over USB");
    }
    panel_start(boot_panel_mode, "VERISURE", "SITES", panel_status);
    ESP_ERROR_CHECK(xTaskCreate(usb_task, "verisure-usb", 16384, NULL, 4, NULL) == pdPASS ? ESP_OK : ESP_FAIL);
}
