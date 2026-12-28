#include "panel_settings.h"

#include <stdio.h>
#include <string.h>

static const char setting_key[] = "panel_mode";
static const char *const names[] = {
    [PANEL_HEADLESS] = "headless",
    [PANEL_DISPLAY_ONLY] = "display-only",
    [PANEL_ONE_BUTTON] = "one-button",
    [PANEL_TWO_BUTTONS] = "two-buttons",
};

panel_mode panel_load_mode(nvs_handle_t state, panel_mode fallback)
{
    uint8_t value;
    esp_err_t error = nvs_get_u8(state, setting_key, &value);
    if (error == ESP_ERR_NVS_NOT_FOUND) return fallback;
    return error == ESP_OK && value <= PANEL_TWO_BUTTONS ? (panel_mode)value : PANEL_HEADLESS;
}

bool panel_usb_command(nvs_handle_t state, panel_mode boot_mode, const char *line)
{
    if (strcmp(line, "panel") && strncmp(line, "panel ", 6)) return false;
    if (line[5] == ' ') {
        unsigned value = 0;
        const char *requested = line + 6;
        while (value < sizeof(names) / sizeof(*names) && strcmp(requested, names[value])) ++value;
        if (value == sizeof(names) / sizeof(*names)) {
            puts("SHIM invalid_panel_mode");
            fflush(stdout);
            return true;
        }
        if (nvs_set_u8(state, setting_key, (uint8_t)value) != ESP_OK || nvs_commit(state) != ESP_OK) {
            puts("SHIM panel_storage_error");
            fflush(stdout);
            return true;
        }
    }
    panel_mode saved = panel_load_mode(state, boot_mode);
    printf("SHIM {\"saved\":\"%s\",\"boot_mode\":\"%s\",\"restart_required\":%s}\n",
           names[saved], names[boot_mode], saved != boot_mode ? "true" : "false");
    fflush(stdout);
    return true;
}
