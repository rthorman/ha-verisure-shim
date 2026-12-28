#ifndef P4_PANEL_SETTINGS_H
#define P4_PANEL_SETTINGS_H

#include "nvs.h"
#include "panel.h"

panel_mode panel_load_mode(nvs_handle_t state, panel_mode fallback);
bool panel_usb_command(nvs_handle_t state, panel_mode boot_mode, const char *line);

#endif
