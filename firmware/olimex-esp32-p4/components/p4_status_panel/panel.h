#ifndef P4_STATUS_PANEL_H
#define P4_STATUS_PANEL_H

#include <stdbool.h>
#include <stdint.h>

typedef enum {
    PANEL_SETUP, PANEL_NO_LINK, PANEL_WAIT_TIME, PANEL_WAIT_SERVICE, PANEL_DEGRADED, PANEL_READY,
} panel_health;

typedef struct {
    panel_health health;
    unsigned ready;
    unsigned total;
    uint32_t checks;
} panel_sample;

typedef enum {
    PANEL_HEADLESS = 0,
    PANEL_DISPLAY_ONLY = 1,
    PANEL_ONE_BUTTON = 2,
    PANEL_TWO_BUTTONS = 3,
} panel_mode;

typedef panel_sample (*panel_read_status)(void);
void panel_start(panel_mode mode, const char *title, const char *stat_label, panel_read_status sample);

#endif
