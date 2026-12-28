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

typedef panel_sample (*panel_read_status)(void);
void panel_start(const char *title, const char *stat_label, panel_read_status sample);

#endif
