#ifndef VERISURE_TRANSPORT_H
#define VERISURE_TRANSPORT_H

#include "nvs.h"
#include "verisure.h"

#define MAX_COOKIES 12

typedef struct {
    char name[48];
    char value[1024];
    unsigned origins;
} cloud_cookie;

typedef struct {
    const shim_config *config;
    nvs_handle_t nvs;
    cloud_cookie cookies[MAX_COOKIES];
    cloud_cookie staged[MAX_COOKIES];
    bool staging;
} board_transport;

bool board_restore_session(board_transport *transport);
cloud_io board_cloud_io(board_transport *transport);
bool board_key(char output[16], char prefix, const char *installation, const char *device);

#endif
