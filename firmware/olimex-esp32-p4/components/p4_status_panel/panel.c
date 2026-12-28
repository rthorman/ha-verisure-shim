#include "panel.h"

#include <stdio.h>
#include <string.h>

#include "driver/gpio.h"
#include "driver/spi_master.h"
#include "esp_heap_caps.h"
#include "esp_lcd_ili9341.h"
#include "esp_lcd_panel_io.h"
#include "esp_lcd_panel_ops.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "font.h"

enum { WIDTH = 320, HEIGHT = 240, BAND = 16 };
enum { PIN_CLOCK = 4, PIN_DATA = 53, PIN_CS = 5, PIN_DC = 22, PIN_RESET = 23,
       PIN_BACKLIGHT = 32, PIN_NEXT = 20, PIN_ACK = 21 };

static const char *TAG = "p4-panel";
static const char *product;
static const char *stat;
static panel_mode mode;
static panel_read_status read_status;
static SemaphoreHandle_t flushed;
static esp_lcd_panel_handle_t lcd;
static uint16_t *stripe;

typedef struct {
    unsigned history;
    bool pressed;
} button;

typedef enum { BUTTON_UNCHANGED, BUTTON_PRESSED, BUTTON_RELEASED } button_edge;

static button_edge button_event(button *state, gpio_num_t pin)
{
    state->history = (state->history << 1 | (gpio_get_level(pin) == 0)) & 7U;
    if (state->history == 7 && !state->pressed) {
        state->pressed = true;
        return BUTTON_PRESSED;
    }
    if (!state->history && state->pressed) {
        state->pressed = false;
        return BUTTON_RELEASED;
    }
    return BUTTON_UNCHANGED;
}

static uint16_t wire_color(uint16_t rgb)
{
    return (uint16_t)((rgb >> 8) | (rgb << 8));
}

static void text(unsigned band, unsigned x, unsigned y, const char *value, unsigned scale, uint16_t color)
{
    for (; *value && x + 8 * scale <= WIDTH; ++value, x += 8 * scale) {
        unsigned ch = (unsigned char)*value;
        if (ch < 32 || ch > 90) ch = 32;
        for (unsigned row = 0; row < 8 * scale; ++row) {
            unsigned pixel_y = y + row;
            if (pixel_y < band || pixel_y >= band + BAND) continue;
            uint8_t bits = panel_font[ch - 32][row / scale];
            for (unsigned col = 0; col < 8 * scale; ++col) {
                if (bits & (1U << (col / scale))) stripe[(pixel_y - band) * WIDTH + x + col] = color;
            }
        }
    }
}

static const char *health_text(panel_health health)
{
    switch (health) {
    case PANEL_SETUP: return "USB SETUP";
    case PANEL_NO_LINK: return "NO ETHERNET";
    case PANEL_WAIT_TIME: return "SYNCING TIME";
    case PANEL_WAIT_SERVICE: return "STARTING";
    case PANEL_DEGRADED: return "CHECK SERVICE";
    case PANEL_READY: return "READY";
    default: return "UNAVAILABLE";
    }
}

static bool transfer_done(esp_lcd_panel_io_handle_t io, esp_lcd_panel_io_event_data_t *event, void *arg)
{
    (void)io;
    (void)event;
    (void)arg;
    BaseType_t wake = pdFALSE;
    xSemaphoreGiveFromISR(flushed, &wake);
    return wake == pdTRUE;
}

static bool draw(unsigned page, panel_sample sample, bool unread)
{
    const uint16_t white = wire_color(0xffff), background = wire_color(0x1084);
    const uint16_t header = wire_color(0x1a4b), muted = wire_color(0xaf18);
    const uint16_t status = wire_color(sample.health == PANEL_READY ? 0x5e72 : 0xfcc6);
    char stat_line[26], checks_line[26];
    snprintf(stat_line, sizeof(stat_line), "%s: %u OF %u",
             mode == PANEL_DISPLAY_ONLY ? stat : "READY", sample.ready, sample.total);
    snprintf(checks_line, sizeof(checks_line), "CHECKS: %lu", (unsigned long)sample.checks);
    for (unsigned y = 0; y < HEIGHT; y += BAND) {
        uint16_t fill = y < 48 || y >= 208 ? header : background;
        for (size_t i = 0; i < WIDTH * BAND; ++i) stripe[i] = fill;
        text(y, 16, 16, product, 2, white);
        if (mode == PANEL_DISPLAY_ONLY) {
            text(y, 16, 72, health_text(sample.health), 2, status);
            text(y, 16, 114, stat_line, 2, white);
            text(y, 16, 146, checks_line, 2, white);
            text(y, 16, 178, unread ? "NEW NOTICE" : "NO NEW NOTICES", 2, white);
        } else {
            text(y, 16, 222, mode == PANEL_ONE_BUTTON ? "PRESS: PAGE" : "NEXT: PAGE", 1, muted);
            text(y, 190, 222, mode == PANEL_ONE_BUTTON ? "HOLD: ACK" : "ACK: NOTICE", 1, muted);
            if (!page) {
                text(y, 16, 74, "SERVICE", 2, muted);
                text(y, 16, 112, health_text(sample.health), 2, status);
                text(y, 16, 166, unread ? "NEW NOTICE" : "NO NEW NOTICES", 2, white);
            } else if (page == 1) {
                text(y, 16, 74, stat, 2, muted);
                text(y, 16, 112, stat_line, 2, white);
                text(y, 16, 166, checks_line, 2, white);
            } else {
                text(y, 16, 74, "NOTICES", 2, muted);
                text(y, 16, 112, health_text(sample.health), 2, status);
                const char *notice = mode == PANEL_ONE_BUTTON ? "HOLD TO ACK" : "PRESS ACK";
                text(y, 16, 166, unread ? notice : "UP TO DATE", 2, white);
            }
        }
        if (esp_lcd_panel_draw_bitmap(lcd, 0, (int)y, WIDTH, (int)y + BAND, stripe) != ESP_OK ||
            xSemaphoreTake(flushed, pdMS_TO_TICKS(350)) != pdTRUE) {
            return false;
        }
    }
    return true;
}

static esp_err_t initialize(void)
{
    if (mode != PANEL_DISPLAY_ONLY) {
        gpio_config_t inputs = {.pin_bit_mask = 1ULL << PIN_NEXT,
            .mode = GPIO_MODE_INPUT, .pull_up_en = GPIO_PULLUP_ENABLE};
        if (mode == PANEL_TWO_BUTTONS) inputs.pin_bit_mask |= 1ULL << PIN_ACK;
        if (gpio_config(&inputs) != ESP_OK) return ESP_FAIL;
    }
    gpio_config_t backlight = {.pin_bit_mask = 1ULL << PIN_BACKLIGHT, .mode = GPIO_MODE_OUTPUT};
    if (gpio_config(&backlight) != ESP_OK) return ESP_FAIL;
    gpio_set_level(PIN_BACKLIGHT, 0);
    spi_bus_config_t bus = {.mosi_io_num = PIN_DATA, .miso_io_num = -1, .sclk_io_num = PIN_CLOCK,
        .quadwp_io_num = -1, .quadhd_io_num = -1, .data4_io_num = -1, .data5_io_num = -1,
        .data6_io_num = -1, .data7_io_num = -1, .max_transfer_sz = WIDTH * BAND * sizeof(*stripe)};
    esp_err_t error = spi_bus_initialize(SPI2_HOST, &bus, SPI_DMA_CH_AUTO);
    if (error != ESP_OK) return error;
    esp_lcd_panel_io_spi_config_t io_config = {.cs_gpio_num = PIN_CS, .dc_gpio_num = PIN_DC,
        .spi_mode = 0, .pclk_hz = 10000000, .trans_queue_depth = 1,
        .lcd_cmd_bits = 8, .lcd_param_bits = 8};
    esp_lcd_panel_io_handle_t io = NULL;
    error = esp_lcd_new_panel_io_spi((esp_lcd_spi_bus_handle_t)SPI2_HOST, &io_config, &io);
    if (error != ESP_OK) return error;
    const esp_lcd_panel_io_callbacks_t callbacks = {.on_color_trans_done = transfer_done};
    error = esp_lcd_panel_io_register_event_callbacks(io, &callbacks, NULL);
    if (error != ESP_OK) return error;
    esp_lcd_panel_dev_config_t panel_config = {.reset_gpio_num = PIN_RESET,
        .rgb_ele_order = LCD_RGB_ELEMENT_ORDER_BGR, .bits_per_pixel = 16};
    error = esp_lcd_new_panel_ili9341(io, &panel_config, &lcd);
    if (error != ESP_OK) return error;
    if (esp_lcd_panel_reset(lcd) != ESP_OK || esp_lcd_panel_init(lcd) != ESP_OK ||
        esp_lcd_panel_swap_xy(lcd, true) != ESP_OK || esp_lcd_panel_mirror(lcd, true, false) != ESP_OK ||
        esp_lcd_panel_disp_on_off(lcd, true) != ESP_OK) return ESP_FAIL;
    return ESP_OK;
}

static bool same_sample(panel_sample a, panel_sample b)
{
    return a.health == b.health && a.ready == b.ready && a.total == b.total && a.checks == b.checks;
}

static void task(void *unused)
{
    (void)unused;
    flushed = xSemaphoreCreateBinary();
    stripe = heap_caps_malloc(WIDTH * BAND * sizeof(*stripe), MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL);
    if (!flushed || !stripe || initialize() != ESP_OK) {
        ESP_LOGW(TAG, "Display initialization failed");
        gpio_set_level(PIN_BACKLIGHT, 0);
        vTaskDelete(NULL);
        return;
    }
    unsigned page = 0;
    button next = {0}, acknowledge = {0};
    panel_sample current = read_status();
    bool unread = current.health != PANEL_READY;
    if (!draw(page, current, unread)) {
        ESP_LOGW(TAG, "Display transfer failed");
        vTaskDelete(NULL);
        return;
    }
    gpio_set_level(PIN_BACKLIGHT, 1);
    TickType_t last_action = xTaskGetTickCount();
    TickType_t last_check = last_action;
    bool lit = true;
    bool one_pending = false;
    TickType_t one_pressed_at = 0;
    for (;;) {
        bool change = false;
        TickType_t now = xTaskGetTickCount();
        if (mode == PANEL_ONE_BUTTON) {
            button_edge edge = button_event(&next, PIN_NEXT);
            if (edge == BUTTON_PRESSED) {
                last_action = now;
                one_pending = lit;
                one_pressed_at = now;
                if (!lit) {
                    lit = true;
                    gpio_set_level(PIN_BACKLIGHT, 1);
                    change = true;
                }
            } else if (edge == BUTTON_RELEASED && one_pending) {
                last_action = now;
                one_pending = false;
                if (now - one_pressed_at >= pdMS_TO_TICKS(700)) unread = false;
                else page = (page + 1U) % 3U;
                change = true;
            }
        } else if (mode == PANEL_TWO_BUTTONS) {
            bool next_press = button_event(&next, PIN_NEXT) == BUTTON_PRESSED;
            bool ack_press = button_event(&acknowledge, PIN_ACK) == BUTTON_PRESSED;
            if (next_press || ack_press) {
                last_action = now;
                if (!lit) {
                    gpio_set_level(PIN_BACKLIGHT, 1);
                    lit = true;
                } else {
                    if (next_press) page = (page + 1U) % 3U;
                    if (ack_press) unread = false;
                }
                change = true;
            }
        }
        if (now - last_check >= pdMS_TO_TICKS(1000)) {
            panel_sample updated = read_status();
            if (updated.health != current.health && updated.health != PANEL_READY) unread = true;
            change |= !same_sample(current, updated);
            current = updated;
            last_check = now;
        }
        if (mode != PANEL_DISPLAY_ONLY && lit && now - last_action >= pdMS_TO_TICKS(60000)) {
            one_pending = false;
            gpio_set_level(PIN_BACKLIGHT, 0);
            lit = false;
        }
        if (lit && change && !draw(page, current, unread)) {
            gpio_set_level(PIN_BACKLIGHT, 0);
            ESP_LOGW(TAG, "Display transfer failed");
            vTaskDelete(NULL);
            return;
        }
        vTaskDelay(pdMS_TO_TICKS(mode == PANEL_DISPLAY_ONLY ? 100 : 20));
    }
}

void panel_start(panel_mode selected, const char *title, const char *stat_label, panel_read_status sample)
{
    if (selected < PANEL_DISPLAY_ONLY || selected > PANEL_TWO_BUTTONS) return;
    mode = selected;
    product = title;
    stat = stat_label;
    read_status = sample;
    if (xTaskCreate(task, "status-panel", 4096, NULL, 2, NULL) != pdPASS) {
        ESP_LOGW(TAG, "Display task unavailable");
    }
}
