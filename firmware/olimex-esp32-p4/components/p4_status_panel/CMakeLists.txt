idf_component_register(SRCS "panel.c" "panel_settings.c" INCLUDE_DIRS "."
                       REQUIRES nvs_flash PRIV_REQUIRES esp_driver_gpio esp_driver_spi esp_lcd)
