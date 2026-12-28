idf_component_register(
    SRCS "main.c" "shim.c" "verisure.c" "transport.c" "telemetry.c"
    PRIV_REQUIRES esp_eth esp_event esp_netif esp_timer esp_driver_usb_serial_jtag
                  esp_http_client esp_https_server lwip nvs_flash nvs_sec_provider efuse esp_psram json mbedtls p4_status_panel
)
# Bound parser recursion on provider and USB input for the firmware's task stacks.
idf_component_get_property(json_library json COMPONENT_LIB)
target_compile_definitions(${json_library} PRIVATE CJSON_NESTING_LIMIT=48)
