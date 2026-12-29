idf_component_register(
    SRCS "main.c" "service.c" "shim.c" "verisure.c" "transport.c" "telemetry.c"
    PRIV_REQUIRES esp_eth esp_event esp_netif esp_timer esp_driver_usb_serial_jtag
                  esp_http_client esp_https_server lwip nvs_flash nvs_sec_provider efuse esp_psram json mbedtls p4_status_panel
)
# Bound parser recursion on provider and USB input for the firmware's task stacks.
idf_component_get_property(json_library json COMPONENT_LIB)
target_compile_definitions(${json_library} PRIVATE CJSON_NESTING_LIMIT=48)

# ESP-IDF 5.5 exposes only the first value of a request header. Inspect the
# parsed header list as well to reject duplicate authorization, revision and PIN.
idf_component_get_property(httpd_dir esp_http_server COMPONENT_DIR)
target_include_directories(${COMPONENT_LIB} PRIVATE "${httpd_dir}/src" "${httpd_dir}/src/port/esp32")
