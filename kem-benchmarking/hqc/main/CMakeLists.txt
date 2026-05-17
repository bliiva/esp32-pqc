idf_component_register(
    SRCS "../main.c"
    INCLUDE_DIRS "." ".."
    REQUIRES
        hqc
        esp_timer
        esp_wifi
        esp_event
        nvs_flash
        esp_netif
        esp_hw_support
        esp_system
        lwip
        log
        freertos
)
