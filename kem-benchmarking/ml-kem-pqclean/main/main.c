#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "api.h"

#include "esp_event.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/sockets.h"
#include "nvs_flash.h"

#define MAX_PACKET_SIZE 10000
#define LISTEN_PORT 8000
#define TAG "ML512_KEM"
#define MEASURE_WIFI 0
#define KEM_MEASURE_TASK_STACK 32768
#define KEM_WIFI_TASK_STACK 32768

static bool run_kem_cycle(int64_t *keygen_us, int64_t *enc_us, int64_t *dec_us)
{
    uint8_t *pk = (uint8_t *)malloc(PQCLEAN_MLKEM512_CLEAN_CRYPTO_PUBLICKEYBYTES);
    uint8_t *sk = (uint8_t *)malloc(PQCLEAN_MLKEM512_CLEAN_CRYPTO_SECRETKEYBYTES);
    uint8_t *ct = (uint8_t *)malloc(PQCLEAN_MLKEM512_CLEAN_CRYPTO_CIPHERTEXTBYTES);
    uint8_t *ss_enc = (uint8_t *)malloc(PQCLEAN_MLKEM512_CLEAN_CRYPTO_BYTES);
    uint8_t *ss_dec = (uint8_t *)malloc(PQCLEAN_MLKEM512_CLEAN_CRYPTO_BYTES);

    if (!pk || !sk || !ct || !ss_enc || !ss_dec) {
        ESP_LOGE(TAG, "Allocation failed in KEM cycle");
        free(pk);
        free(sk);
        free(ct);
        free(ss_enc);
        free(ss_dec);
        return false;
    }

    int64_t start_us = esp_timer_get_time();
    if (PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair(pk, sk) != 0) {
        ESP_LOGE(TAG, "KEM keypair failed");
        free(pk);
        free(sk);
        free(ct);
        free(ss_enc);
        free(ss_dec);
        return false;
    }
    *keygen_us = esp_timer_get_time() - start_us;
    taskYIELD();

    start_us = esp_timer_get_time();
    if (PQCLEAN_MLKEM512_CLEAN_crypto_kem_enc(ct, ss_enc, pk) != 0) {
        ESP_LOGE(TAG, "KEM encapsulation failed");
        free(pk);
        free(sk);
        free(ct);
        free(ss_enc);
        free(ss_dec);
        return false;
    }
    *enc_us = esp_timer_get_time() - start_us;
    taskYIELD();

    start_us = esp_timer_get_time();
    if (PQCLEAN_MLKEM512_CLEAN_crypto_kem_dec(ss_dec, ct, sk) != 0) {
        ESP_LOGE(TAG, "KEM decapsulation failed");
        free(pk);
        free(sk);
        free(ct);
        free(ss_enc);
        free(ss_dec);
        return false;
    }
    *dec_us = esp_timer_get_time() - start_us;

    bool ok = (memcmp(ss_enc, ss_dec, PQCLEAN_MLKEM512_CLEAN_CRYPTO_BYTES) == 0);
    if (!ok) {
        ESP_LOGE(TAG, "Shared secret mismatch");
    }

    free(pk);
    free(sk);
    free(ct);
    free(ss_enc);
    free(ss_dec);
    return ok;
}

static void measure_task(void *param)
{
    (void)param;
    ESP_LOGI(TAG, "measure_task started on core %d", xPortGetCoreID());
    while (1) {
        int64_t keygen_us = 0;
        int64_t enc_us = 0;
        int64_t dec_us = 0;

        ESP_LOGI(TAG, "Starting KEM cycle");
        bool ok = run_kem_cycle(&keygen_us, &enc_us, &dec_us);

        if (ok) {
            printf("keygen: %lld us (%.3f ms), encap: %lld us (%.3f ms), decap: %lld us (%.3f ms)\n",
                   keygen_us,
                   keygen_us / 1000.0,
                   enc_us,
                   enc_us / 1000.0,
                   dec_us,
                   dec_us / 1000.0);
        }

        printf("total_heap: %u\n", (unsigned)heap_caps_get_total_size(MALLOC_CAP_DEFAULT));
        printf("min_free_heap: %u\n", (unsigned)esp_get_minimum_free_heap_size());

        vTaskDelay(pdMS_TO_TICKS(1000));
    }
}

static void wait_for_ip_address(void)
{
    esp_netif_ip_info_t ip_info;
    while (true) {
        esp_netif_t *netif = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
        if (netif != NULL && esp_netif_get_ip_info(netif, &ip_info) == ESP_OK && ip_info.ip.addr != 0) {
            ESP_LOGI(TAG, "IP Address: " IPSTR, IP2STR(&ip_info.ip));
            break;
        }
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
}

static void listen_and_kem_task(void *param)
{
    (void)param;
    ESP_LOGI(TAG, "listen_and_kem_task started on core %d", xPortGetCoreID());

    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }

    ESP_ERROR_CHECK(ret);
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));

    wifi_config_t wifi_config = {
        .sta = {
            .ssid = "ssid",
            .password = "password",
        },
    };

    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wifi_config));
    ESP_ERROR_CHECK(esp_wifi_start());
    ESP_ERROR_CHECK(esp_wifi_connect());

    wait_for_ip_address();

    uint8_t *pk = (uint8_t *)malloc(PQCLEAN_MLKEM512_CLEAN_CRYPTO_PUBLICKEYBYTES);
    uint8_t *sk = (uint8_t *)malloc(PQCLEAN_MLKEM512_CLEAN_CRYPTO_SECRETKEYBYTES);
    uint8_t *ct = (uint8_t *)malloc(PQCLEAN_MLKEM512_CLEAN_CRYPTO_CIPHERTEXTBYTES);
    uint8_t *ss_enc = (uint8_t *)malloc(PQCLEAN_MLKEM512_CLEAN_CRYPTO_BYTES);
    uint8_t *ss_dec = (uint8_t *)malloc(PQCLEAN_MLKEM512_CLEAN_CRYPTO_BYTES);

    if (!pk || !sk || !ct || !ss_enc || !ss_dec) {
        ESP_LOGE(TAG, "Failed to allocate KEM buffers");
        free(pk);
        free(sk);
        free(ct);
        free(ss_enc);
        free(ss_dec);
        vTaskDelete(NULL);
        return;
    }

    if (PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair(pk, sk) != 0) {
        ESP_LOGE(TAG, "Key generation failed");
        free(pk);
        free(sk);
        free(ct);
        free(ss_enc);
        free(ss_dec);
        vTaskDelete(NULL);
        return;
    }

    int listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
    if (listen_sock < 0) {
        ESP_LOGE(TAG, "Socket creation failed");
        free(pk);
        free(sk);
        free(ct);
        free(ss_enc);
        free(ss_dec);
        vTaskDelete(NULL);
        return;
    }

    struct sockaddr_in server_addr = {
        .sin_addr.s_addr = htonl(INADDR_ANY),
        .sin_family = AF_INET,
        .sin_port = htons(LISTEN_PORT),
    };

    if (bind(listen_sock, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
        ESP_LOGE(TAG, "Socket bind failed");
        close(listen_sock);
        free(pk);
        free(sk);
        free(ct);
        free(ss_enc);
        free(ss_dec);
        vTaskDelete(NULL);
        return;
    }

    if (listen(listen_sock, 1) < 0) {
        ESP_LOGE(TAG, "Socket listen failed");
        close(listen_sock);
        free(pk);
        free(sk);
        free(ct);
        free(ss_enc);
        free(ss_dec);
        vTaskDelete(NULL);
        return;
    }

    ESP_LOGI(TAG, "Listening on port %d", LISTEN_PORT);

    while (1) {
        struct sockaddr_in client_addr;
        socklen_t client_addr_len = sizeof(client_addr);
        int client_sock = accept(listen_sock, (struct sockaddr *)&client_addr, &client_addr_len);
        if (client_sock < 0) {
            ESP_LOGE(TAG, "Socket accept failed");
            continue;
        }

        uint8_t incoming_data[MAX_PACKET_SIZE];
        int len = recv(client_sock, incoming_data, MAX_PACKET_SIZE, 0);
        if (len > 0) {
            ESP_LOGI(TAG, "Received %d bytes, running KEM encapsulation", len);

            if (PQCLEAN_MLKEM512_CLEAN_crypto_kem_enc(ct, ss_enc, pk) == 0 &&
                PQCLEAN_MLKEM512_CLEAN_crypto_kem_dec(ss_dec, ct, sk) == 0 &&
                memcmp(ss_enc, ss_dec, PQCLEAN_MLKEM512_CLEAN_CRYPTO_BYTES) == 0) {
                send(client_sock, ct, PQCLEAN_MLKEM512_CLEAN_CRYPTO_CIPHERTEXTBYTES, 0);
            } else {
                const char *err = "KEM_ERROR";
                send(client_sock, err, strlen(err), 0);
            }
        }

        close(client_sock);
    }
}

void app_main(void)
{
    ESP_LOGI(TAG, "app_main start, MEASURE_WIFI=%d", MEASURE_WIFI);

    if (MEASURE_WIFI) {
        BaseType_t ok = xTaskCreatePinnedToCore(
            listen_and_kem_task,
            "KemWiFiTask",
            KEM_WIFI_TASK_STACK,
            NULL,
            4,
            NULL,
            1);
        if (ok != pdPASS) {
            ESP_LOGE(TAG, "Failed to create KemWiFiTask");
        }
    } else {
        BaseType_t ok = xTaskCreatePinnedToCore(
            measure_task,
            "KemMeasureTask",
            KEM_MEASURE_TASK_STACK,
            NULL,
            3,
            NULL,
            1);
        if (ok != pdPASS) {
            ESP_LOGE(TAG, "Failed to create KemMeasureTask");
        }
    }
}
