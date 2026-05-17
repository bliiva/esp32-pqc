#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>

#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "freertos/task.h"

#include "driver/gpio.h"
#include "esp_err.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif_sntp.h"
#include "esp_rom_sys.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "nvs_flash.h"

#define WC_RNG_SEED_CB
#include "user_settings.h"
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/settings.h>
#if defined(ESP_IDF_VERSION_MAJOR) && ESP_IDF_VERSION_MAJOR >= 5
#include <esp_random.h>
#endif

#define WIFI_SSID          "SSID"
#define WIFI_PASS          "PASSWORD"
#define SERVER_IP          "IP_ADDRESS_OF_SERVER"
#define SERVER_PORT        11111
#define TLS_STACK_SIZE     20000
#define REQUESTED_GROUP    WOLFSSL_SECP521R1MLKEM1024
#define DHT22_GPIO         GPIO_NUM_21
#define SEND_INTERVAL_MS   3000
#define RECONNECT_DELAY_MS 3000
#define FALLBACK_UNIX_TIME 1767225600

static const char* TAG = "RL_CLIENT";
static EventGroupHandle_t wifi_event_group;

#define WIFI_CONNECTED_BIT BIT0

extern const char mldsa44_root_cert_pem_start[] asm("_binary_mldsa44_root_cert_pem_start");
extern const char mldsa44_root_cert_pem_end[] asm("_binary_mldsa44_root_cert_pem_end");

static void wolfssl_log_cb(const int logLevel, const char* const logMessage)
{
    (void)logLevel;
    if (logMessage != NULL) {
        ESP_LOGI("WOLFSSL", "%s", logMessage);
    }
}

static const char* pq_group_name(int group)
{
    switch (group) {
        case WOLFSSL_ML_KEM_1024:
            return "ML_KEM_1024";
        case WOLFSSL_ML_KEM_768:
            return "ML_KEM_768";
        case WOLFSSL_ML_KEM_512:
            return "ML_KEM_512";
        case WOLFSSL_SECP521R1MLKEM1024:
            return "SECP521R1_MLKEM1024";
        case WOLFSSL_SECP384R1MLKEM768:
            return "SECP384R1_MLKEM768";
        case WOLFSSL_SECP256R1MLKEM512:
            return "SECP256R1_MLKEM512";
        default:
            return "unknown";
    }
}

static int wait_for_level(gpio_num_t pin, int level, int timeout_us)
{
    int64_t start_us = esp_timer_get_time();

    while (gpio_get_level(pin) != level) {
        if ((esp_timer_get_time() - start_us) > timeout_us) {
            return -1;
        }
    }

    return 0;
}

static int wait_while_level(gpio_num_t pin, int level, int timeout_us, int* duration_us)
{
    int64_t start_us = esp_timer_get_time();

    while (gpio_get_level(pin) == level) {
        if ((esp_timer_get_time() - start_us) > timeout_us) {
            return -1;
        }
    }

    if (duration_us != NULL) {
        *duration_us = (int)(esp_timer_get_time() - start_us);
    }
    return 0;
}

static int read_dht22(float* temperature_c, float* humidity_pct)
{
    uint8_t data[5] = {0};

    gpio_reset_pin(DHT22_GPIO);
    gpio_set_direction(DHT22_GPIO, GPIO_MODE_OUTPUT_OD);
    gpio_set_pull_mode(DHT22_GPIO, GPIO_PULLUP_ONLY);
    gpio_set_level(DHT22_GPIO, 1);
    esp_rom_delay_us(10);
    gpio_set_level(DHT22_GPIO, 0);
    esp_rom_delay_us(2000);
    gpio_set_level(DHT22_GPIO, 1);
    esp_rom_delay_us(30);
    gpio_set_direction(DHT22_GPIO, GPIO_MODE_INPUT);
    gpio_set_pull_mode(DHT22_GPIO, GPIO_PULLUP_ONLY);

    if (wait_for_level(DHT22_GPIO, 0, 200) != 0) {
        return -11;
    }
    if (wait_while_level(DHT22_GPIO, 0, 200, NULL) != 0) {
        return -12;
    }
    if (wait_while_level(DHT22_GPIO, 1, 200, NULL) != 0) {
        return -13;
    }

    for (int i = 0; i < 40; i++) {
        int high_us = 0;

        if (wait_for_level(DHT22_GPIO, 0, 150) != 0) {
            return -100 - (i * 3);
        }
        if (wait_while_level(DHT22_GPIO, 0, 150, NULL) != 0) {
            return -101 - (i * 3);
        }
        if (wait_while_level(DHT22_GPIO, 1, 200, &high_us) != 0) {
            return -102 - (i * 3);
        }

        data[i / 8] <<= 1;
        if (high_us > 45) {
            data[i / 8] |= 1;
        }
    }

    if (((uint8_t)(data[0] + data[1] + data[2] + data[3])) != data[4]) {
        return -2;
    }

    if (humidity_pct != NULL) {
        *humidity_pct = ((float)((data[0] << 8) | data[1])) / 10.0f;
    }

    if (temperature_c != NULL) {
        int raw_temp = ((data[2] & 0x7F) << 8) | data[3];
        float temp = ((float)raw_temp) / 10.0f;

        if ((data[2] & 0x80) != 0) {
            temp = -temp;
        }
        *temperature_c = temp;
    }

    return 0;
}

static int open_server_socket(void)
{
    struct sockaddr_in server_addr;
    int sockfd = socket(AF_INET, SOCK_STREAM, 0);

    if (sockfd < 0) {
        ESP_LOGE(TAG, "Socket creation failed, errno=%d", errno);
        return -1;
    }

    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(SERVER_PORT);

    if (inet_pton(AF_INET, SERVER_IP, &server_addr.sin_addr) != 1) {
        ESP_LOGE(TAG, "Invalid server IP: %s", SERVER_IP);
        close(sockfd);
        return -1;
    }

    ESP_LOGI(TAG, "Connecting to %s:%d", SERVER_IP, SERVER_PORT);
    if (connect(sockfd, (struct sockaddr*)&server_addr, sizeof(server_addr)) < 0) {
        ESP_LOGE(TAG, "Socket connect failed, errno=%d (%s)", errno, strerror(errno));
        close(sockfd);
        return -1;
    }

    return sockfd;
}

static WOLFSSL_CTX* create_client_ctx(void)
{
    const unsigned char* ca_buf = (const unsigned char*)mldsa44_root_cert_pem_start;
    long ca_sz = (long)(mldsa44_root_cert_pem_end - mldsa44_root_cert_pem_start);
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());

    if (ctx == NULL) {
        ESP_LOGE(TAG, "wolfSSL_CTX_new failed");
        return NULL;
    }

    if (wolfSSL_CTX_load_verify_buffer(ctx, ca_buf, ca_sz, WOLFSSL_FILETYPE_PEM)
            != WOLFSSL_SUCCESS) {
        ESP_LOGE(TAG, "Failed to load embedded ML-DSA root certificate");
        wolfSSL_CTX_free(ctx);
        return NULL;
    }

    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, NULL);
    return ctx;
}

static WOLFSSL* create_client_ssl(WOLFSSL_CTX* ctx, int sockfd)
{
    int groups[] = { REQUESTED_GROUP };
    WOLFSSL* ssl = wolfSSL_new(ctx);

    if (ssl == NULL) {
        ESP_LOGE(TAG, "wolfSSL_new failed");
        return NULL;
    }

    if (wolfSSL_set_groups(ssl, groups, 1) != WOLFSSL_SUCCESS) {
        ESP_LOGE(TAG, "wolfSSL_set_groups failed");
        wolfSSL_free(ssl);
        return NULL;
    }

    if (wolfSSL_UseKeyShare(ssl, REQUESTED_GROUP) != WOLFSSL_SUCCESS) {
        ESP_LOGE(TAG, "wolfSSL_UseKeyShare failed");
        wolfSSL_free(ssl);
        return NULL;
    }

    if (wolfSSL_set_fd(ssl, sockfd) != WOLFSSL_SUCCESS) {
        ESP_LOGE(TAG, "wolfSSL_set_fd failed");
        wolfSSL_free(ssl);
        return NULL;
    }

    return ssl;
}

static void close_tls_connection(WOLFSSL* ssl, WOLFSSL_CTX* ctx, int sockfd)
{
    if (ssl != NULL) {
        wolfSSL_shutdown(ssl);
        wolfSSL_free(ssl);
    }
    if (ctx != NULL) {
        wolfSSL_CTX_free(ctx);
    }
    if (sockfd >= 0) {
        close(sockfd);
    }
}

static int connect_tls(WOLFSSL_CTX** ctx_out, WOLFSSL** ssl_out, int* sockfd_out)
{
    int sockfd = -1;
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    int ret;

    sockfd = open_server_socket();
    if (sockfd < 0) {
        return -1;
    }

    ctx = create_client_ctx();
    if (ctx == NULL) {
        close_tls_connection(NULL, NULL, sockfd);
        return -1;
    }

    ssl = create_client_ssl(ctx, sockfd);
    if (ssl == NULL) {
        close_tls_connection(NULL, ctx, sockfd);
        return -1;
    }

    ret = wolfSSL_connect(ssl);
    if (ret != WOLFSSL_SUCCESS) {
        ESP_LOGE(TAG, "wolfSSL_connect failed, err=%d", wolfSSL_get_error(ssl, ret));
        close_tls_connection(ssl, ctx, sockfd);
        return -1;
    }

    *ctx_out = ctx;
    *ssl_out = ssl;
    *sockfd_out = sockfd;
    ESP_LOGI(TAG, "TLS connected with group %s", pq_group_name(REQUESTED_GROUP));
    return 0;
}

static int send_dht22_sample(WOLFSSL* ssl, int sample_id)
{
    char payload[128];
    float temperature_c = 0.0f;
    float humidity_pct = 0.0f;
    int dht_ret = read_dht22(&temperature_c, &humidity_pct);
    int len;
    int write_ret;

    if (dht_ret == 0) {
        len = snprintf(payload, sizeof(payload),
            "sample=%d sensor=dht22 temp_c=%.1f humidity_pct=%.1f\n",
            sample_id, temperature_c, humidity_pct);
    }
    else {
        len = snprintf(payload, sizeof(payload),
            "sample=%d sensor=dht22 error=%d gpio=%d\n",
            sample_id, dht_ret, (int)DHT22_GPIO);
    }

    if (len < 0 || len >= (int)sizeof(payload)) {
        ESP_LOGE(TAG, "Payload formatting failed");
        return -1;
    }

    write_ret = wolfSSL_write(ssl, payload, len);
    if (write_ret != len) {
        ESP_LOGE(TAG, "wolfSSL_write failed, ret=%d err=%d",
            write_ret, wolfSSL_get_error(ssl, write_ret));
        return -1;
    }

    ESP_LOGI(TAG, "Sent: %s", payload);
    return 0;
}

#if defined(ESP_IDF_VERSION_MAJOR) && ESP_IDF_VERSION_MAJOR >= 5
static int esp_seed_cb(OS_Seed* os, byte* seed, word32 sz)
{
    (void)os;
    if (seed == NULL || sz == 0) {
        return -1;
    }
    esp_fill_random(seed, sz);
    return 0;
}
#endif

static void wifi_event_handler(void* arg, esp_event_base_t event_base,
    int32_t event_id, void* event_data)
{
    (void)arg;
    (void)event_data;

    if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_DISCONNECTED) {
        ESP_LOGW(TAG, "Wi-Fi disconnected, retrying");
        xEventGroupClearBits(wifi_event_group, WIFI_CONNECTED_BIT);
        esp_wifi_connect();
    }
    else if (event_base == IP_EVENT && event_id == IP_EVENT_STA_GOT_IP) {
        ESP_LOGI(TAG, "Wi-Fi got IP");
        xEventGroupSetBits(wifi_event_group, WIFI_CONNECTED_BIT);
    }
}

static void wifi_init(void)
{
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    wifi_config_t wifi_config = {
        .sta = {
            .ssid = WIFI_SSID,
            .password = WIFI_PASS,
            .threshold.authmode = WIFI_AUTH_WPA2_PSK,
        },
    };

    wifi_event_group = xEventGroupCreate();
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();

    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT,
        WIFI_EVENT_STA_DISCONNECTED, &wifi_event_handler, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT,
        IP_EVENT_STA_GOT_IP, &wifi_event_handler, NULL));
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wifi_config));
    ESP_ERROR_CHECK(esp_wifi_start());
    ESP_ERROR_CHECK(esp_wifi_connect());

    ESP_LOGI(TAG, "Waiting for Wi-Fi");
    EventBits_t bits = xEventGroupWaitBits(wifi_event_group, WIFI_CONNECTED_BIT,
        pdFALSE, pdTRUE, pdMS_TO_TICKS(30000));
    if ((bits & WIFI_CONNECTED_BIT) == 0) {
        ESP_LOGE(TAG, "Wi-Fi connection timed out");
        abort();
    }
}

static int wait_for_sntp_time(void)
{
    time_t now = 0;
    struct tm timeinfo = {0};
    esp_sntp_config_t sntp_config = ESP_NETIF_SNTP_DEFAULT_CONFIG("pool.ntp.org");

    if (esp_netif_sntp_init(&sntp_config) != ESP_OK) {
        ESP_LOGE(TAG, "Failed to initialize SNTP");
        return -1;
    }

    if (esp_netif_sntp_start() != ESP_OK) {
        ESP_LOGE(TAG, "Failed to start SNTP");
        esp_netif_sntp_deinit();
        return -1;
    }

    for (int retry = 0; retry < 20; retry++) {
        if (esp_netif_sntp_sync_wait(pdMS_TO_TICKS(1000)) == ESP_OK) {
            time(&now);
            gmtime_r(&now, &timeinfo);
            if (timeinfo.tm_year >= (2025 - 1900)) {
                ESP_LOGI(TAG, "Time synchronized");
                esp_netif_sntp_deinit();
                return 0;
            }
        }
        ESP_LOGI(TAG, "Waiting for SNTP time sync (%d/20)", retry + 1);
    }

    esp_netif_sntp_deinit();
    return -1;
}

static void set_fallback_time(void)
{
    struct timeval tv = {
        .tv_sec = FALLBACK_UNIX_TIME,
        .tv_usec = 0,
    };

    if (settimeofday(&tv, NULL) != 0) {
        ESP_LOGE(TAG, "Failed to set fallback time, errno=%d", errno);
    }
}

static void sensor_tls_task(void* pvParameters)
{
    int sample_id = 1;

    (void)pvParameters;

#if defined(ESP_IDF_VERSION_MAJOR) && ESP_IDF_VERSION_MAJOR >= 5
    ESP_LOGI(TAG, "wc_SetSeed_Cb returned %d", wc_SetSeed_Cb(esp_seed_cb));
#endif

    if (wolfSSL_Init() != WOLFSSL_SUCCESS) {
        ESP_LOGE(TAG, "wolfSSL_Init failed");
        vTaskDelete(NULL);
    }

    wolfSSL_SetLoggingCb(wolfssl_log_cb);
    ESP_LOGI(TAG, "wolfSSL version: %s", wolfSSL_lib_version());

    while (1) {
        int sockfd = -1;
        WOLFSSL_CTX* ctx = NULL;
        WOLFSSL* ssl = NULL;

        if (connect_tls(&ctx, &ssl, &sockfd) == 0) {
            while (send_dht22_sample(ssl, sample_id) == 0) {
                sample_id++;
                vTaskDelay(pdMS_TO_TICKS(SEND_INTERVAL_MS));
            }
        }

        close_tls_connection(ssl, ctx, sockfd);
        ESP_LOGW(TAG, "Reconnecting in %d ms", RECONNECT_DELAY_MS);
        vTaskDelay(pdMS_TO_TICKS(RECONNECT_DELAY_MS));
    }
}

void app_main(void)
{
    esp_err_t ret = nvs_flash_init();

    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);

    wifi_init();
    if (wait_for_sntp_time() != 0) {
        set_fallback_time();
    }

    xTaskCreate(sensor_tls_task, "sensor_tls_task", TLS_STACK_SIZE, NULL, 5, NULL);
}
