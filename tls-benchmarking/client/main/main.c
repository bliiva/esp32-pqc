#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <errno.h>
#include <time.h>
#include <sys/time.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/event_groups.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"
#include "esp_netif_sntp.h"

#include "nvs_flash.h"
#include "esp_err.h"

/* wolfSSL */
#define WC_RNG_SEED_CB
#include "user_settings.h"
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/logging.h>
#include <wolfssl/wolfcrypt/random.h>
#if defined(ESP_IDF_VERSION_MAJOR) && ESP_IDF_VERSION_MAJOR >= 5
#include <esp_random.h>
#endif

#define WIFI_SSID       "SSID"
#define WIFI_PASS       "PASSWORD"
#define SERVER_IP       "IP_ADDRESS_OF_SERVER"
#define SERVER_PORT     11111
#define TLS_STACK_SIZE  20000
#define REQUESTED_GROUP WOLFSSL_SECP521R1MLKEM1024
#define HANDSHAKE_TRIALS 50

static const char* TAG = "TLS_CLIENT";
static EventGroupHandle_t wifi_event_group;
#define WIFI_CONNECTED_BIT BIT0
#define FALLBACK_UNIX_TIME 1767225600 /* 2026-01-01 00:00:00 UTC */

typedef struct {
    size_t total_heap;
    size_t free_before;
    size_t free_min;
    size_t free_after;
    size_t largest_before;
    size_t largest_after;
    size_t peak_used;
    size_t peak_used_stable;
    size_t absolute_peak_used;
} HandshakeMemSample;

extern const char mldsa44_root_cert_pem_start[] asm("_binary_mldsa44_root_cert_pem_start");
extern const char mldsa44_root_cert_pem_end[] asm("_binary_mldsa44_root_cert_pem_end");

static void wolfssl_log_cb(const int logLevel, const char *const logMessage)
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
            return "non-PQ-or-unknown";
    }
}

static double elapsed_us(int64_t start_us, int64_t end_us)
{
    return (double)(end_us - start_us);
}

static int compare_double(const void* a, const void* b)
{
    const double da = *(const double*)a;
    const double db = *(const double*)b;

    if (da < db) return -1;
    if (da > db) return 1;
    return 0;
}

static void log_stats_summary(const char* label, const double* values, int count)
{
    double* sorted;
    double min_v;
    double max_v;
    double sum = 0.0;
    double avg;
    double p50;
    double p95;
    int i;

    if (count <= 0 || values == NULL) {
        ESP_LOGW(TAG, "No samples available for %s", label ? label : "(null)");
        return;
    }

    sorted = (double*)malloc(sizeof(double) * (size_t)count);
    if (sorted == NULL) {
        ESP_LOGE(TAG, "Failed to allocate stats buffer for %s", label);
        return;
    }

    for (i = 0; i < count; i++) {
        sorted[i] = values[i];
        sum += values[i];
    }

    qsort(sorted, (size_t)count, sizeof(double), compare_double);
    min_v = sorted[0];
    max_v = sorted[count - 1];
    avg = sum / (double)count;
    p50 = sorted[(count - 1) / 2];
    p95 = sorted[((count - 1) * 95) / 100];

    ESP_LOGI(TAG,
        "Benchmark summary [%s]: samples=%d min=%.0f us avg=%.0f us p50=%.0f us p95=%.0f us max=%.0f us",
        label, count, min_v, avg, p50, p95, max_v);

    free(sorted);
}

static void init_handshake_mem(HandshakeMemSample* mem)
{
    if (mem != NULL) {
        memset(mem, 0, sizeof(*mem));
    }
}

static void log_heap_snapshot(const char* label)
{
    size_t free_8bit = heap_caps_get_free_size(MALLOC_CAP_8BIT);
    size_t min_8bit = heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT);
    size_t total_8bit = heap_caps_get_total_size(MALLOC_CAP_8BIT);
    size_t largest_8bit = heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);

    ESP_LOGI(TAG,
        "Heap [%s]: total=%u free=%u min_free=%u absolute_peak_used=%u largest=%u bytes",
        label ? label : "(null)",
        (unsigned)total_8bit,
        (unsigned)free_8bit,
        (unsigned)min_8bit,
        (unsigned)(total_8bit - min_8bit),
        (unsigned)largest_8bit);
}

static int run_handshake_benchmark(void);

static int open_server_socket(void)
{
    int sockfd;
    struct sockaddr_in servAddr;

    sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) {
        ESP_LOGE(TAG, "Socket creation failed");
        return -1;
    }

    memset(&servAddr, 0, sizeof(servAddr));
    servAddr.sin_family = AF_INET;
    servAddr.sin_port = htons(SERVER_PORT);

    if (inet_pton(AF_INET, SERVER_IP, &servAddr.sin_addr) != 1) {
        ESP_LOGE(TAG, "Invalid server IP");
        close(sockfd);
        return -1;
    }

    ESP_LOGI(TAG, "Connecting to server %s:%d...", SERVER_IP, SERVER_PORT);
    if (connect(sockfd, (struct sockaddr*)&servAddr, sizeof(servAddr)) < 0) {
        ESP_LOGE(TAG, "Socket connect failed to %s:%d, errno=%d (%s)",
            SERVER_IP, SERVER_PORT, errno, strerror(errno));
        close(sockfd);
        return -1;
    }

    ESP_LOGI(TAG, "TCP connected");
    return sockfd;
}

static WOLFSSL_CTX* create_client_ctx(void)
{
    WOLFSSL_CTX* ctx;
    const unsigned char* ca_buf = (const unsigned char*)mldsa44_root_cert_pem_start;
    long ca_sz = (long)(mldsa44_root_cert_pem_end - mldsa44_root_cert_pem_start);

    ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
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

    ESP_LOGI(TAG, "Loaded embedded ML-DSA root certificate (%ld bytes)", ca_sz);
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, NULL);
    return ctx;
}

static WOLFSSL* create_client_ssl(WOLFSSL_CTX* ctx, int sockfd)
{
    WOLFSSL* ssl;
    int groups[] = { REQUESTED_GROUP };

    ssl = wolfSSL_new(ctx);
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
        int uks_err = wolfSSL_get_error(ssl, WOLFSSL_FATAL_ERROR);
        ESP_LOGE(TAG, "PQ group failed, wolfSSL_get_error=%d, errno=%d", uks_err, errno);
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

static int perform_tls_handshake(WOLFSSL* ssl, double* handshake_us,
    HandshakeMemSample* mem)
{
    int64_t handshake_start_us;
    int64_t handshake_end_us;
    int conn_ret;
    esp_err_t monitor_ret = ESP_OK;

    init_handshake_mem(mem);
    if (mem != NULL) {
        mem->total_heap = heap_caps_get_total_size(MALLOC_CAP_8BIT);
        mem->free_before = heap_caps_get_free_size(MALLOC_CAP_8BIT);
        mem->largest_before = heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);

        monitor_ret = heap_caps_monitor_local_minimum_free_size_start();
        if (monitor_ret != ESP_OK) {
            ESP_LOGW(TAG, "Heap local-min monitor start failed: %s",
                esp_err_to_name(monitor_ret));
        }
    }

    handshake_start_us = esp_timer_get_time();
    conn_ret = wolfSSL_connect(ssl);
    handshake_end_us = esp_timer_get_time();

    if (mem != NULL) {
        mem->free_after = heap_caps_get_free_size(MALLOC_CAP_8BIT);
        mem->largest_after = heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);
        mem->free_min = monitor_ret == ESP_OK
            ? heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT)
            : mem->free_after;
        mem->absolute_peak_used = mem->total_heap > mem->free_min
            ? mem->total_heap - mem->free_min
            : 0;
        mem->peak_used = mem->free_before > mem->free_min
            ? mem->free_before - mem->free_min
            : 0;
        {
            size_t stable_free = mem->free_before > mem->free_after
                ? mem->free_before
                : mem->free_after;
            mem->peak_used_stable = stable_free > mem->free_min
                ? stable_free - mem->free_min
                : 0;
        }

        if (monitor_ret == ESP_OK) {
            esp_err_t stop_ret = heap_caps_monitor_local_minimum_free_size_stop();
            if (stop_ret != ESP_OK) {
                ESP_LOGW(TAG, "Heap local-min monitor stop failed: %s",
                    esp_err_to_name(stop_ret));
            }
        }
    }

    if (conn_ret != WOLFSSL_SUCCESS) {
        int werr = wolfSSL_get_error(ssl, conn_ret);
        ESP_LOGE(TAG, "wolfSSL_connect failed, ret=%d, wolfssl_err=%d, errno=%d",
            conn_ret, werr, errno);
        return -1;
    }

    if (handshake_us != NULL) {
        *handshake_us = elapsed_us(handshake_start_us, handshake_end_us);
    }
    return 0;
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

static void log_negotiated_session(WOLFSSL* ssl)
{
    const char* version = wolfSSL_get_version(ssl);
    const char* cipher = wolfSSL_get_cipher_name(ssl);
    const char* curve = wolfSSL_get_curve_name(ssl);
    int group = wolfSSL_preferred_group(ssl);

    ESP_LOGI(TAG, "Negotiated TLS version: %s", version ? version : "(null)");
    ESP_LOGI(TAG, "Negotiated cipher suite: %s", cipher ? cipher : "(null)");
    ESP_LOGI(TAG, "Negotiated group id: %d", group);
    ESP_LOGI(TAG, "Negotiated group name: %s", curve ? curve : "(null)");
    ESP_LOGI(TAG, "Requested group: %s", pq_group_name(REQUESTED_GROUP));
}

static int run_handshake_benchmark(void)
{
    double handshake_us[HANDSHAKE_TRIALS];
    int trial;

    ESP_LOGI(TAG, "Starting handshake benchmark: trials=%d", HANDSHAKE_TRIALS);
    log_heap_snapshot("handshake-benchmark-start");

    for (trial = 0; trial < HANDSHAKE_TRIALS; trial++) {
        int sockfd = -1;
        WOLFSSL_CTX* ctx = NULL;
        WOLFSSL* ssl = NULL;
        HandshakeMemSample mem;

        sockfd = open_server_socket();
        if (sockfd < 0) return -1;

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

        if (perform_tls_handshake(ssl, &handshake_us[trial], &mem) != 0) {
            close_tls_connection(ssl, ctx, sockfd);
            return -1;
        }

        ESP_LOGI(TAG,
            "Handshake trial %d/%d: %.0f us total_heap=%u heap_before=%u min=%u after=%u absolute_peak_used=%u peak_used=%u peak_from_before=%u delta=%d largest_before=%u largest_after=%u bytes",
            trial + 1, HANDSHAKE_TRIALS, handshake_us[trial],
            (unsigned)mem.total_heap,
            (unsigned)mem.free_before,
            (unsigned)mem.free_min,
            (unsigned)mem.free_after,
            (unsigned)mem.absolute_peak_used,
            (unsigned)mem.peak_used_stable,
            (unsigned)mem.peak_used,
            (int)mem.free_before - (int)mem.free_after,
            (unsigned)mem.largest_before,
            (unsigned)mem.largest_after);

        if (trial == 0) {
            log_negotiated_session(ssl);
        }

        close_tls_connection(ssl, ctx, sockfd);
        vTaskDelay(pdMS_TO_TICKS(100));
    }

    log_stats_summary("handshake", handshake_us, HANDSHAKE_TRIALS);
    log_heap_snapshot("handshake-benchmark-end");
    return 0;
}

#if defined(ESP_IDF_VERSION_MAJOR) && ESP_IDF_VERSION_MAJOR >= 5
static int esp_seed_cb(OS_Seed* os, byte* seed, word32 sz)
{
    (void)os;
    if (!seed || sz == 0) return -1;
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
        ESP_LOGW(TAG, "Wi-Fi disconnected, retrying...");
        esp_wifi_connect();
    } else if (event_base == IP_EVENT && event_id == IP_EVENT_STA_GOT_IP) {
        ESP_LOGI(TAG, "Got IP!");
        xEventGroupSetBits(wifi_event_group, WIFI_CONNECTED_BIT);
    }
}

static void wifi_init(void)
{
    wifi_event_group = xEventGroupCreate();

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));

    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, WIFI_EVENT_STA_DISCONNECTED,
                                               &wifi_event_handler, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP,
                                               &wifi_event_handler, NULL));

    wifi_config_t wifi_config = {
        .sta = {
            .ssid = WIFI_SSID,
            .password = WIFI_PASS,
            .threshold.authmode = WIFI_AUTH_WPA2_PSK,
        },
    };

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wifi_config));
    ESP_ERROR_CHECK(esp_wifi_start());
    esp_wifi_connect();

    ESP_LOGI(TAG, "Waiting for Wi-Fi connection...");
    EventBits_t bits = xEventGroupWaitBits(wifi_event_group, WIFI_CONNECTED_BIT,
                                          pdFALSE, pdTRUE, pdMS_TO_TICKS(30000));
    if (!(bits & WIFI_CONNECTED_BIT)) {
        ESP_LOGE(TAG, "Failed to connect to Wi-Fi");
        abort();
    }
    ESP_LOGI(TAG, "Wi-Fi connected");
}

static int wait_for_sntp_time(void)
{
    time_t now = 0;
    struct tm timeinfo = { 0 };
    int retries = 0;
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

    while (retries < 20) {
        if (esp_netif_sntp_sync_wait(pdMS_TO_TICKS(1000)) == ESP_OK) {
            time(&now);
            localtime_r(&now, &timeinfo);
            if (timeinfo.tm_year >= (2025 - 1900)) {
                ESP_LOGI(TAG, "Time synchronized: %04d-%02d-%02d %02d:%02d:%02d UTC",
                    timeinfo.tm_year + 1900, timeinfo.tm_mon + 1, timeinfo.tm_mday,
                    timeinfo.tm_hour, timeinfo.tm_min, timeinfo.tm_sec);
                esp_netif_sntp_deinit();
                return 0;
            }
        }
        retries++;
        ESP_LOGI(TAG, "Waiting for SNTP time sync (%d/20)...", retries);
    }

    time(&now);
    localtime_r(&now, &timeinfo);
    ESP_LOGE(TAG, "SNTP time sync failed, current year=%d", timeinfo.tm_year + 1900);
    esp_netif_sntp_deinit();
    return -1;
}

static void set_fallback_time(void)
{
    struct timeval tv = {
        .tv_sec = FALLBACK_UNIX_TIME,
        .tv_usec = 0,
    };
    struct tm timeinfo = { 0 };
    time_t now = (time_t)FALLBACK_UNIX_TIME;

    if (settimeofday(&tv, NULL) != 0) {
        ESP_LOGE(TAG, "Failed to set fallback time, errno=%d", errno);
        return;
    }

    gmtime_r(&now, &timeinfo);
    ESP_LOGW(TAG, "Using fallback UTC time: %04d-%02d-%02d %02d:%02d:%02d",
        timeinfo.tm_year + 1900, timeinfo.tm_mon + 1, timeinfo.tm_mday,
        timeinfo.tm_hour, timeinfo.tm_min, timeinfo.tm_sec);
}

static void tls_task(void* pvParameters)
{
    int ret = 0;

    (void)pvParameters;

#if defined(ESP_IDF_VERSION_MAJOR) && ESP_IDF_VERSION_MAJOR >= 5
    {
        int cb_ret = wc_SetSeed_Cb(esp_seed_cb);
        ESP_LOGI(TAG, "wc_SetSeed_Cb returned %d", cb_ret);
    }
#endif

    if (wolfSSL_Init() != WOLFSSL_SUCCESS) {
        ESP_LOGE(TAG, "wolfSSL init failed");
        vTaskDelete(NULL);
    }

    wolfSSL_SetLoggingCb(wolfssl_log_cb);
    ESP_LOGI(TAG, "wolfSSL version: %s", wolfSSL_lib_version());
    ESP_LOGI(TAG, "Attempting to use requested group: %s (%d)",
        pq_group_name(REQUESTED_GROUP), REQUESTED_GROUP);

    ret = run_handshake_benchmark();

    if (ret == 0) {
        ESP_LOGI(TAG, "Benchmark run completed successfully");
    }
    wolfSSL_Cleanup();
    vTaskDelete(NULL);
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

    xTaskCreate(tls_task, "tls_task", TLS_STACK_SIZE, NULL, 5, NULL);
}
