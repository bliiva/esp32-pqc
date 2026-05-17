#include <stdlib.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"

#define WC_RNG_SEED_CB
#include "user_settings.h"
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/mlkem.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>

#if defined(ESP_IDF_VERSION_MAJOR) && ESP_IDF_VERSION_MAJOR >= 5
#include <esp_random.h>
#endif

#define KEM_TASK_STACK_SIZE 20000
#define KEM_TASK_DELAY_MS  10

static const char* TAG = "MLKEM512_BENCH";

typedef struct RunningStats {
    unsigned long count;
    double sum_us;
    double min_us;
    double max_us;
} RunningStats;

typedef struct KemStats {
    RunningStats keygen;
    RunningStats encaps;
    RunningStats decaps;
} KemStats;

static double elapsed_us(int64_t start_us, int64_t end_us)
{
    return (double)(end_us - start_us);
}

static void stats_add(RunningStats* stats, double value_us)
{
    if (stats->count == 0) {
        stats->min_us = value_us;
        stats->max_us = value_us;
    }
    else {
        if (value_us < stats->min_us) {
            stats->min_us = value_us;
        }
        if (value_us > stats->max_us) {
            stats->max_us = value_us;
        }
    }

    stats->count++;
    stats->sum_us += value_us;
}

static int run_mlkem512_sample(KemStats* stats)
{
    MlKemKey key;
    WC_RNG rng;
    byte* ct = NULL;
    byte* ss_enc = NULL;
    byte* ss_dec = NULL;
    word32 ct_len = 0;
    word32 ss_len = 0;
    int key_ready = 0;
    int rng_ready = 0;
    int64_t start_us;
    int64_t end_us;
    double keygen_us;
    double encaps_us;
    double decaps_us;
    int ret;

    memset(&key, 0, sizeof(key));

    ct = (byte*)malloc(WC_ML_KEM_MAX_CIPHER_TEXT_SIZE);
    ss_enc = (byte*)malloc(WC_ML_KEM_SS_SZ);
    ss_dec = (byte*)malloc(WC_ML_KEM_SS_SZ);
    if (ct == NULL || ss_enc == NULL || ss_dec == NULL) {
        ESP_LOGE(TAG, "allocation failed");
        ret = -1;
        goto cleanup;
    }

    ret = wc_InitRng(&rng);
    if (ret != 0) {
        ESP_LOGE(TAG, "wc_InitRng failed: %d", ret);
        goto cleanup;
    }
    rng_ready = 1;

    ret = wc_MlKemKey_Init(&key, WC_ML_KEM_512, NULL, INVALID_DEVID);
    if (ret != 0) {
        ESP_LOGE(TAG, "wc_MlKemKey_Init failed: %d", ret);
        goto cleanup;
    }
    key_ready = 1;

    start_us = esp_timer_get_time();
    ret = wc_MlKemKey_MakeKey(&key, &rng);
    end_us = esp_timer_get_time();
    if (ret != 0) {
        ESP_LOGE(TAG, "keygen failed: %d", ret);
        goto cleanup;
    }
    keygen_us = elapsed_us(start_us, end_us);

    ret = wc_MlKemKey_CipherTextSize(&key, &ct_len);
    if (ret == 0) {
        ret = wc_MlKemKey_SharedSecretSize(&key, &ss_len);
    }
    if (ret != 0 || ss_len > WC_ML_KEM_SS_SZ) {
        ESP_LOGE(TAG, "size query failed: ret=%d ss_len=%u",
            ret, (unsigned)ss_len);
        ret = -1;
        goto cleanup;
    }

    start_us = esp_timer_get_time();
    ret = wc_MlKemKey_Encapsulate(&key, ct, ss_enc, &rng);
    end_us = esp_timer_get_time();
    if (ret != 0) {
        ESP_LOGE(TAG, "encaps failed: %d", ret);
        goto cleanup;
    }
    encaps_us = elapsed_us(start_us, end_us);

    start_us = esp_timer_get_time();
    ret = wc_MlKemKey_Decapsulate(&key, ss_dec, ct, ct_len);
    end_us = esp_timer_get_time();
    if (ret != 0) {
        ESP_LOGE(TAG, "decaps failed: %d", ret);
        goto cleanup;
    }
    decaps_us = elapsed_us(start_us, end_us);

    if (memcmp(ss_enc, ss_dec, ss_len) != 0) {
        ESP_LOGE(TAG, "shared secret mismatch");
        ret = -1;
        goto cleanup;
    }

    stats_add(&stats->keygen, keygen_us);
    stats_add(&stats->encaps, encaps_us);
    stats_add(&stats->decaps, decaps_us);

    ESP_LOGI(TAG,
        "ML-KEM-512 sample %lu: keygen=%.0f us encaps=%.0f us decaps=%.0f us "
        "kem_ct=%u kem_ss=%u bytes total_heap=%u min_free_heap=%u",
        stats->keygen.count,
        keygen_us,
        encaps_us,
        decaps_us,
        (unsigned)ct_len,
        (unsigned)ss_len,
        (unsigned)heap_caps_get_total_size(MALLOC_CAP_DEFAULT),
        (unsigned)esp_get_minimum_free_heap_size());

    ret = 0;

cleanup:
    if (key_ready) {
        wc_MlKemKey_Free(&key);
    }
    if (rng_ready) {
        wc_FreeRng(&rng);
    }
    free(ss_dec);
    free(ss_enc);
    free(ct);

    return ret;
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

static void kem_benchmark_task(void* arg)
{
    KemStats stats = { 0 };
    unsigned long failed_samples = 0;

    (void)arg;

#if defined(ESP_IDF_VERSION_MAJOR) && ESP_IDF_VERSION_MAJOR >= 5
    ESP_LOGI(TAG, "wc_SetSeed_Cb returned %d", wc_SetSeed_Cb(esp_seed_cb));
#endif

    if (wolfSSL_Init() != WOLFSSL_SUCCESS) {
        ESP_LOGE(TAG, "wolfSSL_Init failed");
        vTaskDelete(NULL);
    }

#if !defined(WOLFSSL_HAVE_MLKEM) || defined(WOLFSSL_NO_ML_KEM_512)
    ESP_LOGW(TAG, "ML-KEM-512 is not enabled in this build; sleeping");
    while (1) {
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
#endif

    ESP_LOGI(TAG, "wolfSSL version: %s", wolfSSL_lib_version());

    while (1) {
        if (run_mlkem512_sample(&stats) != 0) {
            failed_samples++;
            ESP_LOGE(TAG, "failed_samples=%lu; continuing", failed_samples);
        }

        vTaskDelay(pdMS_TO_TICKS(KEM_TASK_DELAY_MS));
    }
}

void app_main(void)
{
    xTaskCreate(kem_benchmark_task, "kem_bench",
        KEM_TASK_STACK_SIZE, NULL, 5, NULL);
}
