#include <stdlib.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_task_wdt.h"
#include "esp_heap_caps.h"

#define WC_RNG_SEED_CB
#include "user_settings.h"
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/curve25519.h>
#include <wolfssl/wolfcrypt/mlkem.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>

#if defined(ESP_IDF_VERSION_MAJOR) && ESP_IDF_VERSION_MAJOR >= 5
#include <esp_random.h>
#endif

#define HYBRID2_TASK_STACK_SIZE 32768

static const char* TAG = "HYBRID2_BENCH";

typedef struct RunningStats {
    unsigned long count;
    double sum_us;
    double min_us;
    double max_us;
} RunningStats;

typedef struct HybridStats {
    RunningStats keygen;
    RunningStats encaps;
    RunningStats decaps;
} HybridStats;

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

static int run_hybrid2_sample(const char* name, int mlkem_type, HybridStats* stats)
{
    MlKemKey kem_key;
    curve25519_key peer;
    curve25519_key client;
    WC_RNG rng;
    byte* ct = NULL;
    byte* kem_ss_enc = NULL;
    byte* kem_ss_dec = NULL;
    byte* x25519_ss_enc = NULL;
    byte* x25519_ss_dec = NULL;
    word32 ct_len = 0;
    word32 kem_ss_len = 0;
    word32 x25519_ss_enc_len = CURVE25519_KEYSIZE;
    word32 x25519_ss_dec_len = CURVE25519_KEYSIZE;
    int kem_ready = 0;
    int peer_ready = 0;
    int client_ready = 0;
    int rng_ready = 0;
    int ret;
    int64_t start_us;
    int64_t end_us;
    double keygen_us;
    double encaps_us;
    double decaps_us;

    memset(&kem_key, 0, sizeof(kem_key));
    memset(&peer, 0, sizeof(peer));
    memset(&client, 0, sizeof(client));

    ct = (byte*)malloc(WC_ML_KEM_MAX_CIPHER_TEXT_SIZE);
    kem_ss_enc = (byte*)malloc(WC_ML_KEM_SS_SZ);
    kem_ss_dec = (byte*)malloc(WC_ML_KEM_SS_SZ);
    x25519_ss_enc = (byte*)malloc(CURVE25519_KEYSIZE);
    x25519_ss_dec = (byte*)malloc(CURVE25519_KEYSIZE);
    if (ct == NULL || kem_ss_enc == NULL || kem_ss_dec == NULL ||
            x25519_ss_enc == NULL || x25519_ss_dec == NULL) {
        ESP_LOGE(TAG, "%s allocation failed", name);
        ret = -1;
        goto cleanup;
    }

    ret = wc_InitRng(&rng);
    if (ret != 0) {
        ESP_LOGE(TAG, "%s wc_InitRng failed: %d", name, ret);
        goto cleanup;
    }
    rng_ready = 1;
    esp_task_wdt_reset();

    ret = wc_MlKemKey_Init(&kem_key, mlkem_type, NULL, INVALID_DEVID);
    if (ret != 0) {
        ESP_LOGE(TAG, "%s wc_MlKemKey_Init failed: %d", name, ret);
        goto cleanup;
    }
    kem_ready = 1;

    ret = wc_curve25519_init_ex(&peer, NULL, INVALID_DEVID);
    if (ret != 0) {
        ESP_LOGE(TAG, "%s wc_curve25519_init_ex peer failed: %d", name, ret);
        goto cleanup;
    }
    peer_ready = 1;

    ret = wc_curve25519_init_ex(&client, NULL, INVALID_DEVID);
    if (ret != 0) {
        ESP_LOGE(TAG, "%s wc_curve25519_init_ex client failed: %d", name, ret);
        goto cleanup;
    }
    client_ready = 1;

    start_us = esp_timer_get_time();
    ret = wc_curve25519_make_key(&rng, CURVE25519_KEYSIZE, &peer);
    if (ret == 0) {
        ret = wc_curve25519_make_key(&rng, CURVE25519_KEYSIZE, &client);
    }
    esp_task_wdt_reset();
    if (ret == 0) {
        ret = wc_MlKemKey_MakeKey(&kem_key, &rng);
    }
    esp_task_wdt_reset();
    end_us = esp_timer_get_time();
    if (ret != 0) {
        ESP_LOGE(TAG, "%s hybrid keygen failed: %d", name, ret);
        goto cleanup;
    }
    keygen_us = elapsed_us(start_us, end_us);

    ret = wc_MlKemKey_CipherTextSize(&kem_key, &ct_len);
    if (ret == 0) {
        ret = wc_MlKemKey_SharedSecretSize(&kem_key, &kem_ss_len);
    }
    if (ret != 0 || kem_ss_len > WC_ML_KEM_SS_SZ) {
        ESP_LOGE(TAG, "%s ML-KEM size query failed: ret=%d ss_len=%u",
            name, ret, (unsigned)kem_ss_len);
        ret = -1;
        goto cleanup;
    }

    start_us = esp_timer_get_time();
    ret = wc_curve25519_shared_secret(&client, &peer, x25519_ss_enc,
        &x25519_ss_enc_len);
    esp_task_wdt_reset();
    if (ret == 0) {
        ret = wc_MlKemKey_Encapsulate(&kem_key, ct, kem_ss_enc, &rng);
    }
    esp_task_wdt_reset();
    end_us = esp_timer_get_time();
    if (ret != 0) {
        ESP_LOGE(TAG, "%s hybrid encaps failed: %d", name, ret);
        goto cleanup;
    }
    encaps_us = elapsed_us(start_us, end_us);

    start_us = esp_timer_get_time();
    ret = wc_curve25519_shared_secret(&peer, &client, x25519_ss_dec,
        &x25519_ss_dec_len);
    esp_task_wdt_reset();
    if (ret == 0) {
        ret = wc_MlKemKey_Decapsulate(&kem_key, kem_ss_dec, ct, ct_len);
    }
    esp_task_wdt_reset();
    end_us = esp_timer_get_time();
    if (ret != 0) {
        ESP_LOGE(TAG, "%s hybrid decaps failed: %d", name, ret);
        goto cleanup;
    }
    decaps_us = elapsed_us(start_us, end_us);

    if (x25519_ss_enc_len != x25519_ss_dec_len ||
            memcmp(x25519_ss_enc, x25519_ss_dec, x25519_ss_enc_len) != 0 ||
            memcmp(kem_ss_enc, kem_ss_dec, kem_ss_len) != 0) {
        ESP_LOGE(TAG, "%s shared secret mismatch", name);
        ret = -1;
        goto cleanup;
    }

    stats_add(&stats->keygen, keygen_us);
    stats_add(&stats->encaps, encaps_us);
    stats_add(&stats->decaps, decaps_us);

    ESP_LOGI(TAG,
        "%s sample %lu: keygen=%.0f us encaps=%.0f us decaps=%.0f us "
        "x25519_ss=%u kem_ct=%u kem_ss=%u bytes total_heap=%u min_free_heap=%u",
        name,
        stats->keygen.count,
        keygen_us,
        encaps_us,
        decaps_us,
        (unsigned)x25519_ss_enc_len,
        (unsigned)ct_len,
        (unsigned)kem_ss_len,
        (unsigned)heap_caps_get_total_size(MALLOC_CAP_DEFAULT),
        (unsigned)esp_get_minimum_free_heap_size());

    ret = 0;

cleanup:
    if (client_ready) {
        wc_curve25519_free(&client);
    }
    if (peer_ready) {
        wc_curve25519_free(&peer);
    }
    if (kem_ready) {
        wc_MlKemKey_Free(&kem_key);
    }
    if (rng_ready) {
        wc_FreeRng(&rng);
    }
    free(x25519_ss_dec);
    free(x25519_ss_enc);
    free(kem_ss_dec);
    free(kem_ss_enc);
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

static void hybrid2_benchmark_task(void* arg)
{
    static const struct {
        const char* name;
        int mlkem_type;
    } benches[] = {
#if defined(HAVE_CURVE25519) && defined(WOLFSSL_HAVE_MLKEM) && \
        !defined(WOLFSSL_NO_ML_KEM_512)
        { "X25519+ML-KEM-512", WC_ML_KEM_512 },
#endif
    };

    HybridStats stats[sizeof(benches) / sizeof(benches[0])];
    const size_t bench_count = sizeof(benches) / sizeof(benches[0]);
    unsigned long failed_samples = 0;

    (void)arg;

#if defined(ESP_IDF_VERSION_MAJOR) && ESP_IDF_VERSION_MAJOR >= 5
    ESP_LOGI(TAG, "wc_SetSeed_Cb returned %d", wc_SetSeed_Cb(esp_seed_cb));
#endif

    if (wolfSSL_Init() != WOLFSSL_SUCCESS) {
        ESP_LOGE(TAG, "wolfSSL_Init failed");
        vTaskDelete(NULL);
    }

    memset(stats, 0, sizeof(stats));

    if (bench_count == 0) {
        ESP_LOGW(TAG, "no hybrid benches enabled (check build defines); sleeping");
        while (1) {
            vTaskDelay(pdMS_TO_TICKS(1000));
        }
    }

    while (1) {
        for (size_t i = 0; i < bench_count; ++i) {
            if (run_hybrid2_sample(benches[i].name, benches[i].mlkem_type,
                    &stats[i]) != 0) {
                failed_samples++;
                ESP_LOGE(TAG, "%s failed_samples=%lu; continuing",
                    benches[i].name, failed_samples);
            }

            /* yield to other tasks / allow idle to run to avoid WDT */
            vTaskDelay(pdMS_TO_TICKS(1));
        }
    }
}

void app_main(void)
{
    xTaskCreate(hybrid2_benchmark_task, "hybrid2_bench",
        HYBRID2_TASK_STACK_SIZE, NULL, 5, NULL);
}
