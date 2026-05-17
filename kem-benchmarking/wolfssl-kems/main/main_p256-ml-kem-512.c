#include <stdlib.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"

#define WC_RNG_SEED_CB
#include "user_settings.h"
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>

#if defined(ESP_IDF_VERSION_MAJOR) && ESP_IDF_VERSION_MAJOR >= 5
#include <esp_random.h>
#endif

#define HYBRID_TASK_STACK_SIZE 20000

static const char* TAG = "HYBRID_BENCH";

typedef struct HybridCase {
    const char* name;
    int ecc_curve_id;
    int ecc_key_size;
    int mlkem_type;
} HybridCase;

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


static int run_hybrid_sample(const HybridCase* bench, HybridStats* stats)
{
    MlKemKey kem_key;
    ecc_key server_ecc;
    ecc_key client_ecc;
    WC_RNG rng;
    byte* ct = NULL;
    byte* kem_ss_enc = NULL;
    byte* kem_ss_dec = NULL;
    byte* ecc_ss_enc = NULL;
    byte* ecc_ss_dec = NULL;
    word32 ct_len = 0;
    word32 kem_ss_len = 0;
    word32 ecc_ss_enc_len = MAX_ECC_BYTES;
    word32 ecc_ss_dec_len = MAX_ECC_BYTES;
    int kem_ready = 0;
    int server_ecc_ready = 0;
    int client_ecc_ready = 0;
    int rng_ready = 0;
    int ret;
    int64_t start_us;
    int64_t end_us;
    double keygen_us;
    double encaps_us;
    double decaps_us;

    memset(&kem_key, 0, sizeof(kem_key));
    memset(&server_ecc, 0, sizeof(server_ecc));
    memset(&client_ecc, 0, sizeof(client_ecc));

    ct = (byte*)malloc(WC_ML_KEM_MAX_CIPHER_TEXT_SIZE);
    kem_ss_enc = (byte*)malloc(WC_ML_KEM_SS_SZ);
    kem_ss_dec = (byte*)malloc(WC_ML_KEM_SS_SZ);
    ecc_ss_enc = (byte*)malloc(MAX_ECC_BYTES);
    ecc_ss_dec = (byte*)malloc(MAX_ECC_BYTES);
    if (ct == NULL || kem_ss_enc == NULL || kem_ss_dec == NULL ||
            ecc_ss_enc == NULL || ecc_ss_dec == NULL) {
        ESP_LOGE(TAG, "%s allocation failed", bench->name);
        ret = -1;
        goto cleanup;
    }

    ret = wc_InitRng(&rng);
    if (ret != 0) {
        ESP_LOGE(TAG, "%s wc_InitRng failed: %d", bench->name, ret);
        goto cleanup;
    }
    rng_ready = 1;

    ret = wc_MlKemKey_Init(&kem_key, bench->mlkem_type, NULL, INVALID_DEVID);
    if (ret != 0) {
        ESP_LOGE(TAG, "%s wc_MlKemKey_Init failed: %d", bench->name, ret);
        goto cleanup;
    }
    kem_ready = 1;

    ret = wc_ecc_init_ex(&server_ecc, NULL, INVALID_DEVID);
    if (ret != 0) {
        ESP_LOGE(TAG, "%s server wc_ecc_init_ex failed: %d", bench->name, ret);
        goto cleanup;
    }
    server_ecc_ready = 1;

    ret = wc_ecc_init_ex(&client_ecc, NULL, INVALID_DEVID);
    if (ret != 0) {
        ESP_LOGE(TAG, "%s client wc_ecc_init_ex failed: %d", bench->name, ret);
        goto cleanup;
    }
    client_ecc_ready = 1;

    start_us = esp_timer_get_time();
    ret = wc_ecc_make_key_ex(&rng, bench->ecc_key_size, &server_ecc,
        bench->ecc_curve_id);
    if (ret == 0) {
        ret = wc_ecc_make_key_ex(&rng, bench->ecc_key_size, &client_ecc,
            bench->ecc_curve_id);
    }
    if (ret == 0) {
        ret = wc_MlKemKey_MakeKey(&kem_key, &rng);
    }
    end_us = esp_timer_get_time();
    if (ret != 0) {
        ESP_LOGE(TAG, "%s hybrid keygen failed: %d", bench->name, ret);
        goto cleanup;
    }
    keygen_us = elapsed_us(start_us, end_us);

    ret = wc_MlKemKey_CipherTextSize(&kem_key, &ct_len);
    if (ret == 0) {
        ret = wc_MlKemKey_SharedSecretSize(&kem_key, &kem_ss_len);
    }
    if (ret != 0 || kem_ss_len > WC_ML_KEM_SS_SZ) {
        ESP_LOGE(TAG, "%s ML-KEM size query failed: ret=%d ss_len=%u",
            bench->name, ret, (unsigned)kem_ss_len);
        ret = -1;
        goto cleanup;
    }

    start_us = esp_timer_get_time();
    ret = wc_ecc_shared_secret(&client_ecc, &server_ecc, ecc_ss_enc,
        &ecc_ss_enc_len);
    if (ret == 0) {
        ret = wc_MlKemKey_Encapsulate(&kem_key, ct, kem_ss_enc, &rng);
    }
    end_us = esp_timer_get_time();
    if (ret != 0) {
        ESP_LOGE(TAG, "%s hybrid encaps failed: %d", bench->name, ret);
        goto cleanup;
    }
    encaps_us = elapsed_us(start_us, end_us);

    start_us = esp_timer_get_time();
    ret = wc_ecc_shared_secret(&server_ecc, &client_ecc, ecc_ss_dec,
        &ecc_ss_dec_len);
    if (ret == 0) {
        ret = wc_MlKemKey_Decapsulate(&kem_key, kem_ss_dec, ct, ct_len);
    }
    end_us = esp_timer_get_time();
    if (ret != 0) {
        ESP_LOGE(TAG, "%s hybrid decaps failed: %d", bench->name, ret);
        goto cleanup;
    }
    decaps_us = elapsed_us(start_us, end_us);

    if (ecc_ss_enc_len != ecc_ss_dec_len ||
            memcmp(ecc_ss_enc, ecc_ss_dec, ecc_ss_enc_len) != 0 ||
            memcmp(kem_ss_enc, kem_ss_dec, kem_ss_len) != 0) {
        ESP_LOGE(TAG, "%s shared secret mismatch", bench->name);
        ret = -1;
        goto cleanup;
    }

    stats_add(&stats->keygen, keygen_us);
    stats_add(&stats->encaps, encaps_us);
    stats_add(&stats->decaps, decaps_us);

    ESP_LOGI(TAG,
        "%s sample %lu: keygen=%.0f us encaps=%.0f us decaps=%.0f us "
        "ecc_ss=%u kem_ct=%u kem_ss=%u bytes total_heap=%u min_free_heap=%u",
        bench->name,
        stats->keygen.count,
        keygen_us,
        encaps_us,
        decaps_us,
        (unsigned)ecc_ss_enc_len,
        (unsigned)ct_len,
        (unsigned)kem_ss_len,
        (unsigned)heap_caps_get_total_size(MALLOC_CAP_DEFAULT),
        (unsigned)esp_get_minimum_free_heap_size());

    ret = 0;

cleanup:
    if (client_ecc_ready) {
        wc_ecc_free(&client_ecc);
    }
    if (server_ecc_ready) {
        wc_ecc_free(&server_ecc);
    }
    if (kem_ready) {
        wc_MlKemKey_Free(&kem_key);
    }
    if (rng_ready) {
        wc_FreeRng(&rng);
    }
    free(ecc_ss_dec);
    free(ecc_ss_enc);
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

static void hybrid_benchmark_task(void* arg)
{
    static const HybridCase benches[] = {
#if defined(HAVE_ECC) && defined(WOLFSSL_WC_ML_KEM_512)
        { "P-256+ML-KEM-512", ECC_SECP256R1, 32, WC_ML_KEM_512 },
#endif
    };
    HybridStats stats[sizeof(benches) / sizeof(benches[0])] = { 0 };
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

    ESP_LOGI(TAG, "wolfSSL version: %s", wolfSSL_lib_version());


    while (1) {
        for (size_t i = 0; i < bench_count; ++i) {
            if (run_hybrid_sample(&benches[i], &stats[i]) != 0) {
                failed_samples++;
                ESP_LOGE(TAG, "%s failed_samples=%lu; continuing",
                    benches[i].name, failed_samples);
            }
        }
    }
}

void app_main(void)
{
    xTaskCreate(hybrid_benchmark_task, "hybrid_bench",
        HYBRID_TASK_STACK_SIZE, NULL, 5, NULL);
}
