idf_component_register(
    SRCS cmov.c cpucycles.c crypto_sort_int32.c fips202.c kem.c owcpa.c pack3.c pack2048.c pack4096.c pack8192.c pack16384.c poly_lift.c poly_mod.c poly_r2_inv.c poly_rq_mul_k2x4.c poly_rq_mul_schoolbook.c poly_rq_mul_toom4_k2x2.c poly_s3_inv.c poly.c randombytes.c sample.c sample_iid.c
    INCLUDE_DIRS .
    REQUIRES esp_hw_support
)
