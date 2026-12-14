// Leg 3 Independent Blind Test Mirror (ADR-007) — Wave 1B.1 Security (`idf_cpp_sec`)
//
// Mirrored Coverage Mapping (113 / 113 active S0+S1 `esp_security` + `mbedtls` TEST_CASEs + C++26 contracts):
// +--------+---------------------------------------------------------------+--------------------------------------------------------------------+----------------------------------------------------+
// | ID     | Original ESP-IDF v6.1 Source                                  | Mirrored C++26 TEST_CASE / Static Proof                            | Tags                                               |
// +--------+---------------------------------------------------------------+--------------------------------------------------------------------+----------------------------------------------------+
// | TC-001 | esp_security/crypto_drivers/test_ds.c:76                      | static_assert(!requires): ds_encrypt_params rejects NULL out_blob  | [sec][S1][ds][static_assert][TC-001]               |
// | TC-002 | esp_security/crypto_drivers/test_ds.c:85                      | static_assert(!requires): ds_encrypt_params rejects NULL iv        | [sec][S1][ds][static_assert][TC-002]               |
// | TC-003 | esp_security/crypto_drivers/test_ds.c:94                      | static_assert(!requires): ds_encrypt_params rejects NULL plaintext | [sec][S1][ds][static_assert][TC-003]               |
// | TC-004 | esp_security/crypto_drivers/test_ds.c:103                     | static_assert(!requires): ds_encrypt_params rejects NULL key       | [sec][S1][ds][static_assert][TC-004]               |
// | TC-005 | esp_security/crypto_drivers/test_ds.c:112                     | DS parameter encryption (S1 Compile+Run / S0 gated)                | [sec][S1][ds][TC-005]                              |
// | TC-006 | esp_security/crypto_drivers/test_ds.c:136                     | static_assert(!requires): DsSignSession::start rejects NULL msg    | [sec][S1][ds][static_assert][TC-006]               |
// | TC-007 | esp_security/crypto_drivers/test_ds.c:145                     | static_assert(!requires): DsSignSession::start rejects NULL ctx    | [sec][S1][ds][static_assert][TC-007]               |
// | TC-008 | esp_security/crypto_drivers/test_ds.c:153                     | static_assert(!requires): DsSignSession::start returns Result      | [sec][S1][ds][static_assert][TC-008]               |
// | TC-009 | esp_security/crypto_drivers/test_ds.c:162                     | static_assert(!requires): RsaDsKeyLength rejects raw 0             | [sec][S1][ds][static_assert][TC-009]               |
// | TC-010 | esp_security/crypto_drivers/test_ds.c:171                     | static_assert(!requires): RsaDsKeyLength rejects raw 128           | [sec][S1][ds][static_assert][TC-010]               |
// | TC-011 | esp_security/crypto_drivers/test_ds.c:180                     | static_assert(!requires): EfuseHmacKeyBlock rejects -1 / 6         | [sec][S1][ds][static_assert][TC-011]               |
// | TC-012 | esp_security/crypto_drivers/test_ds.c:191                     | static_assert(!requires): DsSignSession::finish rejects NULL sig   | [sec][S1][ds][static_assert][TC-012]               |
// | TC-013 | esp_security/crypto_drivers/test_ds.c:198                     | static_assert(!requires): DsSignSession::finish rejects NULL ctx   | [sec][S1][ds][static_assert][TC-013]               |
// | TC-014 | esp_security/crypto_drivers/test_ds.c:205                     | static_assert(!requires): ds_sign rejects NULL message             | [sec][S1][ds][static_assert][TC-014]               |
// | TC-015 | esp_security/crypto_drivers/test_ds.c:214                     | static_assert(!requires): ds_sign rejects NULL blob                | [sec][S1][ds][static_assert][TC-015]               |
// | TC-016 | esp_security/crypto_drivers/test_ds.c:222                     | static_assert(!requires): ds_sign rejects NULL signature           | [sec][S1][ds][static_assert][TC-016]               |
// | TC-017 | esp_security/crypto_drivers/test_ds.c:231                     | static_assert(!requires): ds_sign rejects raw RSA length 0         | [sec][S1][ds][static_assert][TC-017]               |
// | TC-018 | esp_security/crypto_drivers/test_ds.c:241                     | static_assert(!requires): ds_sign rejects raw RSA length 128       | [sec][S1][ds][static_assert][TC-018]               |
// | TC-019 | esp_security/crypto_drivers/test_ds.c:251                     | static_assert(!requires): ds_sign rejects raw HMAC key -1 / 6      | [sec][S1][ds][static_assert][TC-019]               |
// | TC-020 | esp_security/crypto_drivers/test_ds.c:297                     | DS start wrong HMAC key purpose (FPGA-only S1)                     | [sec][S1][ds][fpga][TC-020]                        |
// | TC-021 | esp_security/crypto_drivers/test_ds.c:310                     | DS blocking wrong HMAC key purpose (FPGA-only S1)                  | [sec][S1][ds][fpga][TC-021]                        |
// | TC-022 | esp_security/crypto_drivers/test_ds.c:321                     | DS async DsSignSession operation (FPGA-only S1)                    | [sec][S1][ds][fpga][TC-022]                        |
// | TC-023 | esp_security/crypto_drivers/test_ds.c:358                     | DS blocking operation (FPGA-only S1)                               | [sec][S1][ds][fpga][TC-023]                        |
// | TC-024 | esp_security/crypto_drivers/test_ds.c:396                     | DS invalid IV/C bit-flip error handling (FPGA-only S1)             | [sec][S1][ds][fpga][TC-024]                        |
// | TC-025 | esp_security/crypto_drivers/test_hmac.c:29                    | HMAC downstream JTAG enable (FPGA-only S1)                         | [sec][S1][hmac][fpga][TC-025]                      |
// | TC-026 | esp_security/crypto_drivers/test_hmac.c:50                    | HMAC downstream JTAG disable (FPGA-only S1)                        | [sec][S1][hmac][fpga][TC-026]                      |
// | TC-027 | esp_security/crypto_drivers/test_hmac.c:56                    | HMAC upstream MAC with zeroes (FPGA-only S1)                       | [sec][S1][hmac][fpga][TC-027]                      |
// | TC-028 | esp_security/crypto_drivers/test_hmac.c:72                    | HMAC upstream MAC from data (FPGA-only S1)                         | [sec][S1][hmac][fpga][TC-028]                      |
// | TC-029 | esp_security/crypto_drivers/test_hmac.c:84                    | HMAC upstream wait lock (FPGA-only S1)                             | [sec][S1][hmac][fpga][TC-029]                      |
// | TC-030 | esp_security/crypto_drivers/test_hmac.c:102                   | static_assert(!requires): hmac_calculate_efuse rejects -1 / 6      | [sec][S1][hmac][static_assert][TC-030]             |
// | TC-031 | mbedtls/mbedtls_ut/test_ecp.c:56                              | PSA ECDH Curve25519 key generation via PsaKeyHandle                | [sec][S0][QEMU][ecp][TC-031]                       |
// | TC-032 | mbedtls/mbedtls_ut/test_ecp.c:74                              | mbedtls ECP self-tests                                             | [sec][S0][QEMU][ecp][TC-032]                       |
// | TC-033 | mbedtls/mbedtls_ut/test_ecp.c:79                              | mbedtls ECP mul w/ koblitz SECP256K1                               | [sec][S0][QEMU][ecp][TC-033]                       |
// | TC-034 | mbedtls/mbedtls_ut/test_esp_crt_bundle.c:380                  | Covered in idf_cpp_tls::CrtBundle (Wave 1B.1 test_tls_mirrored)  | [sec][S0][crt_bundle][TC-034]..[TC-044]            |
// | TC-035 | mbedtls/mbedtls_ut/test_esp_crt_bundle.c:421                  | ADR-010 raw-X.509 internal exclusion (documented in test_tls)      | [sec][S0][crt_bundle][TC-034]..[TC-044]            |
// | TC-036 | mbedtls/mbedtls_ut/test_esp_crt_bundle.c:441                  | ADR-010 raw-X.509 internal exclusion (documented in test_tls)      | [sec][S0][crt_bundle][TC-034]..[TC-044]            |
// | TC-037 | mbedtls/mbedtls_ut/test_esp_crt_bundle.c:467                  | ADR-010 raw-X.509 internal exclusion (documented in test_tls)      | [sec][S0][crt_bundle][TC-034]..[TC-044]            |
// | TC-038 | mbedtls/mbedtls_ut/test_esp_crt_bundle.c:509                  | Covered in idf_cpp_tls::CrtBundle (Wave 1B.1 test_tls_mirrored)  | [sec][S0][crt_bundle][TC-034]..[TC-044]            |
// | TC-039 | mbedtls/mbedtls_ut/test_esp_crt_bundle.c:518                  | Covered in idf_cpp_tls::CrtBundle (Wave 1B.1 test_tls_mirrored)  | [sec][S0][crt_bundle][TC-034]..[TC-044]            |
// | TC-040 | mbedtls/mbedtls_ut/test_esp_crt_bundle.c:528                  | Covered in idf_cpp_tls::CrtBundle (Wave 1B.1 test_tls_mirrored)  | [sec][S0][crt_bundle][TC-034]..[TC-044]            |
// | TC-041 | mbedtls/mbedtls_ut/test_esp_crt_bundle.c:556                  | Covered in idf_cpp_tls::CrtBundle (Wave 1B.1 test_tls_mirrored)  | [sec][S0][crt_bundle][TC-034]..[TC-044]            |
// | TC-042 | mbedtls/mbedtls_ut/test_esp_crt_bundle.c:574                  | Covered in idf_cpp_tls::CrtBundle (Wave 1B.1 test_tls_mirrored)  | [sec][S0][crt_bundle][TC-034]..[TC-044]            |
// | TC-043 | mbedtls/mbedtls_ut/test_esp_crt_bundle.c:614                  | ADR-010 raw-X.509 internal exclusion (documented in test_tls)      | [sec][S0][crt_bundle][TC-034]..[TC-044]            |
// | TC-044 | mbedtls/mbedtls_ut/test_esp_crt_bundle.c:714                  | Covered in idf_cpp_tls::CrtBundle (Wave 1B.1 test_tls_mirrored)  | [sec][S0][crt_bundle][TC-034]..[TC-044]            |
// | TC-045 | mbedtls/mbedtls_ut/test_mbedtls.c:28                          | mbedtls AES self-tests w/ APB/DPORT stress loop                    | [sec][S0][QEMU][aes][TC-045]                       |
// | TC-046 | mbedtls/mbedtls_ut/test_mbedtls.c:35                          | mbedtls MPI self-tests w/ APB/DPORT stress loop                    | [sec][S0][QEMU][bignum][TC-046]                    |
// | TC-047 | mbedtls/mbedtls_ut/test_mbedtls.c:42                          | mbedtls RSA self-tests w/ APB/DPORT stress loop                    | [sec][S0][QEMU][bignum][TC-047]                    |
// | TC-048 | mbedtls/mbedtls_ut/test_mbedtls_mpi.c:111                     | MPI multiplication + esp_mpi_mul_mpi_mod up to 4096-bit            | [sec][S0][QEMU][bignum][TC-048]                    |
// | TC-049 | mbedtls/mbedtls_ut/test_mbedtls_mpi.c:221                     | MPI modular exponentiation + BAD_INPUT_DATA                        | [sec][S0][QEMU][bignum][TC-049]                    |
// | TC-050 | mbedtls/mbedtls_ut/test_md5.c:19                              | PSA MD5 known vector via HashOperation                             | [sec][S0][QEMU][md5][TC-050]                       |
// | TC-051 | mbedtls/mbedtls_ut/test_md5.c:49                              | PSA MD5 error cases (compile-time NULL + runtime size/abort)       | [sec][S0][QEMU][md5][TC-051]                       |
// | TC-052 | mbedtls/mbedtls_ut/test_md5.c:109                             | PSA MD5 clone operation via HashOperation::clone                   | [sec][S0][QEMU][md5][TC-052]                       |
// | TC-053 | mbedtls/mbedtls_ut/test_md5.c:155                             | PSA MD5 zero-length input one-shot & multipart                     | [sec][S0][QEMU][md5][TC-053]                       |
// | TC-054 | mbedtls/mbedtls_ut/test_md5.c:191                             | PSA MD5 incremental 16B updates vs one-shot                        | [sec][S0][QEMU][md5][TC-054]                       |
// | TC-055 | mbedtls/mbedtls_ut/test_psa_aes.c:51                          | PSA AES-256-ECB multipart roundtrip                                | [sec][S0][QEMU][aes][TC-055]                       |
// | TC-056 | mbedtls/mbedtls_ut/test_psa_aes.c:215                         | PSA AES-256-CBC 1600B DMA buffer test                              | [sec][S0][QEMU][aes][TC-056]                       |
// | TC-057 | mbedtls/mbedtls_ut/test_psa_aes.c:220                         | PSA AES-256-CBC multipart roundtrip                                | [sec][S0][QEMU][aes][TC-057]                       |
// | TC-058 | mbedtls/mbedtls_ut/test_psa_aes.c:302                         | PSA AES-256-CBC-PKCS7 aligned + unaligned multipart                | [sec][S0][QEMU][aes][TC-058]                       |
// | TC-059 | mbedtls/mbedtls_ut/test_psa_aes.c:448                         | PSA AES-256-CBC DMA descriptor buffer align test                   | [sec][S0][QEMU][aes][TC-059]                       |
// | TC-060 | mbedtls/mbedtls_ut/test_psa_aes.c:619                         | PSA AES-256-CTR 1000B DMA buffer test                              | [sec][S0][QEMU][aes][TC-060]                       |
// | TC-061 | mbedtls/mbedtls_ut/test_psa_aes.c:624                         | PSA AES-256-CTR 8B multipart roundtrip                             | [sec][S0][QEMU][aes][TC-061]                       |
// | TC-062 | mbedtls/mbedtls_ut/test_psa_aes.c:789                         | PSA AES-256-OFB 1000B DMA buffer test                              | [sec][S0][QEMU][aes][TC-062]                       |
// | TC-063 | mbedtls/mbedtls_ut/test_psa_aes.c:794                         | PSA AES-256-OFB 8B multipart roundtrip                             | [sec][S0][QEMU][aes][TC-063]                       |
// | TC-064 | mbedtls/mbedtls_ut/test_psa_aes.c:1046                        | PSA AES-256-CFB128 1000B DMA buffer test                           | [sec][S0][QEMU][aes][TC-064]                       |
// | TC-065 | mbedtls/mbedtls_ut/test_psa_aes.c:1164                        | PSA AES-128-CTR stream 1..999B chunk sweep                         | [sec][S0][QEMU][aes][TC-065]                       |
// | TC-066 | mbedtls/mbedtls_ut/test_psa_aes.c:1275                        | PSA AES-128-OFB stream 1..999B chunk sweep                         | [sec][S0][QEMU][aes][TC-066]                       |
// | TC-067 | mbedtls/mbedtls_ut/test_psa_aes.c:1389                        | PSA AES-256-CFB 8B multipart roundtrip                             | [sec][S0][QEMU][aes][TC-067]                       |
// | TC-068 | mbedtls/mbedtls_ut/test_psa_aes.c:1568                        | PSA AES-128-CFB128 17B stream test                                 | [sec][S0][QEMU][aes][TC-068]                       |
// | TC-069 | mbedtls/mbedtls_ut/test_psa_aes.c:1577                        | PSA AES-256-CTR in-place (input == output)                         | [sec][S0][QEMU][aes][TC-069]                       |
// | TC-070 | mbedtls/mbedtls_ut/test_psa_aes.c:1660                        | PSA AES-256-OFB 6000B chained DMA descriptors                      | [sec][S0][QEMU][aes][TC-070]                       |
// | TC-071 | mbedtls/mbedtls_ut/test_psa_aes.c:1841                        | PSA AES-128-CTR 0..63B internal DMA alignment sweep                | [sec][S0][QEMU][aes][TC-071]                       |
// | TC-072 | mbedtls/mbedtls_ut/test_psa_aes.c:2021                        | PSA AES PSRAM tests (guarded CONFIG_SPIRAM_USE_MALLOC)             | [sec][S0][aes][psram][TC-072]                      |
// | TC-073 | mbedtls/mbedtls_ut/test_psa_aes.c:2033                        | PSA AES external flash tests (guarded CONFIG_SPIRAM_USE_MALLOC)    | [sec][S0][aes][psram][TC-073]                      |
// | TC-074 | mbedtls/mbedtls_ut/test_psa_aes.c:2052                        | PSA AES task stack in RTC RAM                                      | [sec][S0][aes][rtc][TC-074]                        |
// | TC-075 | mbedtls/mbedtls_ut/test_psa_aes.c:2075                        | PSA AES task stack in PSRAM                                        | [sec][S0][aes][psram][TC-075]                      |
// | TC-076 | mbedtls/mbedtls_ut/test_psa_aes.c:2103                        | PSA AES-192-CBC roundtrip                                          | [sec][S0][QEMU][aes][TC-076]                       |
// | TC-077 | mbedtls/mbedtls_ut/test_psa_aes_gcm.c:48                      | PSA AES-128-GCM stream test via AeadOperation                      | [sec][S0][QEMU][gcm][TC-077]                       |
// | TC-078 | mbedtls/mbedtls_ut/test_psa_aes_gcm.c:299                     | PSA AES-128-GCM plaintext lengths 10..12345                        | [sec][S0][QEMU][gcm][TC-078]                       |
// | TC-079 | mbedtls/mbedtls_ut/test_psa_aes_gcm.c:398                     | PSA AES-128-GCM AAD lengths 0..5000                                | [sec][S0][QEMU][gcm][TC-079]                       |
// | TC-080 | mbedtls/mbedtls_ut/test_psa_aes_gcm.c:637                     | PSA AES-GCM 24-case Key/IV/PT/AAD length matrix                    | [sec][S0][QEMU][gcm][TC-080]                       |
// | TC-081 | mbedtls/mbedtls_ut/test_psa_aes_gcm.c:939                     | PSA AES-128-GCM shortened tag lengths 4/8/12/16                    | [sec][S0][QEMU][gcm][TC-081]                       |
// | TC-082 | mbedtls/mbedtls_ut/test_psa_aes_sha_parallel.c:133            | Concurrent PSA SHA-256 + AES-256-CBC multithreading                | [sec][S0][QEMU][parallel][TC-082]                  |
// | TC-083 | mbedtls/mbedtls_ut/test_psa_aes_sha_rsa.c:110                 | Shared ESP32 AES + SHA-512 + PSA SHA-256 concurrency               | [sec][S0][QEMU][hw_crypto][TC-083]                 |
// | TC-084 | mbedtls/mbedtls_ut/test_psa_aes_sha_rsa.c:159                 | Shared ESP32 AES + RSA busy-loop concurrency                       | [sec][S0][QEMU][hw_crypto][TC-084]                 |
// | TC-085 | mbedtls/mbedtls_ut/test_psa_aes_sha_rsa.c:193                 | Shared ESP32 SHA-512 + RSA busy-loop concurrency                   | [sec][S0][QEMU][hw_crypto][TC-085]                 |
// | TC-086 | mbedtls/mbedtls_ut/test_psa_aes_sha_rsa.c:227                 | Shared ESP32 PSA SHA-256 + RSA busy-loop concurrency               | [sec][S0][QEMU][hw_crypto][TC-086]                 |
// | TC-087 | mbedtls/mbedtls_ut/test_psa_aes_sha_rsa.c:261                 | Shared ESP32 AES + SHA-512 + RSA busy-loop concurrency             | [sec][S0][QEMU][hw_crypto][TC-087]                 |
// | TC-088 | mbedtls/mbedtls_ut/test_psa_cmac.c:60                         | PSA CMAC AES-128 compute & verify                                  | [sec][S0][QEMU][cmac][TC-088]                      |
// | TC-089 | mbedtls/mbedtls_ut/test_psa_cmac.c:104                        | PSA CMAC AES-256 compute & verify                                  | [sec][S0][QEMU][cmac][TC-089]                      |
// | TC-090 | mbedtls/mbedtls_ut/test_psa_cmac.c:147                        | PSA CMAC AES-128 multipart 1..31B chunks                           | [sec][S0][QEMU][cmac][TC-090]                      |
// | TC-091 | mbedtls/mbedtls_ut/test_psa_cmac.c:199                        | PSA CMAC AES-128 multipart verify & tamper fail                    | [sec][S0][QEMU][cmac][TC-091]                      |
// | TC-092 | mbedtls/mbedtls_ut/test_psa_cmac.c:258                        | PSA CMAC zero-length input compute & verify                        | [sec][S0][QEMU][cmac][TC-092]                      |
// | TC-093 | mbedtls/mbedtls_ut/test_psa_cmac.c:301                        | PSA CMAC internal vs DMA memory alignment                          | [sec][S0][QEMU][cmac][TC-093]                      |
// | TC-094 | mbedtls/mbedtls_ut/test_psa_cmac.c:354                        | PSA CMAC single-bit tamper verify failure                          | [sec][S0][QEMU][cmac][TC-094]                      |
// | TC-095 | mbedtls/mbedtls_ut/test_psa_hmac.c:133                        | PSA HMAC SHA-1 compute & verify                                    | [sec][S0][QEMU][hmac][TC-095]                      |
// | TC-096 | mbedtls/mbedtls_ut/test_psa_hmac.c:152                        | PSA HMAC SHA-256 compute & verify                                  | [sec][S0][QEMU][hmac][TC-096]                      |
// | TC-097 | mbedtls/mbedtls_ut/test_psa_hmac.c:171                        | PSA HMAC SHA-256 empty input                                       | [sec][S0][QEMU][hmac][TC-097]                      |
// | TC-098 | mbedtls/mbedtls_ut/test_psa_hmac.c:192                        | PSA HMAC SHA-256 multipart sign & verify                           | [sec][S0][QEMU][hmac][TC-098]                      |
// | TC-099 | mbedtls/mbedtls_ut/test_psa_hmac.c:223                        | PSA HMAC SHA-256 16-byte truncated MAC                             | [sec][S0][QEMU][hmac][TC-099]                      |
// | TC-100 | mbedtls/mbedtls_ut/test_psa_sha.c:52                          | PSA SHA-1 / SHA-256 / SHA-512 interleaving                         | [sec][S0][QEMU][sha][TC-100]                       |
// | TC-101 | mbedtls/mbedtls_ut/test_psa_sha.c:157                         | PSA SHA-1 / SHA-256 multithreading                                 | [sec][S0][QEMU][sha][TC-101]                       |
// | TC-102 | mbedtls/mbedtls_ut/test_psa_sha.c:245                         | PSA SHA-1 / SHA-256 / SHA-512 multithreaded self-tests             | [sec][S0][QEMU][sha][TC-102]                       |
// | TC-103 | mbedtls/mbedtls_ut/test_psa_sha.c:261                         | PSA SHA-512 clone via HashOperation::clone                         | [sec][S0][QEMU][sha][TC-103]                       |
// | TC-104 | mbedtls/mbedtls_ut/test_psa_sha.c:303                         | PSA SHA-384 clone via HashOperation::clone                         | [sec][S0][QEMU][sha][TC-104]                       |
// | TC-105 | mbedtls/mbedtls_ut/test_psa_sha.c:346                         | PSA SHA-256 clone via HashOperation::clone                         | [sec][S0][QEMU][sha][TC-105]                       |
// | TC-106 | mbedtls/mbedtls_ut/test_psa_sha.c:413                         | PSA SHA-256 HashOperation moved across FreeRTOS tasks              | [sec][S0][QEMU][sha][TC-106]                       |
// | TC-107 | mbedtls/mbedtls_ut/test_psa_sha.c:491                         | PSA SHA-256 input in flash .rodata                                 | [sec][S0][QEMU][sha][TC-107]                       |
// | TC-108 | mbedtls/mbedtls_ut/test_psa_sha.c:614                         | PSA SHA-256 PSRAM DMA (guarded CONFIG_SPIRAM_USE_MALLOC)           | [sec][S0][sha][psram][TC-108]                      |
// | TC-109 | mbedtls/mbedtls_ut/test_psa_sha.c:697                         | PSA SHA-256 task stack in RTC RAM                                  | [sec][S0][sha][rtc][TC-109]                        |
// | TC-110 | mbedtls/mbedtls_ut/test_psa_sha.c:721                         | PSA SHA-256 task stack in PSRAM                                    | [sec][S0][sha][psram][TC-110]                      |
// | TC-111 | mbedtls/mbedtls_ut/test_psa_sha.c:743                         | PSA SHA-384 "hello" + " world" clone                               | [sec][S0][QEMU][sha][TC-111]                       |
// | TC-112 | mbedtls/mbedtls_ut/test_sha.c:33                              | esp_sha() 32KB+6B SHA-1/224/384/512                                | [sec][S0][QEMU][sha][TC-112]                       |
// | TC-113 | mbedtls/mbedtls_ut/test_sha.c:121                             | esp_sha() 1MB mmap flash vs hash_compute                           | [sec][S0][QEMU][sha][TC-113]                       |
// | CPP-01 | ADR-003 / crypto_ops.hpp, error.hpp                           | ensure_psa_initialized() idempotency & PsaError mapping            | [sec][S0][QEMU][cpp][CPP-01]                     |
// | CPP-02 | ADR-003 / crypto_ops.hpp                                      | PsaKeyHandle move-only, rvalue view() deletion, release/adopt      | [sec][S0][QEMU][cpp][CPP-02]                     |
// | CPP-03 | ADR-003 / zeroize.hpp                                         | ZeroizedArray & ZeroizedVector self-overlap assign & wipe-on-drop  | [sec][S0][QEMU][cpp][CPP-03]                     |
// | CPP-04 | ADR-003 / zeroize.hpp                                         | constant_time_equal() byte/u8/string_view edge cases               | [sec][S0][QEMU][cpp][CPP-04]                     |
// | CPP-05 | ADR-003 / crypto_ops.hpp                                      | Multi-part operations abort-on-drop, move stability & HKDF-SHA256  | [sec][S0][QEMU][cpp][CPP-05]                     |
// | CPP-06 | ADR-009 / polyfill.hpp                                        | Polyfill #6 MacEngine & Signer S0 PSA path                         | [sec][S0][QEMU][cpp][CPP-06]                     |
// | CPP-07 | ADR-003 / entropy_and_locks.hpp                               | BootloaderRandomEntropyGuard nested refcount & fill_random         | [sec][S0][QEMU][cpp][CPP-07]                     |
// | CPP-08 | ADR-003 / entropy_and_locks.hpp                               | CryptoLockGuard & CryptoPeriphClockGuard move/release/disable      | [sec][S0][QEMU][cpp][CPP-08]                     |
// | CPP-09 | ADR-003 / nvs_sec.hpp                                         | NvsSecScheme & NvsSecKeys RAII & Kconfig guards                    | [sec][S0][QEMU][cpp][CPP-09]                     |
// | CPP-10 | ADR-003 / types.hpp, crypto_ops.hpp                           | KeyType/Alg/sizes constexpr, ECDH agreement & RSA OAEP roundtrip   | [sec][S0][QEMU][cpp][CPP-10]                     |
// +--------+---------------------------------------------------------------+--------------------------------------------------------------------+----------------------------------------------------+

#include "freertos/FreeRTOS.h" // IWYU pragma: keep
#include "freertos/semphr.h"
#include "freertos/task.h"

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <expected>
#include <memory>
#include <new>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

#include "idf_cpp/core/core.hpp"
#include "idf_cpp/sec/sec.hpp"

#include "esp_err.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_memory_utils.h"
#include "esp_partition.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "sdkconfig.h"
#include "soc/lldesc.h"
#include "soc/soc_caps.h"
#include "soc/uart_reg.h"
#include "spi_flash_mmap.h"
#include "unity.h"

#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#include "mbedtls/bignum.h"
#include "mbedtls/private/aes.h"
#include "mbedtls/private/ecdsa.h"
#include "mbedtls/private/ecp.h"
#include "mbedtls/private/rsa.h"
extern "C" {
#include "mbedtls/psa_util.h"
}
#include "sha/sha_parallel_engine.h"

#if defined(CONFIG_IDF_TARGET_ESP32) && (CONFIG_IDF_TARGET_ESP32)
#include "aes/esp_aes.h"
#endif

#if defined(CONFIG_ESP_SECURITY_ENABLE_FPGA_TESTS) && (CONFIG_ESP_SECURITY_ENABLE_FPGA_TESTS)
#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED)
#include "esp_ds.h"
#include "rom/efuse.h"
#endif
#if defined(SOC_HMAC_SUPPORTED) && (SOC_HMAC_SUPPORTED)
#include "esp_efuse.h"
#include "esp_efuse_table.h"
#include "esp_hmac.h"
#endif
#endif

#if !defined(CONFIG_FREERTOS_UNICORE)
inline uint32_t read_uart_date_reg_0() noexcept {
    return REG_READ(UART_DATE_REG(0));
}
#endif

namespace {

constexpr const char *kTag = "sec_test";

// ---------------------------------------------------------------------------
// Compile-Time Contracts, Negative Proofs (`static_assert(!requires{...})`)
// & S0/S1 Target Gating (20 Ledger Candidates + C++26 Type/Lifetime Safety)
// ---------------------------------------------------------------------------

template <typename T>
concept CanBoolCast = requires(T val) { static_cast<bool>(val); };

// Error type invariants
static_assert(std::is_trivially_copyable_v<idf_cpp::sec::PsaError>);
static_assert(!std::is_convertible_v<idf_cpp::sec::PsaError, bool>);
static_assert(!CanBoolCast<idf_cpp::sec::PsaError>);
static_assert(idf_cpp::core::DomainErrorConvertible<idf_cpp::sec::PsaError>);
static_assert(!std::is_convertible_v<int32_t, idf_cpp::sec::PsaError>);

// Enum strong-typing (no implicit integer widening/narrowing)
static_assert(!std::is_convertible_v<int, idf_cpp::sec::EfuseHmacKeyBlock>);
static_assert(!std::is_convertible_v<int, idf_cpp::sec::RsaDsKeyLength>);
static_assert(!std::is_convertible_v<int, idf_cpp::sec::HashAlg>);
static_assert(!std::is_convertible_v<int, idf_cpp::sec::CipherAlg>);

// Move-only RAII invariants
static_assert(!std::is_copy_constructible_v<idf_cpp::sec::PsaKeyHandle>);
static_assert(!std::is_copy_assignable_v<idf_cpp::sec::PsaKeyHandle>);
static_assert(std::is_move_constructible_v<idf_cpp::sec::PsaKeyHandle>);
static_assert(std::is_move_assignable_v<idf_cpp::sec::PsaKeyHandle>);

static_assert(!std::is_copy_constructible_v<idf_cpp::sec::KeyAttributes>);
static_assert(!std::is_copy_assignable_v<idf_cpp::sec::KeyAttributes>);
static_assert(std::is_move_constructible_v<idf_cpp::sec::KeyAttributes>);
static_assert(std::is_move_assignable_v<idf_cpp::sec::KeyAttributes>);

static_assert(!std::is_copy_constructible_v<idf_cpp::sec::HashOperation>);
static_assert(!std::is_copy_assignable_v<idf_cpp::sec::HashOperation>);
static_assert(std::is_move_constructible_v<idf_cpp::sec::HashOperation>);
static_assert(std::is_move_assignable_v<idf_cpp::sec::HashOperation>);

static_assert(!std::is_copy_constructible_v<idf_cpp::sec::MacOperation>);
static_assert(!std::is_copy_assignable_v<idf_cpp::sec::MacOperation>);
static_assert(std::is_move_constructible_v<idf_cpp::sec::MacOperation>);

static_assert(!std::is_copy_constructible_v<idf_cpp::sec::CipherOperation>);
static_assert(!std::is_copy_assignable_v<idf_cpp::sec::CipherOperation>);
static_assert(std::is_move_constructible_v<idf_cpp::sec::CipherOperation>);

static_assert(!std::is_copy_constructible_v<idf_cpp::sec::AeadOperation>);
static_assert(!std::is_copy_assignable_v<idf_cpp::sec::AeadOperation>);
static_assert(std::is_move_constructible_v<idf_cpp::sec::AeadOperation>);

static_assert(!std::is_copy_constructible_v<idf_cpp::sec::KeyDerivation>);
static_assert(!std::is_copy_assignable_v<idf_cpp::sec::KeyDerivation>);
static_assert(std::is_move_constructible_v<idf_cpp::sec::KeyDerivation>);

static_assert(!std::is_copy_constructible_v<idf_cpp::sec::ZeroizedArray<32U>>);
static_assert(!std::is_copy_assignable_v<idf_cpp::sec::ZeroizedArray<32U>>);
static_assert(std::is_move_constructible_v<idf_cpp::sec::ZeroizedArray<32U>>);

static_assert(!std::is_copy_constructible_v<idf_cpp::sec::ZeroizedVector<std::byte>>);
static_assert(!std::is_copy_assignable_v<idf_cpp::sec::ZeroizedVector<std::byte>>);
static_assert(std::is_move_constructible_v<idf_cpp::sec::ZeroizedVector<std::byte>>);

static_assert(!std::is_copy_constructible_v<idf_cpp::sec::BootloaderRandomEntropyGuard>);
static_assert(!std::is_copy_assignable_v<idf_cpp::sec::BootloaderRandomEntropyGuard>);
static_assert(std::is_move_constructible_v<idf_cpp::sec::BootloaderRandomEntropyGuard>);

static_assert(!std::is_copy_constructible_v<idf_cpp::sec::CryptoShaAesLockGuard>);
static_assert(!std::is_copy_assignable_v<idf_cpp::sec::CryptoShaAesLockGuard>);
static_assert(std::is_move_constructible_v<idf_cpp::sec::CryptoShaAesLockGuard>);

static_assert(!std::is_copy_constructible_v<idf_cpp::sec::CryptoAesClockGuard>);
static_assert(!std::is_copy_assignable_v<idf_cpp::sec::CryptoAesClockGuard>);
static_assert(std::is_move_constructible_v<idf_cpp::sec::CryptoAesClockGuard>);

static_assert(!std::is_copy_constructible_v<idf_cpp::sec::NvsSecScheme>);
static_assert(!std::is_copy_assignable_v<idf_cpp::sec::NvsSecScheme>);
static_assert(std::is_move_constructible_v<idf_cpp::sec::NvsSecScheme>);

static_assert(!std::is_copy_constructible_v<idf_cpp::sec::RsaDsPlaintextParams>);
static_assert(!std::is_copy_assignable_v<idf_cpp::sec::RsaDsPlaintextParams>);
static_assert(std::is_move_constructible_v<idf_cpp::sec::RsaDsPlaintextParams>);

static_assert(!std::is_copy_constructible_v<idf_cpp::sec::DsSignSession>);
static_assert(!std::is_copy_assignable_v<idf_cpp::sec::DsSignSession>);
static_assert(std::is_move_constructible_v<idf_cpp::sec::DsSignSession>);

static_assert(!std::is_copy_constructible_v<idf_cpp::sec::MacEngine>);
static_assert(!std::is_copy_assignable_v<idf_cpp::sec::MacEngine>);
static_assert(std::is_move_constructible_v<idf_cpp::sec::MacEngine>);

static_assert(!std::is_copy_constructible_v<idf_cpp::sec::Signer>);
static_assert(!std::is_copy_assignable_v<idf_cpp::sec::Signer>);
static_assert(std::is_move_constructible_v<idf_cpp::sec::Signer>);

// RsaDsDataContext is copyable intrusive refcounted handle
static_assert(std::is_copy_constructible_v<idf_cpp::sec::RsaDsDataContext>);
static_assert(std::is_copy_assignable_v<idf_cpp::sec::RsaDsDataContext>);

// PsaKeyHandle rvalue borrow deletion
template <typename Handle>
concept CanLvalueView = requires(const Handle &h) { h.view(); };
template <typename Handle>
concept CanRvalueView = requires(Handle &&h) { std::move(h).view(); };
template <typename Handle>
concept CanLvalueConvertView = requires(const Handle &h) { static_cast<idf_cpp::sec::PsaKeyView>(h); };
template <typename Handle>
concept CanRvalueConvertView =
    requires(Handle &&h) { static_cast<idf_cpp::sec::PsaKeyView>(std::move(h)); };

static_assert(CanLvalueView<idf_cpp::sec::PsaKeyHandle>);
static_assert(!CanRvalueView<idf_cpp::sec::PsaKeyHandle>,
              "PsaKeyHandle::view() must be deleted on rvalues to prevent dangling PsaKeyView");
static_assert(CanLvalueConvertView<idf_cpp::sec::PsaKeyHandle>);
static_assert(!CanRvalueConvertView<idf_cpp::sec::PsaKeyHandle>,
              "PsaKeyHandle::operator PsaKeyView() must be deleted on rvalues");

// Polyfill #6 backend concept satisfaction
static_assert(idf_cpp::sec::MacBackend<idf_cpp::sec::PsaMacBackend>);
static_assert(idf_cpp::sec::MacBackend<idf_cpp::sec::EfuseMacBackend> == idf_cpp::sec::kHasHmacHardware);
static_assert(idf_cpp::sec::SignerBackend<idf_cpp::sec::PsaSignerBackend>);
static_assert(idf_cpp::sec::MacEngine::kIsHwAccelerated == idf_cpp::sec::kHasHmacHardware);
static_assert(idf_cpp::sec::Signer::kIsHwAccelerated == idf_cpp::sec::kHasPsaRsaDsDriver);

// Constexpr PSA sizing checks
static_assert(idf_cpp::sec::sizes::hash_length(idf_cpp::sec::HashAlg::Md5) == 16U);
static_assert(idf_cpp::sec::sizes::hash_length(idf_cpp::sec::HashAlg::Sha1) == 20U);
static_assert(idf_cpp::sec::sizes::hash_length(idf_cpp::sec::HashAlg::Sha224) == 28U);
static_assert(idf_cpp::sec::sizes::hash_length(idf_cpp::sec::HashAlg::Sha256) == 32U);
static_assert(idf_cpp::sec::sizes::hash_length(idf_cpp::sec::HashAlg::Sha384) == 48U);
static_assert(idf_cpp::sec::sizes::hash_length(idf_cpp::sec::HashAlg::Sha512) == 64U);
static_assert(idf_cpp::sec::sizes::mac_length(idf_cpp::sec::KeyType::aes(), 128U, idf_cpp::sec::MacAlg::cmac()) ==
              16U);
static_assert(idf_cpp::sec::sizes::mac_length(idf_cpp::sec::KeyType::hmac(), 256U,
                                          idf_cpp::sec::MacAlg::hmac(idf_cpp::sec::HashAlg::Sha256)) ==
              32U);
static_assert(
    idf_cpp::sec::sizes::mac_length(
        idf_cpp::sec::KeyType::hmac(), 256U,
        idf_cpp::sec::MacAlg::hmac(idf_cpp::sec::HashAlg::Sha256).truncated(16U)) == 16U);

// ---------------------------------------------------------------------------
// Ledger `static_assert_candidates` (20 / 20 Explicit Negative Proofs)
// ---------------------------------------------------------------------------

// TC-001..TC-004: esp_ds_encrypt_params_using_key_type NULL data / iv / p_data / key
template <typename NullT>
concept CanDsEncryptNullBlob = requires(NullT null_arg,
                                        const idf_cpp::sec::RsaDsPlaintextParams &pt,
                                        std::span<const std::byte, idf_cpp::sec::kDsIvBytes> iv,
                                        std::span<const std::byte, 32U> key) {
    idf_cpp::sec::ds_encrypt_params(null_arg, pt, iv, key);
};
static_assert(!CanDsEncryptNullBlob<std::nullptr_t>,
              "TC-001: ds_encrypt_params must reject NULL out_blob");

template <typename NullT>
concept CanDsEncryptNullIv = requires(idf_cpp::sec::RsaDsEncryptedBlob &blob,
                                      const idf_cpp::sec::RsaDsPlaintextParams &pt,
                                      NullT null_arg,
                                      std::span<const std::byte, 32U> key) {
    idf_cpp::sec::ds_encrypt_params(blob, pt, null_arg, key);
};
static_assert(!CanDsEncryptNullIv<std::nullptr_t>,
              "TC-002: ds_encrypt_params must reject NULL iv");

template <typename NullT>
concept CanDsEncryptNullPlaintext = requires(idf_cpp::sec::RsaDsEncryptedBlob &blob,
                                             NullT null_arg,
                                             std::span<const std::byte, idf_cpp::sec::kDsIvBytes> iv,
                                             std::span<const std::byte, 32U> key) {
    idf_cpp::sec::ds_encrypt_params(blob, null_arg, iv, key);
};
static_assert(!CanDsEncryptNullPlaintext<std::nullptr_t>,
              "TC-003: ds_encrypt_params must reject NULL plaintext");

template <typename NullT>
concept CanDsEncryptNullKey = requires(idf_cpp::sec::RsaDsEncryptedBlob &blob,
                                       const idf_cpp::sec::RsaDsPlaintextParams &pt,
                                       std::span<const std::byte, idf_cpp::sec::kDsIvBytes> iv,
                                       NullT null_arg) {
    idf_cpp::sec::ds_encrypt_params(blob, pt, iv, null_arg);
};
static_assert(!CanDsEncryptNullKey<std::nullptr_t>,
              "TC-004: ds_encrypt_params must reject NULL raw_key");

// TC-006..TC-011: esp_ds_start_sign NULL message / ds_data / ctx / rsa_length 0, 128 / HMAC key OOB
template <typename NullT>
concept CanDsStartSignNullMsg = requires(const idf_cpp::sec::RsaDsDataContext &ctx, NullT null_arg) {
    idf_cpp::sec::DsSignSession::start(ctx, null_arg);
};
static_assert(!CanDsStartSignNullMsg<std::nullptr_t>,
              "TC-006: DsSignSession::start must reject NULL message");

template <typename NullT>
concept CanDsStartSignNullCtx = requires(NullT null_arg, std::span<const std::byte> msg) {
    idf_cpp::sec::DsSignSession::start(null_arg, msg);
};
static_assert(!CanDsStartSignNullCtx<std::nullptr_t>,
              "TC-007: DsSignSession::start must reject NULL ds_data context");

template <typename NullT>
concept CanDsStartSignOutPtr = requires(const idf_cpp::sec::RsaDsDataContext &ctx,
                                        std::span<const std::byte> msg,
                                        NullT null_arg) {
    idf_cpp::sec::DsSignSession::start(ctx, msg, null_arg);
};
static_assert(!CanDsStartSignOutPtr<std::nullptr_t>,
              "TC-008: DsSignSession::start returns Result<DsSignSession>, rejecting NULL output context ptr");

template <typename BadInt, BadInt Val>
concept CanSetDsRawRsaLen = requires(idf_cpp::sec::RsaDsPlaintextParams &pt,
                                     std::span<const uint32_t> y,
                                     std::span<const uint32_t> m,
                                     std::span<const uint32_t> rb) {
    pt.set_operands(Val, y, m, rb, 0U);
};
static_assert(!CanSetDsRawRsaLen<int, 0>,
              "TC-009: RsaDsPlaintextParams::set_operands must reject raw RSA length 0");
static_assert(!CanSetDsRawRsaLen<int, 128>,
              "TC-010: RsaDsPlaintextParams::set_operands must reject out-of-range RSA length 128");

template <typename BadInt, BadInt Val>
concept CanCreateDsCtxRawKeyId = requires(const idf_cpp::sec::RsaDsEncryptedBlob &blob) {
    idf_cpp::sec::RsaDsDataContext::create(blob, Val);
};
static_assert(!CanCreateDsCtxRawKeyId<int, 6>,
              "TC-011a: RsaDsDataContext::create must reject HMAC_KEY_MAX (raw 6)");
static_assert(!CanCreateDsCtxRawKeyId<int, -1>,
              "TC-011b: RsaDsDataContext::create must reject HMAC_KEY0 - 1 (raw -1)");

// TC-012..TC-013: esp_ds_finish_sign NULL signature / NULL context
template <typename NullT>
concept CanDsFinishNullSig = requires(idf_cpp::sec::DsSignSession &sess, NullT null_arg) {
    sess.finish(null_arg);
};
static_assert(!CanDsFinishNullSig<std::nullptr_t>,
              "TC-012: DsSignSession::finish must reject NULL signature span");

template <typename NullT>
concept CanDsFinishFreeNullCtx = requires(std::span<std::byte> sig, NullT null_arg) {
    idf_cpp::sec::DsSignSession::finish(sig, null_arg);
};
static_assert(!CanDsFinishFreeNullCtx<std::nullptr_t>,
              "TC-013: DsSignSession::finish is an instance method and cannot accept NULL context");

// TC-014..TC-019: blocking esp_ds_sign NULL message / data / signature / rsa_length 0, 128 / HMAC key OOB
template <typename NullT>
concept CanDsSignNullMsg = requires(const idf_cpp::sec::RsaDsEncryptedBlob &blob,
                                    NullT null_arg,
                                    std::span<std::byte> sig) {
    idf_cpp::sec::ds_sign(blob, idf_cpp::sec::EfuseHmacKeyBlock::Key1, null_arg, sig);
};
static_assert(!CanDsSignNullMsg<std::nullptr_t>,
              "TC-014: ds_sign must reject NULL message");

template <typename NullT>
concept CanDsSignNullBlob = requires(NullT null_arg,
                                     std::span<const std::byte> msg,
                                     std::span<std::byte> sig) {
    idf_cpp::sec::ds_sign(null_arg, idf_cpp::sec::EfuseHmacKeyBlock::Key1, msg, sig);
};
static_assert(!CanDsSignNullBlob<std::nullptr_t>,
              "TC-015: ds_sign must reject NULL blob");

template <typename NullT>
concept CanDsSignNullSig = requires(const idf_cpp::sec::RsaDsEncryptedBlob &blob,
                                    std::span<const std::byte> msg,
                                    NullT null_arg) {
    idf_cpp::sec::ds_sign(blob, idf_cpp::sec::EfuseHmacKeyBlock::Key1, msg, null_arg);
};
static_assert(!CanDsSignNullSig<std::nullptr_t>,
              "TC-016: ds_sign must reject NULL signature");

template <typename BadInt, BadInt Val>
concept CanAssignDsBlobRawLen = requires(idf_cpp::sec::RsaDsEncryptedBlob &blob) {
    blob.rsa_length = Val;
};
static_assert(!CanAssignDsBlobRawLen<int, 0>,
              "TC-017: RsaDsEncryptedBlob::rsa_length must reject raw 0");
static_assert(!CanAssignDsBlobRawLen<int, 128>,
              "TC-018: RsaDsEncryptedBlob::rsa_length must reject raw 128");

template <typename BadInt, BadInt Val>
concept CanDsSignRawKeyId = requires(const idf_cpp::sec::RsaDsEncryptedBlob &blob,
                                     std::span<const std::byte> msg,
                                     std::span<std::byte> sig) {
    idf_cpp::sec::ds_sign(blob, Val, msg, sig);
};
static_assert(!CanDsSignRawKeyId<int, 6>,
              "TC-019a: ds_sign must reject HMAC_KEY_MAX (raw 6)");
static_assert(!CanDsSignRawKeyId<int, -1>,
              "TC-019b: ds_sign must reject HMAC_KEY0 - 1 (raw -1)");

// TC-030: esp_hmac_calculate out-of-range key IDs HMAC_KEY0 - 1 and HMAC_KEY_MAX
template <typename BadInt, BadInt Val>
concept CanHmacCalcRawKeyId = requires(std::span<const std::byte> msg) {
    idf_cpp::sec::hmac_calculate_efuse(Val, msg);
};
static_assert(!CanHmacCalcRawKeyId<int, -1>,
              "TC-030a: hmac_calculate_efuse must reject HMAC_KEY0 - 1 (raw -1)");
static_assert(!CanHmacCalcRawKeyId<int, 6>,
              "TC-030b: hmac_calculate_efuse must reject HMAC_KEY_MAX (raw 6)");

// TC-038: esp_crt_bundle_set(NULL, 0) belongs to idf_cpp_tls::CrtBundle and is verified
// against the real CrtBundle API in main/test_tls_mirrored.cpp (Wave 1B.1).

// TC-051 (compile-time portion): NULL pointers in PSA hash APIs rejected by std::span
template <typename NullT>
concept CanHashComputeNullIn = requires(NullT null_arg, std::span<std::byte> out) {
    idf_cpp::sec::hash_compute(idf_cpp::sec::HashAlg::Md5, null_arg, out);
};
template <typename NullT>
concept CanHashComputeNullOut = requires(std::span<const std::byte> in, NullT null_arg) {
    idf_cpp::sec::hash_compute(idf_cpp::sec::HashAlg::Md5, in, null_arg);
};
template <typename NullT>
concept CanHashOpUpdateNull = requires(idf_cpp::sec::HashOperation &op, NullT null_arg) {
    op.update(null_arg);
};
template <typename NullT>
concept CanHashOpFinishNull = requires(idf_cpp::sec::HashOperation &op, NullT null_arg) {
    op.finish(null_arg);
};
static_assert(!CanHashComputeNullIn<std::nullptr_t>);
static_assert(!CanHashComputeNullOut<std::nullptr_t>);
static_assert(!CanHashOpUpdateNull<std::nullptr_t>);
static_assert(!CanHashOpFinishNull<std::nullptr_t>);

// ---------------------------------------------------------------------------
// S0 vs S1 Hardware Capability Gating Proofs (esp32 vs esp32s2 / esp32s3)
// ---------------------------------------------------------------------------

template <typename MsgT>
concept HasHmacEfuseCall = requires(MsgT msg) {
    idf_cpp::sec::hmac_calculate_efuse(idf_cpp::sec::EfuseHmacKeyBlock::Key0, msg);
};

template <typename BlockT>
concept HasMacEngineFromEfuse = requires(BlockT key_id) {
    idf_cpp::sec::MacEngine::from_efuse(key_id);
};

template <typename CtxT>
concept HasSignerFromRsaDs = requires(const CtxT &ctx) {
    idf_cpp::sec::Signer::from_rsa_ds(ctx, idf_cpp::sec::AsymmetricSigAlg::rsa_pkcs1v15(
                                           idf_cpp::sec::HashAlg::Sha256));
};

template <typename BlobT>
concept HasDsEncryptParamsCall =
    requires(BlobT &blob,
             const idf_cpp::sec::RsaDsPlaintextParams &pt,
             std::span<const std::byte, idf_cpp::sec::kDsIvBytes> iv,
             std::span<const std::byte, 32U> key) {
        idf_cpp::sec::ds_encrypt_params(blob, pt, iv, key);
    };

template <typename BlobT>
concept HasDsSignCall = requires(const BlobT &blob,
                                 std::span<const std::byte> msg,
                                 std::span<std::byte> sig) {
    idf_cpp::sec::ds_sign(blob, idf_cpp::sec::EfuseHmacKeyBlock::Key1, msg, sig);
};

template <typename CtxT>
concept HasDsSessionStartCall = requires(const CtxT &ctx, std::span<const std::byte> msg) {
    idf_cpp::sec::DsSignSession::start(ctx, msg);
};

template <typename BlobT>
concept HasRsaDsDataContextCreate = requires(const BlobT &blob) {
    idf_cpp::sec::RsaDsDataContext::create(blob, idf_cpp::sec::EfuseHmacKeyBlock::Key1);
};

template <typename CfgT>
concept HasNvsRegisterHmac = requires(const CfgT &cfg) {
    idf_cpp::sec::NvsSecScheme::register_hmac(cfg);
};

template <idf_cpp::sec::CryptoLockKind Kind>
concept CanInstantiateCryptoLock = requires {
    idf_cpp::sec::CryptoLockGuard<Kind>::acquire();
};

template <idf_cpp::sec::CryptoPeriphClockKind Kind>
concept CanInstantiateCryptoClock = requires {
    idf_cpp::sec::CryptoPeriphClockGuard<Kind>::enable();
};

static_assert(HasHmacEfuseCall<std::span<const std::byte>> == idf_cpp::sec::kHasHmacHardware);
static_assert(HasMacEngineFromEfuse<idf_cpp::sec::EfuseHmacKeyBlock> == idf_cpp::sec::kHasHmacHardware);
static_assert(HasNvsRegisterHmac<idf_cpp::sec::NvsSecHmacConfig> == idf_cpp::sec::kHasHmacHardware);
static_assert(HasSignerFromRsaDs<idf_cpp::sec::RsaDsDataContext> == idf_cpp::sec::kHasDigSignHardware);
static_assert(HasDsEncryptParamsCall<idf_cpp::sec::RsaDsEncryptedBlob> == idf_cpp::sec::kHasDigSignHardware);
static_assert(HasDsSignCall<idf_cpp::sec::RsaDsEncryptedBlob> == idf_cpp::sec::kHasDigSignHardware);
static_assert(HasDsSessionStartCall<idf_cpp::sec::RsaDsDataContext> == idf_cpp::sec::kHasDigSignHardware);
static_assert(HasRsaDsDataContextCreate<idf_cpp::sec::RsaDsEncryptedBlob> ==
              idf_cpp::sec::kHasDigSignHardware);
static_assert(CanInstantiateCryptoLock<idf_cpp::sec::CryptoLockKind::Hmac> ==
              idf_cpp::sec::kHasHmacHardware);
static_assert(CanInstantiateCryptoLock<idf_cpp::sec::CryptoLockKind::DigSign> ==
              idf_cpp::sec::kHasDigSignHardware);
static_assert(CanInstantiateCryptoClock<idf_cpp::sec::CryptoPeriphClockKind::Hmac> ==
              idf_cpp::sec::kHasHmacPeriphClk);
static_assert(CanInstantiateCryptoClock<idf_cpp::sec::CryptoPeriphClockKind::DigSign> ==
              idf_cpp::sec::kHasDigSignPeriphClk);

// Verify non-templated positive callability on both S0 and S1
static_assert(requires(idf_cpp::sec::DsSignSession &sess, std::span<std::byte> sig) {
    sess.finish(sig);
});
static_assert(requires(idf_cpp::sec::RsaDsPlaintextParams &pt,
                       std::span<const uint32_t> y,
                       std::span<const uint32_t> m,
                       std::span<const uint32_t> rb) {
    pt.set_operands(idf_cpp::sec::RsaDsKeyLength::Bits4096, y, m, rb, 0U);
});

// ---------------------------------------------------------------------------
// Shared Helpers (Avoiding Duplication Across Tests)
// ---------------------------------------------------------------------------

[[nodiscard]] inline std::span<const std::byte> as_bytes_view(const uint8_t *ptr,
                                                              std::size_t len) noexcept {
    return std::as_bytes(std::span<const uint8_t>{ptr, len});
}

[[nodiscard]] inline std::span<std::byte> as_writable_bytes_view(uint8_t *ptr,
                                                                 std::size_t len) noexcept {
    return std::as_writable_bytes(std::span<uint8_t>{ptr, len});
}

[[nodiscard]] inline std::span<const std::byte> as_bytes_view(std::string_view sv) noexcept {
    return std::as_bytes(std::span<const char>{sv.data(), sv.size()});
}

inline void bin_to_hex(std::span<char> out_hex, std::span<const uint8_t> bin) noexcept {
    constexpr char kHex[] = "0123456789abcdef";
    TEST_ASSERT_TRUE(out_hex.size() > (bin.size() * 2U));
    for (std::size_t i = 0; i < bin.size(); ++i) {
        out_hex[2U * i] = kHex[(bin[i] >> 4U) & 0x0FU];
        out_hex[(2U * i) + 1U] = kHex[bin[i] & 0x0FU];
    }
    out_hex[bin.size() * 2U] = '\0';
}

#ifndef CONFIG_FREERTOS_UNICORE
std::atomic<bool> g_apb_access_corrupt{false};

void apb_access_loop_task(void * /*arg*/) {
    const uint32_t initial = read_uart_date_reg_0();
    uint32_t iters = 0U;
    for (;;) {
        if (read_uart_date_reg_0() != initial) {
            g_apb_access_corrupt.store(true, std::memory_order_relaxed);
        }
        if ((++iters & 0x0FU) == 0U) {
            vTaskDelay(1);
        } else {
            taskYIELD();
        }
    }
}
#endif

class ApbDportAccessGuard final {
public:
    ApbDportAccessGuard() noexcept {
#ifndef CONFIG_FREERTOS_UNICORE
        g_apb_access_corrupt.store(false, std::memory_order_relaxed);
        const BaseType_t other_core = (xPortGetCoreID() == 0) ? 1 : 0;
        const BaseType_t created = xTaskCreatePinnedToCore(
            apb_access_loop_task, "accessAPB", 2048, nullptr, tskIDLE_PRIORITY, &handle_, other_core);
        TEST_ASSERT_EQUAL(pdPASS, created);
#endif
    }

    ~ApbDportAccessGuard() noexcept { verify(); }

    ApbDportAccessGuard(const ApbDportAccessGuard &) = delete;
    ApbDportAccessGuard &operator=(const ApbDportAccessGuard &) = delete;

    void verify() noexcept {
#ifndef CONFIG_FREERTOS_UNICORE
        if (handle_ != nullptr) {
            vTaskDelete(handle_);
            handle_ = nullptr;
            TEST_ASSERT_FALSE(g_apb_access_corrupt.load(std::memory_order_relaxed));
        }
#endif
    }

private:
#ifndef CONFIG_FREERTOS_UNICORE
    TaskHandle_t handle_{nullptr};
#endif
};

[[nodiscard]] idf_cpp::sec::PsaKeyHandle import_aes_key(std::span<const uint8_t> key_bytes,
                                                    idf_cpp::sec::KeyUsageFlags usage,
                                                    idf_cpp::sec::Algorithm alg) noexcept {
    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());
    idf_cpp::sec::KeyAttributes attrs;
    attrs.set_type(idf_cpp::sec::KeyType::aes())
        .set_bits(key_bytes.size() * 8U)
        .set_usage(usage)
        .set_algorithm(alg);
    auto res = idf_cpp::sec::PsaKeyHandle::import_key(attrs, std::as_bytes(key_bytes));
    TEST_ASSERT_TRUE(res.has_value());
    return std::move(*res);
}

[[nodiscard]] idf_cpp::sec::PsaKeyHandle import_hmac_key(std::span<const uint8_t> key_bytes,
                                                     idf_cpp::sec::MacAlg alg) noexcept {
    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());
    idf_cpp::sec::KeyAttributes attrs;
    attrs.set_type(idf_cpp::sec::KeyType::hmac())
        .set_bits(key_bytes.size() * 8U)
        .set_lifetime(idf_cpp::sec::KeyLifetime::volatile_local())
        .set_usage(idf_cpp::sec::KeyUsage::SignMessage | idf_cpp::sec::KeyUsage::VerifyMessage)
        .set_algorithm(alg);
    auto res = idf_cpp::sec::PsaKeyHandle::import_key(attrs, std::as_bytes(key_bytes));
    TEST_ASSERT_TRUE(res.has_value());
    return std::move(*res);
}

void run_aes_cipher_multipart_roundtrip(idf_cpp::sec::CipherAlg alg,
                                        std::span<const uint8_t> key_bytes,
                                        std::span<const uint8_t> iv_bytes,
                                        std::size_t total_len,
                                        std::size_t chunk_size,
                                        uint8_t fill_byte,
                                        std::span<const uint8_t> expected_tail = {},
                                        uint32_t dma_caps = 0U) {
    auto key = import_aes_key(key_bytes,
                              idf_cpp::sec::KeyUsage::Encrypt | idf_cpp::sec::KeyUsage::Decrypt, alg);

    uint8_t *plaintext = (dma_caps != 0U)
                             ? static_cast<uint8_t *>(heap_caps_malloc(total_len, dma_caps))
                             : static_cast<uint8_t *>(std::malloc(total_len));
    uint8_t *ciphertext = (dma_caps != 0U)
                              ? static_cast<uint8_t *>(heap_caps_malloc(total_len, dma_caps))
                              : static_cast<uint8_t *>(std::malloc(total_len));
    uint8_t *decrypted = (dma_caps != 0U)
                             ? static_cast<uint8_t *>(heap_caps_malloc(total_len, dma_caps))
                             : static_cast<uint8_t *>(std::malloc(total_len));
    TEST_ASSERT_NOT_NULL(plaintext);
    TEST_ASSERT_NOT_NULL(ciphertext);
    TEST_ASSERT_NOT_NULL(decrypted);

    std::memset(plaintext, fill_byte, total_len);
    std::memset(ciphertext, 0, total_len);
    std::memset(decrypted, 0, total_len);

    // Encrypt
    auto enc_res = idf_cpp::sec::CipherOperation::start_encrypt(key.view(), alg);
    TEST_ASSERT_TRUE(enc_res.has_value());
    if (!iv_bytes.empty()) {
        TEST_ASSERT_TRUE(enc_res->set_iv(std::as_bytes(iv_bytes)).has_value());
    }

    std::size_t enc_total = 0U;
    for (std::size_t off = 0U; off < total_len; off += chunk_size) {
        const std::size_t part =
            (total_len - off < chunk_size) ? (total_len - off) : chunk_size;
        auto upd = enc_res->update(as_bytes_view(plaintext + off, part),
                                   as_writable_bytes_view(ciphertext + enc_total,
                                                          total_len - enc_total));
        TEST_ASSERT_TRUE(upd.has_value());
        enc_total += *upd;
    }
    auto enc_fin = enc_res->finish(
        as_writable_bytes_view(ciphertext + enc_total, total_len - enc_total));
    TEST_ASSERT_TRUE(enc_fin.has_value());
    enc_total += *enc_fin;
    TEST_ASSERT_EQUAL_size_t(total_len, enc_total);

    if (!expected_tail.empty()) {
        TEST_ASSERT_TRUE(total_len >= expected_tail.size());
        TEST_ASSERT_EQUAL_HEX8_ARRAY(
            expected_tail.data(), ciphertext + total_len - expected_tail.size(),
            expected_tail.size());
    }

    // Decrypt
    auto dec_res = idf_cpp::sec::CipherOperation::start_decrypt(key.view(), alg);
    TEST_ASSERT_TRUE(dec_res.has_value());
    if (!iv_bytes.empty()) {
        TEST_ASSERT_TRUE(dec_res->set_iv(std::as_bytes(iv_bytes)).has_value());
    }

    std::size_t dec_total = 0U;
    for (std::size_t off = 0U; off < total_len; off += chunk_size) {
        const std::size_t part =
            (total_len - off < chunk_size) ? (total_len - off) : chunk_size;
        auto upd = dec_res->update(as_bytes_view(ciphertext + off, part),
                                   as_writable_bytes_view(decrypted + dec_total,
                                                          total_len - dec_total));
        TEST_ASSERT_TRUE(upd.has_value());
        dec_total += *upd;
    }
    auto dec_fin = dec_res->finish(
        as_writable_bytes_view(decrypted + dec_total, total_len - dec_total));
    TEST_ASSERT_TRUE(dec_fin.has_value());
    dec_total += *dec_fin;
    TEST_ASSERT_EQUAL_size_t(total_len, dec_total);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(plaintext, decrypted, total_len);

    std::free(plaintext);
    std::free(ciphertext);
    std::free(decrypted);
}

constexpr uint32_t kInternalDmaCaps =
    MALLOC_CAP_8BIT | MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL;

constexpr std::array<uint8_t, 32> kAesKey256 = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
};

constexpr std::array<uint8_t, 16> kAesIvSeed = {
    0x10, 0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a, 0x09,
    0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
};

} // namespace

// ===========================================================================
// TC-001..TC-030: S1-Only `esp_security` (Digital Signature & eFuse HMAC)
// ===========================================================================

TEST_CASE("digital signature compile-time negative proofs & RAII params [TC-001]..[TC-004][TC-006]..[TC-019]",
          "[sec][S1][ds][static_assert][TC-001][TC-002][TC-003][TC-004][TC-006][TC-007][TC-008][TC-009][TC-010][TC-011][TC-012][TC-013][TC-014][TC-015][TC-016][TC-017][TC-018][TC-019]") {
    // All 18 DS invalid-arg/out-of-range cases (TC-001..TC-004, TC-006..TC-019)
    // are proven at compile time via static_assert(!requires{...}) above.
    // Exercise runtime RAII invariants of RsaDsPlaintextParams, RsaDsDataContext, and DsSignSession:
    idf_cpp::sec::RsaDsDataContext empty_ctx;
    TEST_ASSERT_FALSE(empty_ctx.is_valid());
    TEST_ASSERT_FALSE(static_cast<bool>(empty_ctx));
    TEST_ASSERT_NULL(empty_ctx.native_ds_data_ctx());

    idf_cpp::sec::DsSignSession empty_sess;
    TEST_ASSERT_FALSE(empty_sess.is_pending());
    TEST_ASSERT_FALSE(empty_sess.is_busy());
    std::array<std::byte, 64U> sig_buf{};
    const idf_cpp::Status finish_empty = empty_sess.finish(sig_buf);
    TEST_ASSERT_FALSE(finish_empty.has_value());

    // RsaDsPlaintextParams: Bits1024 only valid when SOC_DIG_SIGN_SUPPORTED; mismatched lengths
    // return ESP_ERR_INVALID_SIZE; every word of y_le/m_le/rb_le is zeroized on move & clear().
    idf_cpp::sec::RsaDsPlaintextParams params;
    std::array<uint32_t, 32U> y{};
    std::array<uint32_t, 32U> m{};
    std::array<uint32_t, 32U> rb{};
    y.fill(0x11223344U);
    m.fill(0x55667788U);
    rb.fill(0x99AABBCCU);
    const idf_cpp::Status set_1024 = params.set_operands(idf_cpp::sec::RsaDsKeyLength::Bits1024,
                                                     y, m, rb, 0x12345678U);
    if constexpr (idf_cpp::sec::kHasDigSignHardware) {
        TEST_ASSERT_TRUE(set_1024.has_value());
        TEST_ASSERT_EQUAL(static_cast<uint16_t>(idf_cpp::sec::RsaDsKeyLength::Bits1024),
                          static_cast<uint16_t>(params.length()));
        TEST_ASSERT_EQUAL_UINT32(0x12345678U, params.m_prime());

        // Mismatched operand word count for Bits2048 (expects 64 words, given 32)
        const idf_cpp::Status bad_set = params.set_operands(idf_cpp::sec::RsaDsKeyLength::Bits2048,
                                                        y, m, rb, 0x1U);
        TEST_ASSERT_FALSE(bad_set.has_value());
        TEST_ASSERT_EQUAL(ESP_ERR_INVALID_SIZE, bad_set.error().code());
    } else {
        TEST_ASSERT_FALSE(set_1024.has_value());
        TEST_ASSERT_EQUAL(ESP_ERR_INVALID_SIZE, set_1024.error().code());
    }

    auto assert_all_words_zero = [](const idf_cpp::sec::RsaDsPlaintextParams &p) {
        for (const uint32_t w : p.y_le()) {
            TEST_ASSERT_EQUAL_UINT32(0U, w);
        }
        for (const uint32_t w : p.m_le()) {
            TEST_ASSERT_EQUAL_UINT32(0U, w);
        }
        for (const uint32_t w : p.rb_le()) {
            TEST_ASSERT_EQUAL_UINT32(0U, w);
        }
        TEST_ASSERT_EQUAL_UINT32(0U, p.m_prime());
    };

    idf_cpp::sec::RsaDsPlaintextParams moved_params = std::move(params);
    assert_all_words_zero(params);
    moved_params.clear();
    assert_all_words_zero(moved_params);
}

#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED)
namespace ds_case0_vectors {

inline constexpr std::array<uint8_t, 32U> kHmacKey1 = {
    0x3d, 0x71, 0xd5, 0xc7, 0xe0, 0x15, 0xe6, 0x30,
    0x66, 0xe8, 0xee, 0x5d, 0x14, 0x1e, 0xe1, 0xa1,
    0x03, 0xd9, 0x7d, 0x48, 0x16, 0xde, 0xbc, 0xba,
    0xaa, 0xf4, 0x3e, 0xd5, 0xb2, 0xbc, 0x46, 0xbc,
};
inline constexpr std::array<uint8_t, 16U> kCase0Iv = {
    0xb6, 0xf5, 0xa9, 0x4b, 0x0a, 0xf4, 0x12, 0x77,
    0x0b, 0x1b, 0x23, 0x09, 0xc3, 0x0e, 0x98, 0x0c,
};
inline constexpr std::array<uint32_t, 128U> kCase0Y = {
    0xd9bc5e81U, 0x5278a41fU, 0x738cfbc5U, 0x1b8a9e66U, 0xab2af510U, 0x2c9dcbcaU,
    0x5f7f5aafU, 0x2e25ef6dU, 0x816ed715U, 0xdfd33bf8U, 0x48bd8a07U, 0x8734c506U,
    0xa8000f0fU, 0xae247ce5U, 0xb341793dU, 0x1487a983U, 0x7fbbd48fU, 0x3187dbedU,
    0xdb76a21fU, 0x6d30fb92U, 0xa46af22fU, 0xd4a6a40bU, 0xc9d72a63U, 0x031322f3U,
    0xdd70ece8U, 0x00397a58U, 0x3d487b66U, 0x62bd7792U, 0x43384493U, 0x01a1b0bbU,
    0x0aa8e094U, 0x6850a0f7U, 0xe4c8b84eU, 0xcd8bc178U, 0xbee248ceU, 0x180e1413U,
    0x0834e7c0U, 0x65dbc25dU, 0xfe9240baU, 0x55a83d31U, 0xc7a33eacU, 0x0902a0a4U,
    0x1a85f7e0U, 0x3d2e9d85U, 0x2df3888dU, 0x039b374aU, 0xb3eccdf9U, 0x6941313fU,
    0xdf97c189U, 0xb48eca17U, 0xd6ea82fbU, 0x94134a26U, 0xae4d0772U, 0xf2304d22U,
    0x88e033a0U, 0xec796d04U, 0x6d602162U, 0x03a9e6feU, 0x65d23c30U, 0x94b518e5U,
    0xfd7e673cU, 0xd4daf275U, 0x787c73a8U, 0x4118eefdU, 0x98c199b4U, 0x420fea74U,
    0xe1c3b8d0U, 0x6cfb93d0U, 0x0c2a112bU, 0x44949ea4U, 0xf0cd7d25U, 0xc096e916U,
    0xf3563f74U, 0xf65d9eb9U, 0x12bcbcb6U, 0x7b209e1eU, 0x25f4e4dfU, 0x61a3c7bcU,
    0xa1698274U, 0x58f6e7a1U, 0x45671c4bU, 0x7b2b1e22U, 0x3e1794e1U, 0xf9bb5e68U,
    0xdf850597U, 0x05cece2aU, 0x79e91d82U, 0xfc161b5eU, 0xe9e11217U, 0x5b1c18fbU,
    0x3e53ace6U, 0x4e8892daU, 0xcdd787aaU, 0x8450b1e7U, 0xe2a33d01U, 0xd35754a4U,
    0xf68daac5U, 0x10c2a67eU, 0xee013ccdU, 0xdebf382cU, 0x0190adb8U, 0x43990fe5U,
    0xee29aa5bU, 0x95fabd11U, 0x175159b2U, 0xc89bfd61U, 0x92ecd835U, 0x45e823bdU,
    0x300e1fc3U, 0xc2f686f1U, 0x2fa2e7c0U, 0x99262371U, 0xc5fc3aa3U, 0xc9497f49U,
    0xf0c12a26U, 0x20bb0862U, 0x05bb77d1U, 0x9f0f2ccaU, 0xf1bdc1d6U, 0xc895ad79U,
    0xaf1c095aU, 0xb2f98d0aU, 0xf7f13949U, 0x82408cf8U, 0x95246078U, 0x7dadb502U,
    0xce4b534aU, 0x025dbdbcU,
};
inline constexpr std::array<uint32_t, 128U> kCase0M = {
    0x3e5be0e3U, 0xf52833a1U, 0xfaaa3a32U, 0x05c752ebU, 0xe1b51c99U, 0x13443332U,
    0xb4f7c41eU, 0x99524fa1U, 0xdfc54d11U, 0xbc645327U, 0xe1b033feU, 0x937eaca5U,
    0x800491f4U, 0xf57591c9U, 0xe5fc3e12U, 0x80da6612U, 0x9780f6f7U, 0x55b11c5cU,
    0x0179fc8bU, 0x04623dfeU, 0x666a6b7bU, 0x6a454e45U, 0xd1a1fb65U, 0x18941ef0U,
    0x0aa01777U, 0xd9ca9098U, 0xa2c6af75U, 0x47856509U, 0x5b73b08aU, 0x057ddaf7U,
    0xbe9983a1U, 0x65d4ce2dU, 0xfc744622U, 0x344b94a7U, 0x8b500462U, 0xc0577e09U,
    0x20a166aaU, 0xfb600ac2U, 0x18357e29U, 0xad80d41fU, 0x40cf7884U, 0x4f0620a0U,
    0xa71755e3U, 0xb3730828U, 0x3b57c8a2U, 0x037b6797U, 0x0a0504c4U, 0xadc84e8aU,
    0xe7ca75cfU, 0x0d7ec10dU, 0xa41d0c19U, 0xf89480adU, 0x33003db2U, 0xfc8fcd65U,
    0x6e58d19eU, 0x7da9a7fbU, 0x58157d95U, 0x06c58ea2U, 0x5ff77fc1U, 0xd530d00aU,
    0xd5a33559U, 0x86edb7b3U, 0x88d67a31U, 0xc009267bU, 0xd43b7b63U, 0xb5fe7abbU,
    0xf24cb5f0U, 0x4bff1cb1U, 0x361dc50fU, 0xf9ddf251U, 0xa4096a6fU, 0xe472bc8fU,
    0x9fcff5bcU, 0xc8f7b470U, 0xb938b4c0U, 0xf698e42dU, 0xecdfc785U, 0xd78d0041U,
    0xbfb1319dU, 0x8e139488U, 0xa37802e6U, 0xb854ad74U, 0x6a2dc19cU, 0x133bab93U,
    0x11ffc10aU, 0x2b7f4cbdU, 0x278c755cU, 0x94f7403bU, 0xfffee20fU, 0x66bf66e6U,
    0xb7dd64b0U, 0xcc19e6b5U, 0x3fe276a9U, 0xa24ff09bU, 0xf728ac2bU, 0x9896e0b7U,
    0x278f34d5U, 0x3c62885aU, 0x0318e882U, 0x42de2419U, 0x625fc485U, 0x9050d8e9U,
    0x4be23084U, 0xdb339a1eU, 0xed8a20b5U, 0x45d4baaeU, 0x0f17e3e2U, 0x2a8ccc9cU,
    0x48c0fd56U, 0x72e7d7fbU, 0xbce7b35bU, 0xf9d33b71U, 0xbf19699fU, 0x043d2d8fU,
    0xe6ca2ab3U, 0xbb8999ecU, 0x70be2438U, 0x6caacf3dU, 0xcaf12efaU, 0x0b7fe0d4U,
    0xd0c59b45U, 0x519cb602U, 0xdec543a7U, 0x7b70ab45U, 0xce1088b4U, 0x1e4969c0U,
    0x946c0dd1U, 0xa8023f63U,
};
inline constexpr std::array<uint32_t, 128U> kCase0Rb = {
    0x249f12c5U, 0xbfa04790U, 0x6f15e58bU, 0x622c5bd5U, 0x58ed2babU, 0xbccbf725U,
    0xb7ef2f34U, 0x44f9b33eU, 0x75c70e78U, 0x10106974U, 0x861d85afU, 0x68e8c6f7U,
    0xf2b40dbbU, 0x7bbb891bU, 0x7a9221b9U, 0xdc0e7cebU, 0xd06d32ecU, 0x53ae3d27U,
    0xb8b542bfU, 0x85378510U, 0x91239094U, 0x3a205f3cU, 0x406fe2dbU, 0xe91cc561U,
    0x58e1ef61U, 0x1bcaaed0U, 0x0091fe94U, 0x1c62aa45U, 0xaa1fd46cU, 0x037f59b8U,
    0x5323106dU, 0xc12662e8U, 0x52c938c2U, 0xe6c0e25eU, 0xd122cc49U, 0xd7386afaU,
    0xac74d12bU, 0x6ab7a0e8U, 0x869720b2U, 0xfa7bc0caU, 0x773ab48aU, 0xf1c10c44U,
    0xd7a49c2cU, 0xb7a4390aU, 0xd1d0327eU, 0xa948aac3U, 0xf52713b3U, 0x256e890aU,
    0x911b97aeU, 0x5470529fU, 0x70a03d5eU, 0x99c502bfU, 0xb50b90afU, 0x16885774U,
    0xd93e9bd0U, 0x690e1ce0U, 0x5d0531cbU, 0x9ad07417U, 0x439088eaU, 0x57fbbd4eU,
    0xf304be99U, 0x790196d1U, 0x1f4a8335U, 0xc7cbbae5U, 0xad3fd79eU, 0x85c3cd73U,
    0xdf294021U, 0x8abcd42bU, 0x398ec188U, 0x8ebb0b9dU, 0xd05edce2U, 0x1fa6e879U,
    0xe3ac6de7U, 0xc3deb4a4U, 0x1e3640c7U, 0x8e8fee5aU, 0x66476e67U, 0x3eab72beU,
    0xc51eb4b9U, 0xca865930U, 0x0285d777U, 0x3880c0d8U, 0x2a1522b3U, 0x721ee77dU,
    0x34e0d955U, 0xf5973965U, 0x12ec085fU, 0xe26061dfU, 0x2335063aU, 0x9fe3251dU,
    0x9665de8bU, 0x7caec6bbU, 0x84b51e0eU, 0xbb416b04U, 0x89bd0b7bU, 0x95f117c2U,
    0xaa0a2971U, 0x5f91cefbU, 0x27afb45dU, 0xac96dae7U, 0x5d62cb98U, 0x5e9bbb81U,
    0x72ccf5d3U, 0x2ba887e4U, 0xc34b5f8fU, 0x21808a6aU, 0x0cc9ec13U, 0x0d8dc7e8U,
    0x2bca56a0U, 0xd68cdc1bU, 0xdbb390e0U, 0x84c90089U, 0x21174c96U, 0xd728c34dU,
    0xd0f6ad8aU, 0x4fe46a1cU, 0x954f3cf7U, 0xceeba0fdU, 0x1b8b48bdU, 0xace97594U,
    0x5e4136faU, 0xc5d4fb92U, 0x4f6e95cfU, 0x0116c9bbU, 0x3e201fdbU, 0x3e839b6dU,
    0xf9d27fceU, 0x9a0b4575U,
};
inline constexpr std::array<uint8_t, 16U> kCase0ExpectedCStart = {
    0xe9, 0xb0, 0x95, 0xe3, 0x03, 0xf1, 0x78, 0xf2,
    0x79, 0x24, 0x73, 0x10, 0x4f, 0x9f, 0xc4, 0x45,
};
inline constexpr std::array<uint8_t, 16U> kCase0ExpectedCEnd = {
    0x3c, 0x2b, 0x24, 0xcf, 0x92, 0x2c, 0x7e, 0xaa,
    0x33, 0x83, 0x01, 0x04, 0x51, 0x10, 0xeb, 0xb0,
};
inline constexpr uint32_t kCase0MPrime = 0x10bb9b35U;

#if defined(CONFIG_ESP_SECURITY_ENABLE_FPGA_TESTS) && (CONFIG_ESP_SECURITY_ENABLE_FPGA_TESTS)
inline constexpr std::array<uint32_t, 128U> kCase0Msg0 = {
    0x5b8223c6U, 0xfa88edc7U, 0x583c1799U, 0xedc7c223U, 0x9fb0857cU, 0xed3c6f20U, 0x05d1fb6eU, 0x96d1dac3U,
    0x85c6d96dU, 0x8b3a9a1dU, 0x2e786a8fU, 0xd2e4e243U, 0xb364f14eU, 0x44010946U, 0xd9cd527fU, 0x618cc373U,
    0xa0a19bd9U, 0x7d97761fU, 0xfb079173U, 0x3c540391U, 0x02d239acU, 0xe911c2f1U, 0xf65c484bU, 0xcf487211U,
    0x4125e65cU, 0xb26ae57fU, 0x1a3e9853U, 0x019647f5U, 0xb14d1638U, 0x07069668U, 0x19ad19b5U, 0x19251d1dU,
    0xb685c504U, 0x6760e85bU, 0xa0fb61ccU, 0x0b3f7909U, 0x0377025dU, 0x7654239bU, 0x5c93db67U, 0x3482b3f5U,
    0x1a79c91bU, 0x02e91b71U, 0x8557f72bU, 0x2a45cf00U, 0x3d180e14U, 0x6f73b72bU, 0xd9652bd2U, 0xd49095ccU,
    0xffc72050U, 0x799ac0a3U, 0x23d37af6U, 0xf30c65f5U, 0x86daf4f1U, 0xad2f3c99U, 0xe0ba6ff9U, 0x362de37cU,
    0x4846218dU, 0x9a9a52aaU, 0xd08e871aU, 0xbc17c032U, 0x91c16b34U, 0x285fe6f8U, 0xda1f4561U, 0xa8fa480dU,
    0x9caff2a9U, 0xd4bc8149U, 0xb16f4ba3U, 0x0ae0c85cU, 0x8b261fb3U, 0xaa5d5e9cU, 0x9af38debU, 0xbcf4fc65U,
    0xabe82ab0U, 0x5e478c29U, 0x0e166ddfU, 0x8080359bU, 0x4a33e024U, 0xafaf0456U, 0x9d68dedaU, 0xcbbcdae1U,
    0x02f97709U, 0x810de7ceU, 0x5e9c6b43U, 0x0267aa74U, 0x18d763b2U, 0xdd88fb86U, 0x3c006c8bU, 0x55b8b0ccU,
    0xf8413d02U, 0xde19f942U, 0xd4b64c8aU, 0x7cf2bea1U, 0xcdac985bU, 0xa5fadac5U, 0xf1bef008U, 0x6098c15dU,
    0x23b0c27aU, 0x7c4393f9U, 0xe9c49179U, 0x4b947a62U, 0xfff2f206U, 0xf639587dU, 0x5ee8da18U, 0xd10f0450U,
    0xd8b4bc25U, 0x20e7eb82U, 0x1736eef5U, 0x6a8f4ef8U, 0x3ff7f07fU, 0x10795bbaU, 0x0b18864bU, 0x494c96dcU,
    0x2fb5a260U, 0xe28127bbU, 0xab1162c6U, 0x2bace451U, 0x40874cd9U, 0xf74700e8U, 0x602cf820U, 0xe1551cd9U,
    0x09747e29U, 0x20bb223cU, 0x77b3a76dU, 0x3794e803U, 0xf42f126dU, 0x2de8434dU, 0x668ac9fbU, 0x4f7c92b6U,
};
inline constexpr std::array<uint32_t, 128U> kCase0Sig0 = {
    0xfbb74b40U, 0xe374e619U, 0x5e13f3dbU, 0x7c115126U, 0x6de46b23U, 0x8da94cf4U, 0xbca82dfdU, 0x36dc0605U,
    0x09ded882U, 0xd93fc63eU, 0x3f4f182dU, 0xc9a82503U, 0x12855997U, 0x5e81b49eU, 0x612e6356U, 0x9d3065d4U,
    0x59588ddaU, 0xa7686076U, 0xd250bc05U, 0x548c132fU, 0x74afb3f2U, 0xe64e4afdU, 0xe0278a09U, 0xb1eb40c7U,
    0x2ae1182fU, 0xbd18fb09U, 0xd99bce5dU, 0x0cea8a0bU, 0x9ba0ebdaU, 0xa4bb85eeU, 0x9d952fc8U, 0x6d0d28e1U,
    0x6624f74fU, 0x7c3780ccU, 0x1dc160c6U, 0xfae23c41U, 0x521b525fU, 0xc4c605ceU, 0xf8a74470U, 0x153ae915U,
    0x66df5b13U, 0x99240058U, 0x2f9ad9bcU, 0xbd9032c5U, 0xf8b610dfU, 0x71c0af21U, 0x1060a640U, 0x5a3044a0U,
    0xf4b9ef05U, 0x13ddbc92U, 0x3bd52348U, 0xac2a7296U, 0x632a2311U, 0x8641de76U, 0x89b8ec44U, 0xf2a91646U,
    0x10b48913U, 0x30438ad9U, 0x87896ce2U, 0xea99866aU, 0x69c5e9d2U, 0xba889f66U, 0x0ab126f0U, 0x2fae8e24U,
    0xfdd0d95fU, 0x89e512c9U, 0xded5dd87U, 0x34ccca78U, 0x7d981cd8U, 0xafbbe035U, 0xfc3ddd8dU, 0x4b736f1cU,
    0xb0b08d7fU, 0x26d18579U, 0x873ecc99U, 0xb6516ea3U, 0xd8a3a0a8U, 0x8cc51732U, 0xb0da3748U, 0x2f06ddcaU,
    0xb6ce3545U, 0x52d1f19cU, 0x768baf6cU, 0x3e8280eeU, 0xe23773f4U, 0x8483e2ccU, 0x9410a287U, 0x4b2c665fU,
    0xe3ed9cc6U, 0xf8fe6a43U, 0x13d008a1U, 0x29e64695U, 0x2a8f1cbcU, 0x46487188U, 0x3599a7ecU, 0xd8f352a0U,
    0x4f63d0d0U, 0x46c31575U, 0xb7074e32U, 0x4c513befU, 0xc087fe37U, 0x9ee8a681U, 0x126bb86aU, 0x45704d3dU,
    0x0eebf8a3U, 0x6b1e9929U, 0x60f8c04fU, 0x698c225eU, 0x2e484f0bU, 0xebd420e1U, 0x0d4cbcecU, 0x90806b6eU,
    0x59acf71dU, 0x9d3085fdU, 0xde69a76cU, 0x862cf540U, 0xd5b1a736U, 0x6c656d00U, 0xd4bc2f10U, 0x8a3c9937U,
    0x158a07a5U, 0x768e377fU, 0x6b28aeffU, 0xaf0e2c3dU, 0x5dad8716U, 0x0053eb21U, 0x10dd81c7U, 0x9c8ae64cU,
};
#endif

} // namespace ds_case0_vectors
#endif

TEST_CASE("digital signature parameter encryption [TC-005]", "[sec][S1][ds][TC-005]") {
    if constexpr (!idf_cpp::sec::kHasDigSignHardware) {
        TEST_IGNORE_MESSAGE(
            "S1-only [SOC_DIG_SIGN_SUPPORTED=0 on esp32]: verified via S0 compile-time gating");
    } else {
#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED)
        std::unique_ptr<idf_cpp::sec::RsaDsPlaintextParams> pt(
            new (std::nothrow) idf_cpp::sec::RsaDsPlaintextParams{});
        std::unique_ptr<idf_cpp::sec::RsaDsEncryptedBlob> blob(
            new (std::nothrow) idf_cpp::sec::RsaDsEncryptedBlob{});
        TEST_ASSERT_NOT_NULL(pt.get());
        TEST_ASSERT_NOT_NULL(blob.get());

        TEST_ASSERT_TRUE(pt->set_operands(idf_cpp::sec::RsaDsKeyLength::Bits4096,
                                          ds_case0_vectors::kCase0Y,
                                          ds_case0_vectors::kCase0M,
                                          ds_case0_vectors::kCase0Rb,
                                          ds_case0_vectors::kCase0MPrime)
                             .has_value());

        const std::span<const std::byte, idf_cpp::sec::kDsIvBytes> iv_span{
            reinterpret_cast<const std::byte *>(ds_case0_vectors::kCase0Iv.data()),
            idf_cpp::sec::kDsIvBytes};
        const std::span<const std::byte, 32U> key_span{
            reinterpret_cast<const std::byte *>(ds_case0_vectors::kHmacKey1.data()), 32U};
        const idf_cpp::Status enc_st = idf_cpp::sec::ds_encrypt_params(
            *blob, *pt, iv_span, key_span, idf_cpp::sec::RsaDsEncryptKeyType::Hmac);
        TEST_ASSERT_TRUE(enc_st.has_value());
        TEST_ASSERT_EQUAL(static_cast<uint16_t>(idf_cpp::sec::RsaDsKeyLength::Bits4096),
                          static_cast<uint16_t>(blob->rsa_length));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(ds_case0_vectors::kCase0Iv.data(), blob->iv.data(),
                                     ds_case0_vectors::kCase0Iv.size());
        TEST_ASSERT_EQUAL_HEX8_ARRAY(ds_case0_vectors::kCase0ExpectedCStart.data(), blob->c.data(),
                                     ds_case0_vectors::kCase0ExpectedCStart.size());
        TEST_ASSERT_EQUAL_HEX8_ARRAY(
            ds_case0_vectors::kCase0ExpectedCEnd.data(),
            blob->c.data() + blob->c.size() - ds_case0_vectors::kCase0ExpectedCEnd.size(),
            ds_case0_vectors::kCase0ExpectedCEnd.size());
#endif
    }
}

TEST_CASE("digital signature hardware operations (FPGA only) [TC-020]..[TC-024]",
          "[sec][S1][ds][fpga][TC-020][TC-021][TC-022][TC-023][TC-024]") {
#if defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED) && \
    defined(CONFIG_ESP_SECURITY_ENABLE_FPGA_TESTS) && (CONFIG_ESP_SECURITY_ENABLE_FPGA_TESTS)
    std::unique_ptr<idf_cpp::sec::RsaDsEncryptedBlob> dummy_blob(
        new (std::nothrow) idf_cpp::sec::RsaDsEncryptedBlob{});
    TEST_ASSERT_NOT_NULL(dummy_blob.get());
    dummy_blob->rsa_length = idf_cpp::sec::RsaDsKeyLength::Bits4096;
    auto dummy_ctx_res = idf_cpp::sec::RsaDsDataContext::create(
        *dummy_blob, idf_cpp::sec::EfuseHmacKeyBlock::Key0);
    TEST_ASSERT_TRUE(dummy_ctx_res.has_value());

    std::unique_ptr<std::array<std::byte, 512U>> sig_heap(
        new (std::nothrow) std::array<std::byte, 512U>{});
    TEST_ASSERT_NOT_NULL(sig_heap.get());
    const std::span<const std::byte> msg_bytes{
        reinterpret_cast<const std::byte *>(ds_case0_vectors::kCase0Msg0.data()), 512U};

    // TC-020: async wrong HMAC key purpose (Key0)
    auto sess_wrong = idf_cpp::sec::DsSignSession::start(*dummy_ctx_res, msg_bytes);
    if (sess_wrong.has_value()) {
        const idf_cpp::Status fin = sess_wrong->finish(*sig_heap);
        TEST_ASSERT_FALSE(fin.has_value());
        TEST_ASSERT_EQUAL(idf_cpp::sec::kErrDsHmacFail, fin.error().code());
    } else {
        TEST_ASSERT_EQUAL(idf_cpp::sec::kErrDsHmacFail, sess_wrong.error().code());
    }
    // TC-021: blocking wrong HMAC key purpose (Key0)
    const idf_cpp::Status blk_wrong = idf_cpp::sec::ds_sign(
        *dummy_blob, idf_cpp::sec::EfuseHmacKeyBlock::Key0, msg_bytes, *sig_heap);
    TEST_ASSERT_FALSE(blk_wrong.has_value());
    TEST_ASSERT_EQUAL(idf_cpp::sec::kErrDsHmacFail, blk_wrong.error().code());

    // Burn Case 0 DS HMAC key to eFuse Block Key2 (HMAC_KEY2)
    (void)ets_efuse_write_key(ETS_EFUSE_BLOCK_KEY2,
                              ETS_EFUSE_KEY_PURPOSE_HMAC_DOWN_DIGITAL_SIGNATURE,
                              ds_case0_vectors::kHmacKey1.data(), 32);

    std::unique_ptr<idf_cpp::sec::RsaDsPlaintextParams> pt(
        new (std::nothrow) idf_cpp::sec::RsaDsPlaintextParams{});
    std::unique_ptr<idf_cpp::sec::RsaDsEncryptedBlob> blob(
        new (std::nothrow) idf_cpp::sec::RsaDsEncryptedBlob{});
    TEST_ASSERT_NOT_NULL(pt.get());
    TEST_ASSERT_NOT_NULL(blob.get());
    TEST_ASSERT_TRUE(pt->set_operands(idf_cpp::sec::RsaDsKeyLength::Bits4096,
                                      ds_case0_vectors::kCase0Y,
                                      ds_case0_vectors::kCase0M,
                                      ds_case0_vectors::kCase0Rb,
                                      ds_case0_vectors::kCase0MPrime)
                         .has_value());
    const std::span<const std::byte, idf_cpp::sec::kDsIvBytes> iv_span{
        reinterpret_cast<const std::byte *>(ds_case0_vectors::kCase0Iv.data()),
        idf_cpp::sec::kDsIvBytes};
    const std::span<const std::byte, 32U> key_span{
        reinterpret_cast<const std::byte *>(ds_case0_vectors::kHmacKey1.data()), 32U};
    TEST_ASSERT_TRUE(idf_cpp::sec::ds_encrypt_params(
                         *blob, *pt, iv_span, key_span, idf_cpp::sec::RsaDsEncryptKeyType::Hmac)
                         .has_value());

    // TC-022: async DS sign operation Case 0 / Message 0
    {
        auto ctx_res = idf_cpp::sec::RsaDsDataContext::create(*blob, idf_cpp::sec::EfuseHmacKeyBlock::Key2);
        TEST_ASSERT_TRUE(ctx_res.has_value());
        sig_heap->fill(std::byte{0U});
        auto sess = idf_cpp::sec::DsSignSession::start(*ctx_res, msg_bytes);
        TEST_ASSERT_TRUE(sess.has_value());
        TEST_ASSERT_TRUE(sess->finish(*sig_heap).has_value());
        TEST_ASSERT_EQUAL_HEX8_ARRAY(
            reinterpret_cast<const uint8_t *>(ds_case0_vectors::kCase0Sig0.data()),
            sig_heap->data(), 512U);
    }

    // TC-023: blocking DS sign operation Case 0 / Message 0
    {
        sig_heap->fill(std::byte{0U});
        TEST_ASSERT_TRUE(idf_cpp::sec::ds_sign(
                             *blob, idf_cpp::sec::EfuseHmacKeyBlock::Key2, msg_bytes, *sig_heap)
                             .has_value());
        TEST_ASSERT_EQUAL_HEX8_ARRAY(
            reinterpret_cast<const uint8_t *>(ds_case0_vectors::kCase0Sig0.data()),
            sig_heap->data(), 512U);
    }

    // TC-024: IV & encrypted-C bit flips produce kErrDsInvalidDigest and zeroed signature
    {
        std::unique_ptr<std::array<uint8_t, 512U>> zeroes(
            new (std::nothrow) std::array<uint8_t, 512U>{});
        TEST_ASSERT_NOT_NULL(zeroes.get());

        auto check_corrupt = [&](auto &word_or_byte, unsigned bit_mask) {
            word_or_byte ^= bit_mask;
            auto ctx_bad = idf_cpp::sec::RsaDsDataContext::create(
                *blob, idf_cpp::sec::EfuseHmacKeyBlock::Key2);
            TEST_ASSERT_TRUE(ctx_bad.has_value());
            sig_heap->fill(std::byte{0xFFU});
            auto sess = idf_cpp::sec::DsSignSession::start(*ctx_bad, msg_bytes);
            TEST_ASSERT_TRUE(sess.has_value());
            const idf_cpp::Status fin = sess->finish(*sig_heap);
            TEST_ASSERT_FALSE(fin.has_value());
            TEST_ASSERT_EQUAL(idf_cpp::sec::kErrDsInvalidDigest, fin.error().code());
            TEST_ASSERT_EQUAL_HEX8_ARRAY(zeroes->data(), sig_heap->data(), 512U);
            word_or_byte ^= bit_mask;
        };

        for (std::size_t w = 0U; w < blob->iv.size(); ++w) {
            for (unsigned b = 0U; b < 32U; ++b) {
                check_corrupt(blob->iv[w], 1U << b);
            }
        }
        for (std::size_t idx = 0U; idx < blob->c.size(); idx += 49U) {
            check_corrupt(blob->c[idx], static_cast<uint8_t>(1U << (idx & 7U)));
        }
    }
#elif defined(SOC_DIG_SIGN_SUPPORTED) && (SOC_DIG_SIGN_SUPPORTED)
    TEST_IGNORE_MESSAGE("Compile-verified [S1]: FPGA-only DS HW tests require CONFIG_ESP_SECURITY_ENABLE_FPGA_TESTS");
#else
    TEST_IGNORE_MESSAGE("S1-only [SOC_DIG_SIGN_SUPPORTED=0 on esp32]: verified via S0 compile-time gating");
#endif
}

TEST_CASE("hmac hardware operations (FPGA only) [TC-025]..[TC-029]",
          "[sec][S1][hmac][fpga][TC-025][TC-026][TC-027][TC-028][TC-029]") {
#if defined(SOC_HMAC_SUPPORTED) && (SOC_HMAC_SUPPORTED) && \
    defined(CONFIG_ESP_SECURITY_ENABLE_FPGA_TESTS) && (CONFIG_ESP_SECURITY_ENABLE_FPGA_TESTS)
    static constexpr std::array<uint8_t, 32U> kEfuseKeyData = {
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
        17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
    };
    static constexpr std::array<uint8_t, 32U> kToken = {
        0xb2, 0xa4, 0x9b, 0x1c, 0xce, 0x1b, 0xe9, 0x22, 0xbb, 0x7e, 0x43, 0x12, 0x77, 0x41, 0x3e, 0x3e,
        0x8e, 0x6c, 0x3e, 0x8e, 0x6e, 0x17, 0x62, 0x5c, 0x50, 0xac, 0x66, 0xa9, 0xa8, 0x57, 0x94, 0x9b,
    };
    static constexpr std::array<uint8_t, 32U> kZeroExpected64 = {
        0x4f, 0x34, 0x31, 0x8a, 0x45, 0x74, 0x4d, 0x71, 0x53, 0xb7, 0x18, 0xf4, 0x78, 0x1c, 0xbb, 0x10,
        0x19, 0x60, 0xba, 0x9c, 0x8c, 0xe2, 0x3b, 0xc1, 0x1d, 0x79, 0xb6, 0x3c, 0xae, 0x0f, 0x30, 0xc8,
    };
    static constexpr std::array<uint8_t, 32U> kZeroExpected128 = {
        0x40, 0xd5, 0xb9, 0xe6, 0x25, 0x8f, 0x3c, 0xd0, 0x3f, 0xb9, 0x6c, 0xa3, 0xa7, 0x2b, 0x84, 0xe3,
        0x1d, 0x4b, 0x4e, 0x65, 0xf8, 0x7b, 0x3e, 0x03, 0x26, 0x02, 0xcd, 0x49, 0x73, 0xf0, 0xac, 0x25,
    };
    static constexpr std::string_view kHmacMsg =
        "Deleniti voluptas explicabo et assumenda. Sed et aliquid minus quis. "
        "Praesentium cupiditate quia nemo est. Laboriosam pariatur ut distinctio tenetur. "
        "Sunt architecto iure aspernatur soluta ut recusandae. Ut quibusdam occaecati ut qui sit "
        "dignissimos eaque..";
    static constexpr std::array<uint8_t, 32U> kMsgResult1 = {
        0xf2, 0x1a, 0x8e, 0x60, 0xea, 0xd9, 0x36, 0xd1, 0xc2, 0x74, 0x24, 0xae, 0x06, 0x2d, 0x81, 0x28,
        0x16, 0xa6, 0x33, 0xca, 0x9d, 0x55, 0xc0, 0x82, 0x28, 0xd9, 0x79, 0x8f, 0x5a, 0xaa, 0xfd, 0x25,
    };
    static constexpr std::array<uint8_t, 32U> kMsgResult7 = {
        0xa9, 0x09, 0x85, 0x26, 0x7b, 0x92, 0x23, 0xe7, 0x3d, 0x44, 0xa1, 0xcc, 0xba, 0x5c, 0xda, 0xdb,
        0x5a, 0xe2, 0x76, 0x78, 0xd7, 0x42, 0x77, 0x4a, 0x8e, 0x2b, 0x79, 0x73, 0x4c, 0x29, 0x06, 0x1c,
    };
    static constexpr std::array<uint8_t, 32U> kMsgResult12 = {
        0x8e, 0x71, 0xa8, 0x23, 0x7a, 0x08, 0x6a, 0xf4, 0x2e, 0xab, 0x58, 0x56, 0x37, 0x55, 0x26, 0x57,
        0x13, 0x0c, 0x6b, 0x6b, 0x65, 0xb6, 0x4f, 0xec, 0xde, 0xc2, 0xe6, 0xb0, 0x34, 0xc0, 0x4a, 0xba,
    };

    (void)esp_efuse_write_key(EFUSE_BLK_KEY4, ESP_EFUSE_KEY_PURPOSE_HMAC_DOWN_JTAG,
                              kEfuseKeyData.data(), kEfuseKeyData.size());
    (void)esp_efuse_write_key(EFUSE_BLK_KEY5, ESP_EFUSE_KEY_PURPOSE_HMAC_UP,
                              kEfuseKeyData.data(), kEfuseKeyData.size());

    // TC-025 & TC-026: JTAG downstream enable & disable
    const std::span<const std::byte, idf_cpp::sec::kJtagTokenBytes> token_span{
        reinterpret_cast<const std::byte *>(kToken.data()), idf_cpp::sec::kJtagTokenBytes};
    TEST_ASSERT_TRUE(idf_cpp::sec::hmac_jtag_enable(idf_cpp::sec::EfuseHmacKeyBlock::Key4, token_span).has_value());
    TEST_ASSERT_TRUE(idf_cpp::sec::hmac_jtag_disable().has_value());

    // TC-027: Upstream HMAC zeroes (32B, 64B, 128B)
    std::array<std::byte, 128U> zeroes{};
    auto z32 = idf_cpp::sec::hmac_calculate_efuse(
        idf_cpp::sec::EfuseHmacKeyBlock::Key5, std::span<const std::byte>{zeroes.data(), 32U});
    TEST_ASSERT_TRUE(z32.has_value());
    TEST_ASSERT_EQUAL_HEX8_ARRAY(kToken.data(), z32->data(), 32U);

    auto z64 = idf_cpp::sec::hmac_calculate_efuse(
        idf_cpp::sec::EfuseHmacKeyBlock::Key5, std::span<const std::byte>{zeroes.data(), 64U});
    TEST_ASSERT_TRUE(z64.has_value());
    TEST_ASSERT_EQUAL_HEX8_ARRAY(kZeroExpected64.data(), z64->data(), 32U);

    auto z128 = idf_cpp::sec::hmac_calculate_efuse(idf_cpp::sec::EfuseHmacKeyBlock::Key5, zeroes);
    TEST_ASSERT_TRUE(z128.has_value());
    TEST_ASSERT_EQUAL_HEX8_ARRAY(kZeroExpected128.data(), z128->data(), 32U);

    // TC-028: Upstream HMAC from pseudo-Latin message (lengths 1, 7, 12)
    auto m1 = idf_cpp::sec::hmac_calculate_efuse(
        idf_cpp::sec::EfuseHmacKeyBlock::Key5, as_bytes_view(kHmacMsg.substr(0U, 1U)));
    TEST_ASSERT_TRUE(m1.has_value());
    TEST_ASSERT_EQUAL_HEX8_ARRAY(kMsgResult1.data(), m1->data(), 32U);

    auto m7 = idf_cpp::sec::hmac_calculate_efuse(
        idf_cpp::sec::EfuseHmacKeyBlock::Key5, as_bytes_view(kHmacMsg.substr(0U, 7U)));
    TEST_ASSERT_TRUE(m7.has_value());
    TEST_ASSERT_EQUAL_HEX8_ARRAY(kMsgResult7.data(), m7->data(), 32U);

    auto m12 = idf_cpp::sec::hmac_calculate_efuse(
        idf_cpp::sec::EfuseHmacKeyBlock::Key5, as_bytes_view(kHmacMsg.substr(0U, 12U)));
    TEST_ASSERT_TRUE(m12.has_value());
    TEST_ASSERT_EQUAL_HEX8_ARRAY(kMsgResult12.data(), m12->data(), 32U);

    // TC-029: Repeated sequential HMAC wait-lock stability check
    for (int iter = 0; iter < 16; ++iter) {
        auto r = idf_cpp::sec::hmac_calculate_efuse(
            idf_cpp::sec::EfuseHmacKeyBlock::Key5, as_bytes_view(kHmacMsg.substr(0U, 12U)));
        TEST_ASSERT_TRUE(r.has_value());
        TEST_ASSERT_EQUAL_HEX8_ARRAY(kMsgResult12.data(), r->data(), 32U);
    }
#elif defined(SOC_HMAC_SUPPORTED) && (SOC_HMAC_SUPPORTED)
    TEST_IGNORE_MESSAGE("Compile-verified [S1]: FPGA-only HMAC HW tests require CONFIG_ESP_SECURITY_ENABLE_FPGA_TESTS");
#else
    TEST_IGNORE_MESSAGE("S1-only [SOC_HMAC_SUPPORTED=0 on esp32]: verified via S0 compile-time gating");
#endif
}

TEST_CASE("hmac key out of range compile-time proof [TC-030]",
          "[sec][S1][hmac][static_assert][TC-030]") {
    // Verified at compile time via static_assert(!requires{...}) above:
    // - idf_cpp::sec::hmac_calculate_efuse(-1, msg) rejected
    // - idf_cpp::sec::hmac_calculate_efuse(6, msg) rejected
    // - S0 gating: HasHmacEfuseCall<> == idf_cpp::sec::kHasHmacHardware
    TEST_ASSERT_EQUAL(idf_cpp::soc::caps::kHasHmac, idf_cpp::sec::kHasHmacHardware);
}

// ===========================================================================
// TC-031..TC-033: ECP / Curve25519 / Koblitz
// ===========================================================================

TEST_CASE("PSA ECDH Curve25519 key generation [TC-031]", "[sec][S0][QEMU][ecp][TC-031]") {
#if defined(CONFIG_MBEDTLS_ECDH_C) && (CONFIG_MBEDTLS_ECDH_C)
    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());

    idf_cpp::sec::KeyAttributes attrs;
    attrs.set_type(idf_cpp::sec::KeyType::ecc_key_pair(idf_cpp::sec::EccFamily::Montgomery))
        .set_usage(idf_cpp::sec::KeyUsage::Derive)
        .set_bits(255U)
        .set_lifetime(idf_cpp::sec::KeyLifetime::volatile_local())
        .set_algorithm(idf_cpp::sec::KeyAgreementAlg::ecdh());

    auto key_res = idf_cpp::sec::PsaKeyHandle::generate(attrs);
    TEST_ASSERT_TRUE(key_res.has_value());
    TEST_ASSERT_TRUE(key_res->is_valid());
    TEST_ASSERT_TRUE(key_res->destroy().has_value());
    TEST_ASSERT_FALSE(key_res->is_valid());
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_ECDH_C");
#endif
}

TEST_CASE("mbedtls ECP self-tests [TC-032]", "[sec][S0][QEMU][ecp][TC-032]") {
#if defined(CONFIG_MBEDTLS_ECP_C) && (CONFIG_MBEDTLS_ECP_C) && \
    defined(CONFIG_MBEDTLS_SELF_TEST) && (CONFIG_MBEDTLS_SELF_TEST)
    TEST_ASSERT_EQUAL(0, mbedtls_ecp_self_test(1));
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_ECP_C && CONFIG_MBEDTLS_SELF_TEST");
#endif
}

TEST_CASE("mbedtls ECP mul w/ koblitz SECP256K1 [TC-033]", "[sec][S0][QEMU][ecp][TC-033]") {
#if defined(CONFIG_MBEDTLS_ECP_DP_SECP256K1_ENABLED) && (CONFIG_MBEDTLS_ECP_DP_SECP256K1_ENABLED) && \
    defined(CONFIG_MBEDTLS_ECDSA_C) && (CONFIG_MBEDTLS_ECDSA_C)
    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());
    mbedtls_ecdsa_context ctx_ecdsa;
    mbedtls_ecdsa_init(&ctx_ecdsa);

    TEST_ASSERT_EQUAL_HEX32(
        0, -mbedtls_ecdsa_genkey(&ctx_ecdsa, MBEDTLS_ECP_DP_SECP256K1,
                                 mbedtls_psa_get_random, MBEDTLS_PSA_RANDOM_STATE));
    TEST_ASSERT_EQUAL_HEX32(
        0, -mbedtls_ecp_mul(&ctx_ecdsa.MBEDTLS_PRIVATE(grp), &ctx_ecdsa.MBEDTLS_PRIVATE(Q),
                            &ctx_ecdsa.MBEDTLS_PRIVATE(d), &ctx_ecdsa.MBEDTLS_PRIVATE(grp).G,
                            mbedtls_psa_get_random, MBEDTLS_PSA_RANDOM_STATE));

    mbedtls_ecdsa_free(&ctx_ecdsa);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_ECP_DP_SECP256K1_ENABLED && CONFIG_MBEDTLS_ECDSA_C");
#endif
}

// ===========================================================================
// TC-034..TC-044: Certificate Bundle (Wave 1B.1 Handoff to idf_cpp_tls::CrtBundle)
// ===========================================================================

TEST_CASE("crt bundle cross-reference to idf_cpp_tls [TC-034]..[TC-044]",
          "[sec][S0][crt_bundle][TC-034][TC-035][TC-036][TC-037][TC-038][TC-039][TC-040][TC-041][TC-042][TC-043][TC-044]") {
    // TC-034, TC-038..TC-042, TC-044 are covered in main/test_tls_mirrored.cpp (Wave 1B.1).
    // TC-035..TC-037, TC-043 are ADR-010 raw-X.509 internal exclusions.
    TEST_IGNORE_MESSAGE(
        "TC-034/038..042/044 covered in main/test_tls_mirrored.cpp (Wave 1B.1); "
        "TC-035..037/043 are ADR-010 raw-X.509 exclusions");
}

// ===========================================================================
// TC-045..TC-049: MbedTLS Self-Tests (APB/DPORT) & MPI
// ===========================================================================

TEST_CASE("mbedtls AES self-tests [TC-045]", "[sec][S0][QEMU][aes][TC-045]") {
#if defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C) && \
    defined(CONFIG_MBEDTLS_SELF_TEST) && (CONFIG_MBEDTLS_SELF_TEST)
    ApbDportAccessGuard apb_guard;
    TEST_ASSERT_FALSE_MESSAGE(mbedtls_aes_self_test(1), "AES self-tests should pass.");
    apb_guard.verify();
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_AES_C && CONFIG_MBEDTLS_SELF_TEST");
#endif
}

TEST_CASE("mbedtls MPI self-tests [TC-046]", "[sec][S0][QEMU][bignum][TC-046]") {
#if defined(CONFIG_MBEDTLS_BIGNUM_C) && (CONFIG_MBEDTLS_BIGNUM_C) && \
    defined(CONFIG_MBEDTLS_SELF_TEST) && (CONFIG_MBEDTLS_SELF_TEST)
    ApbDportAccessGuard apb_guard;
    TEST_ASSERT_FALSE_MESSAGE(mbedtls_mpi_self_test(1), "MPI self-tests should pass.");
    apb_guard.verify();
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_BIGNUM_C && CONFIG_MBEDTLS_SELF_TEST");
#endif
}

TEST_CASE("mbedtls RSA self-tests [TC-047]", "[sec][S0][QEMU][bignum][TC-047]") {
#if defined(CONFIG_MBEDTLS_RSA_C) && (CONFIG_MBEDTLS_RSA_C) && \
    defined(CONFIG_MBEDTLS_SELF_TEST) && (CONFIG_MBEDTLS_SELF_TEST)
    ApbDportAccessGuard apb_guard;
    TEST_ASSERT_FALSE_MESSAGE(mbedtls_rsa_self_test(1), "RSA self-tests should pass.");
    apb_guard.verify();
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_RSA_C && CONFIG_MBEDTLS_SELF_TEST");
#endif
}

namespace {

#if defined(CONFIG_MBEDTLS_BIGNUM_C) && (CONFIG_MBEDTLS_BIGNUM_C)

#ifdef SOC_MPI_SUPPORTED
constexpr std::size_t kMpiMaxBitLen = SOC_RSA_MAX_BIT_LEN;
#else
constexpr std::size_t kMpiMaxBitLen = 3072U;
#endif

void run_bignum_mult_variant(const char *a_str, const char *b_str, const char *e_str,
                             std::size_t mod_bits, int overlap) {
    constexpr std::size_t kBufSz = 2048U;
    std::unique_ptr<char[]> x_buf(new (std::nothrow) char[kBufSz]{});
    TEST_ASSERT_NOT_NULL(x_buf.get());

    mbedtls_mpi A;
    mbedtls_mpi B;
    mbedtls_mpi X;
    mbedtls_mpi E;
    std::size_t x_buf_len = 0U;

    mbedtls_mpi_init(&A);
    mbedtls_mpi_init(&B);
    mbedtls_mpi_init(&X);
    mbedtls_mpi_init(&E);

    TEST_ASSERT_FALSE(mbedtls_mpi_read_string(&A, 16, a_str));
    TEST_ASSERT_FALSE(mbedtls_mpi_read_string(&B, 16, b_str));
    TEST_ASSERT_FALSE(mbedtls_mpi_read_string(&E, 16, e_str));

    if (overlap == 0) {
        TEST_ASSERT_FALSE(mbedtls_mpi_mul_mpi(&X, &A, &B));
    } else if (overlap == 1) {
        TEST_ASSERT_FALSE(mbedtls_mpi_copy(&X, &A));
        TEST_ASSERT_FALSE(mbedtls_mpi_mul_mpi(&X, &X, &B));
    } else {
        TEST_ASSERT_FALSE(mbedtls_mpi_copy(&X, &B));
        TEST_ASSERT_FALSE(mbedtls_mpi_mul_mpi(&X, &A, &X));
    }

    TEST_ASSERT_FALSE(mbedtls_mpi_write_string(&X, 16, x_buf.get(), kBufSz - 1U, &x_buf_len));
    TEST_ASSERT_EQUAL_STRING_MESSAGE(e_str, x_buf.get(), "mbedtls_mpi_mul_mpi result wrong");

#if defined(CONFIG_MBEDTLS_HARDWARE_MPI) && (CONFIG_MBEDTLS_HARDWARE_MPI)
    if (mod_bits > 0U && mod_bits <= kMpiMaxBitLen) {
        mbedtls_mpi M;
        mbedtls_mpi_init(&M);
        for (std::size_t i = 0U; i < mod_bits; ++i) {
            TEST_ASSERT_FALSE(mbedtls_mpi_set_bit(&M, i, 1));
        }
        TEST_ASSERT_FALSE(esp_mpi_mul_mpi_mod(&X, &A, &B, &M));
        TEST_ASSERT_FALSE(
            mbedtls_mpi_write_string(&X, 16, x_buf.get(), kBufSz - 1U, &x_buf_len));
        TEST_ASSERT_EQUAL_STRING_MESSAGE(e_str, x_buf.get(), "esp_mpi_mul_mpi_mod result wrong");
        mbedtls_mpi_free(&M);
    }
#else
    (void)mod_bits;
#endif

    mbedtls_mpi_free(&A);
    mbedtls_mpi_free(&B);
    mbedtls_mpi_free(&X);
    mbedtls_mpi_free(&E);
}

void run_bignum_mult(const char *a_str, const char *b_str, const char *e_str,
                     std::size_t mod_bits) {
    for (int overlap = 0; overlap < 3; ++overlap) {
        run_bignum_mult_variant(a_str, b_str, e_str, mod_bits, overlap);
    }
}

bool run_bignum_modexp(const char *z_str, const char *x_str, const char *y_str,
                       const char *m_str, int ret_error) {
    mbedtls_mpi Z{};
    mbedtls_mpi X;
    mbedtls_mpi Y;
    mbedtls_mpi M;
    std::array<char, 400U> z_buf{};
    std::size_t z_buf_len = 0U;
    bool fail = false;

    mbedtls_mpi_init(&Z);
    mbedtls_mpi_init(&X);
    mbedtls_mpi_init(&Y);
    mbedtls_mpi_init(&M);

    TEST_ASSERT_FALSE(mbedtls_mpi_read_string(&X, 16, x_str));
    TEST_ASSERT_FALSE(mbedtls_mpi_read_string(&Y, 16, y_str));
    TEST_ASSERT_FALSE(mbedtls_mpi_read_string(&M, 16, m_str));

    const int err = mbedtls_mpi_exp_mod(&Z, &X, &Y, &M, nullptr);
    if (ret_error != err) {
        fail = true;
    }

    if (ret_error == 0) {
        TEST_ASSERT_FALSE(
            mbedtls_mpi_write_string(&Z, 16, z_buf.data(), z_buf.size() - 1U, &z_buf_len));
        const std::size_t expected_len = std::strlen(z_str);
        if (expected_len != (z_buf_len - 1U) || std::memcmp(z_str, z_buf.data(), expected_len) != 0) {
            fail = true;
        }
    }

    mbedtls_mpi_free(&Z);
    mbedtls_mpi_free(&X);
    mbedtls_mpi_free(&Y);
    mbedtls_mpi_free(&M);
    return fail;
}

#endif // CONFIG_MBEDTLS_BIGNUM_C

} // namespace

TEST_CASE("test MPI multiplication [TC-048]", "[sec][S0][QEMU][bignum][TC-048]") {
#if defined(CONFIG_MBEDTLS_BIGNUM_C) && (CONFIG_MBEDTLS_BIGNUM_C)
    for (std::size_t i = 512U; i <= kMpiMaxBitLen; i += 512U) {
        run_bignum_mult("10", "100", "1000", i);
    }

    run_bignum_mult(
        "60006FA8D3E3BD746BE39B860FFAADB4F108E15CF2ED8F685FB0E86CC4CB107A488720B41C3F1E18550F00619CD3CA8442296ECB54D2F52ECEE5346D310195700000000",
        "BF474CA7",
        "047BB102CAF58A48D3D97E4231BC0B753051D8232B9B939A2A4E310F88E65FEFD7762FC2DE0E2BAD6AA51A391DFFABD120653A312E4998F42E2C03AA404EE63B67275BC100000000",
        1024U);

    run_bignum_mult(
        "49493AC229831EC01EEB01EAF3BBEBC44768EADF9ABC30C87D1791F5E04245756ED4965361EC0599626884DF079B6B5738985CE76BD66FAA67E3AAAD60775D5C9D44C09FDF9E27C033696C007BE1C540D718CA148BA01FFA4A358541E9E9F02F72BE37AFAB037DAEA5E3669A770400D2F4A5DBBD83A83919D05E3DD64787BC80000000",
        "B878CC29",
        "34CF37013066D5BDA2C86CF1FE7BDA66604E0D55DAFF9864B6E727BFF5871012B0AB73D28D4E100BA1E4607AA2A247C912FDBC435C6BF7C5F8E00278AE1381B1E5F6E3D52D2CBE819F0D65CB37370666D156E7A7B1FD4698D8C9D3165FC8A83F9293C839521993619CCF8180E521300C4306206C9121D629754F1FCC7839BF6DFAF33080000000",
        3072U);

    run_bignum_mult(
        "24BF6185468786FDD303083D25E64EFC66CA472BC44D253102F8B4A9D3BFA75091386C0077937FE33FA3252D28855837AE1B484A8A9A45F7EE8C0C634F9E8CDDF79C5CE07EE72C7F123142198164234CABB724CF78B8173B9F880FC86322407AF1FEDFDDE2BEB674CA15F3E81A1521E071513A1E85B5DFA031F21ECAE9A34D",
        "010001",
        "24BF8644A80CCD855A00DB402E2374E2B5C6ADF60B78E97E2829B7A288697B103888FD38E393F776BF8664D04DB280BD0652F665D2E4D0923483FAEF5C01DC7C847A547CDBC7AB663EB0544AC37DA4B0CF03D0869D878FF3B6C3AF5072EAA39D3279D1DCC29C9933808ABDFE0DFD3BF59331AB6FBFD46556119250BD086E36A34D",
        1536U);

    run_bignum_mult(
        "-5D88B669C417EDD02213723546A906B7E9DA7683780E9B54856A2147467ADA316F8819D69486FC8056FE1E8EA7DEC5D5EF12340B95C4FC966F4B348D35893620",
        "9AE7FBC99546432DF71896FC239EADAEF38D18D2B2F0E2DD275AA977E2BF4411F5A3B2A5D33605AEBBCCBA7FEB9F2D2FA74206CEC169D74BF5A8C50D6F48EA08",
        "-38990016EB21810E3B5E6AEE339AEE72BB7CD629C4C9270A3D832701A2949BC82B2BE5A7F900C0C9937464699862821976095187D646884E8FBF01DE8C3442F3BC97B670AF573EFB74A9BBEBE4432EE74B0A83BBCDF59485D332B1FF49EB461A3A8B12C38FD72C7772D75EC6EBA5633199540C47678BD2F4ADEEA40830C2F100",
        2048U);

    run_bignum_mult(
        "454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545",
        "03",
        "CFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCFCF",
        0U);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_BIGNUM_C");
#endif
}

TEST_CASE("test MPI modexp [TC-049]", "[sec][S0][QEMU][bignum][TC-049]") {
#if defined(CONFIG_MBEDTLS_BIGNUM_C) && (CONFIG_MBEDTLS_BIGNUM_C)
    bool test_error = false;
    test_error |= run_bignum_modexp("01000000", "1000", "2", "FFFFFFFF", 0);
    test_error |= run_bignum_modexp("014B5A90", "1234", "2", "FFFFFFF", 0);
    test_error |= run_bignum_modexp("01234321", "1111", "2", "FFFFFFFF", 0);
    test_error |= run_bignum_modexp("02", "5", "1", "3", 0);
    test_error |= run_bignum_modexp("22", "55", "1", "33", 0);
    test_error |= run_bignum_modexp("0222", "555", "1", "333", 0);
    test_error |= run_bignum_modexp("2222", "5555", "1", "3333", 0);
    test_error |= run_bignum_modexp("11", "5555", "1", "33", 0);
    test_error |= run_bignum_modexp("55", "1111", "1", "77", 0);
    test_error |= run_bignum_modexp("88", "1111", "2", "BB", 0);
    test_error |= run_bignum_modexp("01000000", "2", "128", "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", 0);
    test_error |= run_bignum_modexp("0ABCDEF12345", "ABCDEF12345", "1", "FFFFFFFFFFFF", 0);
    test_error |= run_bignum_modexp("0ABCDE", "ABCDE", "1", "FFFFF", 0);

    test_error |= run_bignum_modexp("04", "2", "2", "9", 0);
    test_error |= run_bignum_modexp("04", "2", "-2", "9", MBEDTLS_ERR_MPI_BAD_INPUT_DATA);
    test_error |= run_bignum_modexp("04", "2", "2", "-9", MBEDTLS_ERR_MPI_BAD_INPUT_DATA);
    test_error |= run_bignum_modexp("04", "2", "-2", "-9", MBEDTLS_ERR_MPI_BAD_INPUT_DATA);

    test_error |= run_bignum_modexp("01", "2", "0", "9", 0);
    test_error |= run_bignum_modexp("04", "2", "0", "0", MBEDTLS_ERR_MPI_BAD_INPUT_DATA);
    test_error |= run_bignum_modexp("04", "2", "2", "0", MBEDTLS_ERR_MPI_BAD_INPUT_DATA);
    test_error |= run_bignum_modexp("00", "0", "2", "9", 0);
    test_error |= run_bignum_modexp("01", "0", "0", "9", 0);

    test_error |= run_bignum_modexp("04", "-2", "2", "9", 0);
    test_error |= run_bignum_modexp("01", "-2", "0", "9", 0);
    test_error |= run_bignum_modexp("07", "-2", "7", "9", 0);
    test_error |= run_bignum_modexp("07", "-2", "1", "9", 0);
    test_error |= run_bignum_modexp("02", "2", "1", "9", 0);
    test_error |= run_bignum_modexp("05", "5", "7", "7", 0);
    test_error |= run_bignum_modexp("02", "-5", "7", "7", 0);
    test_error |= run_bignum_modexp("01", "-5", "7", "3", 0);

    test_error |= run_bignum_modexp("00", "123456789", "123456789", "123456789", 0);
    test_error |= run_bignum_modexp("01", "123456788", "123456788", "123456789", 0);
    test_error |= run_bignum_modexp("01", "12345678A", "12345678A", "123456789", 0);
    test_error |= run_bignum_modexp("06", "-32", "03E9", "07", 0);

    test_error |= run_bignum_modexp(
        "5FA6CB1F76A157EC6CB02835DAD05B207DF883AB90CE4180277AB525801C9B5AF0C89B5C5E9DB2BB20CD0B86A308F006D19D4B1FBF355F2A8024B012A49ED483F5DF3FD77EFB40C221B6D67F28B5313F18728EFDF204C903A247A4A2CEE9542A15AD27F9EFB6AC0940D71BBCC4CB31B4D0372FAC26937A8CBA541503E0B8C80B",
        "02",
        "471CC5F6A82CCAB3B4FED79ADA3DEAF532166B1F0A5F2DA4CF364770CB883A85884C0E32029A256A3617251A1ACF4CB1E9FFD47A62699C3454444D193E2B0C1D3E6071E0D15C29A736E4EE76F6C63D3D157F8BE2CDFF05BD11C88A9691537869BF8DE4ED103E8EB9DB42B4E733F2D8FB1684435DC529B67305AB4A0FA9E42102",
        "CF5CF5C38419A724957FF5DD323B9C45C3CDD261EB740F69AA94B8BB1A5C96409153BD76B24222D03274E4725A5406092E9E82E9135C643CAE98132B0D95F7D65347C68AFC1E677DA90E51BBAB5F5CF429C291B4BA39C6B2DC5E8C7231E46AA7728E87664532CDF547BE20C9A3FA8342BE6E34371A27C06F7DC0EDDDD2F86373",
        0);

    test_error |= run_bignum_modexp(
        "368A32291EA9B22B11BE9D23636C4AB69C1936527AE70A33B8240556F886BD3E242A381FB752845287ED74EF2AE01E9736C374897A6DD910FC607769A66745368E683E34222DA242DD4C5B68A5B817C10F3BC207F9354188E70A90F64DF3A6156B7569069D459304EB85C9FEFA1D0AEDB1279B89633131980A05C37472837FBB",
        "02",
        "31FBCFDDC81A8696DA8A33798AF97F041D4C659AC82C0D5C608386013E84EBC3229E03B509F7FC81B2A2DE08659AC8699D109034B22D47A0C5D34DC6B90D3299AEE0F18E321E02FE53793857F73A0E3DC1D9A7CE3E0FC930185D67C02C08454EA5CB53285EB67C32C94C1E56DC34FBA796BC54898B4CDBF76A920E46C0AC270D",
        "CF5CF5C38419A724957FF5DD323B9C45C3CDD261EB740F69AA94B8BB1A5C96409153BD76B24222D03274E4725A5406092E9E82E9135C643CAE98132B0D95F7D65347C68AFC1E677DA90E51BBAB5F5CF429C291B4BA39C6B2DC5E8C7231E46AA7728E87664532CDF547BE20C9A3FA8342BE6E34371A27C06F7DC0EDDDD2F86373",
        0);

    test_error |= run_bignum_modexp(
        "631B2A9124600E91C030E6650284AE120CBAEFCB24083905F17B5B758A32CA071CA4BB109CDBA411F3136A009186E5E4F59A8DD481EDFD23FC95437749E971EB4C28E076FA3EC8E3E81A5A33E2B04598B987D7B11D74077E7B6F5C965A52558F5495D3FC518193132844E745D6C67C287C3239083A34DCB9F77F5348E0FC973D",
        "BDAD66C8632D9E50A7EFDF9EC1465FFF445D45F1F2B57C8A18084E6743658BC45DCFD1F9F10ED6C2DDC0B14F1546D7DDE6624AE89722DB6B7BBE3AFBB26C5B2406E583834034C1F2162DD5BA5165B72C876EB7EE834268F1400F8FD8E88187B5264A452A5D795C6090CA02284E2E5CA136BED5AA05DAF5689136FA85F17D532D",
        "471CC5F6A82CCAB3B4FED79ADA3DEAF532166B1F0A5F2DA4CF364770CB883A85884C0E32029A256A3617251A1ACF4CB1E9FFD47A62699C3454444D193E2B0C1D3E6071E0D15C29A736E4EE76F6C63D3D157F8BE2CDFF05BD11C88A9691537869BF8DE4ED103E8EB9DB42B4E733F2D8FB1684435DC529B67305AB4A0FA9E42102",
        "CF5CF5C38419A724957FF5DD323B9C45C3CDD261EB740F69AA94B8BB1A5C96409153BD76B24222D03274E4725A5406092E9E82E9135C643CAE98132B0D95F7D65347C68AFC1E677DA90E51BBAB5F5CF429C291B4BA39C6B2DC5E8C7231E46AA7728E87664532CDF547BE20C9A3FA8342BE6E34371A27C06F7DC0EDDDD2F86373",
        0);

    TEST_ASSERT_FALSE_MESSAGE(test_error, "mbedtls_mpi_exp_mod incorrect for some tests");
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_BIGNUM_C");
#endif
}

// ===========================================================================
// TC-050..TC-054: PSA MD5
// ===========================================================================

TEST_CASE("Test PSA MD5 with known test vectors [TC-050]", "[sec][S0][QEMU][md5][TC-050]") {
#if (defined(CONFIG_MBEDTLS_MD5_C) && (CONFIG_MBEDTLS_MD5_C)) || \
    (defined(CONFIG_MBEDTLS_ROM_MD5) && (CONFIG_MBEDTLS_ROM_MD5))
    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());
    std::array<uint8_t, 128U> input{};
    for (std::size_t i = 0U; i < input.size(); ++i) {
        input[i] = static_cast<uint8_t>(i);
    }

    auto op = idf_cpp::sec::HashOperation::start(idf_cpp::sec::HashAlg::Md5);
    TEST_ASSERT_TRUE(op.has_value());
    TEST_ASSERT_TRUE(op->update(std::as_bytes(std::span{input})).has_value());

    std::array<uint8_t, 16U> hash_out{};
    auto fin = op->finish(std::as_writable_bytes(std::span{hash_out}));
    TEST_ASSERT_TRUE(fin.has_value());
    TEST_ASSERT_EQUAL_size_t(16U, *fin);

    static constexpr std::array<uint8_t, 16U> kExpectedMd5 = {
        0x37, 0xEF, 0xF0, 0x18, 0x66, 0xBA, 0x3F, 0x53,
        0x84, 0x21, 0xB3, 0x0B, 0x7C, 0xBE, 0xFC, 0xAC,
    };
    TEST_ASSERT_EQUAL_HEX8_ARRAY(kExpectedMd5.data(), hash_out.data(), 16U);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_MD5_C || CONFIG_MBEDTLS_ROM_MD5");
#endif
}

TEST_CASE("Test PSA MD5 error cases [TC-051]", "[sec][S0][QEMU][md5][TC-051]") {
#if (defined(CONFIG_MBEDTLS_MD5_C) && (CONFIG_MBEDTLS_MD5_C)) || \
    (defined(CONFIG_MBEDTLS_ROM_MD5) && (CONFIG_MBEDTLS_ROM_MD5))
    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());
    std::array<std::byte, 64U> input{};
    std::array<std::byte, 15U> too_small_one_shot{};
    auto small_res = idf_cpp::sec::hash_compute(idf_cpp::sec::HashAlg::Md5, input, too_small_one_shot);
    TEST_ASSERT_FALSE(small_res.has_value());
    TEST_ASSERT_EQUAL(idf_cpp::sec::PsaCode::BufferTooSmall, small_res.error().code());

    auto op = idf_cpp::sec::HashOperation::start(idf_cpp::sec::HashAlg::Md5);
    TEST_ASSERT_TRUE(op.has_value());
    TEST_ASSERT_TRUE(op->update(input).has_value());
    std::array<std::byte, 8U> too_small_fin{};
    auto fin_res = op->finish(too_small_fin);
    TEST_ASSERT_FALSE(fin_res.has_value());
    TEST_ASSERT_EQUAL(idf_cpp::sec::PsaCode::BufferTooSmall, fin_res.error().code());
    TEST_ASSERT_TRUE(op->abort().has_value());
    TEST_ASSERT_TRUE(op->abort().has_value()); // idempotent double abort
    TEST_ASSERT_FALSE(op->is_active());
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_MD5_C || CONFIG_MBEDTLS_ROM_MD5");
#endif
}

TEST_CASE("Test PSA MD5 clone operation [TC-052]", "[sec][S0][QEMU][md5][TC-052]") {
#if (defined(CONFIG_MBEDTLS_MD5_C) && (CONFIG_MBEDTLS_MD5_C)) || \
    (defined(CONFIG_MBEDTLS_ROM_MD5) && (CONFIG_MBEDTLS_ROM_MD5))
    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());
    std::array<uint8_t, 32U> part1{};
    std::array<uint8_t, 32U> part2{};
    for (std::size_t i = 0U; i < 32U; ++i) {
        part1[i] = static_cast<uint8_t>(i);
        part2[i] = static_cast<uint8_t>(i + 32U);
    }

    auto op1 = idf_cpp::sec::HashOperation::start(idf_cpp::sec::HashAlg::Md5);
    TEST_ASSERT_TRUE(op1.has_value());
    TEST_ASSERT_TRUE(op1->update(std::as_bytes(std::span{part1})).has_value());

    auto op2 = op1->clone();
    TEST_ASSERT_TRUE(op2.has_value());

    TEST_ASSERT_TRUE(op1->update(std::as_bytes(std::span{part2})).has_value());
    TEST_ASSERT_TRUE(op2->update(std::as_bytes(std::span{part2})).has_value());

    std::array<uint8_t, 16U> out1{};
    std::array<uint8_t, 16U> out2{};
    auto f1 = op1->finish(std::as_writable_bytes(std::span{out1}));
    auto f2 = op2->finish(std::as_writable_bytes(std::span{out2}));
    TEST_ASSERT_TRUE(f1.has_value());
    TEST_ASSERT_TRUE(f2.has_value());
    TEST_ASSERT_EQUAL_HEX8_ARRAY(out1.data(), out2.data(), 16U);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_MD5_C || CONFIG_MBEDTLS_ROM_MD5");
#endif
}

TEST_CASE("Test PSA MD5 with zero-length input [TC-053]", "[sec][S0][QEMU][md5][TC-053]") {
#if (defined(CONFIG_MBEDTLS_MD5_C) && (CONFIG_MBEDTLS_MD5_C)) || \
    (defined(CONFIG_MBEDTLS_ROM_MD5) && (CONFIG_MBEDTLS_ROM_MD5))
    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());
    static constexpr std::array<uint8_t, 16U> kExpectedEmptyMd5 = {
        0xD4, 0x1D, 0x8C, 0xD9, 0x8F, 0x00, 0xB2, 0x04,
        0xE9, 0x80, 0x09, 0x98, 0xEC, 0xF8, 0x42, 0x7E,
    };

    std::array<uint8_t, 16U> out{};
    auto one_shot = idf_cpp::sec::hash_compute(
        idf_cpp::sec::HashAlg::Md5, std::span<const std::byte>{},
        std::as_writable_bytes(std::span{out}));
    TEST_ASSERT_TRUE(one_shot.has_value());
    TEST_ASSERT_EQUAL_size_t(16U, *one_shot);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(kExpectedEmptyMd5.data(), out.data(), 16U);

    out.fill(0U);
    auto op = idf_cpp::sec::HashOperation::start(idf_cpp::sec::HashAlg::Md5);
    TEST_ASSERT_TRUE(op.has_value());
    TEST_ASSERT_TRUE(op->update(std::span<const std::byte>{}).has_value());
    auto fin = op->finish(std::as_writable_bytes(std::span{out}));
    TEST_ASSERT_TRUE(fin.has_value());
    TEST_ASSERT_EQUAL_size_t(16U, *fin);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(kExpectedEmptyMd5.data(), out.data(), 16U);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_MD5_C || CONFIG_MBEDTLS_ROM_MD5");
#endif
}

TEST_CASE("Test PSA MD5 incremental updates [TC-054]", "[sec][S0][QEMU][md5][TC-054]") {
#if (defined(CONFIG_MBEDTLS_MD5_C) && (CONFIG_MBEDTLS_MD5_C)) || \
    (defined(CONFIG_MBEDTLS_ROM_MD5) && (CONFIG_MBEDTLS_ROM_MD5))
    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());
    std::array<uint8_t, 128U> input{};
    for (std::size_t i = 0U; i < input.size(); ++i) {
        input[i] = static_cast<uint8_t>(i);
    }

    std::array<uint8_t, 16U> full_hash{};
    auto one_shot = idf_cpp::sec::hash_compute(
        idf_cpp::sec::HashAlg::Md5, std::as_bytes(std::span{input}),
        std::as_writable_bytes(std::span{full_hash}));
    TEST_ASSERT_TRUE(one_shot.has_value());

    std::array<uint8_t, 16U> inc_hash{};
    auto op = idf_cpp::sec::HashOperation::start(idf_cpp::sec::HashAlg::Md5);
    TEST_ASSERT_TRUE(op.has_value());
    for (std::size_t off = 0U; off < input.size(); off += 16U) {
        TEST_ASSERT_TRUE(op->update(as_bytes_view(input.data() + off, 16U)).has_value());
    }
    auto fin = op->finish(std::as_writable_bytes(std::span{inc_hash}));
    TEST_ASSERT_TRUE(fin.has_value());
    TEST_ASSERT_EQUAL_HEX8_ARRAY(full_hash.data(), inc_hash.data(), 16U);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_MD5_C || CONFIG_MBEDTLS_ROM_MD5");
#endif
}

// ===========================================================================
// TC-055..TC-076: PSA AES (ECB, CBC, CBC-PKCS7, CTR, OFB, CFB128, Align, PSRAM)
// ===========================================================================

namespace aes_vectors {

#if defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C)

constexpr std::array<uint8_t, 32U> kExpectedCbcEnd = {
    0x3e, 0x68, 0x8a, 0x02, 0xe6, 0xf2, 0x6a, 0x9e,
    0x9b, 0xb2, 0xc0, 0xc4, 0x63, 0x63, 0xd9, 0x25,
    0x51, 0xdc, 0xc2, 0x71, 0x96, 0xb3, 0xe5, 0xcd,
    0xbd, 0x0e, 0xf2, 0xef, 0xa9, 0xab, 0xab, 0x2d,
};

constexpr std::array<uint8_t, 32U> kExpectedCbcAlignEnd = {
    0x9e, 0xcb, 0x1d, 0x24, 0x01, 0xc8, 0x3f, 0xba,
    0xde, 0x76, 0xea, 0x9c, 0xf3, 0x64, 0x23, 0x19,
    0x8c, 0x67, 0xd4, 0x1a, 0xd1, 0xe0, 0xbf, 0xc3,
    0xd2, 0xb8, 0x40, 0x95, 0x89, 0x41, 0x09, 0xdb,
};

constexpr std::array<uint8_t, 32U> kExpectedCtrEnd = {
    0xd4, 0xdc, 0x4f, 0x8f, 0xfe, 0x86, 0xee, 0xb5,
    0x14, 0x7f, 0xba, 0x30, 0x25, 0xa6, 0x7f, 0x6c,
    0xb5, 0x73, 0xaf, 0x90, 0xd7, 0xff, 0x36, 0xba,
    0x2b, 0x1d, 0xec, 0xb9, 0x38, 0xfa, 0x0d, 0xeb,
};

constexpr std::array<uint8_t, 32U> kExpectedOfbEnd = {
    0xca, 0xc3, 0x05, 0x77, 0xae, 0xb9, 0x38, 0xd6,
    0x03, 0x0a, 0xad, 0x90, 0x6e, 0xdd, 0xf3, 0x9a,
    0x41, 0x4d, 0x71, 0x30, 0x04, 0x9f, 0xd3, 0x53,
    0xb7, 0x5e, 0xb4, 0xfd, 0x93, 0xf8, 0x31, 0x6a,
};

constexpr std::array<uint8_t, 32U> kExpectedCfb128End = {
    0xf3, 0x64, 0x20, 0xa1, 0x70, 0x2a, 0xd9, 0x3f,
    0xb7, 0x48, 0x8c, 0x2c, 0x1f, 0x65, 0x53, 0xc2,
    0xac, 0xfd, 0x82, 0xe5, 0x31, 0x24, 0x1f, 0x30,
    0xaf, 0xcc, 0x8d, 0xb3, 0xf3, 0x63, 0xe1, 0xa0,
};

constexpr std::array<uint8_t, 32U> kExpectedOfbChainedEnd = {
    0xfe, 0xfa, 0xc9, 0x26, 0xb5, 0xc9, 0xea, 0xb0,
    0xdd, 0x1e, 0xe7, 0x0e, 0xfa, 0x5b, 0x4b, 0x94,
    0xaa, 0x5f, 0x60, 0x1e, 0xb2, 0x19, 0x3c, 0x2e,
    0xf6, 0x73, 0x56, 0x9f, 0xa7, 0xd5, 0xb7, 0x21,
};

constexpr std::array<uint8_t, 16U> kExpectedCbc192End = {
    0x57, 0x6a, 0x75, 0xb4, 0x5d, 0xbc, 0x96, 0xf8,
    0xa4, 0xb7, 0xb6, 0x0c, 0x6b, 0xa5, 0x1e, 0x02,
};

#if defined(CONFIG_MBEDTLS_CIPHER_MODE_CTR) && (CONFIG_MBEDTLS_CIPHER_MODE_CTR)
constexpr std::array<uint8_t, 1000U> kExpectedCtrStream = {
    0xc5, 0x78, 0xa7, 0xb4, 0xf3, 0xb9, 0xcb, 0x8b, 0x09, 0xe0, 0xd6, 0x89, 0x14, 0x6a, 0x19, 0x09,
    0xde, 0xaf, 0x37, 0x19, 0x32, 0x4d, 0xca, 0xf6, 0xff, 0x6e, 0xd2, 0x5d, 0x87, 0x51, 0xaa, 0x8c,
    0x1c, 0xe3, 0x3b, 0xbb, 0x18, 0xf5, 0xa0, 0x1b, 0xdc, 0x29, 0x52, 0x63, 0xf6, 0x5d, 0x49, 0x85,
    0x29, 0xf1, 0xf0, 0x69, 0x8f, 0xa6, 0x9f, 0x38, 0x5c, 0xdd, 0x26, 0xf8, 0x9d, 0x40, 0xa1, 0xff,
    0x52, 0x46, 0xe1, 0x72, 0x70, 0x39, 0x73, 0xff, 0xd0, 0x5e, 0xe5, 0x3f, 0xc5, 0xed, 0x5c, 0x18,
    0xa7, 0x84, 0xd8, 0xdf, 0x9d, 0xb5, 0x06, 0xb1, 0xa7, 0xcf, 0x2e, 0x7a, 0x51, 0xfc, 0x44, 0xc5,
    0xb9, 0x5f, 0x22, 0x47, 0x91, 0xbd, 0x67, 0x89, 0x15, 0xcd, 0x6a, 0xac, 0xa7, 0x8f, 0x6c, 0xff,
    0x64, 0xc4, 0xbd, 0x53, 0xb6, 0x24, 0x13, 0xd4, 0x30, 0x3e, 0x80, 0xb9, 0x5f, 0xf6, 0x79, 0x4c,
    0x3c, 0x11, 0xce, 0x45, 0xb2, 0x4b, 0x70, 0x2d, 0x73, 0xc8, 0x0d, 0x4c, 0x82, 0xa6, 0x8a, 0xe2,
    0x4e, 0x56, 0x07, 0xdf, 0xaf, 0x2a, 0x15, 0x08, 0xef, 0x5d, 0x96, 0x69, 0xe9, 0xe7, 0xc0, 0x1f,
    0x7b, 0x67, 0x68, 0xaf, 0xe9, 0x9c, 0xb4, 0x15, 0x49, 0x95, 0x1a, 0x71, 0xb3, 0x7b, 0x4b, 0x26,
    0xf1, 0x9e, 0x72, 0xf3, 0xa5, 0x24, 0x46, 0x96, 0xda, 0x11, 0xd5, 0xa7, 0x05, 0xc4, 0x36, 0x11,
    0xb2, 0x01, 0x5d, 0xe8, 0x67, 0xe6, 0x4a, 0xe7, 0x44, 0x22, 0xb9, 0xa8, 0x8f, 0x26, 0x62, 0x80,
    0x3e, 0xf5, 0xfe, 0x51, 0x46, 0x20, 0x23, 0x1b, 0x97, 0xb4, 0x6e, 0x5c, 0xe9, 0x3e, 0xe3, 0x79,
    0xf4, 0xd0, 0xc6, 0x81, 0x59, 0x8d, 0x99, 0x55, 0x12, 0x37, 0x55, 0x28, 0xda, 0x3d, 0x70, 0xc9,
    0x6a, 0xb9, 0xd7, 0xee, 0x55, 0x35, 0x0f, 0x96, 0xde, 0x19, 0x6f, 0x44, 0xba, 0x66, 0x9b, 0xdd,
    0x5a, 0x7b, 0xc6, 0x45, 0xf8, 0x6e, 0x8b, 0xa1, 0xf1, 0xe1, 0x44, 0x33, 0xe9, 0x10, 0x81, 0xed,
    0xba, 0x21, 0xf3, 0x01, 0xab, 0x78, 0x7d, 0x64, 0x05, 0xda, 0xc7, 0xce, 0x34, 0x8d, 0x74, 0xef,
    0x22, 0xa8, 0x77, 0xc4, 0x43, 0x06, 0xcd, 0x29, 0xfb, 0xc8, 0x20, 0x13, 0xbb, 0x41, 0xf2, 0x5c,
    0x3b, 0x99, 0x2e, 0xbe, 0xb0, 0xaa, 0x78, 0xd8, 0xfa, 0xcd, 0x28, 0x30, 0x23, 0xc2, 0xd3, 0xb4,
    0x63, 0x0d, 0x46, 0x14, 0xa1, 0x73, 0xb7, 0xed, 0xf8, 0xb8, 0x38, 0x0e, 0xde, 0x6a, 0x8a, 0x11,
    0x35, 0x7e, 0xe6, 0x55, 0x2d, 0xe8, 0xa1, 0xa1, 0xa0, 0x79, 0x8a, 0x47, 0x50, 0xbe, 0x13, 0x93,
    0x05, 0x6c, 0x52, 0x7d, 0x41, 0x79, 0xcd, 0x64, 0x45, 0x3e, 0xce, 0xa3, 0xa8, 0xf2, 0xa6, 0x0c,
    0xee, 0xf2, 0x13, 0xaa, 0x5d, 0xdc, 0x59, 0x5a, 0x7a, 0x96, 0x1f, 0xe0, 0xcc, 0x10, 0x46, 0xcd,
    0xfa, 0x9d, 0x85, 0x25, 0xd0, 0x48, 0x2d, 0xb1, 0x34, 0x81, 0xce, 0xd1, 0xae, 0x4d, 0xd8, 0x6f,
    0xea, 0xbe, 0x42, 0x68, 0x5a, 0xa5, 0x63, 0x68, 0x86, 0x8a, 0x39, 0x78, 0x2f, 0x66, 0xd9, 0x85,
    0xbf, 0x88, 0x9a, 0x7e, 0xc7, 0xc2, 0x3a, 0xeb, 0x5e, 0xc8, 0x3c, 0x35, 0xf2, 0xfc, 0x68, 0x21,
    0xca, 0x75, 0xbb, 0x3d, 0x53, 0x02, 0xe8, 0xb1, 0xba, 0x57, 0x92, 0xd3, 0x8d, 0x69, 0xe7, 0x23,
    0x8f, 0xea, 0xf0, 0xf2, 0x4d, 0xde, 0x9d, 0x2a, 0xab, 0x3a, 0x90, 0x10, 0x5f, 0x29, 0x19, 0x1a,
    0xf7, 0x02, 0x0a, 0x57, 0x3f, 0x39, 0x7a, 0xd9, 0xf4, 0x75, 0x95, 0x6c, 0xce, 0x2e, 0xa1, 0xb9,
    0x0d, 0x78, 0x03, 0x42, 0xec, 0x5b, 0x60, 0xcb, 0xb5, 0x06, 0xde, 0x6e, 0xec, 0x6e, 0x2d, 0x62,
    0x78, 0x1e, 0x8c, 0x40, 0x02, 0x52, 0xeb, 0xe9, 0xe9, 0x39, 0xea, 0xee, 0x7f, 0xa0, 0x6c, 0x2e,
    0x93, 0x2a, 0xe4, 0xaf, 0x05, 0xa7, 0xa9, 0xc5, 0x2a, 0x44, 0x6d, 0x5a, 0x46, 0x41, 0x03, 0x85,
    0x4c, 0x27, 0xb5, 0x83, 0xfd, 0xb9, 0xb9, 0x68, 0x35, 0x26, 0xae, 0xcc, 0xca, 0x59, 0xa2, 0xe8,
    0x9d, 0xa5, 0xde, 0x90, 0x4f, 0xef, 0x8c, 0x92, 0x11, 0x9f, 0x69, 0xd9, 0x66, 0x1c, 0xee, 0x83,
    0xe3, 0xe9, 0x60, 0x05, 0x0b, 0x43, 0x2b, 0x82, 0xd7, 0x59, 0xdf, 0xb4, 0x1f, 0x19, 0x1b, 0xbe,
    0x30, 0x98, 0x71, 0x7e, 0xb9, 0xc0, 0xf5, 0xe2, 0x08, 0xf4, 0x58, 0x42, 0x8a, 0x5b, 0xbb, 0x45,
    0xcf, 0x10, 0x89, 0xdf, 0xec, 0x97, 0x1a, 0x2f, 0xac, 0xd7, 0xce, 0xd0, 0x62, 0x84, 0x6b, 0xa2,
    0xb6, 0xa8, 0x1b, 0xce, 0x7d, 0x68, 0xac, 0x31, 0x30, 0x41, 0x09, 0x53, 0xaf, 0x53, 0x41, 0x8e,
    0xef, 0x34, 0x0f, 0x4a, 0xf2, 0xaa, 0x42, 0xc1, 0x9e, 0x68, 0xf6, 0xda, 0xb0, 0x5d, 0xa8, 0x40,
    0xa5, 0x1f, 0x1d, 0x5f, 0x73, 0xfb, 0x2c, 0x82, 0x42, 0x24, 0x70, 0xce, 0x30, 0x95, 0x69, 0xd1,
    0xed, 0xa5, 0xd9, 0xd0, 0xab, 0xb8, 0x9d, 0x8a, 0x4d, 0xa0, 0x89, 0xb1, 0xaf, 0x93, 0x28, 0x59,
    0xfc, 0x6f, 0x5a, 0x97, 0x9a, 0xe9, 0x02, 0x8e, 0xa1, 0x4e, 0x72, 0xde, 0x53, 0x5a, 0x0b, 0x42,
    0x72, 0x38, 0x41, 0x5f, 0x0c, 0x51, 0xac, 0xa8, 0xb5, 0x17, 0x32, 0x1e, 0x18, 0xd6, 0x54, 0x67,
    0x0e, 0xc6, 0x43, 0xd0, 0xe0, 0xb6, 0xac, 0x40, 0xfa, 0xaa, 0x76, 0xe3, 0x8d, 0xdb, 0x8a, 0x4a,
    0xa9, 0x09, 0xbb, 0x65, 0xd5, 0xca, 0xaa, 0xf5, 0x0b, 0x63, 0xe0, 0x24, 0x79, 0x56, 0xd8, 0x1f,
    0x58, 0xc4, 0xc6, 0x31, 0x56, 0xfe, 0xba, 0xd6, 0x85, 0xbd, 0x89, 0x92, 0x66, 0xff, 0xf1, 0xaf,
    0x52, 0x35, 0x1e, 0xa6, 0xa5, 0xcc, 0x9a, 0xc1, 0x3b, 0x61, 0x72, 0x90, 0xaf, 0xab, 0x04, 0xbb,
    0xc0, 0x9a, 0xd1, 0xb9, 0xc0, 0x1b, 0x6b, 0xd0, 0x6d, 0x95, 0x17, 0x43, 0x2b, 0x78, 0xaa, 0x52,
    0xc1, 0x57, 0x3f, 0xa5, 0xaa, 0x2d, 0xd7, 0x6c, 0xf7, 0x97, 0x13, 0xb0, 0x99, 0xdb, 0x3f, 0xef,
    0xb8, 0xb0, 0xa6, 0x14, 0xbd, 0xea, 0xc2, 0x0a, 0x84, 0x56, 0xf8, 0x2b, 0xa3, 0xdc, 0x48, 0xd1,
    0x75, 0xa2, 0xa8, 0x2a, 0xdc, 0xa8, 0x70, 0xe4, 0xc1, 0x92, 0xb8, 0x71, 0x67, 0x51, 0x92, 0xbb,
    0x7d, 0xba, 0x78, 0xed, 0x93, 0x99, 0x0e, 0x56, 0x2d, 0xe3, 0x43, 0x7d, 0xee, 0x02, 0x51, 0x15,
    0x64, 0x1e, 0x13, 0x04, 0xbb, 0xa0, 0xb4, 0x0c, 0xb7, 0x30, 0xbb, 0x1f, 0x93, 0x30, 0x4e, 0x99,
    0xad, 0x4f, 0xce, 0x0b, 0xa1, 0x7f, 0xdf, 0x66, 0x44, 0xb0, 0x49, 0x2c, 0x16, 0x9e, 0x22, 0x9b,
    0x88, 0xf0, 0x2b, 0x7d, 0xdd, 0x46, 0x50, 0x27, 0xef, 0x61, 0x7b, 0xe2, 0xd8, 0xfd, 0x42, 0x10,
    0xeb, 0x07, 0xdf, 0x31, 0xf2, 0xb9, 0xab, 0xba, 0x04, 0x95, 0xa7, 0xb3, 0x74, 0x71, 0xa8, 0x34,
    0x31, 0x95, 0xd6, 0x9a, 0x01, 0xd8, 0xab, 0x94, 0xcc, 0x38, 0x8d, 0xb1, 0xa2, 0xe4, 0xeb, 0x86,
    0xbc, 0x84, 0x22, 0x23, 0xc2, 0xf3, 0x48, 0xaa, 0xb9, 0x70, 0xd4, 0x20, 0x3c, 0xef, 0x61, 0xe2,
    0x10, 0x7c, 0x03, 0x6a, 0x8b, 0xab, 0x6b, 0xce, 0xa2, 0x38, 0xaa, 0xc1, 0x43, 0x5c, 0x9b, 0x06,
    0x1e, 0x55, 0x13, 0x49, 0x36, 0x35, 0x6e, 0x10, 0x56, 0xe2, 0x0c, 0xe2, 0x2f, 0xb9, 0x67, 0xc6,
    0xb0, 0x61, 0xd9, 0x1d, 0x81, 0xb9, 0x47, 0x64, 0xd3, 0x7a, 0x55, 0x56, 0x6c, 0xf5, 0x15, 0xc8,
    0x23, 0xdc, 0x5f, 0xf9, 0xff, 0xba, 0x28, 0xe4,
};

constexpr std::array<uint8_t, 6400U> kExpectedCtrAlign = {
    0xe8, 0x1d, 0x27, 0x57, 0x8d, 0x46, 0xd7, 0x62, 0xf7, 0x13, 0x77, 0x35, 0x6b, 0x73, 0xe6, 0x95,
    0x40, 0xa0, 0x94, 0x0a, 0x48, 0xa4, 0xd6, 0x0b, 0x1a, 0x1c, 0xf9, 0x9c, 0xb6, 0x33, 0x56, 0x6e,
    0xbb, 0x44, 0xa3, 0x35, 0x1e, 0x8e, 0x82, 0xaa, 0xbf, 0xfd, 0x83, 0xbd, 0x6d, 0x1a, 0x81, 0xe5,
    0x43, 0xfa, 0xbe, 0x42, 0x3e, 0xc6, 0xce, 0xa9, 0x54, 0xd7, 0xd9, 0x16, 0xc3, 0x36, 0x0d, 0x6a,
    0x51, 0x90, 0x18, 0x11, 0xeb, 0x4d, 0xe5, 0x65, 0x03, 0xbe, 0x62, 0xbc, 0xef, 0xab, 0x80, 0x97,
    0xb0, 0xce, 0x69, 0xcc, 0x3d, 0x19, 0x96, 0x0a, 0x76, 0xa1, 0x35, 0xc2, 0x12, 0xeb, 0x08, 0x08,
    0xce, 0x60, 0xcd, 0x5e, 0x89, 0xa2, 0xfe, 0x9f, 0x59, 0x7a, 0xa3, 0x7e, 0xd2, 0xbd, 0x50, 0x53,
    0x3d, 0x53, 0x74, 0x1e, 0xc3, 0xb9, 0xd2, 0x0a, 0x88, 0x18, 0xfd, 0x18, 0xa8, 0x57, 0x84, 0x93,
    0x0e, 0x8e, 0x3d, 0x29, 0xef, 0x8b, 0x53, 0xd4, 0xc8, 0xb1, 0x92, 0xf8, 0x90, 0x3b, 0x1d, 0x9c,
    0x04, 0x72, 0xb8, 0xa2, 0x70, 0xe4, 0x7b, 0x27, 0x5c, 0x75, 0xff, 0x29, 0x35, 0x42, 0x9f, 0x11,
    0xc9, 0x80, 0xb6, 0x26, 0x6b, 0x03, 0x5c, 0xa3, 0xa1, 0x81, 0x81, 0x52, 0xa6, 0xb2, 0x22, 0x14,
    0x36, 0xbf, 0x6f, 0xf5, 0xbd, 0xdf, 0x17, 0x63, 0xed, 0xa3, 0x79, 0xb6, 0xde, 0x8e, 0x2b, 0xc6,
    0x1a, 0x6a, 0xa8, 0xde, 0xe5, 0x37, 0xd0, 0xed, 0x0b, 0x52, 0x52, 0x3c, 0xa6, 0x1c, 0x27, 0x26,
    0x4a, 0x04, 0xfd, 0x41, 0x55, 0x89, 0xbe, 0xe9, 0xae, 0x3f, 0xb3, 0xae, 0x4d, 0x28, 0x11, 0xd0,
    0x5d, 0xba, 0xe2, 0xc3, 0x19, 0x0a, 0xe1, 0x32, 0x9b, 0xd1, 0x3f, 0xd8, 0x30, 0x40, 0x43, 0xd6,
    0xe0, 0xf8, 0x56, 0xb9, 0xcb, 0xd1, 0xcd, 0x97, 0x59, 0x51, 0x4a, 0xb4, 0x7e, 0xee, 0x39, 0x61,
    0xcd, 0x38, 0x4a, 0x08, 0xee, 0xd8, 0x47, 0x02, 0x54, 0x89, 0xa3, 0xc1, 0x00, 0x7c, 0x56, 0x5b,
    0x75, 0xf8, 0xa1, 0xce, 0xe7, 0x13, 0xca, 0x8e, 0x62, 0x86, 0x4e, 0x86, 0x9f, 0x8d, 0x02, 0xe5,
    0xaf, 0x2c, 0x91, 0xc9, 0xdd, 0x26, 0xf9, 0x16, 0x81, 0x64, 0x7f, 0xab, 0x9c, 0xfc, 0xb6, 0x3f,
    0xc2, 0xaa, 0xd3, 0xa7, 0x32, 0xbf, 0x45, 0xf2, 0x3f, 0x19, 0x13, 0xc1, 0x82, 0x15, 0x5d, 0xd9,
    0x29, 0x9f, 0xf4, 0xba, 0x10, 0xaa, 0x9e, 0xf7, 0xae, 0xb2, 0xb1, 0x32, 0xc0, 0xb2, 0x32, 0xe9,
    0x21, 0xe2, 0xdd, 0xa1, 0xcc, 0x7d, 0x0a, 0xa7, 0xf4, 0xfc, 0x37, 0x14, 0x38, 0xa3, 0x01, 0x9b,
    0xfe, 0x9a, 0x8f, 0x47, 0x65, 0xbd, 0x23, 0xb7, 0x66, 0x72, 0x14, 0x9d, 0xf5, 0x2e, 0xf4, 0xf9,
    0x25, 0x64, 0x02, 0x45, 0x78, 0xad, 0x0f, 0x60, 0xa9, 0xfc, 0xa3, 0x68, 0x57, 0x80, 0x0b, 0x64,
    0xd6, 0xbe, 0xf9, 0xd4, 0xe2, 0x3d, 0xa2, 0x84, 0xe3, 0xdc, 0x42, 0xc0, 0x89, 0x03, 0xee, 0x7b,
    0xd7, 0xa4, 0x77, 0x2b, 0x76, 0x4d, 0x81, 0x5d, 0x5a, 0x18, 0x27, 0xca, 0x91, 0x66, 0x3e, 0x9d,
    0xe9, 0x62, 0x6d, 0x77, 0x93, 0x96, 0x83, 0x74, 0x8d, 0x23, 0x44, 0xd7, 0x2b, 0xb2, 0x7d, 0x31,
    0x6c, 0xdb, 0x63, 0x2c, 0x70, 0xe3, 0x01, 0x6e, 0x2c, 0xc2, 0x65, 0x7d, 0x84, 0x4c, 0x0a, 0xbe,
    0x24, 0xd7, 0x3f, 0x75, 0xa5, 0x7d, 0x69, 0x18, 0x3b, 0x85, 0x1a, 0xf5, 0x3d, 0xa9, 0xae, 0x23,
    0x74, 0xc7, 0x1d, 0x39, 0x58, 0x26, 0x4e, 0xba, 0xb8, 0x31, 0x7d, 0xb1, 0x9c, 0x14, 0xf5, 0x6b,
    0xaa, 0x85, 0x77, 0x56, 0xcc, 0x8e, 0xe1, 0xf4, 0x67, 0xfe, 0x04, 0x52, 0x6d, 0x42, 0x21, 0xba,
    0x94, 0x1d, 0xcc, 0x6f, 0xbe, 0xa9, 0x9e, 0xd6, 0xe7, 0x40, 0x15, 0xcb, 0x66, 0x7b, 0xfc, 0xb9,
    0x18, 0xe0, 0x2f, 0x6e, 0x4e, 0xc6, 0xf3, 0x93, 0x60, 0x55, 0xc1, 0x59, 0x90, 0xfb, 0x91, 0xb7,
    0x7f, 0x25, 0xeb, 0xa9, 0xef, 0xb2, 0x91, 0x81, 0xf8, 0x0a, 0x12, 0xe5, 0x71, 0x22, 0xc8, 0xf9,
    0xf9, 0x42, 0x90, 0x45, 0x0a, 0x62, 0x0f, 0xbe, 0x71, 0x78, 0xb6, 0x62, 0xfe, 0xeb, 0x64, 0xad,
    0x0e, 0x18, 0x00, 0x47, 0x2b, 0x3f, 0x9b, 0xc4, 0x1f, 0xb8, 0x6a, 0x9c, 0x27, 0x00, 0xdf, 0x4f,
    0xac, 0x70, 0x88, 0x1d, 0xb0, 0xf7, 0xd8, 0x72, 0x8f, 0x69, 0xd0, 0x65, 0x50, 0x9c, 0xac, 0x5f,
    0x27, 0x6a, 0xbd, 0xd9, 0xfb, 0x7e, 0x02, 0x1e, 0x18, 0x52, 0xda, 0x90, 0xfb, 0xf8, 0x87, 0x62,
    0xd7, 0x73, 0x01, 0xaa, 0x2a, 0x1e, 0x9f, 0xc5, 0xb4, 0xfa, 0x3e, 0x50, 0xfc, 0xcd, 0xc5, 0xb3,
    0x24, 0xe6, 0x5b, 0x2d, 0x37, 0x00, 0xf8, 0xa7, 0x66, 0x21, 0x5c, 0xbc, 0x94, 0x82, 0x6e, 0xfc,
    0xd2, 0x45, 0x19, 0xd5, 0xe7, 0x31, 0x22, 0x51, 0x9b, 0x96, 0x87, 0x3b, 0x4a, 0xe9, 0x77, 0xfc,
    0x95, 0x63, 0xdb, 0x6f, 0x2a, 0x0a, 0x4a, 0xbd, 0xbf, 0x8e, 0x9d, 0xed, 0xa6, 0xc7, 0x4a, 0xe6,
    0xfd, 0x25, 0xb3, 0x3e, 0x83, 0xea, 0x05, 0x1b, 0x97, 0x52, 0xe6, 0x52, 0xdf, 0xfd, 0x0a, 0xda,
    0x4e, 0xf1, 0xa2, 0xc3, 0xbd, 0x6f, 0xcc, 0x88, 0x87, 0x65, 0xf7, 0x29, 0x18, 0x16, 0x12, 0xf9,
    0x92, 0x23, 0x09, 0x36, 0xb2, 0x75, 0x75, 0x5f, 0x7e, 0x74, 0x09, 0xb8, 0x45, 0xfc, 0xd0, 0x4e,
    0x3e, 0x83, 0x1c, 0xa7, 0x62, 0xe3, 0x2d, 0xf2, 0xbc, 0x5b, 0x44, 0x9b, 0x0c, 0xf8, 0xf2, 0x5f,
    0x87, 0x5e, 0x0f, 0xa3, 0xa8, 0x5e, 0xff, 0x20, 0x2c, 0xb6, 0x47, 0xb4, 0xab, 0xfe, 0x76, 0x4e,
    0xc7, 0x00, 0x90, 0x5e, 0x12, 0xdd, 0x1e, 0x59, 0x50, 0x8b, 0x3b, 0x32, 0x8d, 0x07, 0xdd, 0x51,
    0x1e, 0x9a, 0x2c, 0x49, 0xd0, 0x69, 0xb0, 0x32, 0x9c, 0x58, 0xbd, 0x91, 0x9e, 0xaf, 0xc0, 0x82,
    0xbd, 0x33, 0x49, 0x7b, 0x44, 0x88, 0x14, 0x35, 0x06, 0xd9, 0x28, 0xe9, 0x8e, 0x28, 0x82, 0x82,
    0xa4, 0xf3, 0x21, 0x7c, 0xbb, 0x21, 0xa7, 0x34, 0xcc, 0x88, 0x98, 0x93, 0x76, 0x12, 0x25, 0x65,
    0x92, 0xc7, 0xa8, 0x09, 0xae, 0x48, 0x3c, 0xe3, 0xba, 0xab, 0x55, 0xea, 0x12, 0x57, 0xc9, 0x10,
    0xab, 0x4f, 0xd3, 0xf5, 0x6e, 0xf6, 0xf8, 0xc3, 0x3b, 0xf3, 0xc4, 0xeb, 0xf7, 0x74, 0xd6, 0xc0,
    0x0e, 0x87, 0x0a, 0x7b, 0xd3, 0xd4, 0xab, 0x33, 0x67, 0x8e, 0x10, 0xad, 0x02, 0x17, 0xe2, 0xbb,
    0x40, 0x13, 0x20, 0xf6, 0xf7, 0xd0, 0xc2, 0x94, 0x0a, 0xa2, 0x7f, 0xb1, 0x7a, 0x6b, 0x79, 0xc0,
    0x5d, 0x54, 0xf0, 0xc9, 0xb5, 0x35, 0x06, 0x9f, 0xf2, 0x61, 0xc7, 0x2b, 0xe4, 0x70, 0x02, 0x7c,
    0x29, 0x0c, 0x65, 0x26, 0x42, 0xa3, 0x08, 0xaa, 0x62, 0x98, 0x51, 0xf1, 0x30, 0x55, 0xc0, 0xf4,
    0xdf, 0x09, 0x4a, 0x1f, 0xb9, 0x72, 0xcf, 0xf3, 0x7f, 0x70, 0x00, 0x84, 0xb7, 0x84, 0x27, 0x02,
    0x4c, 0x38, 0xa4, 0x80, 0x4a, 0x47, 0xe3, 0xa0, 0xfb, 0x26, 0x3d, 0xff, 0xdb, 0xc3, 0xda, 0x7b,
    0xd0, 0xc7, 0x7e, 0x2e, 0xe9, 0x7e, 0xf3, 0x1e, 0x64, 0xde, 0x2c, 0x55, 0x04, 0x77, 0xaa, 0x8a,
    0x49, 0xe1, 0x31, 0xbb, 0xcb, 0xa3, 0xc1, 0xbe, 0x50, 0xdc, 0x85, 0xa4, 0xfd, 0xc6, 0x69, 0xa0,
    0xd9, 0x37, 0x89, 0xea, 0x54, 0xd3, 0xb6, 0xc9, 0xc5, 0x6e, 0x40, 0x31, 0xf4, 0x46, 0x7a, 0x72,
    0x14, 0xc3, 0xe5, 0xbb, 0x2d, 0x84, 0x9d, 0x1c, 0x22, 0x1b, 0x10, 0xee, 0xea, 0xc8, 0x28, 0x5f,
    0x16, 0xda, 0xe5, 0xd7, 0x13, 0xf3, 0x5f, 0x78, 0x48, 0x62, 0xc6, 0x01, 0x8e, 0xcc, 0x3f, 0x8a,
    0xd7, 0x59, 0x50, 0xf1, 0x9a, 0x80, 0xc6, 0xf5, 0xfd, 0xd0, 0x66, 0x40, 0x5f, 0xac, 0x60, 0x14,
    0xc3, 0x0a, 0x9c, 0x27, 0xd0, 0xdd, 0xe9, 0x3b, 0xe8, 0x3b, 0x2a, 0x71, 0xf5, 0x45, 0xf0, 0x0b,
    0x82, 0x7e, 0x42, 0x0a, 0x12, 0xb2, 0x35, 0xe3, 0xd2, 0xa9, 0xae, 0xe0, 0xf5, 0x5d, 0xa9, 0x35,
    0x5c, 0x7b, 0xdb, 0x88, 0xfa, 0xd3, 0xb1, 0x4b, 0xa0, 0x32, 0xbf, 0xe8, 0x37, 0x37, 0x15, 0xd1,
    0x8a, 0x2c, 0xec, 0x90, 0x2c, 0x1b, 0x39, 0xee, 0x15, 0x6a, 0x5c, 0xa0, 0x91, 0xdc, 0x72, 0x73,
    0xba, 0x46, 0xc3, 0x62, 0xcd, 0xcb, 0xa2, 0xa6, 0x08, 0xd5, 0x61, 0x62, 0xd0, 0x86, 0xbf, 0xd5,
    0xed, 0xc0, 0xdc, 0xeb, 0xfd, 0x13, 0xfe, 0x39, 0x6c, 0x23, 0x2b, 0x01, 0x8d, 0xc3, 0xa7, 0xfc,
    0x31, 0xe5, 0x3f, 0x60, 0xcd, 0xb7, 0xa2, 0xe4, 0xef, 0x30, 0x08, 0x84, 0xaf, 0xab, 0x86, 0x3c,
    0xdc, 0xac, 0x4d, 0x00, 0xf7, 0x9a, 0x21, 0xcc, 0xb1, 0x9f, 0x6e, 0x18, 0x02, 0x30, 0x03, 0x88,
    0x50, 0xe2, 0x9c, 0x25, 0xd5, 0xff, 0xb0, 0x29, 0xc2, 0xf2, 0x73, 0xb2, 0xce, 0x55, 0xd8, 0x32,
    0x18, 0xf3, 0xaa, 0x9a, 0xc0, 0x3f, 0x08, 0x60, 0xbc, 0x5e, 0x45, 0xca, 0x13, 0xbb, 0x75, 0x5a,
    0x72, 0xbb, 0xc5, 0x06, 0x6a, 0x2d, 0x51, 0xfe, 0xd8, 0x28, 0x11, 0x50, 0xcf, 0xd8, 0x52, 0x28,
    0xde, 0x6b, 0xd1, 0xc3, 0xdf, 0xb4, 0x58, 0xb4, 0x7c, 0xb9, 0xce, 0x9f, 0x33, 0xa4, 0x00, 0x90,
    0x49, 0x23, 0x94, 0xda, 0x66, 0xc4, 0x72, 0xb2, 0x76, 0xbd, 0x3e, 0xc3, 0xff, 0x2b, 0x69, 0x3a,
    0xa0, 0x53, 0x5d, 0x85, 0xd9, 0x8e, 0x91, 0x7f, 0xe3, 0x57, 0xda, 0xd6, 0x72, 0xf9, 0x67, 0xde,
    0x38, 0xd7, 0x41, 0x87, 0x2f, 0x1c, 0x65, 0xf2, 0x4e, 0xcf, 0x8b, 0x93, 0x15, 0x68, 0x23, 0xf5,
    0xaf, 0xad, 0x69, 0x24, 0x6b, 0xb6, 0xd3, 0x38, 0xb1, 0x3f, 0x6e, 0x2b, 0x24, 0x0e, 0xf9, 0x76,
    0x6d, 0x0d, 0xbf, 0xd1, 0x5e, 0x4e, 0x0d, 0xc5, 0x2b, 0x19, 0xa2, 0xda, 0xed, 0xdb, 0x44, 0xcc,
    0xec, 0x79, 0x4d, 0xb8, 0xaa, 0xa3, 0xa9, 0x4b, 0x67, 0x18, 0x60, 0x7e, 0x03, 0xfe, 0xe5, 0x44,
    0x48, 0x32, 0xea, 0xdb, 0x3e, 0xcc, 0xf6, 0xe9, 0x22, 0x01, 0x72, 0x1a, 0xb2, 0x9d, 0xa8, 0xa9,
    0x98, 0x10, 0x63, 0xcf, 0x92, 0x47, 0x9f, 0x54, 0x57, 0xfc, 0x74, 0xa0, 0xb1, 0x33, 0x53, 0xbb,
    0xe8, 0xdf, 0x77, 0x76, 0x80, 0xb1, 0x2d, 0x49, 0x6c, 0x4c, 0x42, 0x1f, 0xac, 0xad, 0xac, 0xc1,
    0x75, 0xdf, 0x37, 0x70, 0x10, 0xfd, 0xf8, 0xb1, 0x17, 0xab, 0x70, 0xde, 0x15, 0x1d, 0x29, 0x80,
    0x76, 0x88, 0x24, 0xf0, 0x2d, 0x11, 0x2d, 0x7f, 0x6c, 0x62, 0x95, 0x28, 0x02, 0x31, 0xb0, 0xbe,
    0xd2, 0x61, 0xee, 0xbd, 0x6c, 0x02, 0xe4, 0xb1, 0xf3, 0x66, 0xb8, 0xc5, 0x0f, 0x48, 0xde, 0xca,
    0x3b, 0xcc, 0xd4, 0x8a, 0x0a, 0x07, 0xb2, 0x1e, 0x88, 0x1f, 0xcd, 0x3a, 0xdb, 0x98, 0xb0, 0x9a,
    0xcd, 0xb3, 0x0a, 0x64, 0x59, 0x40, 0x71, 0x8a, 0xb2, 0x03, 0xcf, 0xcf, 0x21, 0xa0, 0xbe, 0x23,
    0x2b, 0x57, 0x06, 0xe6, 0x08, 0xd9, 0x39, 0xd1, 0x7c, 0x4d, 0x42, 0x7a, 0x27, 0x8a, 0xe6, 0x93,
    0x14, 0x40, 0x65, 0xfd, 0xca, 0xeb, 0x7a, 0xd0, 0xd2, 0x13, 0x63, 0xa5, 0x09, 0x1b, 0x69, 0x2a,
    0x62, 0x06, 0x70, 0x39, 0x15, 0xcb, 0xf1, 0x9d, 0x49, 0x43, 0xdd, 0x21, 0x9d, 0x6f, 0x0e, 0x83,
    0xff, 0x23, 0x2e, 0x61, 0xcd, 0x90, 0xd0, 0x0f, 0x21, 0xcf, 0x78, 0x0b, 0x60, 0x34, 0x23, 0xf9,
    0x29, 0xa3, 0x54, 0x9c, 0xde, 0xd3, 0xd7, 0xe8, 0xfe, 0xed, 0x4c, 0x1d, 0x4d, 0xea, 0x8d, 0xa0,
    0x73, 0x45, 0x90, 0x0a, 0x90, 0x66, 0xca, 0xc9, 0x10, 0x08, 0xc1, 0x26, 0x08, 0xa7, 0xd8, 0x82,
    0x80, 0x60, 0xea, 0xf4, 0x1e, 0x7d, 0x23, 0xef, 0xa3, 0xd2, 0x2d, 0x6c, 0x34, 0xe6, 0x60, 0xb9,
    0xcd, 0x32, 0x48, 0x2e, 0x49, 0x6b, 0x10, 0x7c, 0xb5, 0x7f, 0x07, 0x46, 0x02, 0x4a, 0xef, 0xa1,
    0xd8, 0x5d, 0xd3, 0xa5, 0xb2, 0x77, 0x00, 0xba, 0x2c, 0x1d, 0x26, 0x14, 0x32, 0x73, 0x37, 0x79,
    0xe4, 0x85, 0x6a, 0xa1, 0x50, 0xc5, 0xae, 0x28, 0xd4, 0xbc, 0xc6, 0x97, 0xbc, 0x75, 0xbc, 0x3c,
    0x96, 0x41, 0x26, 0xde, 0xb2, 0x7d, 0x10, 0x54, 0xe1, 0xbc, 0xcd, 0xfd, 0x93, 0xe2, 0xea, 0xc6,
    0x11, 0x38, 0xec, 0xf6, 0x3b, 0x77, 0x19, 0x24, 0x4d, 0x43, 0xff, 0xee, 0x4e, 0x88, 0xc5, 0xa3,
    0xad, 0xcc, 0x78, 0x9e, 0xd5, 0x77, 0xed, 0xf0, 0xf5, 0x3e, 0xf4, 0x52, 0x6b, 0x14, 0xf1, 0x0a,
    0x71, 0xbd, 0x80, 0x97, 0xf0, 0xc6, 0x55, 0x81, 0xbf, 0x24, 0x04, 0xde, 0x39, 0x25, 0x38, 0x17,
    0xc2, 0x80, 0xc4, 0xfc, 0xe4, 0x61, 0xb9, 0x35, 0x8b, 0xfd, 0x76, 0xe3, 0xf2, 0xf7, 0x28, 0x40,
    0xe6, 0xec, 0x16, 0xaa, 0x62, 0x9a, 0x6c, 0xa7, 0xbe, 0xe1, 0x20, 0x22, 0x48, 0xe5, 0x2d, 0x75,
    0x3d, 0x8e, 0x0a, 0x56, 0xab, 0xa1, 0x1b, 0xe4, 0x84, 0x02, 0x1d, 0x29, 0x76, 0x40, 0x94, 0x65,
    0xcc, 0xb0, 0xa4, 0xd3, 0xcb, 0x49, 0x76, 0x80, 0x5e, 0x80, 0x87, 0xe4, 0xb5, 0x24, 0x8d, 0x74,
    0x51, 0x33, 0xdb, 0xbe, 0xad, 0xb5, 0x7d, 0x83, 0x6e, 0x3e, 0x34, 0x1c, 0x18, 0x03, 0x6d, 0x27,
    0xa0, 0xe6, 0x5f, 0x48, 0x5e, 0x5b, 0xf1, 0x5b, 0x24, 0xff, 0xf8, 0x1f, 0xa9, 0xce, 0x89, 0xcf,
    0xa8, 0x0f, 0xc2, 0x1f, 0x13, 0xf5, 0xbe, 0x4a, 0x14, 0x7b, 0x35, 0xc8, 0xbf, 0x35, 0xd0, 0x01,
    0xdd, 0x78, 0x20, 0x5f, 0xe9, 0xc8, 0xf2, 0x4c, 0x76, 0x29, 0x9d, 0xf1, 0xe4, 0xe8, 0x0c, 0xb3,
    0xab, 0xca, 0x07, 0x2c, 0xe7, 0x84, 0xc1, 0x4a, 0xad, 0xd3, 0x5e, 0x3d, 0xab, 0x3a, 0xe6, 0x88,
    0xca, 0xaa, 0x0f, 0xfb, 0x59, 0xfa, 0x27, 0x76, 0x1d, 0x3d, 0xa0, 0xcc, 0xf4, 0x2e, 0x6a, 0xf2,
    0x35, 0x9b, 0x55, 0x54, 0x18, 0x2b, 0xf2, 0x9a, 0x5b, 0x36, 0xb4, 0x9b, 0x3f, 0x4e, 0x7e, 0x62,
    0x62, 0x1d, 0x11, 0xd4, 0x82, 0x65, 0xb7, 0x35, 0xef, 0xd0, 0xf1, 0xec, 0x60, 0xdf, 0x0b, 0x2a,
    0x27, 0xd8, 0xe3, 0xc4, 0x6b, 0xe6, 0x3e, 0x1c, 0xea, 0x96, 0x62, 0x64, 0x81, 0x9e, 0xea, 0x71,
    0xfe, 0x53, 0xfa, 0x5d, 0x94, 0x60, 0x95, 0x92, 0x81, 0xd5, 0x5a, 0x5c, 0xd0, 0xf5, 0x98, 0xa4,
    0x15, 0x27, 0x00, 0xc9, 0x17, 0x36, 0x0a, 0xc3, 0xe6, 0x6d, 0x82, 0xb4, 0xc9, 0xb9, 0xc6, 0x5d,
    0xeb, 0x34, 0xb5, 0xdf, 0x2d, 0x2c, 0x43, 0x10, 0xe8, 0x16, 0x50, 0xcc, 0x2a, 0x43, 0xa6, 0x2f,
    0xdf, 0x4b, 0x6a, 0x34, 0x0a, 0x5a, 0xb8, 0xe5, 0x29, 0x7d, 0xb6, 0x98, 0xbf, 0x2c, 0x82, 0xef,
    0x44, 0x73, 0x07, 0x0f, 0xa8, 0x14, 0x5a, 0x9c, 0x53, 0x18, 0x5f, 0x64, 0x17, 0xf3, 0x4e, 0x94,
    0x23, 0xef, 0x84, 0xaa, 0x41, 0x65, 0x14, 0xcf, 0x21, 0x49, 0x1c, 0xc3, 0x88, 0x54, 0xb4, 0x03,
    0x78, 0x8b, 0x89, 0x3f, 0xab, 0xc0, 0x78, 0x56, 0x12, 0xa6, 0x6d, 0x89, 0x9d, 0x2a, 0x3b, 0x2c,
    0x02, 0x23, 0x17, 0x20, 0xd4, 0x9c, 0x76, 0xe9, 0xe4, 0x99, 0x50, 0xf2, 0x9c, 0xaf, 0x7d, 0x5c,
    0x5f, 0x9c, 0x11, 0x9f, 0xe9, 0x1b, 0xae, 0xf8, 0x69, 0x46, 0xe8, 0xb1, 0x67, 0xaa, 0x2f, 0x51,
    0x42, 0x3b, 0x27, 0x9d, 0x68, 0x3d, 0x23, 0xe5, 0x94, 0x6b, 0x8a, 0x04, 0x09, 0x61, 0x85, 0xef,
    0x55, 0xd4, 0x76, 0xb0, 0xac, 0x5e, 0xb4, 0xa7, 0x73, 0x4b, 0xfb, 0x13, 0xdf, 0x3f, 0xd8, 0x19,
    0x02, 0x4c, 0xe6, 0x8d, 0x23, 0xf3, 0x91, 0xe0, 0x89, 0x5a, 0x86, 0x20, 0xb5, 0xc8, 0x35, 0x84,
    0x78, 0x0f, 0xb0, 0x53, 0x9f, 0xd5, 0xf4, 0x78, 0xe4, 0xf4, 0x69, 0x82, 0x3e, 0x40, 0x15, 0xe7,
    0xd2, 0x8f, 0x44, 0xb8, 0xf4, 0xea, 0x58, 0x12, 0x4d, 0x16, 0x5f, 0xc5, 0xf3, 0x0b, 0x4f, 0xee,
    0x8b, 0x82, 0x68, 0x82, 0x2f, 0x32, 0x14, 0x34, 0xde, 0x62, 0x7e, 0x34, 0x45, 0xfb, 0xa4, 0x23,
    0x12, 0xb7, 0xa5, 0xdd, 0x10, 0x2c, 0x4d, 0xcf, 0x05, 0x03, 0xbe, 0xce, 0xa8, 0x89, 0x9b, 0xcf,
    0x35, 0x58, 0x41, 0x6b, 0xb3, 0xf9, 0xea, 0x31, 0x1a, 0xb2, 0x07, 0xdd, 0xd2, 0x32, 0x77, 0xab,
    0x29, 0xf5, 0x8b, 0x5e, 0xb1, 0xfc, 0x11, 0x1a, 0xee, 0x50, 0xcd, 0xc5, 0xe5, 0x83, 0x58, 0x8b,
    0x2e, 0xeb, 0x95, 0x6a, 0xb6, 0xe7, 0xec, 0x93, 0x48, 0x04, 0xbf, 0xcc, 0xdc, 0x63, 0x55, 0xc2,
    0x49, 0xc5, 0x84, 0x96, 0x7d, 0x2c, 0xef, 0x2e, 0x45, 0xfb, 0xcc, 0x11, 0xd0, 0x00, 0x3b, 0xb8,
    0x43, 0x15, 0x11, 0x5a, 0x10, 0x4c, 0x1f, 0x78, 0xa1, 0xbe, 0xc8, 0x78, 0x4a, 0xab, 0x87, 0xa9,
    0xf5, 0x82, 0x3e, 0xd5, 0x3f, 0x1e, 0x50, 0x23, 0x8d, 0xcc, 0x30, 0xe9, 0x61, 0xf4, 0x09, 0x1b,
    0xbd, 0x42, 0x47, 0x61, 0x4d, 0x06, 0x01, 0xb0, 0x46, 0xf4, 0x0d, 0x2e, 0x0b, 0xf6, 0xf4, 0x46,
    0x3c, 0x54, 0xa1, 0xb9, 0x67, 0x7a, 0xd2, 0x23, 0xe0, 0x98, 0xcc, 0xc8, 0xfc, 0xd8, 0xe5, 0x59,
    0x46, 0xd1, 0xa0, 0x06, 0x4f, 0xce, 0x66, 0xe0, 0x33, 0x08, 0x52, 0x34, 0x08, 0xd3, 0x42, 0x1a,
    0x21, 0x48, 0x4d, 0xfb, 0x9b, 0x5b, 0x21, 0x46, 0xfd, 0x57, 0x8a, 0x1e, 0x15, 0x57, 0x81, 0x87,
    0xb7, 0xc5, 0x9f, 0x74, 0x15, 0x7e, 0x1a, 0xa6, 0x66, 0x73, 0xa9, 0xe0, 0xd4, 0x16, 0x92, 0xac,
    0xb9, 0xfc, 0x88, 0x53, 0x6d, 0xbb, 0xb7, 0xcf, 0x82, 0x31, 0x2f, 0xc5, 0x3c, 0xaf, 0xd6, 0x37,
    0x47, 0xde, 0x4b, 0x6e, 0x9a, 0x27, 0x23, 0xc2, 0x98, 0x17, 0xa9, 0xa9, 0x15, 0x41, 0x4c, 0xc5,
    0xf4, 0x85, 0xd6, 0xf9, 0xbe, 0xa2, 0xf5, 0xed, 0xbe, 0x47, 0x82, 0xf9, 0x95, 0xb0, 0xe9, 0x58,
    0x6e, 0xfd, 0x9f, 0xa2, 0xef, 0x4f, 0x62, 0x20, 0x6a, 0x34, 0xf2, 0x69, 0x9d, 0xf9, 0xb2, 0xfa,
    0xc8, 0x5b, 0x33, 0x0e, 0x99, 0xf0, 0xc5, 0x3e, 0xd9, 0xdd, 0x5b, 0xf2, 0xfb, 0xf9, 0x52, 0xed,
    0x9f, 0x32, 0x8a, 0xe7, 0x32, 0x2b, 0x7d, 0xaa, 0x97, 0x21, 0xa0, 0x4b, 0x6f, 0x9d, 0x2a, 0xd0,
    0x84, 0x22, 0xab, 0x6f, 0x65, 0x7b, 0x45, 0x6d, 0x97, 0xe6, 0xee, 0x37, 0xaa, 0xd5, 0xcf, 0x6c,
    0x2b, 0xa8, 0x84, 0x19, 0x1b, 0x70, 0xcb, 0xc5, 0xdf, 0x6f, 0x2b, 0xca, 0x38, 0x04, 0x40, 0x49,
    0x11, 0xab, 0x6c, 0x63, 0xa6, 0x4a, 0x4b, 0xab, 0x1b, 0x29, 0xef, 0xf7, 0x00, 0x0a, 0xa1, 0x63,
    0x87, 0x46, 0x72, 0xe4, 0x3d, 0x7f, 0x76, 0x29, 0x41, 0xe6, 0x45, 0xb8, 0xa8, 0x4a, 0xd3, 0x9b,
    0xdb, 0xd7, 0xdc, 0x91, 0xed, 0x5c, 0xaa, 0x3e, 0x25, 0x56, 0xb1, 0x40, 0x2f, 0xe8, 0x08, 0x33,
    0xe0, 0xcb, 0xbe, 0xb0, 0x49, 0x1c, 0xc6, 0xc6, 0x8b, 0x0d, 0x29, 0xa9, 0xb3, 0x90, 0x80, 0x3c,
    0xf2, 0x3f, 0xbf, 0x69, 0x38, 0x16, 0xb9, 0x3f, 0x61, 0xee, 0x0a, 0x5a, 0xe7, 0xc6, 0x5a, 0x1a,
    0x10, 0xc1, 0xba, 0x37, 0xf7, 0x44, 0x94, 0xa6, 0x8f, 0x14, 0x36, 0xcc, 0xd6, 0x9c, 0xbd, 0x4f,
    0xcc, 0x6a, 0x2c, 0x54, 0x4b, 0xae, 0xd1, 0xc0, 0xd1, 0x9f, 0xa2, 0x34, 0x65, 0x36, 0xf8, 0x7a,
    0x18, 0x67, 0x8e, 0x37, 0x4c, 0x12, 0x63, 0x63, 0xd2, 0x13, 0x96, 0x41, 0xbf, 0x29, 0x70, 0x24,
    0xab, 0x09, 0x84, 0x37, 0x75, 0x59, 0xd6, 0xcd, 0x85, 0x87, 0xf6, 0x8b, 0x63, 0x4e, 0xa9, 0x47,
    0x3f, 0xe6, 0xba, 0x6f, 0xd1, 0x55, 0x78, 0xeb, 0x72, 0x08, 0x0e, 0x42, 0x80, 0x45, 0x5f, 0xc9,
    0xbc, 0x25, 0x6d, 0x9c, 0x1b, 0x90, 0xa6, 0xc5, 0xa8, 0x43, 0x0f, 0xda, 0x87, 0xad, 0x97, 0xa7,
    0x56, 0x13, 0xa4, 0x3b, 0xb1, 0x74, 0x96, 0x7d, 0x75, 0xe9, 0xd5, 0x4c, 0x29, 0x72, 0xad, 0xc1,
    0x13, 0x38, 0xfe, 0xc5, 0xa7, 0x8c, 0x65, 0x64, 0xfd, 0xb9, 0x4e, 0xe3, 0xc1, 0x0a, 0xd8, 0xaa,
    0xba, 0xf0, 0x29, 0x1b, 0x1a, 0x10, 0xbc, 0xa5, 0xde, 0x81, 0x1f, 0x31, 0x4a, 0x15, 0x28, 0xd5,
    0x61, 0x28, 0xa2, 0x61, 0x3a, 0x11, 0x9c, 0x5d, 0x4b, 0xd0, 0xcc, 0x7c, 0xcf, 0xb5, 0x62, 0x9f,
    0x33, 0x8e, 0x11, 0x1b, 0x91, 0x10, 0xe5, 0x21, 0x89, 0xed, 0x70, 0x89, 0xec, 0xef, 0x50, 0x29,
    0x0e, 0x60, 0x21, 0x78, 0x1e, 0x62, 0xa1, 0xef, 0xbe, 0x83, 0x7c, 0x8a, 0x97, 0xea, 0xfe, 0x67,
    0x2a, 0x2b, 0xee, 0xb9, 0x41, 0x67, 0xe9, 0xdb, 0xea, 0x67, 0xe0, 0xf9, 0xfc, 0xb0, 0x61, 0x9a,
    0xf9, 0xd6, 0xeb, 0xd7, 0xc0, 0xef, 0xda, 0xa6, 0x3e, 0xc5, 0x3f, 0xc9, 0x0d, 0x40, 0xf2, 0xb8,
    0x6a, 0xbd, 0x0f, 0xd1, 0xba, 0x54, 0x67, 0x34, 0xb5, 0xc8, 0xe7, 0x43, 0x70, 0x76, 0xf6, 0x7a,
    0xb8, 0x2e, 0xc7, 0xa7, 0xa1, 0xdb, 0xc5, 0x52, 0x12, 0x55, 0x3a, 0x12, 0x6a, 0x8e, 0xce, 0x07,
    0xc0, 0x6e, 0xe9, 0xe5, 0x62, 0xb3, 0x4d, 0xd1, 0x48, 0xc4, 0x10, 0xc7, 0xfa, 0xef, 0xed, 0xb0,
    0x52, 0xb6, 0x86, 0xde, 0xe3, 0x87, 0x05, 0x0e, 0xaf, 0xfe, 0x6f, 0x83, 0x48, 0xd9, 0xbc, 0x18,
    0xb8, 0xff, 0x7e, 0x6c, 0x6e, 0x90, 0x3b, 0x92, 0x06, 0x78, 0x15, 0xa8, 0xad, 0x1e, 0x5d, 0x54,
    0x95, 0x9c, 0x36, 0xbd, 0xd1, 0x1c, 0xcf, 0x97, 0xd6, 0xa2, 0x95, 0x7b, 0xe2, 0x54, 0xc5, 0x7b,
    0xbe, 0x5a, 0x7e, 0xe2, 0xce, 0x9c, 0xb1, 0xbe, 0x66, 0x1b, 0x63, 0x21, 0x41, 0x37, 0x10, 0xd6,
    0x11, 0x4c, 0x81, 0x23, 0xb6, 0x46, 0x48, 0xc2, 0xf2, 0x34, 0xc0, 0xd1, 0xe6, 0xd1, 0x6c, 0x61,
    0x9b, 0xd4, 0xe0, 0xc1, 0xf6, 0x44, 0x4a, 0xc9, 0xbf, 0xc9, 0xe2, 0x46, 0x71, 0x7a, 0x74, 0xf0,
    0xe7, 0x79, 0xdf, 0x99, 0x46, 0xd5, 0x61, 0x9b, 0xb7, 0x65, 0xdc, 0x92, 0xf1, 0x4c, 0xfc, 0xd6,
    0x3e, 0x4d, 0x19, 0xae, 0x78, 0xf0, 0x2f, 0x2f, 0x2f, 0x94, 0x4b, 0xec, 0x77, 0x84, 0xda, 0xcf,
    0x66, 0xe2, 0x32, 0x45, 0x95, 0x21, 0xaa, 0x89, 0x03, 0xd3, 0x63, 0x88, 0x35, 0xa1, 0x8b, 0xeb,
    0xa1, 0x51, 0x91, 0xbc, 0x58, 0x3b, 0x7c, 0x87, 0x6c, 0x81, 0x9f, 0xab, 0xba, 0x59, 0x1d, 0x7a,
    0x5d, 0x4a, 0xa2, 0xa4, 0x48, 0x36, 0x1a, 0xbe, 0x99, 0x58, 0xb1, 0xd6, 0x42, 0x65, 0x17, 0xc0,
    0xb3, 0xc4, 0x4f, 0xfc, 0x66, 0x80, 0xf3, 0xbc, 0x2d, 0x25, 0x40, 0x07, 0x0f, 0x44, 0x19, 0xc7,
    0x04, 0x4f, 0x2e, 0xb6, 0xfa, 0x64, 0x9a, 0x44, 0xb2, 0x1f, 0x03, 0x92, 0x1e, 0x70, 0xcf, 0xf4,
    0x21, 0x19, 0x1a, 0x1f, 0x6a, 0x8d, 0x76, 0xc3, 0x18, 0x88, 0xb3, 0x82, 0xd9, 0x5e, 0xb2, 0x35,
    0x6e, 0x05, 0x1e, 0x86, 0xfa, 0xf0, 0xb3, 0x70, 0xec, 0x65, 0x6a, 0xba, 0xed, 0x34, 0xf3, 0x58,
    0x1d, 0x11, 0xb6, 0x64, 0x14, 0x8e, 0x5d, 0xe9, 0x24, 0x40, 0xaf, 0x7e, 0xfb, 0x24, 0x02, 0x36,
    0xfa, 0x15, 0x82, 0xeb, 0x71, 0x98, 0xaf, 0xa0, 0x35, 0xc5, 0x9a, 0x9e, 0x91, 0x09, 0x29, 0x11,
    0x36, 0x0c, 0x16, 0xd6, 0x7d, 0xd7, 0xf4, 0x93, 0xb5, 0xa6, 0x7e, 0x0f, 0x0e, 0xbd, 0xe8, 0x3b,
    0x42, 0xab, 0x43, 0xee, 0xcb, 0xae, 0xbb, 0x09, 0x3e, 0x69, 0x7d, 0xcb, 0x80, 0x05, 0xb7, 0x00,
    0x7f, 0x01, 0x43, 0xc6, 0x13, 0x4f, 0x2e, 0xad, 0x81, 0x60, 0xcf, 0x2b, 0xdb, 0xcf, 0x05, 0x78,
    0xe5, 0xbe, 0x8e, 0xe7, 0xf4, 0x40, 0x39, 0xc7, 0x03, 0x5c, 0x9b, 0x6a, 0x56, 0x01, 0x33, 0xdb,
    0xf8, 0xd1, 0xfb, 0x1a, 0x15, 0xcb, 0x9d, 0x02, 0x7b, 0x2d, 0x6b, 0x94, 0xa6, 0x8d, 0x06, 0xf5,
    0x1f, 0xef, 0x67, 0x32, 0xfe, 0x4e, 0x43, 0x34, 0xf6, 0xfc, 0x53, 0x2c, 0x92, 0x87, 0x66, 0x94,
    0x38, 0x8f, 0x8e, 0x9d, 0xf5, 0x76, 0xb8, 0xeb, 0x61, 0x73, 0xc9, 0xa7, 0x31, 0x73, 0xb1, 0x65,
    0xc4, 0xa3, 0x46, 0x50, 0x15, 0xd7, 0xff, 0xdc, 0xaf, 0xd8, 0x8d, 0x75, 0x28, 0x88, 0x0e, 0xd4,
    0x82, 0xb7, 0xff, 0x01, 0xdb, 0x42, 0xef, 0x1c, 0x4e, 0x8d, 0x6e, 0xc7, 0x96, 0xea, 0xae, 0x1b,
    0x27, 0x53, 0x4d, 0x63, 0x48, 0x53, 0xfc, 0x6d, 0x69, 0x3a, 0x45, 0xa6, 0x78, 0x35, 0x34, 0x80,
    0xdd, 0x82, 0xe2, 0x4f, 0x18, 0x72, 0x0a, 0x90, 0xe0, 0x5f, 0x98, 0xd0, 0x78, 0x75, 0x39, 0x7b,
    0x14, 0x61, 0x97, 0x3a, 0x3d, 0x96, 0xd5, 0xab, 0xca, 0x6c, 0xd5, 0x48, 0x7a, 0xfb, 0x67, 0xae,
    0x7d, 0x80, 0x0b, 0xb7, 0x96, 0x1a, 0x79, 0xbc, 0x3e, 0x1e, 0xea, 0x69, 0xc0, 0x5f, 0xcf, 0xa2,
    0x6d, 0x04, 0xae, 0xb0, 0xec, 0x04, 0xfc, 0x84, 0x02, 0x19, 0xcb, 0xb9, 0xcd, 0x93, 0xf0, 0xb7,
    0xc6, 0x07, 0xe3, 0x81, 0x32, 0x86, 0x21, 0xc5, 0x8c, 0x05, 0xb0, 0x20, 0x61, 0xa4, 0xc8, 0xf6,
    0x66, 0x41, 0x4c, 0x5d, 0x1d, 0xeb, 0xc3, 0x6c, 0xe9, 0xc6, 0x02, 0x15, 0x08, 0xbf, 0x85, 0x2d,
    0x09, 0x8d, 0xfe, 0x13, 0x4b, 0xcd, 0x28, 0xdd, 0xc3, 0xef, 0xd2, 0x31, 0x6e, 0xe5, 0xda, 0xa0,
    0x82, 0x25, 0xb5, 0xce, 0xe5, 0xc0, 0xf8, 0x2d, 0x8f, 0x7d, 0x9f, 0x59, 0xac, 0x66, 0xe7, 0x6e,
    0xf0, 0x72, 0x2c, 0xd5, 0x92, 0x76, 0x84, 0x03, 0x47, 0xf2, 0x79, 0xb5, 0x79, 0x76, 0x0e, 0x46,
    0x6b, 0xe5, 0xe6, 0x9e, 0x63, 0x6c, 0x47, 0x31, 0xbc, 0x1a, 0xaf, 0x3b, 0xa4, 0xd8, 0x36, 0x4d,
    0x8f, 0x17, 0xc6, 0xad, 0x0e, 0x70, 0x88, 0x39, 0xdf, 0xf4, 0x00, 0x11, 0x9e, 0x90, 0xf7, 0x0b,
    0xa2, 0x0a, 0xad, 0xf9, 0x11, 0x3d, 0xa9, 0x94, 0xac, 0xff, 0x21, 0xb2, 0xd7, 0xa3, 0xe1, 0xbb,
    0xfc, 0x47, 0xb2, 0x73, 0x2a, 0xcd, 0xec, 0xa1, 0xd8, 0x40, 0x7e, 0xd8, 0xda, 0x8f, 0xcc, 0x02,
    0xec, 0xcd, 0x5d, 0x91, 0xf5, 0xc5, 0x32, 0xc8, 0xdb, 0x76, 0xd1, 0xc9, 0x2f, 0x2b, 0x89, 0xa8,
    0xfc, 0xa4, 0xd8, 0xbe, 0xbc, 0xb8, 0x77, 0xfe, 0x37, 0x66, 0x32, 0x7f, 0x98, 0x40, 0xe7, 0x6e,
    0xb5, 0x9f, 0xb2, 0x0c, 0x82, 0x49, 0xbb, 0x31, 0xe1, 0x35, 0x6b, 0x86, 0x3d, 0x96, 0x27, 0x85,
    0xce, 0xab, 0xb6, 0xea, 0x5e, 0xc6, 0xc2, 0x86, 0xb8, 0xd7, 0x70, 0x6c, 0x89, 0x18, 0xb2, 0x7e,
    0xbc, 0xe0, 0x53, 0x9b, 0xdf, 0x67, 0xff, 0xea, 0x21, 0xf7, 0x78, 0xee, 0x49, 0xd2, 0x5b, 0x43,
    0xb5, 0x9e, 0x57, 0x97, 0x8a, 0x72, 0xc8, 0x26, 0xe8, 0x66, 0x3d, 0xa5, 0x10, 0xdb, 0xec, 0xa4,
    0x75, 0x7a, 0x53, 0x91, 0xe0, 0xaf, 0x0a, 0x15, 0x6b, 0xad, 0x75, 0x25, 0x1c, 0x3c, 0x5a, 0x60,
    0x3e, 0x49, 0x01, 0x0e, 0x94, 0x45, 0x3c, 0xe8, 0x88, 0x01, 0x9a, 0x8c, 0xe4, 0x55, 0x04, 0xf5,
    0x9e, 0xd3, 0xb8, 0x3a, 0xe3, 0x35, 0x50, 0x44, 0x52, 0x83, 0x8c, 0x4b, 0xbb, 0x7c, 0xab, 0xe9,
    0x7c, 0xa9, 0xb3, 0x2b, 0x36, 0xd5, 0x25, 0x26, 0xc8, 0xcb, 0xcf, 0x42, 0x6f, 0x44, 0xb9, 0xdb,
    0x87, 0x26, 0xa1, 0xff, 0x5c, 0x0b, 0xc8, 0x39, 0x5c, 0x52, 0x7f, 0x93, 0xe2, 0x22, 0x74, 0x44,
    0xff, 0x55, 0xcc, 0x93, 0xd7, 0xee, 0x6d, 0xc1, 0x34, 0xaf, 0x4a, 0xa2, 0xe9, 0x64, 0x12, 0xba,
    0x57, 0xf3, 0xf9, 0x6c, 0x42, 0x3f, 0xb1, 0x00, 0x64, 0x46, 0xfe, 0x0d, 0xeb, 0x9c, 0xbf, 0x73,
    0x12, 0x90, 0xb0, 0x5e, 0x45, 0x74, 0x19, 0x96, 0x0f, 0xc8, 0x7f, 0xa0, 0x13, 0xf9, 0x2c, 0x39,
    0xe9, 0x60, 0x4e, 0x33, 0xcd, 0x0d, 0x3d, 0x78, 0xe0, 0x8f, 0x12, 0xf6, 0xb7, 0xd1, 0xc3, 0x3e,
    0x37, 0x64, 0x4c, 0xa7, 0xaf, 0x16, 0x71, 0x72, 0xa6, 0x18, 0x5e, 0xaa, 0x93, 0x96, 0x25, 0x7e,
    0xe7, 0x21, 0xa4, 0x42, 0xaa, 0x69, 0x70, 0x36, 0x09, 0xa1, 0xcc, 0xdd, 0x15, 0x37, 0x6b, 0x1b,
    0xf8, 0x98, 0x18, 0x80, 0xcb, 0x28, 0xf5, 0xf9, 0xb3, 0x77, 0x87, 0x04, 0xb8, 0x12, 0x7b, 0x72,
    0x69, 0x4a, 0xd0, 0x4c, 0xbc, 0x84, 0x3f, 0x49, 0x89, 0xfc, 0x1e, 0xaa, 0xb3, 0x2c, 0x32, 0x08,
    0xc2, 0x2b, 0x46, 0x38, 0xe8, 0x2b, 0x69, 0xac, 0xe5, 0x5e, 0x8a, 0xe4, 0x80, 0xde, 0xff, 0x04,
    0x8f, 0x2a, 0xca, 0xd4, 0xd1, 0x26, 0x62, 0x50, 0xb2, 0xcf, 0x48, 0x85, 0xe9, 0x19, 0xef, 0x14,
    0x61, 0x54, 0xd1, 0x82, 0x9d, 0x8b, 0x4d, 0xb6, 0x51, 0xcd, 0x75, 0xcd, 0xa0, 0x3f, 0xae, 0x86,
    0xa1, 0x14, 0x35, 0xca, 0x2d, 0xa6, 0xae, 0x21, 0x9f, 0x54, 0x77, 0x07, 0x8f, 0x91, 0x47, 0x84,
    0x73, 0x99, 0x3a, 0x8d, 0x5d, 0xbb, 0xc7, 0x84, 0xcb, 0x5f, 0x38, 0xcf, 0xd5, 0xc6, 0xd9, 0x1a,
    0x8d, 0xba, 0x7f, 0xa3, 0x19, 0x21, 0x92, 0x8c, 0x6c, 0x63, 0x05, 0x65, 0x18, 0x4e, 0x50, 0x08,
    0xeb, 0xd2, 0x7b, 0x6d, 0x38, 0xf6, 0x64, 0x3e, 0x0d, 0x99, 0x7a, 0xfe, 0xf8, 0x92, 0x9a, 0xac,
    0x89, 0x6f, 0x54, 0x8f, 0xdf, 0xa0, 0xe2, 0x0f, 0x60, 0xa6, 0xb9, 0x76, 0x67, 0x9c, 0x0c, 0x02,
    0x9b, 0x54, 0x82, 0xfb, 0x93, 0xf0, 0x39, 0x99, 0x42, 0x75, 0x31, 0x81, 0x94, 0x13, 0x2d, 0x49,
    0xb1, 0x9b, 0x8d, 0xb4, 0xe5, 0xdb, 0x91, 0xf9, 0xa0, 0xc8, 0x0c, 0xe1, 0x47, 0x9d, 0x7c, 0x13,
    0x35, 0x4e, 0xdc, 0xc9, 0x24, 0xe4, 0xd6, 0xa1, 0xc8, 0x64, 0x8c, 0x1d, 0xd7, 0x1f, 0x0f, 0xbb,
    0xc9, 0x1d, 0xd8, 0xfd, 0xa8, 0x35, 0xc1, 0x0e, 0x24, 0x4d, 0x26, 0x06, 0xc1, 0x14, 0xa2, 0x48,
    0x56, 0xd8, 0x26, 0xb4, 0x16, 0xd3, 0xbd, 0x71, 0x8e, 0x8d, 0x71, 0xb3, 0xb3, 0x68, 0xad, 0xeb,
    0x91, 0x02, 0x60, 0xa1, 0x96, 0x16, 0xb7, 0x4c, 0x28, 0xad, 0xc8, 0x99, 0x26, 0xf2, 0x4b, 0x35,
    0xf2, 0x79, 0x7b, 0x31, 0x19, 0x75, 0xc5, 0xe5, 0x28, 0x3d, 0x7e, 0x08, 0x9e, 0x84, 0xdf, 0xf1,
    0xbe, 0x92, 0x66, 0x13, 0x47, 0x72, 0x29, 0xa5, 0xba, 0x4e, 0xa8, 0x78, 0xe4, 0xc7, 0xe3, 0xac,
    0x96, 0x32, 0x5d, 0x36, 0xd2, 0x71, 0xa7, 0x50, 0xfc, 0x5a, 0x91, 0xc1, 0xea, 0xcb, 0xf1, 0xe0,
    0x6c, 0xe1, 0xf2, 0x21, 0x86, 0x7d, 0x02, 0xd5, 0x56, 0xce, 0xab, 0x95, 0xe7, 0x7d, 0x07, 0x37,
    0x0e, 0xc1, 0xbc, 0xaa, 0x9e, 0x21, 0xfb, 0x02, 0xfb, 0xcd, 0xd6, 0xaf, 0xe6, 0x67, 0x44, 0x3e,
    0x86, 0xc8, 0x59, 0x8c, 0x4a, 0x91, 0xbd, 0x0f, 0x53, 0x06, 0xf1, 0x65, 0x30, 0x55, 0x9e, 0x2f,
    0xf3, 0x4a, 0xcf, 0xe6, 0xcd, 0x64, 0x92, 0xec, 0xbe, 0x7e, 0x75, 0x7c, 0xdb, 0xc7, 0x6e, 0x65,
    0x19, 0xfa, 0xb4, 0x8f, 0x32, 0xf6, 0xc7, 0x98, 0xcf, 0x43, 0x55, 0x3c, 0xea, 0x9f, 0x09, 0xf4,
    0x5b, 0x60, 0x6f, 0x95, 0x18, 0x6e, 0x19, 0x6b, 0x8f, 0xc3, 0xa0, 0xec, 0xb7, 0xc3, 0xd8, 0x1b,
    0xa0, 0x9a, 0xf6, 0x62, 0x9b, 0x9b, 0x7e, 0xe9, 0x6a, 0x8d, 0x80, 0x67, 0xf0, 0x5f, 0x2b, 0x70,
    0x70, 0x54, 0xcc, 0xba, 0x1b, 0xf5, 0x64, 0x72, 0x2a, 0x17, 0xdf, 0xf5, 0xd9, 0xe6, 0x87, 0x55,
    0x19, 0x03, 0x6a, 0xaa, 0xb8, 0x26, 0xca, 0xa4, 0x30, 0x89, 0xd2, 0x47, 0x70, 0xbf, 0x36, 0x02,
    0x22, 0x1e, 0xf9, 0x41, 0xd1, 0x37, 0x0b, 0x5f, 0xb8, 0xcb, 0x3b, 0x25, 0x44, 0xf7, 0xf9, 0xf1,
    0x44, 0xc4, 0x4c, 0x8f, 0x69, 0x68, 0x80, 0xe4, 0x44, 0x5e, 0x74, 0x64, 0x11, 0xa9, 0x3b, 0xf2,
    0x99, 0xb5, 0xbe, 0x9d, 0xc2, 0xfa, 0x90, 0x84, 0xd8, 0x7f, 0xf1, 0x36, 0xd3, 0x8b, 0x2b, 0xe7,
    0x2f, 0x05, 0xd3, 0x59, 0xb7, 0x7a, 0x25, 0x09, 0x26, 0x71, 0x88, 0x24, 0xfa, 0xde, 0x3a, 0x24,
    0xee, 0x97, 0x97, 0xf1, 0xf3, 0x6b, 0x40, 0x9d, 0xec, 0x9e, 0xf1, 0xcf, 0xe9, 0x8c, 0xd1, 0xf0,
    0xc1, 0xd9, 0xaa, 0x81, 0x6b, 0xe3, 0x25, 0xfb, 0xb8, 0x51, 0x6a, 0x75, 0x44, 0xa1, 0x1d, 0xe7,
    0xc5, 0x5e, 0x2d, 0xc5, 0xa8, 0x41, 0xda, 0x59, 0x22, 0x60, 0x58, 0xd2, 0x08, 0x38, 0x5a, 0x5e,
    0x52, 0x24, 0x9c, 0xbf, 0xc4, 0x45, 0xa8, 0x87, 0x8b, 0x9a, 0x53, 0x85, 0xd9, 0x4d, 0x65, 0x87,
    0xdc, 0x76, 0xf7, 0xbf, 0xc7, 0x41, 0x72, 0x99, 0x0c, 0xff, 0xa6, 0x67, 0x48, 0x2b, 0x6e, 0xc3,
    0xad, 0x5b, 0x4d, 0x26, 0xa5, 0x16, 0x88, 0x27, 0xb3, 0xae, 0xed, 0xe0, 0x5b, 0xd7, 0x49, 0x56,
    0xa4, 0xf1, 0xbb, 0x74, 0x9b, 0x14, 0x02, 0x74, 0x0c, 0xb0, 0x33, 0x81, 0xdf, 0x31, 0xd7, 0x88,
    0x06, 0xf3, 0x91, 0x8f, 0x04, 0x2a, 0x6f, 0x8c, 0x8b, 0x2a, 0xef, 0x37, 0xc6, 0x14, 0x59, 0x85,
    0x68, 0x8a, 0x24, 0xa6, 0x9d, 0x61, 0x69, 0xa8, 0x23, 0x92, 0x3d, 0xe0, 0xa3, 0xb3, 0xc5, 0x90,
    0x02, 0xfa, 0xe9, 0xd8, 0xe0, 0x1f, 0x51, 0x5a, 0xf9, 0x45, 0xb0, 0x8d, 0xc3, 0xf5, 0x84, 0x2b,
    0x9f, 0x8e, 0x8e, 0xfe, 0xc8, 0xff, 0x2f, 0xe9, 0x17, 0xdd, 0x7c, 0x0a, 0xf1, 0x17, 0x5b, 0x45,
    0x7d, 0xb6, 0xd3, 0xbe, 0xa5, 0xd7, 0x56, 0xf9, 0x5c, 0x28, 0x22, 0xcd, 0x84, 0xb8, 0x7d, 0x27,
    0x6c, 0xb5, 0xac, 0xc4, 0x37, 0x18, 0xbb, 0xe1, 0xe5, 0xef, 0x5f, 0x99, 0xf7, 0x02, 0x7c, 0xd0,
    0x8e, 0xd6, 0xa4, 0xc6, 0xb4, 0xea, 0x2c, 0x08, 0xc2, 0xb7, 0x02, 0x59, 0x7b, 0xa9, 0xf8, 0x05,
    0x57, 0x03, 0xdd, 0xa6, 0x1e, 0x5c, 0xb1, 0x13, 0x7b, 0x31, 0x9f, 0x75, 0x65, 0xd0, 0xff, 0x9f,
    0xf9, 0x32, 0x0d, 0x51, 0x0b, 0xa3, 0x83, 0x80, 0x11, 0x41, 0x24, 0xe3, 0x44, 0xdd, 0x90, 0x40,
    0x7e, 0x56, 0x09, 0x88, 0xdf, 0x16, 0x67, 0x4a, 0x30, 0x04, 0x82, 0xf4, 0x9c, 0x21, 0x0f, 0x8b,
    0xff, 0x7b, 0xcd, 0xa3, 0x76, 0x8a, 0xeb, 0x2b, 0x7e, 0x6b, 0x3c, 0x82, 0xa5, 0xb8, 0x4d, 0x56,
    0x31, 0x7c, 0x65, 0xaa, 0xba, 0xf9, 0xa1, 0x02, 0xc0, 0xe7, 0xc9, 0xbb, 0xe9, 0xa2, 0xea, 0x49,
    0xff, 0x28, 0x7b, 0x47, 0x06, 0x11, 0x09, 0xb4, 0x86, 0xd0, 0x71, 0xf9, 0xc9, 0x43, 0xa2, 0x79,
    0x09, 0x84, 0x4f, 0x4f, 0x8c, 0xc3, 0xbe, 0xb2, 0x4f, 0xa5, 0x6c, 0x78, 0x77, 0x18, 0xb2, 0xff,
    0xcf, 0x0d, 0x51, 0xa8, 0x73, 0x2a, 0x70, 0xbc, 0xd4, 0x2f, 0x3e, 0x02, 0x10, 0x0a, 0x52, 0x21,
    0x9a, 0x58, 0x65, 0xb3, 0xff, 0xa9, 0x9c, 0x81, 0x4f, 0x04, 0x88, 0x0d, 0xcf, 0xb0, 0x1c, 0x8c,
    0x52, 0xb1, 0x64, 0x66, 0xc3, 0x96, 0x7a, 0x56, 0x51, 0xb9, 0xe0, 0x1d, 0x3f, 0xb8, 0x01, 0xb2,
    0xd3, 0x8f, 0x99, 0x24, 0x60, 0xba, 0x73, 0xd0, 0x0b, 0x87, 0xee, 0x2c, 0xe1, 0x82, 0x51, 0x26,
    0x3a, 0xa5, 0x46, 0x19, 0xd4, 0x09, 0xac, 0x6d, 0xee, 0x0d, 0x81, 0xd6, 0xed, 0x39, 0xa5, 0xc1,
    0x3d, 0xee, 0x0a, 0x27, 0x15, 0xea, 0x01, 0x35, 0x66, 0xf0, 0x6e, 0xd5, 0x1b, 0x96, 0xae, 0x0c,
    0x9e, 0x20, 0x2e, 0x28, 0xe8, 0x47, 0x33, 0x38, 0x91, 0x3d, 0xbe, 0x78, 0x58, 0x81, 0x6f, 0x93,
    0xe7, 0x7e, 0x16, 0xd1, 0xce, 0xd5, 0x61, 0xe6, 0xb4, 0x45, 0xa0, 0xa2, 0xb4, 0x52, 0x3c, 0x4a,
    0xbe, 0x54, 0xd0, 0xf8, 0xf9, 0x93, 0x43, 0xb8, 0xfc, 0xad, 0xa7, 0xd7, 0x21, 0x42, 0x46, 0x63,
    0x76, 0x88, 0x3f, 0xe9, 0xb9, 0xf1, 0x2c, 0xfd, 0xf4, 0xde, 0x0c, 0x36, 0x21, 0x7c, 0x35, 0x8b,
    0x87, 0x03, 0x50, 0x87, 0x68, 0x14, 0xc4, 0x7d, 0x49, 0x65, 0x12, 0x6b, 0x7d, 0x97, 0x61, 0x4a,
    0x41, 0x07, 0x0b, 0xc9, 0x97, 0xd6, 0x56, 0xbe, 0x65, 0x36, 0x65, 0xfa, 0xec, 0xb6, 0xf2, 0x0a,
    0xe6, 0x53, 0x1b, 0xed, 0x7a, 0xed, 0xbb, 0xe6, 0x0b, 0xeb, 0x4d, 0x62, 0x49, 0x8d, 0x1d, 0x55,
    0xe5, 0x6f, 0xb6, 0x61, 0x5b, 0xb2, 0x21, 0x6a, 0xf1, 0xb3, 0x0a, 0xb0, 0x72, 0x19, 0x16, 0x32,
    0xb0, 0x2f, 0x29, 0xe7, 0xb8, 0x49, 0x16, 0x70, 0x20, 0x7d, 0x3d, 0x71, 0x8a, 0xa5, 0xb9, 0xb2,
    0x24, 0xba, 0xf2, 0x5f, 0xa3, 0x51, 0x2f, 0x17, 0x54, 0x09, 0xe0, 0x6b, 0x93, 0x18, 0x83, 0xfa,
    0x63, 0x9f, 0xd5, 0xd1, 0xdb, 0xa1, 0xa8, 0x1c, 0xc7, 0xfd, 0x07, 0x75, 0xfc, 0x50, 0x34, 0xc7,
    0x39, 0xe1, 0x35, 0x87, 0xcb, 0x50, 0x04, 0x54, 0x15, 0x58, 0x49, 0x0e, 0x52, 0x72, 0x16, 0xb8,
    0xd8, 0x52, 0x75, 0xdf, 0x1a, 0xaf, 0x7a, 0xd6, 0x9c, 0x48, 0x11, 0x13, 0x02, 0xe6, 0x31, 0x39,
    0x32, 0x99, 0x41, 0x4e, 0xa4, 0x18, 0x1b, 0xf9, 0x53, 0x53, 0xe7, 0xc1, 0xc4, 0x99, 0x5d, 0x11,
    0x21, 0x7c, 0xca, 0x49, 0x9f, 0xc9, 0x46, 0xcb, 0x8d, 0xda, 0xc2, 0x59, 0xd3, 0x59, 0x0d, 0xbc,
    0x80, 0x97, 0x54, 0x09, 0x6d, 0x20, 0x63, 0xdf, 0x93, 0x1d, 0xd8, 0xaf, 0x4c, 0xf9, 0xdf, 0xa4,
    0x6e, 0xcf, 0xc5, 0xf2, 0xae, 0x3a, 0xc5, 0x79, 0xef, 0x81, 0xf3, 0xb3, 0x8a, 0x51, 0xed, 0x33,
    0x98, 0xea, 0xeb, 0x78, 0x09, 0x40, 0xe9, 0xad, 0x10, 0x42, 0xd1, 0x97, 0x3f, 0x75, 0x38, 0x79,
    0x52, 0x29, 0x2d, 0x3c, 0x49, 0x6a, 0x64, 0x6f, 0x21, 0x39, 0xb8, 0xdd, 0xde, 0x0d, 0xef, 0xe2,
    0xe0, 0xb4, 0x0a, 0x8d, 0x73, 0x5f, 0x69, 0x1f, 0x4f, 0xe3, 0xe9, 0xbe, 0xa2, 0x47, 0x10, 0x8a,
    0xcf, 0x84, 0x9a, 0x45, 0x66, 0x4c, 0x0b, 0x59, 0x9f, 0xd0, 0x60, 0x40, 0xf4, 0xb6, 0xe3, 0x0f,
    0xaa, 0xe9, 0x82, 0x28, 0xc0, 0x93, 0x68, 0x25, 0x65, 0x91, 0xfc, 0xa1, 0x55, 0x3f, 0x0b, 0x83,
    0xfb, 0xda, 0x3e, 0x7c, 0xb3, 0x99, 0x06, 0x94, 0x29, 0x3b, 0x04, 0x1b, 0xc4, 0x0e, 0x64, 0xf7,
    0xc0, 0x88, 0x76, 0x8a, 0x80, 0x97, 0x70, 0xcc, 0x4b, 0xc1, 0x70, 0xa0, 0xe9, 0x35, 0x0b, 0xe2,
    0x60, 0x24, 0x73, 0x6e, 0x19, 0x9c, 0x3f, 0x54, 0x1d, 0xc5, 0x82, 0x01, 0xb3, 0xe8, 0x24, 0x5b,
    0x66, 0xf1, 0xb3, 0xea, 0x2f, 0x59, 0x3f, 0x95, 0xea, 0x22, 0xee, 0x06, 0x36, 0x7d, 0x6a, 0x38,
    0x7d, 0xd3, 0x44, 0x94, 0xf9, 0x5f, 0xe3, 0xde, 0x3d, 0x81, 0x84, 0x5f, 0x69, 0x98, 0x38, 0x14,
    0xab, 0x7c, 0x23, 0x72, 0x54, 0x4b, 0x4f, 0xbb, 0x81, 0x05, 0xbb, 0xef, 0xf3, 0x2a, 0x02, 0x13,
    0x9c, 0x70, 0x84, 0x6b, 0xc6, 0x8a, 0x6a, 0xcd, 0x19, 0x6f, 0x8c, 0x56, 0x74, 0x7f, 0xb5, 0x87,
    0xd7, 0x8c, 0x75, 0x84, 0xff, 0x54, 0x7d, 0x52, 0xf9, 0x73, 0x2e, 0x33, 0x56, 0xa7, 0x49, 0x09,
    0x8d, 0xa0, 0x45, 0x36, 0xbd, 0xe3, 0xe2, 0x22, 0x12, 0xab, 0xb3, 0x37, 0x11, 0x86, 0xc5, 0x58,
    0x76, 0x29, 0x3a, 0x97, 0x7f, 0x1c, 0x38, 0xd9, 0x10, 0xbb, 0x8c, 0x3e, 0xbd, 0x90, 0x9b, 0x86,
    0xb2, 0x68, 0x1d, 0x74, 0x7f, 0xc8, 0xdd, 0xe1, 0xde, 0x0f, 0x10, 0x2c, 0xb2, 0x67, 0xa9, 0x61,
    0x7c, 0xa4, 0xfd, 0x6f, 0xc1, 0x1b, 0xb9, 0x18, 0x8e, 0xc6, 0x66, 0x8b, 0xe0, 0xb6, 0xa0, 0x2f,
    0x38, 0x89, 0x5a, 0x1a, 0x66, 0x4d, 0xe1, 0xc4, 0x31, 0xec, 0x61, 0x46, 0x43, 0x30, 0xdc, 0x30,
    0x9f, 0x62, 0x3a, 0x2c, 0x71, 0xdb, 0x02, 0x50, 0x44, 0x65, 0x32, 0x79, 0x7c, 0xd0, 0x12, 0x0f,
    0x53, 0xfb, 0x6e, 0xa9, 0x17, 0xbd, 0x9f, 0x62, 0xa9, 0x5d, 0x75, 0x86, 0x6b, 0xe0, 0xc9, 0xa8,
    0xf3, 0xd5, 0xe2, 0x7d, 0x9f, 0x2b, 0xc0, 0xd8, 0xd6, 0x2e, 0x52, 0x82, 0xd5, 0xa4, 0xe4, 0xe5,
    0x00, 0x06, 0x49, 0xf1, 0x63, 0x8d, 0x8b, 0xf5, 0x6d, 0xd1, 0x9b, 0xc0, 0x09, 0xaf, 0x96, 0x07,
    0x1b, 0x1f, 0xce, 0xad, 0x79, 0xb0, 0x0c, 0x14, 0xf3, 0x4f, 0x3c, 0x83, 0xb8, 0x03, 0xb9, 0xfe,
    0xa8, 0x81, 0x75, 0x81, 0x33, 0x6d, 0x0a, 0x2c, 0x70, 0x85, 0xbf, 0xac, 0x90, 0x41, 0x66, 0x42,
    0x44, 0x58, 0x8e, 0x46, 0x59, 0xce, 0x14, 0xb4, 0xc8, 0x94, 0x48, 0x7d, 0xa6, 0x6d, 0x12, 0x11,
    0xef, 0x16, 0x4f, 0x73, 0x6b, 0xf1, 0xee, 0x69, 0xd8, 0x92, 0x66, 0x02, 0xc9, 0x9a, 0x0c, 0xc6,
    0xfc, 0xb1, 0x54, 0xf9, 0xb0, 0x6f, 0x0b, 0x1c, 0x3e, 0x44, 0x02, 0x73, 0x86, 0x77, 0x6c, 0x22,
    0x61, 0x7f, 0xd3, 0x20, 0x9d, 0xc4, 0xcb, 0x30, 0x54, 0x82, 0xcd, 0xb1, 0xbd, 0x23, 0x4c, 0xcc,
    0xad, 0x3a, 0x62, 0xf9, 0xa9, 0xb4, 0x23, 0x9d, 0x44, 0xa0, 0x73, 0x3d, 0x3f, 0x43, 0xcb, 0x50,
    0xb6, 0xe6, 0xa5, 0x37, 0x4d, 0xb1, 0xda, 0x07, 0xea, 0x0d, 0x95, 0x18, 0x6b, 0xcd, 0x89, 0x22,
    0x23, 0x0f, 0xa1, 0xc8, 0xa4, 0x62, 0x30, 0x17, 0xb9, 0x49, 0x9c, 0xf4, 0x8f, 0x69, 0x9f, 0xd3,
    0xd0, 0x6d, 0xbc, 0xad, 0xa6, 0x8f, 0xbb, 0x47, 0x31, 0x6f, 0xf6, 0x42, 0xf3, 0x4e, 0xc6, 0x72,
    0xfa, 0xff, 0x16, 0x5a, 0x17, 0x50, 0xdd, 0x93, 0x61, 0xb0, 0x2a, 0x4a, 0xb5, 0xa4, 0x9c, 0x72,
    0x28, 0x6b, 0x58, 0x3e, 0x57, 0xf9, 0x28, 0xf9, 0x1a, 0x3b, 0x4b, 0x90, 0x8e, 0x6b, 0xdf, 0x04,
    0xaa, 0xab, 0x43, 0x21, 0x27, 0x06, 0xf7, 0xd0, 0xe2, 0x6b, 0xf9, 0x12, 0x9c, 0x02, 0x3b, 0x61,
    0x8e, 0xd9, 0x99, 0xb0, 0x20, 0x9a, 0x8c, 0x5b, 0xaa, 0xa7, 0xad, 0x7c, 0x79, 0x4d, 0x47, 0xc2,
    0xae, 0xea, 0x60, 0xce, 0x01, 0xe0, 0x75, 0xd4, 0x91, 0x3d, 0x43, 0xb1, 0xe1, 0x31, 0x77, 0x31,
    0x32, 0xcf, 0x74, 0x63, 0x70, 0xbf, 0x35, 0xd6, 0x21, 0x11, 0xbb, 0x6f, 0xd0, 0x27, 0xb6, 0xce,
    0x50, 0xe9, 0xf0, 0xc5, 0x56, 0x5a, 0x25, 0x0e, 0x77, 0x07, 0x07, 0x45, 0x74, 0x64, 0x5c, 0x68,
    0x8c, 0xe3, 0x64, 0x5a, 0xe2, 0x34, 0x91, 0x4f, 0x28, 0x4d, 0x5c, 0xfa, 0x57, 0x65, 0x80, 0xb8,
    0x11, 0xd6, 0xf2, 0x97, 0x04, 0xe0, 0x5f, 0x51, 0x98, 0xf9, 0x1d, 0xf5, 0x80, 0x23, 0xe3, 0x2d,
    0xfd, 0x15, 0x72, 0xb5, 0xa4, 0xd3, 0xbb, 0x39, 0x3a, 0x44, 0xe2, 0xb0, 0x8c, 0x27, 0x5b, 0xfa,
    0x1a, 0x80, 0x37, 0x72, 0xe5, 0x55, 0x8b, 0x2d, 0xc2, 0x55, 0xf0, 0x9a, 0x5c, 0x78, 0x21, 0xa5,
    0x52, 0xeb, 0x08, 0xa5, 0x0e, 0x76, 0x7a, 0x7f, 0xae, 0x65, 0x66, 0xbd, 0x11, 0xee, 0x13, 0xb7,
    0x85, 0x86, 0x5b, 0xe9, 0xff, 0x24, 0x08, 0x12, 0x6c, 0xff, 0x83, 0x8b, 0x8d, 0x3f, 0xb6, 0xb2,
    0x59, 0x9f, 0x65, 0x2f, 0xc4, 0x9b, 0xb1, 0x99, 0xbf, 0xba, 0xdc, 0xd8, 0x3b, 0xe2, 0x3e, 0x93,
    0x2d, 0xff, 0x1a, 0xde, 0x5a, 0xb3, 0x59, 0x77, 0x38, 0x28, 0x89, 0x32, 0x83, 0x64, 0x6b, 0xe6,
    0x11, 0x00, 0xf6, 0x15, 0x59, 0x74, 0xcd, 0x6f, 0x48, 0x21, 0x59, 0x9d, 0x5d, 0xca, 0x08, 0xb0,
    0xd5, 0x06, 0x7f, 0xcd, 0x81, 0x6d, 0x6c, 0x5d, 0x1d, 0x1e, 0x5f, 0x64, 0x54, 0x53, 0x0a, 0x8f,
    0xdb, 0x5d, 0x85, 0x92, 0x89, 0x85, 0x41, 0xb6, 0x76, 0xf2, 0x84, 0x7e, 0x3c, 0x8a, 0x1b, 0xe7,
    0x92, 0x39, 0x25, 0x40, 0xae, 0x0d, 0x8a, 0x10, 0x41, 0xad, 0xae, 0xaa, 0x8e, 0x65, 0xf7, 0x22,
    0x22, 0x7d, 0xa6, 0xd4, 0x74, 0x7d, 0x5d, 0xcc, 0x7e, 0xdb, 0xc9, 0xe9, 0x92, 0xcd, 0xd1, 0x7f,
    0xf9, 0x61, 0x6a, 0xea, 0xc6, 0x65, 0xbe, 0x5d, 0x1f, 0x94, 0x89, 0xa6, 0xf0, 0x20, 0xba, 0xe7,
    0x34, 0x55, 0x1e, 0x1b, 0x58, 0xb9, 0x5d, 0x72, 0x92, 0x06, 0x5d, 0x4e, 0xe9, 0xd8, 0x8e, 0x1d,
    0xd6, 0xe1, 0x97, 0x99, 0xf8, 0xe8, 0xf0, 0x52, 0x17, 0x51, 0x07, 0x43, 0xd9, 0xb0, 0x0b, 0xfe,
    0xa1, 0xc6, 0xcc, 0xcb, 0x89, 0x1e, 0xb0, 0x0c, 0x5d, 0xc6, 0x78, 0x74, 0xb7, 0x33, 0x0a, 0x90,
    0x2f, 0x03, 0x2d, 0x17, 0xbf, 0x57, 0xad, 0x47, 0x48, 0x55, 0x15, 0x50, 0x75, 0xac, 0xc1, 0xb5,
    0x9c, 0x7d, 0xba, 0x09, 0x1e, 0xe6, 0x06, 0x0b, 0xf9, 0x29, 0xcc, 0x41, 0xa7, 0xb6, 0xaa, 0x83,
    0xbc, 0x86, 0x25, 0x95, 0xb0, 0x5f, 0xe5, 0x37, 0x6f, 0xbe, 0xe5, 0xf2, 0x3d, 0xba, 0x7c, 0x40,
    0x1a, 0x67, 0xfc, 0x78, 0xfa, 0x53, 0xf2, 0x27, 0xc3, 0x9d, 0x55, 0x4a, 0x4e, 0xf1, 0xab, 0x0d,
    0xf5, 0x2f, 0xef, 0x50, 0x66, 0x15, 0x28, 0x55, 0x29, 0xb0, 0x98, 0x99, 0x12, 0x99, 0xf1, 0xce,
    0x3d, 0x52, 0x18, 0xb7, 0x7d, 0x85, 0x4b, 0x8e, 0x31, 0x50, 0x0b, 0xfa, 0x40, 0x74, 0x2b, 0x1a,
    0x61, 0xc9, 0x37, 0x57, 0xe4, 0x0f, 0x23, 0xf7, 0x9a, 0xd3, 0xa7, 0x0b, 0xb3, 0x85, 0xf7, 0xcb,
    0x49, 0xb1, 0xb9, 0x0a, 0x27, 0xd3, 0xe4, 0x07, 0xab, 0xa7, 0x3e, 0x2e, 0x5f, 0x99, 0xd9, 0x80,
    0xef, 0x01, 0x7e, 0x08, 0x85, 0xbd, 0x70, 0x79, 0x48, 0xca, 0x68, 0xa6, 0x59, 0x19, 0x18, 0x32,
    0x7e, 0xdf, 0x13, 0xf3, 0x56, 0xef, 0x67, 0x01, 0xfc, 0x08, 0x49, 0x62, 0xfa, 0xfe, 0x0c, 0x8b,
    0x99, 0x39, 0x09, 0x51, 0x2c, 0x9a, 0xd5, 0x48, 0x4f, 0x76, 0xa2, 0x19, 0x2c, 0x08, 0x9d, 0x6a,
    0x85, 0x6d, 0x41, 0x2f, 0x40, 0x88, 0x8c, 0xa7, 0x59, 0xa7, 0xa9, 0x37, 0xf9, 0x5b, 0x0b, 0x3d,
    0x20, 0xbc, 0x85, 0x3f, 0x2a, 0x71, 0x3c, 0x4f, 0xa3, 0x2c, 0x58, 0xa5, 0x6b, 0x34, 0x7e, 0x53,
    0xbc, 0x7a, 0xf7, 0xd8, 0x42, 0x28, 0xef, 0x8d, 0x12, 0xef, 0x07, 0x83, 0x11, 0xa5, 0x26, 0x08,
    0xd1, 0x17, 0x86, 0x57, 0xb9, 0x02, 0xb1, 0x2e, 0xca, 0xe3, 0xb9, 0x7e, 0x58, 0x1d, 0x3a, 0x8b,
    0xe6, 0x96, 0x78, 0x8b, 0xd5, 0x1d, 0x56, 0x44, 0x35, 0x0e, 0xe6, 0xd4, 0x29, 0x0c, 0xb4, 0x10,
    0xfa, 0x59, 0xec, 0x98, 0xe1, 0xda, 0x43, 0x72, 0x07, 0xbd, 0xc7, 0xc5, 0xf1, 0xad, 0xe9, 0x80,
    0x6a, 0x63, 0x7c, 0x99, 0xaa, 0x87, 0x6a, 0x3d, 0xe0, 0x03, 0x86, 0xef, 0x1d, 0x7a, 0x1b, 0xc6,
    0x09, 0xa2, 0xb3, 0x41, 0x81, 0xfe, 0x23, 0xd6, 0x69, 0x53, 0x1c, 0xd1, 0xbf, 0xae, 0x7d, 0x6d,
    0xbb, 0x1e, 0xad, 0x59, 0x5f, 0xa9, 0x57, 0xb4, 0x60, 0x86, 0xef, 0x82, 0xdc, 0xd4, 0x7d, 0x3a,
    0xbe, 0xce, 0xa2, 0x41, 0x59, 0x83, 0xd0, 0x37, 0x86, 0xde, 0x90, 0xc4, 0xff, 0x03, 0xf3, 0xad,
    0xbf, 0x8a, 0x81, 0x85, 0xcb, 0x9a, 0x69, 0x27, 0x12, 0x6b, 0xf0, 0xce, 0x1e, 0xd3, 0x0f, 0xda,
    0x56, 0xc3, 0xee, 0x9c, 0x0d, 0xe0, 0x77, 0xad, 0x67, 0x3f, 0xb5, 0x1e, 0x25, 0x26, 0xe4, 0xd3,
    0x5d, 0x67, 0x28, 0x5a, 0xac, 0x27, 0x57, 0x03, 0xf3, 0x17, 0x89, 0x9e, 0xc2, 0x7f, 0x3f, 0xe6,
    0x4c, 0x2f, 0x8c, 0x11, 0x66, 0x19, 0x3e, 0x6d, 0x29, 0x4a, 0x47, 0x4f, 0xb2, 0x52, 0x08, 0x8a,
    0x4e, 0xdb, 0xba, 0x31, 0xae, 0x14, 0x0a, 0xb5, 0x60, 0xa6, 0x97, 0x31, 0x91, 0xd2, 0x7d, 0x23,
    0x16, 0x54, 0x26, 0x0e, 0x0b, 0xee, 0xe6, 0x9b, 0x7b, 0xd4, 0xb8, 0x08, 0x3e, 0x91, 0xc2, 0xbc,
    0x5a, 0x83, 0x15, 0x93, 0x87, 0x19, 0xbf, 0x5d, 0xa3, 0x9a, 0x05, 0xe6, 0x0c, 0xd5, 0x1a, 0xb0,
    0x43, 0x67, 0x5d, 0x56, 0xc5, 0x2b, 0x69, 0x5d, 0x99, 0x69, 0x0b, 0x86, 0x94, 0x10, 0x83, 0x53,
    0x19, 0x22, 0x98, 0x0a, 0xc7, 0x8e, 0x94, 0x18, 0x62, 0x69, 0x81, 0x40, 0x45, 0x32, 0x2d, 0x3c,
    0x58, 0x3d, 0x15, 0x37, 0x34, 0xb5, 0xd7, 0x9a, 0xa5, 0x0a, 0x0b, 0xe3, 0xa3, 0x73, 0x40, 0x96,
    0xf5, 0xa3, 0xe0, 0x0d, 0xfa, 0x01, 0xd8, 0x58, 0x6d, 0x6e, 0x7f, 0x8e, 0x9d, 0x40, 0x0a, 0xdf,
    0xdd, 0x80, 0xb1, 0xaa, 0xea, 0xbc, 0xdb, 0x3e, 0x08, 0xe8, 0x59, 0x93, 0x9a, 0x91, 0x3a, 0x1b,
    0x9f, 0xbb, 0x33, 0xea, 0x4a, 0x59, 0x9e, 0x7a, 0x29, 0x26, 0x19, 0xfc, 0xd8, 0xbe, 0xaa, 0x93,
    0x93, 0xca, 0xe0, 0x44, 0x96, 0x6d, 0xcb, 0xb2, 0xcf, 0x8a, 0x8d, 0x73, 0x8c, 0x6b, 0xfa, 0x4d,
    0xd6, 0xc4, 0x18, 0x49, 0xdd, 0xc6, 0xbf, 0xc2, 0xb9, 0xf0, 0x09, 0x69, 0x45, 0x42, 0xc6, 0x05,
};
#endif // CONFIG_MBEDTLS_CIPHER_MODE_CTR

#if defined(CONFIG_MBEDTLS_CIPHER_MODE_OFB) && (CONFIG_MBEDTLS_CIPHER_MODE_OFB)
constexpr std::array<uint8_t, 1000U> kExpectedOfbStream = {
    0xc5, 0x78, 0xa7, 0xb4, 0xf3, 0xb9, 0xcb, 0x8b, 0x09, 0xe0, 0xd6, 0x89, 0x14, 0x6a, 0x19, 0x09,
    0x0a, 0x33, 0x8b, 0xab, 0x82, 0xcb, 0x20, 0x8f, 0x74, 0x2a, 0x6c, 0xb3, 0xc6, 0xe8, 0x18, 0x89,
    0x09, 0xb6, 0xaf, 0x20, 0xcd, 0xea, 0x74, 0x14, 0x48, 0x61, 0xe8, 0x4d, 0x50, 0x12, 0x9f, 0x5e,
    0xb8, 0x10, 0x53, 0x3b, 0x74, 0xd9, 0xd0, 0x95, 0x13, 0xdc, 0x14, 0xcf, 0x0c, 0xa1, 0x90, 0xfd,
    0xa2, 0x58, 0x12, 0xb2, 0x00, 0x2c, 0x5b, 0x7a, 0x2a, 0x76, 0x80, 0x20, 0x82, 0x39, 0xa2, 0x21,
    0xf8, 0x7a, 0xec, 0xae, 0x82, 0x6a, 0x5c, 0xd3, 0x04, 0xd9, 0xbd, 0xe4, 0x53, 0xc9, 0xdf, 0x67,
    0xaa, 0x5c, 0xaf, 0xa6, 0x95, 0x84, 0x01, 0xae, 0x62, 0x24, 0xc7, 0xf5, 0x44, 0x30, 0x9b, 0xea,
    0xd5, 0x53, 0x62, 0xd6, 0x0d, 0x7a, 0x00, 0x19, 0x86, 0xab, 0x97, 0x7d, 0x28, 0xa9, 0x08, 0xc8,
    0x5e, 0x20, 0x2c, 0x79, 0x24, 0x62, 0x45, 0x3e, 0x4a, 0x3c, 0x34, 0x73, 0xd3, 0x84, 0xa1, 0xc7,
    0xee, 0x32, 0xe6, 0x29, 0xa7, 0x28, 0x8b, 0x23, 0x90, 0x7a, 0x51, 0x3d, 0xac, 0x78, 0x08, 0x7a,
    0x9d, 0x01, 0x2e, 0xc4, 0x78, 0xd3, 0x58, 0x1d, 0x9b, 0x66, 0x67, 0x89, 0x83, 0xfe, 0x28, 0x04,
    0x7e, 0x19, 0x2b, 0x2d, 0xbc, 0x23, 0x36, 0x58, 0xef, 0x0a, 0x55, 0x8c, 0x8c, 0xa8, 0x70, 0xc6,
    0xd6, 0x60, 0xfa, 0x00, 0x61, 0x72, 0x28, 0x39, 0xa7, 0xa7, 0x53, 0x26, 0x2b, 0x92, 0x2f, 0x44,
    0xa7, 0xb7, 0x69, 0x2c, 0x2a, 0xef, 0xf1, 0x1d, 0x04, 0x9f, 0x39, 0x8c, 0xd1, 0x00, 0xf6, 0x93,
    0xdd, 0xe3, 0xd2, 0x7e, 0x68, 0x1a, 0xac, 0x51, 0x21, 0x3a, 0xfb, 0x7d, 0x58, 0x00, 0x38, 0xa4,
    0xbc, 0xd6, 0x9b, 0xb0, 0xfd, 0x5b, 0x99, 0x40, 0x0e, 0x35, 0x87, 0x22, 0x59, 0x80, 0xc6, 0x7c,
    0x06, 0x35, 0x22, 0x18, 0x0d, 0xdb, 0x40, 0x8a, 0xe7, 0x8e, 0x13, 0x4a, 0x8f, 0xe7, 0xe6, 0x5c,
    0x88, 0x21, 0xfa, 0xc1, 0xf2, 0xb0, 0x1e, 0x4a, 0x49, 0x6d, 0x9c, 0x28, 0x79, 0xa9, 0x2c, 0xea,
    0xb6, 0x14, 0xb0, 0xc9, 0x7a, 0xfe, 0x45, 0x2d, 0xec, 0xbf, 0x65, 0x51, 0x50, 0x34, 0xf8, 0x25,
    0x7d, 0x47, 0x58, 0xc5, 0x65, 0x88, 0x57, 0x2e, 0xa5, 0x10, 0xf2, 0xe9, 0x18, 0x2c, 0x90, 0x1e,
    0xb2, 0xf5, 0x4e, 0xd0, 0xd8, 0x02, 0xed, 0x90, 0xbb, 0x9e, 0xa9, 0x79, 0xbc, 0x5c, 0x4f, 0xb9,
    0xe3, 0x47, 0x75, 0xbe, 0xa7, 0x21, 0xaf, 0x9a, 0x40, 0xc3, 0x86, 0x34, 0x0d, 0x06, 0xb6, 0x12,
    0xbf, 0x12, 0xee, 0x79, 0xdb, 0xca, 0x44, 0x1f, 0xc6, 0x6d, 0xab, 0xa7, 0x9c, 0x37, 0x50, 0x5a,
    0x49, 0xff, 0xb4, 0xcf, 0x72, 0xb1, 0x47, 0xd2, 0xaa, 0xbc, 0xb4, 0xd4, 0xb3, 0x5b, 0xdd, 0x16,
    0x76, 0xc1, 0x85, 0xd0, 0x7d, 0x1a, 0x27, 0xe4, 0xc8, 0x7b, 0x30, 0x32, 0x5b, 0x6e, 0x51, 0x2d,
    0x00, 0x5a, 0x47, 0x80, 0xdb, 0xe9, 0x07, 0xff, 0x63, 0xf1, 0x8b, 0xd3, 0x5a, 0xf5, 0xf4, 0x5b,
    0x6c, 0xba, 0x8e, 0x9e, 0x3c, 0x6e, 0x6e, 0xf6, 0x0f, 0xc9, 0x42, 0xc9, 0xf9, 0x74, 0x87, 0x86,
    0xeb, 0x36, 0x01, 0x69, 0xa4, 0xae, 0x11, 0xfb, 0x95, 0x7f, 0xe1, 0xc5, 0x6f, 0xe6, 0xe5, 0xfa,
    0x01, 0xb2, 0x82, 0x17, 0x41, 0x2f, 0x91, 0xb0, 0x99, 0xbd, 0xfb, 0x38, 0xab, 0x7c, 0x31, 0xcf,
    0x7d, 0xbf, 0xb5, 0xee, 0xb0, 0x1c, 0x84, 0x0b, 0xbc, 0xcd, 0xfa, 0x6f, 0xdb, 0xc1, 0x4d, 0x87,
    0xe7, 0x0a, 0xaf, 0x6b, 0xd3, 0xfc, 0xe0, 0x88, 0xdc, 0xa5, 0x66, 0xe9, 0x94, 0xd0, 0x3e, 0x00,
    0xc8, 0xf6, 0xc2, 0x2d, 0x00, 0xbf, 0x09, 0x30, 0xe5, 0x4f, 0xe7, 0x6b, 0x6b, 0x78, 0x68, 0xb6,
    0x9a, 0x45, 0x44, 0x37, 0x18, 0x77, 0xe4, 0xe1, 0xb4, 0x5d, 0x74, 0x9e, 0xef, 0xaf, 0xe0, 0x10,
    0x48, 0x06, 0xff, 0xcc, 0xb2, 0x7b, 0xbc, 0x40, 0x64, 0x94, 0x37, 0x60, 0x52, 0xaa, 0xe0, 0xad,
    0xf4, 0x05, 0xf9, 0x24, 0x1b, 0xf1, 0x46, 0x47, 0x07, 0x42, 0xa4, 0xa6, 0x09, 0x04, 0x71, 0xa6,
    0x8d, 0x42, 0x2a, 0x38, 0x1b, 0x7d, 0xb9, 0x84, 0xcd, 0xa1, 0x0d, 0x96, 0x11, 0xdb, 0x08, 0xe9,
    0x63, 0x39, 0xf8, 0x91, 0x26, 0x03, 0x01, 0x13, 0xfb, 0xb2, 0xb6, 0xe5, 0xe0, 0xab, 0x65, 0x1b,
    0xc2, 0x99, 0x16, 0xd7, 0x74, 0xd6, 0x70, 0x39, 0x43, 0x0e, 0xff, 0x62, 0xcc, 0x46, 0xba, 0x62,
    0x15, 0xba, 0xa8, 0x9d, 0xe6, 0x9d, 0x7b, 0xbc, 0xfa, 0xb2, 0xde, 0xc5, 0x7a, 0xa2, 0x7a, 0x5f,
    0x1f, 0x66, 0x45, 0x2e, 0x1c, 0xfc, 0xc2, 0x53, 0xfd, 0x7f, 0x1c, 0x14, 0x42, 0x91, 0x84, 0xea,
    0xaf, 0x6d, 0x95, 0x12, 0x71, 0xbf, 0x5f, 0xf2, 0x68, 0x05, 0xa6, 0xa8, 0xcb, 0x6e, 0x07, 0x58,
    0xdb, 0xdc, 0x4d, 0x6c, 0x51, 0xa9, 0xe0, 0x93, 0x7d, 0x00, 0x15, 0x27, 0x13, 0x62, 0x7c, 0xab,
    0x84, 0xf0, 0xbb, 0xb9, 0x50, 0x67, 0x96, 0x9d, 0x48, 0xe3, 0x43, 0x5f, 0x8d, 0x1d, 0xf4, 0x03,
    0x58, 0xf1, 0xcb, 0x67, 0x6f, 0x5e, 0xb3, 0x4c, 0x1f, 0x57, 0x9b, 0x29, 0xa6, 0x9b, 0xef, 0x39,
    0xf0, 0xa4, 0x85, 0x1b, 0x59, 0x51, 0x8a, 0x69, 0x44, 0xcc, 0xeb, 0xf9, 0xf0, 0x01, 0xac, 0xdf,
    0x28, 0xdf, 0x46, 0x2a, 0x50, 0x57, 0xca, 0x21, 0x93, 0x00, 0x9f, 0x3b, 0xed, 0x72, 0x9b, 0x37,
    0xcf, 0x6a, 0x8b, 0x6c, 0xe7, 0x59, 0xb5, 0x13, 0x1f, 0x29, 0xf7, 0x89, 0x2d, 0xf4, 0x10, 0xdc,
    0x5d, 0x3e, 0xee, 0x01, 0x5e, 0x62, 0x62, 0xec, 0x1b, 0x89, 0x2d, 0x3b, 0x9b, 0x5e, 0x48, 0x74,
    0xd4, 0xba, 0x78, 0xf4, 0xfa, 0xfb, 0x4c, 0x3b, 0xa5, 0xb7, 0x69, 0xb0, 0x36, 0x68, 0xcd, 0x98,
    0xc9, 0x3f, 0x6a, 0x20, 0x10, 0xf6, 0x11, 0x2e, 0x6d, 0x88, 0x37, 0x77, 0x92, 0xa3, 0x70, 0x16,
    0x41, 0x8c, 0x5f, 0x4a, 0x6f, 0x27, 0x50, 0x07, 0x7e, 0xc5, 0x04, 0x27, 0xb3, 0xc3, 0x7d, 0xf6,
    0xe1, 0x04, 0xdd, 0xe3, 0xb9, 0xf7, 0x02, 0x74, 0x5c, 0x00, 0xeb, 0xb5, 0x46, 0x19, 0x36, 0x6a,
    0x23, 0xd6, 0x1d, 0x2d, 0xee, 0xa5, 0x0f, 0x20, 0x9d, 0xfa, 0x76, 0x57, 0x22, 0x17, 0xfa, 0x5a,
    0x5d, 0x63, 0x85, 0x46, 0x43, 0x10, 0xc2, 0xa7, 0x05, 0x8c, 0x41, 0x14, 0x0c, 0xa1, 0xdf, 0x26,
    0xee, 0xd3, 0xc7, 0x06, 0x45, 0x54, 0xe3, 0xc5, 0x7f, 0xfd, 0x52, 0xc3, 0xe8, 0xf9, 0x3a, 0x96,
    0xd7, 0x32, 0x38, 0xa9, 0xd3, 0x7e, 0x15, 0x16, 0x3e, 0xcd, 0xcf, 0xd2, 0xea, 0x01, 0xd4, 0xc6,
    0x3a, 0x01, 0x4d, 0x0f, 0x64, 0xf9, 0xc1, 0xe0, 0xf4, 0xcd, 0xc0, 0xe8, 0x50, 0x4f, 0x79, 0xb9,
    0x79, 0xae, 0x15, 0x1e, 0x6d, 0xf9, 0x2a, 0xca, 0x37, 0x79, 0x34, 0x2b, 0x96, 0x18, 0x2c, 0x88,
    0x3f, 0x2b, 0xf1, 0x8d, 0x6d, 0x56, 0x60, 0xe8, 0x36, 0x48, 0x0c, 0x0b, 0x78, 0x79, 0x71, 0x67,
    0xf2, 0x35, 0x2d, 0x4c, 0xf2, 0x9f, 0xc7, 0xce, 0x4d, 0x36, 0x92, 0xeb, 0x81, 0x30, 0xac, 0xcf,
    0xbc, 0x34, 0x13, 0x42, 0x39, 0x74, 0x8f, 0x23, 0x77, 0xd3, 0x2b, 0x7e, 0xd3, 0x5d, 0x0c, 0x36,
    0x73, 0x4b, 0x09, 0xb2, 0xc9, 0xd2, 0xd2, 0x07, 0xda, 0xbd, 0x8f, 0x78, 0xb8, 0xdf, 0x29, 0xdb,
    0xe4, 0xbf, 0xcd, 0x23, 0x2f, 0x7a, 0x58, 0x86,
};
#endif // CONFIG_MBEDTLS_CIPHER_MODE_OFB

#if defined(CONFIG_MBEDTLS_CIPHER_MODE_CFB) && (CONFIG_MBEDTLS_CIPHER_MODE_CFB)
constexpr std::array<uint8_t, 1000U> kExpectedCfb128Stream = {
    0xc5, 0x78, 0xa7, 0xb4, 0xf3, 0xb9, 0xcb, 0x8b, 0x09, 0xe0, 0xd6, 0x89, 0x14, 0x6a, 0x19, 0x09,
    0xf9, 0x08, 0x7e, 0xe1, 0x92, 0x8a, 0x7c, 0xa4, 0x25, 0xa5, 0xa7, 0x43, 0x24, 0x8d, 0x85, 0x3e,
    0x99, 0x28, 0xeb, 0x36, 0x59, 0x74, 0x69, 0x0e, 0x09, 0x9f, 0x4e, 0xc0, 0x6d, 0xc3, 0x2b, 0x80,
    0x01, 0xad, 0xa1, 0x0c, 0x99, 0x90, 0x8b, 0x07, 0xd6, 0x00, 0xf0, 0x32, 0xd7, 0x6b, 0xa1, 0xf1,
    0x4d, 0x14, 0xd0, 0x28, 0xde, 0x64, 0x23, 0x71, 0xf4, 0x23, 0x61, 0x12, 0x71, 0xbe, 0x03, 0x74,
    0x99, 0x81, 0x9d, 0x65, 0x48, 0xd9, 0xd4, 0x67, 0xd1, 0x31, 0xe8, 0x44, 0x27, 0x17, 0xd4, 0x2d,
    0x3d, 0x59, 0xf7, 0xd3, 0x9a, 0x7a, 0x82, 0xac, 0x6d, 0x78, 0xad, 0xae, 0x07, 0x41, 0xec, 0xce,
    0x55, 0xad, 0x97, 0x1a, 0x2c, 0x87, 0xc6, 0xa1, 0x4e, 0x25, 0xe7, 0xbd, 0x2d, 0xa4, 0x62, 0xb9,
    0xa1, 0xc4, 0xf2, 0xb3, 0xae, 0x6a, 0x47, 0x06, 0x5b, 0x18, 0xcc, 0x58, 0x5a, 0x37, 0x8a, 0xe2,
    0x7c, 0x87, 0x77, 0x10, 0xd1, 0xec, 0xbc, 0x5a, 0xbd, 0xb8, 0x66, 0x20, 0x90, 0xb6, 0x82, 0x53,
    0xe3, 0x7d, 0xbb, 0x68, 0xa0, 0x51, 0x40, 0x1c, 0x16, 0x66, 0x9a, 0x48, 0xf2, 0xc5, 0xe9, 0xe1,
    0xc2, 0xa9, 0x09, 0xda, 0xa9, 0x75, 0xee, 0xfa, 0x4e, 0xe0, 0x72, 0x3c, 0x2e, 0x4f, 0xb4, 0x76,
    0x0d, 0x7c, 0x38, 0x36, 0x14, 0xa4, 0x41, 0x90, 0xc1, 0x65, 0x98, 0x16, 0x73, 0xae, 0x63, 0x6f,
    0x7d, 0xba, 0x25, 0x7c, 0x86, 0x5c, 0x1e, 0x2f, 0x72, 0x67, 0xfb, 0xe9, 0xd4, 0xad, 0x89, 0x48,
    0x0c, 0xd7, 0x5a, 0xe1, 0x92, 0xf9, 0xc9, 0x8e, 0xe3, 0x64, 0xcd, 0x20, 0xd8, 0xec, 0x95, 0x39,
    0x78, 0xdb, 0xac, 0x5b, 0xb0, 0x38, 0x13, 0xee, 0xfe, 0xec, 0x1e, 0x2e, 0xe3, 0x57, 0xc1, 0x04,
    0x7a, 0xee, 0x1b, 0xbc, 0x85, 0x71, 0x26, 0x51, 0xfb, 0x1d, 0xe4, 0xfb, 0x29, 0x2c, 0xd0, 0x12,
    0x94, 0xcf, 0x2b, 0x01, 0x7f, 0xb4, 0x95, 0x0c, 0xc6, 0x3c, 0x3b, 0x31, 0x2e, 0x1d, 0x39, 0x85,
    0x50, 0x20, 0x70, 0x68, 0x25, 0x7e, 0xeb, 0xd6, 0x77, 0xd0, 0x66, 0x0d, 0xd0, 0x69, 0x12, 0x8f,
    0x00, 0x77, 0xd4, 0xcd, 0xcc, 0xd9, 0xd1, 0x1c, 0x77, 0xf9, 0x57, 0xca, 0xdf, 0x73, 0x90, 0xad,
    0x6e, 0xb7, 0xd8, 0x96, 0x58, 0xc7, 0x7d, 0xd3, 0x41, 0xb1, 0x74, 0x9f, 0xae, 0x2f, 0x8d, 0x25,
    0xd4, 0xb1, 0xe8, 0xcb, 0x77, 0xe9, 0xb5, 0x57, 0xfb, 0xc7, 0x4b, 0x06, 0x4f, 0x61, 0xcd, 0x2c,
    0xfe, 0x46, 0x93, 0x2f, 0x60, 0x02, 0x68, 0xe4, 0x07, 0x85, 0x59, 0x39, 0x07, 0x5d, 0x2f, 0x13,
    0xa3, 0x29, 0x04, 0xab, 0x21, 0xb2, 0x35, 0x8a, 0xd6, 0xc1, 0x1c, 0x0c, 0xb6, 0x4b, 0x0e, 0x67,
    0xdc, 0xc8, 0xb3, 0x5f, 0x43, 0xde, 0xba, 0x05, 0xe4, 0xbd, 0xa9, 0xf3, 0x28, 0x67, 0x23, 0x24,
    0x6e, 0x7a, 0xac, 0xce, 0x2b, 0x58, 0x2f, 0xfc, 0xe8, 0x3e, 0x0b, 0x51, 0x4c, 0xd7, 0x8a, 0xdf,
    0xa8, 0x5a, 0xeb, 0x45, 0xf1, 0x4a, 0x57, 0x0a, 0x8c, 0xf5, 0x58, 0x7e, 0xb9, 0x1b, 0x11, 0x48,
    0x75, 0x7c, 0x2c, 0x07, 0x31, 0x96, 0x8b, 0xab, 0x2a, 0x0b, 0x97, 0x6b, 0x59, 0x70, 0xdb, 0x3f,
    0xf0, 0x68, 0xd2, 0x29, 0xef, 0x1a, 0x65, 0x09, 0xf1, 0x06, 0xc9, 0xd7, 0x68, 0x8d, 0x97, 0x17,
    0x68, 0x5d, 0xdc, 0x62, 0xe9, 0xbb, 0x47, 0xa6, 0x92, 0x32, 0xb3, 0x1e, 0x5c, 0x81, 0xc6, 0x54,
    0x41, 0xa8, 0xa2, 0x71, 0x3c, 0xf2, 0x48, 0xd3, 0x4b, 0x23, 0x9d, 0x46, 0x10, 0x90, 0xda, 0xae,
    0x67, 0x3b, 0x21, 0xe2, 0xde, 0x79, 0x29, 0x32, 0x35, 0x58, 0x15, 0x0c, 0xc3, 0xbf, 0x67, 0xbb,
    0x91, 0x06, 0x6c, 0x7a, 0xb4, 0x58, 0xe1, 0x29, 0x38, 0xe3, 0xda, 0x66, 0x93, 0x38, 0x42, 0xd3,
    0x01, 0xc0, 0xe7, 0x4d, 0x0c, 0x66, 0x4b, 0x8b, 0xae, 0x16, 0xba, 0xc4, 0xdb, 0xce, 0x92, 0x2b,
    0x88, 0xed, 0xb2, 0x59, 0xd4, 0x2a, 0x0f, 0x7a, 0x3a, 0xce, 0xe0, 0xab, 0xa3, 0x46, 0xe4, 0x2b,
    0xd9, 0x0b, 0x14, 0x06, 0xc0, 0x7a, 0xe6, 0x40, 0x23, 0x5d, 0x4d, 0x57, 0x9f, 0xfc, 0x7e, 0x08,
    0xfc, 0x52, 0x3d, 0x07, 0xd8, 0xee, 0xfa, 0x7c, 0x2a, 0xbc, 0x93, 0x76, 0x7a, 0xc1, 0x32, 0x7a,
    0xd7, 0x52, 0xc4, 0x29, 0xec, 0x6b, 0x3b, 0x6d, 0xc8, 0x63, 0xc5, 0x93, 0x60, 0x0a, 0x7d, 0x37,
    0x2e, 0x6c, 0xb0, 0x48, 0xe8, 0x47, 0xa5, 0x6a, 0x9d, 0x75, 0x15, 0xf5, 0xfb, 0x89, 0x44, 0xf6,
    0x4c, 0x93, 0xc6, 0xdd, 0xe1, 0x72, 0xc3, 0xb9, 0x77, 0xdf, 0x89, 0xed, 0x01, 0xb0, 0x4f, 0x6d,
    0xcf, 0x80, 0xf3, 0x03, 0xb4, 0xca, 0x58, 0xc8, 0x55, 0x89, 0x91, 0x64, 0x66, 0xd5, 0xbe, 0x92,
    0xf0, 0x6b, 0xa3, 0xa9, 0xfd, 0x13, 0x31, 0xc2, 0x6d, 0xab, 0xf0, 0xac, 0xce, 0x8c, 0x9d, 0xda,
    0x33, 0x97, 0x80, 0x9e, 0x9f, 0xcd, 0x57, 0xde, 0x51, 0x78, 0x2b, 0xc8, 0xe7, 0xe4, 0x46, 0x3a,
    0x40, 0x16, 0xd1, 0xe0, 0xb5, 0xe8, 0x47, 0xfc, 0x39, 0x0d, 0x68, 0x41, 0x26, 0x08, 0xdb, 0x3f,
    0xf1, 0x54, 0xf1, 0x7e, 0xc8, 0xa9, 0x39, 0x76, 0x4b, 0xb5, 0xbb, 0x2e, 0xb5, 0x14, 0x98, 0x94,
    0x14, 0xfd, 0xca, 0xaa, 0xa6, 0x5c, 0x1a, 0x85, 0x9f, 0xab, 0x41, 0x76, 0x6f, 0x5b, 0xaf, 0xc5,
    0x4e, 0x7d, 0x2a, 0xe1, 0x19, 0x29, 0x85, 0x49, 0x6c, 0x98, 0x46, 0x3a, 0xaf, 0x49, 0x0a, 0x91,
    0x64, 0xd6, 0x0d, 0x82, 0xf5, 0xf1, 0x8e, 0xbb, 0x4c, 0x33, 0xde, 0xc5, 0x22, 0x89, 0x08, 0xd8,
    0x00, 0x72, 0x2d, 0x68, 0xd7, 0x4f, 0x7b, 0xc4, 0x1a, 0xa1, 0xfb, 0xd5, 0x41, 0xe2, 0x3b, 0x6c,
    0x65, 0xeb, 0xb5, 0xbd, 0x14, 0xe8, 0x21, 0x07, 0x71, 0xb5, 0x87, 0xd1, 0x6f, 0x5b, 0x22, 0x68,
    0x25, 0x84, 0xac, 0xfd, 0x4f, 0x51, 0x8b, 0x33, 0x9c, 0xcb, 0x05, 0x0d, 0x28, 0xfe, 0xb6, 0x57,
    0x25, 0xd0, 0xe8, 0x7f, 0x7f, 0x2e, 0x5a, 0x32, 0x28, 0x40, 0x5d, 0x7d, 0x74, 0xb4, 0xcd, 0x22,
    0x5e, 0xd4, 0x31, 0x10, 0xf6, 0xf6, 0xd8, 0x44, 0xe3, 0xbc, 0x85, 0xd4, 0xf7, 0x2c, 0x0d, 0x7b,
    0x88, 0xd0, 0x15, 0x5f, 0x0a, 0x8a, 0x29, 0x01, 0x29, 0x27, 0x26, 0xf1, 0xa3, 0x0b, 0x53, 0x8f,
    0xed, 0xad, 0x5e, 0xec, 0xb5, 0x1a, 0x3c, 0x7e, 0x14, 0xaa, 0x47, 0x11, 0xc9, 0x48, 0x32, 0xfe,
    0xa6, 0x58, 0xe1, 0x38, 0x76, 0x90, 0x32, 0x5a, 0x5b, 0x13, 0x2d, 0x34, 0x14, 0x00, 0x3f, 0xcc,
    0xd7, 0xe8, 0x48, 0x13, 0xe6, 0xfe, 0x8c, 0xd1, 0x33, 0xfe, 0xf8, 0xa6, 0x75, 0xff, 0x2c, 0xb7,
    0xfc, 0x18, 0x4c, 0x7c, 0x39, 0x48, 0x88, 0xb1, 0x35, 0x06, 0xfa, 0xad, 0x88, 0xd9, 0xae, 0x42,
    0x1b, 0x0b, 0x54, 0x95, 0x44, 0x5d, 0x39, 0xb6, 0xda, 0xe5, 0x2d, 0xeb, 0x1b, 0xca, 0x8f, 0xab,
    0xd0, 0xb3, 0x7c, 0xdb, 0x5b, 0x00, 0x92, 0xfb, 0x27, 0x26, 0x46, 0x84, 0xe9, 0xfe, 0x64, 0x0e,
    0x80, 0x07, 0x48, 0xf6, 0x44, 0x2f, 0xad, 0x94, 0x54, 0xa0, 0x91, 0x96, 0xc8, 0xf6, 0x55, 0xbd,
    0xd5, 0x59, 0xe0, 0xf3, 0xae, 0x2a, 0xee, 0xd6, 0x12, 0xec, 0xd7, 0x90, 0x0f, 0x5f, 0x7c, 0x34,
    0x31, 0xdb, 0x42, 0x4d, 0xe4, 0x82, 0x6d, 0xe5,
};
#endif // CONFIG_MBEDTLS_CIPHER_MODE_CFB

void run_stream_sweep(idf_cpp::sec::CipherAlg alg,
                      std::span<const uint8_t> expected_ct,
                      std::size_t max_chunk_sweep,
                      std::size_t fixed_chunk_only) {
    constexpr std::size_t kSz = 1000U;
    std::array<uint8_t, 16U> key_bytes{};
    key_bytes.fill(0x44U);
    auto key = import_aes_key(
        key_bytes, idf_cpp::sec::KeyUsage::Encrypt | idf_cpp::sec::KeyUsage::Decrypt, alg);

    uint8_t *plaintext = static_cast<uint8_t *>(heap_caps_malloc(kSz, kInternalDmaCaps));
    uint8_t *ciphertext = static_cast<uint8_t *>(heap_caps_malloc(kSz, kInternalDmaCaps));
    uint8_t *decrypted = static_cast<uint8_t *>(heap_caps_malloc(kSz, kInternalDmaCaps));
    TEST_ASSERT_NOT_NULL(plaintext);
    TEST_ASSERT_NOT_NULL(ciphertext);
    TEST_ASSERT_NOT_NULL(decrypted);
    std::memset(plaintext, 0xAA, kSz);

    std::array<uint8_t, 16U> iv_bytes{};
    const std::size_t start_chunk = (fixed_chunk_only != 0U) ? fixed_chunk_only : 1U;
    const std::size_t end_chunk =
        (fixed_chunk_only != 0U) ? fixed_chunk_only : max_chunk_sweep;

    for (std::size_t chunk = start_chunk; chunk <= end_chunk; ++chunk) {
        iv_bytes.fill(0xEEU);
        std::memset(ciphertext, 0, kSz);
        std::memset(decrypted, 0x22, kSz);

        auto enc = idf_cpp::sec::CipherOperation::start_encrypt(key.view(), alg);
        TEST_ASSERT_TRUE(enc.has_value());
        TEST_ASSERT_TRUE(enc->set_iv(std::as_bytes(std::span{iv_bytes})).has_value());
        std::size_t out_off = 0U;
        for (std::size_t idx = 0U; idx < kSz; idx += chunk) {
            const std::size_t len = (idx + chunk > kSz) ? (kSz - idx) : chunk;
            auto u = enc->update(as_bytes_view(plaintext + idx, len),
                                 as_writable_bytes_view(ciphertext + out_off, kSz - out_off));
            TEST_ASSERT_TRUE(u.has_value());
            out_off += *u;
        }
        auto ef = enc->finish(as_writable_bytes_view(ciphertext + out_off, kSz - out_off));
        TEST_ASSERT_TRUE(ef.has_value());
        out_off += *ef;
        TEST_ASSERT_EQUAL_size_t(kSz, out_off);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(expected_ct.data(), ciphertext, kSz);

        iv_bytes.fill(0xEEU);
        auto dec = idf_cpp::sec::CipherOperation::start_decrypt(key.view(), alg);
        TEST_ASSERT_TRUE(dec.has_value());
        TEST_ASSERT_TRUE(dec->set_iv(std::as_bytes(std::span{iv_bytes})).has_value());
        out_off = 0U;
        for (std::size_t idx = 0U; idx < kSz; idx += chunk) {
            const std::size_t len = (idx + chunk > kSz) ? (kSz - idx) : chunk;
            auto u = dec->update(as_bytes_view(ciphertext + idx, len),
                                 as_writable_bytes_view(decrypted + out_off, kSz - out_off));
            TEST_ASSERT_TRUE(u.has_value());
            out_off += *u;
        }
        auto df = dec->finish(as_writable_bytes_view(decrypted + out_off, kSz - out_off));
        TEST_ASSERT_TRUE(df.has_value());
        out_off += *df;
        TEST_ASSERT_EQUAL_size_t(kSz, out_off);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(plaintext, decrypted, kSz);

        if ((chunk % 16U) == 0U) {
            vTaskDelay(1);
        }
    }

    std::free(plaintext);
    std::free(ciphertext);
    std::free(decrypted);
}

[[nodiscard]] bool run_ctr_stream_check_no_assert() noexcept {
#if defined(CONFIG_MBEDTLS_CIPHER_MODE_CTR) && (CONFIG_MBEDTLS_CIPHER_MODE_CTR)
    constexpr std::size_t kSz = 1000U;
    constexpr std::size_t kChunk = 17U;
    if (!idf_cpp::sec::ensure_psa_initialized().has_value()) {
        return false;
    }
    std::array<uint8_t, 16U> key_bytes{};
    key_bytes.fill(0x44U);
    idf_cpp::sec::KeyAttributes attrs;
    attrs.set_type(idf_cpp::sec::KeyType::aes())
        .set_bits(128U)
        .set_usage(idf_cpp::sec::KeyUsage::Encrypt | idf_cpp::sec::KeyUsage::Decrypt)
        .set_algorithm(idf_cpp::sec::CipherAlg::Ctr);
    auto key_res = idf_cpp::sec::PsaKeyHandle::import_key(attrs, std::as_bytes(std::span{key_bytes}));
    if (!key_res.has_value()) {
        return false;
    }
    auto key = std::move(*key_res);

    auto *pt = static_cast<uint8_t *>(heap_caps_malloc(kSz, kInternalDmaCaps));
    auto *ct = static_cast<uint8_t *>(heap_caps_malloc(kSz, kInternalDmaCaps));
    auto *dec = static_cast<uint8_t *>(heap_caps_malloc(kSz, kInternalDmaCaps));
    if (pt == nullptr || ct == nullptr || dec == nullptr) {
        std::free(pt);
        std::free(ct);
        std::free(dec);
        return false;
    }
    std::memset(pt, 0xAA, kSz);
    std::memset(ct, 0, kSz);
    std::memset(dec, 0x22, kSz);

    bool ok = true;
    std::array<uint8_t, 16U> iv_bytes{};
    iv_bytes.fill(0xEEU);

    if (auto enc = idf_cpp::sec::CipherOperation::start_encrypt(key.view(), idf_cpp::sec::CipherAlg::Ctr);
        !enc.has_value() || !enc->set_iv(std::as_bytes(std::span{iv_bytes})).has_value()) {
        ok = false;
    } else {
        std::size_t out_off = 0U;
        for (std::size_t idx = 0U; idx < kSz; idx += kChunk) {
            const std::size_t len = (idx + kChunk > kSz) ? (kSz - idx) : kChunk;
            auto u = enc->update(as_bytes_view(pt + idx, len),
                                 as_writable_bytes_view(ct + out_off, kSz - out_off));
            if (!u.has_value()) {
                ok = false;
                break;
            }
            out_off += *u;
        }
        if (ok) {
            auto ef = enc->finish(as_writable_bytes_view(ct + out_off, kSz - out_off));
            ok = ef.has_value() && ((out_off + *ef) == kSz) &&
                 (std::memcmp(kExpectedCtrStream.data(), ct, kSz) == 0);
        }
    }

    if (ok) {
        iv_bytes.fill(0xEEU);
        if (auto dec_op = idf_cpp::sec::CipherOperation::start_decrypt(
                key.view(), idf_cpp::sec::CipherAlg::Ctr);
            !dec_op.has_value() || !dec_op->set_iv(std::as_bytes(std::span{iv_bytes})).has_value()) {
            ok = false;
        } else {
            std::size_t out_off = 0U;
            for (std::size_t idx = 0U; idx < kSz; idx += kChunk) {
                const std::size_t len = (idx + kChunk > kSz) ? (kSz - idx) : kChunk;
                auto u = dec_op->update(as_bytes_view(ct + idx, len),
                                        as_writable_bytes_view(dec + out_off, kSz - out_off));
                if (!u.has_value()) {
                    ok = false;
                    break;
                }
                out_off += *u;
            }
            if (ok) {
                auto df = dec_op->finish(as_writable_bytes_view(dec + out_off, kSz - out_off));
                ok = df.has_value() && ((out_off + *df) == kSz) &&
                     (std::memcmp(pt, dec, kSz) == 0);
            }
        }
    }

    std::free(pt);
    std::free(ct);
    std::free(dec);
    return ok;
#else
    return false;
#endif
}

void run_ctr_alignment_test(uint32_t in_caps, uint32_t out_caps) {
    constexpr std::size_t kSz = 6400U;
    constexpr std::size_t kAlignBytes = 64U;

    std::array<uint8_t, 16U> key_bytes{};
    std::array<uint8_t, 16U> iv_bytes{};
    key_bytes.fill(0x1EU);
    iv_bytes.fill(0x2FU);

    auto key = import_aes_key(
        key_bytes, idf_cpp::sec::KeyUsage::Encrypt | idf_cpp::sec::KeyUsage::Decrypt,
        idf_cpp::sec::CipherAlg::Ctr);

    uint8_t *plaintext = static_cast<uint8_t *>(heap_caps_malloc(kSz + kAlignBytes, in_caps));
    uint8_t *ciphertext = static_cast<uint8_t *>(heap_caps_malloc(kSz + kAlignBytes, out_caps));
    uint8_t *decrypted = static_cast<uint8_t *>(heap_caps_malloc(kSz, kInternalDmaCaps));
    TEST_ASSERT_NOT_NULL(plaintext);
    TEST_ASSERT_NOT_NULL(ciphertext);
    TEST_ASSERT_NOT_NULL(decrypted);
    std::memset(plaintext, 0x26, kSz + kAlignBytes);

    for (std::size_t off = 0U; off < kAlignBytes; ++off) {
        auto enc = idf_cpp::sec::CipherOperation::start_encrypt(key.view(), idf_cpp::sec::CipherAlg::Ctr);
        TEST_ASSERT_TRUE(enc.has_value());
        TEST_ASSERT_TRUE(enc->set_iv(std::as_bytes(std::span{iv_bytes})).has_value());

        std::size_t total = 0U;
        auto eu = enc->update(as_bytes_view(plaintext + off, kSz),
                              as_writable_bytes_view(ciphertext + off, kSz));
        TEST_ASSERT_TRUE(eu.has_value());
        total += *eu;
        auto ef = enc->finish(as_writable_bytes_view(ciphertext + off + total, kSz - total));
        TEST_ASSERT_TRUE(ef.has_value());
        total += *ef;
        TEST_ASSERT_EQUAL_size_t(kSz, total);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(kExpectedCtrAlign.data(), ciphertext + off, kSz);

        auto dec = idf_cpp::sec::CipherOperation::start_decrypt(key.view(), idf_cpp::sec::CipherAlg::Ctr);
        TEST_ASSERT_TRUE(dec.has_value());
        TEST_ASSERT_TRUE(dec->set_iv(std::as_bytes(std::span{iv_bytes})).has_value());

        total = 0U;
        auto du = dec->update(as_bytes_view(ciphertext + off, kSz),
                              as_writable_bytes_view(decrypted, kSz));
        TEST_ASSERT_TRUE(du.has_value());
        total += *du;
        auto df = dec->finish(as_writable_bytes_view(decrypted + total, kSz - total));
        TEST_ASSERT_TRUE(df.has_value());
        total += *df;
        TEST_ASSERT_EQUAL_size_t(kSz, total);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(plaintext, decrypted, kSz);
        if (((off + 1U) % 16U) == 0U) {
            vTaskDelay(1);
        }
    }

    std::free(plaintext);
    std::free(ciphertext);
    std::free(decrypted);
}

#endif // CONFIG_MBEDTLS_AES_C

} // namespace aes_vectors

TEST_CASE("PSA AES-ECB multipart [TC-055]", "[sec][S0][QEMU][aes][TC-055]") {
#if defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C)
    run_aes_cipher_multipart_roundtrip(
        idf_cpp::sec::CipherAlg::EcbNoPadding, kAesKey256, {}, 112U, 16U, 0x3AU);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_AES_C");
#endif
}

TEST_CASE("mbedtls CBC AES-256 test [TC-056]", "[sec][S0][QEMU][aes][TC-056]") {
#if defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C) && \
    defined(CONFIG_MBEDTLS_CIPHER_MODE_CBC) && (CONFIG_MBEDTLS_CIPHER_MODE_CBC)
    run_aes_cipher_multipart_roundtrip(
        idf_cpp::sec::CipherAlg::CbcNoPadding, kAesKey256, kAesIvSeed, 1600U, 1600U, 0x3AU,
        aes_vectors::kExpectedCbcEnd, kInternalDmaCaps);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_AES_C && CONFIG_MBEDTLS_CIPHER_MODE_CBC");
#endif
}

TEST_CASE("PSA AES-CBC multipart [TC-057]", "[sec][S0][QEMU][aes][TC-057]") {
#if defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C) && \
    defined(CONFIG_MBEDTLS_CIPHER_MODE_CBC) && (CONFIG_MBEDTLS_CIPHER_MODE_CBC)
    std::array<uint8_t, 16U> iv_3b{};
    iv_3b.fill(0x3BU);
    run_aes_cipher_multipart_roundtrip(
        idf_cpp::sec::CipherAlg::CbcNoPadding, kAesKey256, iv_3b, 112U, 16U, 0x3AU);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_AES_C && CONFIG_MBEDTLS_CIPHER_MODE_CBC");
#endif
}

TEST_CASE("PSA AES-CBC-PKCS7 multipart [TC-058]", "[sec][S0][QEMU][aes][TC-058]") {
#if defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C) && \
    defined(CONFIG_MBEDTLS_CIPHER_MODE_CBC) && (CONFIG_MBEDTLS_CIPHER_MODE_CBC)
    auto key = import_aes_key(
        kAesKey256, idf_cpp::sec::KeyUsage::Encrypt | idf_cpp::sec::KeyUsage::Decrypt,
        idf_cpp::sec::CipherAlg::CbcPkcs7);

    auto run_pkcs7 = [&](std::size_t sz, uint8_t fill_val, uint8_t iv_val,
                         std::size_t expected_ct_len) {
        std::array<uint8_t, 16U> iv_buf{};
        iv_buf.fill(iv_val);
        uint8_t *pt = static_cast<uint8_t *>(std::malloc(sz));
        uint8_t *ct = static_cast<uint8_t *>(std::malloc(sz + 16U));
        uint8_t *dec = static_cast<uint8_t *>(std::malloc(sz + 16U));
        TEST_ASSERT_NOT_NULL(pt);
        TEST_ASSERT_NOT_NULL(ct);
        TEST_ASSERT_NOT_NULL(dec);
        std::memset(pt, fill_val, sz);
        std::memset(ct, 0, sz + 16U);
        std::memset(dec, 0, sz + 16U);

        auto enc_op = idf_cpp::sec::CipherOperation::start_encrypt(
            key.view(), idf_cpp::sec::CipherAlg::CbcPkcs7);
        TEST_ASSERT_TRUE(enc_op.has_value());
        TEST_ASSERT_TRUE(enc_op->set_iv(std::as_bytes(std::span{iv_buf})).has_value());

        std::size_t total_ct = 0U;
        for (std::size_t off = 0U; off < sz; off += 16U) {
            const std::size_t part = (sz - off < 16U) ? (sz - off) : 16U;
            auto u = enc_op->update(as_bytes_view(pt + off, part),
                                    as_writable_bytes_view(ct + total_ct, sz + 16U - total_ct));
            TEST_ASSERT_TRUE(u.has_value());
            total_ct += *u;
        }
        auto ef = enc_op->finish(as_writable_bytes_view(ct + total_ct, sz + 16U - total_ct));
        TEST_ASSERT_TRUE(ef.has_value());
        total_ct += *ef;
        TEST_ASSERT_EQUAL_size_t(expected_ct_len, total_ct);

        auto dec_op = idf_cpp::sec::CipherOperation::start_decrypt(
            key.view(), idf_cpp::sec::CipherAlg::CbcPkcs7);
        TEST_ASSERT_TRUE(dec_op.has_value());
        TEST_ASSERT_TRUE(dec_op->set_iv(std::as_bytes(std::span{iv_buf})).has_value());

        std::size_t total_dec = 0U;
        for (std::size_t off = 0U; off < total_ct; off += 16U) {
            const std::size_t part = (total_ct - off < 16U) ? (total_ct - off) : 16U;
            auto u = dec_op->update(as_bytes_view(ct + off, part),
                                    as_writable_bytes_view(dec + total_dec, sz + 16U - total_dec));
            TEST_ASSERT_TRUE(u.has_value());
            total_dec += *u;
        }
        auto df = dec_op->finish(as_writable_bytes_view(dec + total_dec, sz + 16U - total_dec));
        TEST_ASSERT_TRUE(df.has_value());
        total_dec += *df;
        TEST_ASSERT_EQUAL_size_t(sz, total_dec);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(pt, dec, sz);

        std::free(pt);
        std::free(ct);
        std::free(dec);
    };

    run_pkcs7(112U, 0x3AU, 0x3CU, 128U);
    run_pkcs7(123U, 0x3BU, 0x3DU, 128U);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_AES_C && CONFIG_MBEDTLS_CIPHER_MODE_CBC");
#endif
}

TEST_CASE("mbedtls CBC AES-256 DMA buffer align test [TC-059]", "[sec][S0][QEMU][aes][TC-059]") {
#if defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C) && \
    defined(CONFIG_MBEDTLS_CIPHER_MODE_CBC) && (CONFIG_MBEDTLS_CIPHER_MODE_CBC)
    constexpr std::size_t kAlignedSz = (2U * LLDESC_MAX_NUM_PER_DESC) & ~std::size_t{15U};
    run_aes_cipher_multipart_roundtrip(
        idf_cpp::sec::CipherAlg::CbcNoPadding, kAesKey256, kAesIvSeed, kAlignedSz, kAlignedSz, 0x3AU,
        aes_vectors::kExpectedCbcAlignEnd, kInternalDmaCaps);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_AES_C && CONFIG_MBEDTLS_CIPHER_MODE_CBC");
#endif
}

TEST_CASE("mbedtls CTR AES-256 test [TC-060]", "[sec][S0][QEMU][aes][TC-060]") {
#if defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C) && \
    defined(CONFIG_MBEDTLS_CIPHER_MODE_CTR) && (CONFIG_MBEDTLS_CIPHER_MODE_CTR)
    run_aes_cipher_multipart_roundtrip(
        idf_cpp::sec::CipherAlg::Ctr, kAesKey256, kAesIvSeed, 1000U, 1000U, 0x3AU,
        aes_vectors::kExpectedCtrEnd, kInternalDmaCaps);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_AES_C && CONFIG_MBEDTLS_CIPHER_MODE_CTR");
#endif
}

TEST_CASE("PSA AES-CTR multipart [TC-061]", "[sec][S0][QEMU][aes][TC-061]") {
#if defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C) && \
    defined(CONFIG_MBEDTLS_CIPHER_MODE_CTR) && (CONFIG_MBEDTLS_CIPHER_MODE_CTR)
    std::array<uint8_t, 16U> iv_3b{};
    iv_3b.fill(0x3BU);
    run_aes_cipher_multipart_roundtrip(
        idf_cpp::sec::CipherAlg::Ctr, kAesKey256, iv_3b, 100U, 8U, 0x3AU);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_AES_C && CONFIG_MBEDTLS_CIPHER_MODE_CTR");
#endif
}

TEST_CASE("mbedtls OFB AES-256 test [TC-062]", "[sec][S0][QEMU][aes][TC-062]") {
#if defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C) && \
    defined(CONFIG_MBEDTLS_CIPHER_MODE_OFB) && (CONFIG_MBEDTLS_CIPHER_MODE_OFB)
    run_aes_cipher_multipart_roundtrip(
        idf_cpp::sec::CipherAlg::Ofb, kAesKey256, kAesIvSeed, 1000U, 1000U, 0x3AU,
        aes_vectors::kExpectedOfbEnd, kInternalDmaCaps);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_AES_C && CONFIG_MBEDTLS_CIPHER_MODE_OFB");
#endif
}

TEST_CASE("PSA AES-OFB multipart [TC-063]", "[sec][S0][QEMU][aes][TC-063]") {
#if defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C) && \
    defined(CONFIG_MBEDTLS_CIPHER_MODE_OFB) && (CONFIG_MBEDTLS_CIPHER_MODE_OFB)
    std::array<uint8_t, 16U> iv_3b{};
    iv_3b.fill(0x3BU);
    run_aes_cipher_multipart_roundtrip(
        idf_cpp::sec::CipherAlg::Ofb, kAesKey256, iv_3b, 100U, 8U, 0x3AU);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_AES_C && CONFIG_MBEDTLS_CIPHER_MODE_OFB");
#endif
}

TEST_CASE("mbedtls CFB-128 AES-256 test [TC-064]", "[sec][S0][QEMU][aes][TC-064]") {
#if defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C) && \
    defined(CONFIG_MBEDTLS_CIPHER_MODE_CFB) && (CONFIG_MBEDTLS_CIPHER_MODE_CFB)
    run_aes_cipher_multipart_roundtrip(
        idf_cpp::sec::CipherAlg::Cfb, kAesKey256, kAesIvSeed, 1000U, 1000U, 0x3AU,
        aes_vectors::kExpectedCfb128End, kInternalDmaCaps);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_AES_C && CONFIG_MBEDTLS_CIPHER_MODE_CFB");
#endif
}

TEST_CASE("mbedtls CTR stream test [TC-065]", "[sec][S0][QEMU][aes][TC-065]") {
#if defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C) && \
    defined(CONFIG_MBEDTLS_CIPHER_MODE_CTR) && (CONFIG_MBEDTLS_CIPHER_MODE_CTR)
    aes_vectors::run_stream_sweep(idf_cpp::sec::CipherAlg::Ctr, aes_vectors::kExpectedCtrStream, 999U, 0U);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_AES_C && CONFIG_MBEDTLS_CIPHER_MODE_CTR");
#endif
}

TEST_CASE("mbedtls OFB stream test [TC-066]", "[sec][S0][QEMU][aes][TC-066]") {
#if defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C) && \
    defined(CONFIG_MBEDTLS_CIPHER_MODE_OFB) && (CONFIG_MBEDTLS_CIPHER_MODE_OFB)
    aes_vectors::run_stream_sweep(idf_cpp::sec::CipherAlg::Ofb, aes_vectors::kExpectedOfbStream, 999U, 0U);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_AES_C && CONFIG_MBEDTLS_CIPHER_MODE_OFB");
#endif
}

TEST_CASE("PSA AES-CFB multipart [TC-067]", "[sec][S0][QEMU][aes][TC-067]") {
#if defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C) && \
    defined(CONFIG_MBEDTLS_CIPHER_MODE_CFB) && (CONFIG_MBEDTLS_CIPHER_MODE_CFB)
    std::array<uint8_t, 16U> iv_3b{};
    iv_3b.fill(0x3BU);
    run_aes_cipher_multipart_roundtrip(
        idf_cpp::sec::CipherAlg::Cfb, kAesKey256, iv_3b, 100U, 8U, 0x3AU);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_AES_C && CONFIG_MBEDTLS_CIPHER_MODE_CFB");
#endif
}

TEST_CASE("mbedtls CFB128 stream test [TC-068]", "[sec][S0][QEMU][aes][TC-068]") {
#if defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C) && \
    defined(CONFIG_MBEDTLS_CIPHER_MODE_CFB) && (CONFIG_MBEDTLS_CIPHER_MODE_CFB)
    aes_vectors::run_stream_sweep(
        idf_cpp::sec::CipherAlg::Cfb, aes_vectors::kExpectedCfb128Stream, 1000U, 17U);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_AES_C && CONFIG_MBEDTLS_CIPHER_MODE_CFB");
#endif
}

TEST_CASE("mbedtls CTR, input buf = output buf [TC-069]", "[sec][S0][QEMU][aes][TC-069]") {
#if defined(CONFIG_MBEDTLS_HARDWARE_AES) && (CONFIG_MBEDTLS_HARDWARE_AES) && \
    defined(CONFIG_MBEDTLS_CIPHER_MODE_CTR) && (CONFIG_MBEDTLS_CIPHER_MODE_CTR)
    constexpr std::size_t kSz = 1000U;
    auto key = import_aes_key(
        kAesKey256, idf_cpp::sec::KeyUsage::Encrypt | idf_cpp::sec::KeyUsage::Decrypt,
        idf_cpp::sec::CipherAlg::Ctr);
    uint8_t *buf = static_cast<uint8_t *>(heap_caps_malloc(kSz, kInternalDmaCaps));
    TEST_ASSERT_NOT_NULL(buf);
    std::memset(buf, 0x3A, kSz);

    auto enc = idf_cpp::sec::CipherOperation::start_encrypt(key.view(), idf_cpp::sec::CipherAlg::Ctr);
    TEST_ASSERT_TRUE(enc.has_value());
    TEST_ASSERT_TRUE(enc->set_iv(std::as_bytes(std::span{kAesIvSeed})).has_value());
    std::size_t total = 0U;
    auto eu = enc->update(as_bytes_view(buf, kSz), as_writable_bytes_view(buf, kSz));
    TEST_ASSERT_TRUE(eu.has_value());
    total += *eu;
    auto ef = enc->finish(as_writable_bytes_view(buf + total, kSz - total));
    TEST_ASSERT_TRUE(ef.has_value());
    total += *ef;
    TEST_ASSERT_EQUAL_size_t(kSz, total);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(aes_vectors::kExpectedCtrEnd.data(), buf + kSz - 32U, 32U);

    auto dec = idf_cpp::sec::CipherOperation::start_decrypt(key.view(), idf_cpp::sec::CipherAlg::Ctr);
    TEST_ASSERT_TRUE(dec.has_value());
    TEST_ASSERT_TRUE(dec->set_iv(std::as_bytes(std::span{kAesIvSeed})).has_value());
    total = 0U;
    auto du = dec->update(as_bytes_view(buf, kSz), as_writable_bytes_view(buf, kSz));
    TEST_ASSERT_TRUE(du.has_value());
    total += *du;
    auto df = dec->finish(as_writable_bytes_view(buf + total, kSz - total));
    TEST_ASSERT_TRUE(df.has_value());
    total += *df;
    TEST_ASSERT_EQUAL_size_t(kSz, total);
    for (std::size_t i = 0U; i < kSz; ++i) {
        TEST_ASSERT_EQUAL_HEX8(0x3AU, buf[i]);
    }
    std::free(buf);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_HARDWARE_AES && CONFIG_MBEDTLS_CIPHER_MODE_CTR");
#endif
}

TEST_CASE("mbedtls OFB, chained DMA descriptors [TC-070]", "[sec][S0][QEMU][aes][TC-070]") {
#if defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C) && \
    defined(CONFIG_MBEDTLS_CIPHER_MODE_OFB) && (CONFIG_MBEDTLS_CIPHER_MODE_OFB)
    run_aes_cipher_multipart_roundtrip(
        idf_cpp::sec::CipherAlg::Ofb, kAesKey256, kAesIvSeed, 6000U, 6000U, 0x3AU,
        aes_vectors::kExpectedOfbChainedEnd, kInternalDmaCaps);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_AES_C && CONFIG_MBEDTLS_CIPHER_MODE_OFB");
#endif
}

TEST_CASE("mbedtls AES internal mem alignment tests [TC-071]", "[sec][S0][QEMU][aes][TC-071]") {
#if defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C) && \
    defined(CONFIG_MBEDTLS_CIPHER_MODE_CTR) && (CONFIG_MBEDTLS_CIPHER_MODE_CTR)
    aes_vectors::run_ctr_alignment_test(kInternalDmaCaps, kInternalDmaCaps);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_AES_C && CONFIG_MBEDTLS_CIPHER_MODE_CTR");
#endif
}

TEST_CASE("mbedtls AES PSRAM tests [TC-072]", "[sec][S0][aes][psram][TC-072]") {
#if defined(CONFIG_SPIRAM_USE_MALLOC) && (CONFIG_SPIRAM_USE_MALLOC) && \
    defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C) && \
    defined(CONFIG_MBEDTLS_CIPHER_MODE_CTR) && (CONFIG_MBEDTLS_CIPHER_MODE_CTR)
    constexpr uint32_t kPsramCaps = MALLOC_CAP_8BIT | MALLOC_CAP_SPIRAM;
    aes_vectors::run_ctr_alignment_test(kInternalDmaCaps, kPsramCaps);
    aes_vectors::run_ctr_alignment_test(kPsramCaps, kInternalDmaCaps);
    aes_vectors::run_ctr_alignment_test(kPsramCaps, kPsramCaps);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_SPIRAM_USE_MALLOC");
#endif
}

TEST_CASE("mbedtls AES external flash tests [TC-073]", "[sec][S0][aes][psram][TC-073]") {
#if defined(CONFIG_SPIRAM_USE_MALLOC) && (CONFIG_SPIRAM_USE_MALLOC) && \
    defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C) && \
    defined(CONFIG_MBEDTLS_CIPHER_MODE_CTR) && (CONFIG_MBEDTLS_CIPHER_MODE_CTR)
    constexpr std::array<uint8_t, 32U> kFlashSample = {
        0xf7, 0xe6, 0x6b, 0x8d, 0x2e, 0xbf, 0x88, 0xd6,
        0xb0, 0x77, 0xdf, 0x72, 0xbf, 0xa8, 0x00, 0x55,
        0xd5, 0xd1, 0x49, 0xa3, 0x2c, 0x0c, 0xfe, 0xdb,
        0x17, 0x37, 0xa4, 0x1d, 0x70, 0x6b, 0x99, 0xf5,
    };
    std::array<uint8_t, 16U> key_bytes{};
    std::array<uint8_t, 16U> iv_bytes{};
    key_bytes.fill(0x1EU);
    iv_bytes.fill(0x2FU);
    auto key = import_aes_key(
        key_bytes, idf_cpp::sec::KeyUsage::Encrypt | idf_cpp::sec::KeyUsage::Decrypt,
        idf_cpp::sec::CipherAlg::Ctr);
    constexpr uint32_t kPsramCaps = MALLOC_CAP_8BIT | MALLOC_CAP_SPIRAM;
    uint8_t *ct = static_cast<uint8_t *>(heap_caps_malloc(kFlashSample.size(), kPsramCaps));
    uint8_t *dec = static_cast<uint8_t *>(heap_caps_malloc(kFlashSample.size(), kInternalDmaCaps));
    TEST_ASSERT_NOT_NULL(ct);
    TEST_ASSERT_NOT_NULL(dec);
    auto enc = idf_cpp::sec::CipherOperation::start_encrypt(key.view(), idf_cpp::sec::CipherAlg::Ctr);
    TEST_ASSERT_TRUE(enc.has_value());
    TEST_ASSERT_TRUE(enc->set_iv(std::as_bytes(std::span{iv_bytes})).has_value());
    auto eu = enc->update(std::as_bytes(std::span{kFlashSample}),
                          as_writable_bytes_view(ct, kFlashSample.size()));
    TEST_ASSERT_TRUE(eu.has_value());
    TEST_ASSERT_TRUE(enc->finish({}).has_value());
    auto dec_op = idf_cpp::sec::CipherOperation::start_decrypt(key.view(), idf_cpp::sec::CipherAlg::Ctr);
    TEST_ASSERT_TRUE(dec_op.has_value());
    TEST_ASSERT_TRUE(dec_op->set_iv(std::as_bytes(std::span{iv_bytes})).has_value());
    auto du = dec_op->update(as_bytes_view(ct, kFlashSample.size()),
                             as_writable_bytes_view(dec, kFlashSample.size()));
    TEST_ASSERT_TRUE(du.has_value());
    TEST_ASSERT_TRUE(dec_op->finish({}).has_value());
    TEST_ASSERT_EQUAL_HEX8_ARRAY(kFlashSample.data(), dec, kFlashSample.size());
    std::free(ct);
    std::free(dec);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_SPIRAM_USE_MALLOC");
#endif
}

TEST_CASE("mbedtls AES stack in RTC RAM [TC-074]", "[sec][S0][aes][rtc][TC-074]") {
#if defined(CONFIG_ESP_SYSTEM_RTC_FAST_MEM_AS_HEAP_DEPCHECK) && \
    (CONFIG_ESP_SYSTEM_RTC_FAST_MEM_AS_HEAP_DEPCHECK) &&       \
    (!defined(CONFIG_IDF_TARGET_ESP32H2) || !(CONFIG_IDF_TARGET_ESP32H2)) && \
    defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C) && \
    defined(CONFIG_MBEDTLS_CIPHER_MODE_CTR) && (CONFIG_MBEDTLS_CIPHER_MODE_CTR)
    struct RtcTaskParam {
        SemaphoreHandle_t done{nullptr};
        std::atomic<bool> ok{false};
    };
    static StaticTask_t s_rtc_task;
    constexpr std::size_t kStackSize = 3072U;
    uint8_t *rtc_stack = static_cast<uint8_t *>(heap_caps_calloc(kStackSize, 1U, MALLOC_CAP_RTCRAM));
    TEST_ASSERT_NOT_NULL(rtc_stack);
    TEST_ASSERT_TRUE(esp_ptr_in_rtc_dram_fast(rtc_stack));

    RtcTaskParam param{xSemaphoreCreateBinary()};
    TEST_ASSERT_NOT_NULL(param.done);

    auto task_fn = +[](void *arg) {
        auto *p = static_cast<RtcTaskParam *>(arg);
        p->ok.store(aes_vectors::run_ctr_stream_check_no_assert(), std::memory_order_release);
        xSemaphoreGive(p->done);
        vTaskDelete(nullptr);
    };
    TEST_ASSERT_NOT_NULL(xTaskCreateStatic(
        task_fn, "aes_rtc_task", kStackSize, &param, 3, rtc_stack, &s_rtc_task));
    TEST_ASSERT_TRUE(xSemaphoreTake(param.done, pdMS_TO_TICKS(10000)));
    TEST_ASSERT_TRUE(param.ok.load(std::memory_order_acquire));
    vTaskDelay(pdMS_TO_TICKS(200));
    std::free(rtc_stack);
    vSemaphoreDelete(param.done);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_ESP_SYSTEM_RTC_FAST_MEM_AS_HEAP_DEPCHECK");
#endif
}

TEST_CASE("mbedtls AES stack in PSRAM [TC-075]", "[sec][S0][aes][psram][TC-075]") {
#if defined(CONFIG_FREERTOS_TASK_CREATE_ALLOW_EXT_MEM) && \
    (CONFIG_FREERTOS_TASK_CREATE_ALLOW_EXT_MEM) &&         \
    defined(CONFIG_SPIRAM_USE_MALLOC) && (CONFIG_SPIRAM_USE_MALLOC) && \
    defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C) && \
    defined(CONFIG_MBEDTLS_CIPHER_MODE_CTR) && (CONFIG_MBEDTLS_CIPHER_MODE_CTR)
    struct PsramTaskParam {
        SemaphoreHandle_t done{nullptr};
        std::atomic<bool> ok{false};
    };
    static StaticTask_t s_psram_task;
    constexpr std::size_t kStackSize = 3072U;
    uint8_t *psram_stack = static_cast<uint8_t *>(
        heap_caps_calloc(kStackSize, 1U, MALLOC_CAP_8BIT | MALLOC_CAP_SPIRAM));
    TEST_ASSERT_NOT_NULL(psram_stack);
    TEST_ASSERT_TRUE(esp_ptr_external_ram(psram_stack));

    PsramTaskParam param{xSemaphoreCreateBinary()};
    TEST_ASSERT_NOT_NULL(param.done);

    auto task_fn = +[](void *arg) {
        auto *p = static_cast<PsramTaskParam *>(arg);
        p->ok.store(aes_vectors::run_ctr_stream_check_no_assert(), std::memory_order_release);
        xSemaphoreGive(p->done);
        vTaskDelete(nullptr);
    };
    TEST_ASSERT_NOT_NULL(xTaskCreateStatic(
        task_fn, "aes_psram_task", kStackSize, &param, 3, psram_stack, &s_psram_task));
    TEST_ASSERT_TRUE(xSemaphoreTake(param.done, pdMS_TO_TICKS(10000)));
    TEST_ASSERT_TRUE(param.ok.load(std::memory_order_acquire));
    vTaskDelay(pdMS_TO_TICKS(200));
    std::free(psram_stack);
    vSemaphoreDelete(param.done);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_FREERTOS_TASK_CREATE_ALLOW_EXT_MEM && CONFIG_SPIRAM_USE_MALLOC");
#endif
}

TEST_CASE("PSA AES-CBC-192 [TC-076]", "[sec][S0][QEMU][aes][TC-076]") {
#if defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C) && \
    defined(CONFIG_MBEDTLS_CIPHER_MODE_CBC) && (CONFIG_MBEDTLS_CIPHER_MODE_CBC)
    static constexpr std::array<uint8_t, 24U> kKey192 = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    };
    run_aes_cipher_multipart_roundtrip(
        idf_cpp::sec::CipherAlg::CbcNoPadding, kKey192, kAesIvSeed, 1008U, 1008U, 0x3AU,
        aes_vectors::kExpectedCbc192End);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_AES_C && CONFIG_MBEDTLS_CIPHER_MODE_CBC");
#endif
}

// ===========================================================================
// Part 4: PSA AES-GCM & Concurrency Tests (TC-077 .. TC-087)
// ===========================================================================

namespace gcm_vectors {

void run_gcm_roundtrip_check(std::span<const uint8_t> key_bytes,
                             std::span<const uint8_t> iv,
                             std::span<const uint8_t> aad,
                             std::span<const uint8_t> pt,
                             std::size_t tag_len,
                             std::span<const uint8_t> expected_last_block,
                             std::span<const uint8_t> expected_tag) noexcept {
    const auto alg = idf_cpp::sec::AeadAlg::gcm().with_tag_length(tag_len);
    auto key = import_aes_key(
        key_bytes, idf_cpp::sec::KeyUsage::Encrypt | idf_cpp::sec::KeyUsage::Decrypt, alg);

    auto *ct = static_cast<uint8_t *>(
        heap_caps_malloc(pt.size() + 16U, MALLOC_CAP_DMA | MALLOC_CAP_8BIT | MALLOC_CAP_INTERNAL));
    auto *dec = static_cast<uint8_t *>(
        heap_caps_malloc(pt.size() + 16U, MALLOC_CAP_DMA | MALLOC_CAP_8BIT | MALLOC_CAP_INTERNAL));
    TEST_ASSERT_NOT_NULL(ct);
    TEST_ASSERT_NOT_NULL(dec);
    std::memset(ct, 0, pt.size() + 16U);
    std::memset(dec, 0, pt.size() + 16U);

    std::array<uint8_t, 16U> tag{};
    {
        auto enc_res = idf_cpp::sec::AeadOperation::start_encrypt(key.view(), alg);
        TEST_ASSERT_TRUE(enc_res.has_value());
        auto enc = std::move(*enc_res);

        TEST_ASSERT_TRUE(enc.set_nonce(as_bytes_view(iv.data(), iv.size())).has_value());
        TEST_ASSERT_TRUE(
            enc.update_ad(aad.empty() ? std::span<const std::byte>{}
                                      : as_bytes_view(aad.data(), aad.size()))
                .has_value());

        std::size_t ct_written = 0U;
        if (!pt.empty()) {
            auto u = enc.update(as_bytes_view(pt.data(), pt.size()),
                                as_writable_bytes_view(ct, pt.size() + 16U));
            TEST_ASSERT_TRUE(u.has_value());
            ct_written += *u;
        }
        auto fin = enc.finish(
            as_writable_bytes_view(ct + ct_written, pt.size() + 16U - ct_written),
            as_writable_bytes_view(tag.data(), tag_len));
        TEST_ASSERT_TRUE(fin.has_value());
        ct_written += fin->ciphertext_length;
        TEST_ASSERT_EQUAL(pt.size(), ct_written);
        TEST_ASSERT_EQUAL(tag_len, fin->tag_length);
    }

    const std::size_t tail_len = expected_last_block.size();
    TEST_ASSERT_TRUE(pt.size() >= tail_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected_last_block.data(), ct + (pt.size() - tail_len), tail_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected_tag.data(), tag.data(), tag_len);

    {
        auto dec_res = idf_cpp::sec::AeadOperation::start_decrypt(key.view(), alg);
        TEST_ASSERT_TRUE(dec_res.has_value());
        auto dec_op = std::move(*dec_res);

        TEST_ASSERT_TRUE(dec_op.set_nonce(as_bytes_view(iv.data(), iv.size())).has_value());
        TEST_ASSERT_TRUE(
            dec_op
                .update_ad(aad.empty() ? std::span<const std::byte>{}
                                       : as_bytes_view(aad.data(), aad.size()))
                .has_value());

        std::size_t dec_written = 0U;
        if (!pt.empty()) {
            auto u = dec_op.update(as_bytes_view(ct, pt.size()),
                                   as_writable_bytes_view(dec, pt.size() + 16U));
            TEST_ASSERT_TRUE(u.has_value());
            dec_written += *u;
        }
        auto ver = dec_op.verify(
            as_writable_bytes_view(dec + dec_written, pt.size() + 16U - dec_written),
            as_bytes_view(tag.data(), tag_len));
        TEST_ASSERT_TRUE(ver.has_value());
        dec_written += *ver;
        TEST_ASSERT_EQUAL(pt.size(), dec_written);
    }
    TEST_ASSERT_EQUAL_HEX8_ARRAY(pt.data(), dec, pt.size());

    // Tampered tag must fail verification
    tag[0] ^= 0x01U;
    {
        auto bad_res = idf_cpp::sec::AeadOperation::start_decrypt(key.view(), alg);
        TEST_ASSERT_TRUE(bad_res.has_value());
        auto bad_op = std::move(*bad_res);
        TEST_ASSERT_TRUE(bad_op.set_nonce(as_bytes_view(iv.data(), iv.size())).has_value());
        TEST_ASSERT_TRUE(
            bad_op
                .update_ad(aad.empty() ? std::span<const std::byte>{}
                                       : as_bytes_view(aad.data(), aad.size()))
                .has_value());
        std::size_t dec_written = 0U;
        if (!pt.empty()) {
            auto u = bad_op.update(as_bytes_view(ct, pt.size()),
                                   as_writable_bytes_view(dec, pt.size() + 16U));
            TEST_ASSERT_TRUE(u.has_value());
            dec_written += *u;
        }
        auto ver = bad_op.verify(
            as_writable_bytes_view(dec + dec_written, pt.size() + 16U - dec_written),
            as_bytes_view(tag.data(), tag_len));
        TEST_ASSERT_FALSE(ver.has_value());
        TEST_ASSERT_EQUAL(static_cast<int32_t>(idf_cpp::sec::PsaCode::InvalidSignature),
                          static_cast<int32_t>(ver.error().code()));
    }

    std::free(ct);
    std::free(dec);
}

} // namespace gcm_vectors

TEST_CASE("PSA AES-128-GCM stream chunk sweep [TC-077]", "[sec][S0][QEMU][gcm][TC-077]") {
#if defined(CONFIG_MBEDTLS_GCM_C) && (CONFIG_MBEDTLS_GCM_C) && \
    defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C)
    constexpr std::size_t kSz = 100U;
    static constexpr std::array<uint8_t, kSz> kExpectedCipher = {
        0x03, 0x92, 0x13, 0x49, 0x1f, 0x1f, 0x24, 0x41,
        0xe8, 0xeb, 0x89, 0x47, 0x50, 0x0a, 0xce, 0xa3,
        0xc7, 0x1c, 0x10, 0x70, 0xb0, 0x89, 0x82, 0x5e,
        0x0f, 0x4a, 0x23, 0xee, 0xd2, 0xfc, 0xff, 0x45,
        0x61, 0x4c, 0xd1, 0xfb, 0x6d, 0xe2, 0xbe, 0x67,
        0x6f, 0x94, 0x72, 0xa3, 0xe7, 0x04, 0x99, 0xb3,
        0x4a, 0x46, 0xf9, 0x2b, 0xaf, 0xac, 0xa9, 0x0e,
        0x43, 0x7e, 0x8b, 0xc4, 0xbf, 0x49, 0xa4, 0x83,
        0x9c, 0x31, 0x11, 0x1c, 0x09, 0xac, 0x90, 0xdf,
        0x00, 0x34, 0x08, 0xe5, 0x70, 0xa3, 0x7e, 0x4b,
        0x36, 0x48, 0x5a, 0x3f, 0x28, 0xc7, 0x1c, 0xd9,
        0x1b, 0x1b, 0x49, 0x96, 0xe9, 0x7c, 0xea, 0x54,
        0x7c, 0x71, 0x29, 0x0d,
    };
    static constexpr std::array<uint8_t, 16U> kExpectedTag = {
        0x35, 0x1c, 0x21, 0xc6, 0xbc, 0x6b, 0x18, 0x52,
        0x90, 0xe1, 0xf2, 0x5b, 0xe1, 0xf6, 0x15, 0xee,
    };

    std::array<uint8_t, 16U> key_bytes{};
    std::array<uint8_t, 16U> nonce{};
    key_bytes.fill(0x56U);
    nonce.fill(0x89U);

    auto key = import_aes_key(
        key_bytes, idf_cpp::sec::KeyUsage::Encrypt | idf_cpp::sec::KeyUsage::Decrypt,
        idf_cpp::sec::AeadAlg::gcm());

    auto *pt = static_cast<uint8_t *>(
        heap_caps_malloc(kSz, MALLOC_CAP_DMA | MALLOC_CAP_8BIT | MALLOC_CAP_INTERNAL));
    auto *ct = static_cast<uint8_t *>(
        heap_caps_malloc(kSz + 16U, MALLOC_CAP_DMA | MALLOC_CAP_8BIT | MALLOC_CAP_INTERNAL));
    auto *dec = static_cast<uint8_t *>(
        heap_caps_malloc(kSz + 16U, MALLOC_CAP_DMA | MALLOC_CAP_8BIT | MALLOC_CAP_INTERNAL));
    TEST_ASSERT_NOT_NULL(pt);
    TEST_ASSERT_NOT_NULL(ct);
    TEST_ASSERT_NOT_NULL(dec);
    std::memset(pt, 0xAB, kSz);

    for (std::size_t chunk = 16U; chunk < kSz; chunk += 16U) {
        std::memset(ct, 0, kSz + 16U);
        std::memset(dec, 0, kSz + 16U);
        std::array<uint8_t, 16U> tag{};

        {
            auto enc_res = idf_cpp::sec::AeadOperation::start_encrypt(key.view(), idf_cpp::sec::AeadAlg::gcm());
            TEST_ASSERT_TRUE(enc_res.has_value());
            auto enc = std::move(*enc_res);
            TEST_ASSERT_TRUE(enc.set_nonce(as_bytes_view(nonce.data(), nonce.size())).has_value());
            TEST_ASSERT_TRUE(enc.update_ad(std::span<const std::byte>{}).has_value());

            std::size_t total_out = 0U;
            for (std::size_t idx = 0U; idx < kSz; idx += chunk) {
                const std::size_t len = (idx + chunk > kSz) ? (kSz - idx) : chunk;
                auto u = enc.update(as_bytes_view(pt + idx, len),
                                    as_writable_bytes_view(ct + total_out, kSz + 16U - total_out));
                TEST_ASSERT_TRUE(u.has_value());
                total_out += *u;
            }
            auto fin = enc.finish(as_writable_bytes_view(ct + total_out, kSz + 16U - total_out),
                                  as_writable_bytes_view(tag.data(), tag.size()));
            TEST_ASSERT_TRUE(fin.has_value());
            total_out += fin->ciphertext_length;
            TEST_ASSERT_EQUAL(kSz, total_out);
            TEST_ASSERT_EQUAL(16U, fin->tag_length);
        }

        TEST_ASSERT_EQUAL_HEX8_ARRAY(kExpectedCipher.data(), ct, kSz);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(kExpectedTag.data(), tag.data(), 16U);

        {
            auto dec_res = idf_cpp::sec::AeadOperation::start_decrypt(key.view(), idf_cpp::sec::AeadAlg::gcm());
            TEST_ASSERT_TRUE(dec_res.has_value());
            auto dec_op = std::move(*dec_res);
            TEST_ASSERT_TRUE(dec_op.set_nonce(as_bytes_view(nonce.data(), nonce.size())).has_value());
            TEST_ASSERT_TRUE(dec_op.update_ad(std::span<const std::byte>{}).has_value());

            std::size_t total_out = 0U;
            for (std::size_t idx = 0U; idx < kSz; idx += chunk) {
                const std::size_t len = (idx + chunk > kSz) ? (kSz - idx) : chunk;
                auto u = dec_op.update(as_bytes_view(ct + idx, len),
                                       as_writable_bytes_view(dec + total_out, kSz + 16U - total_out));
                TEST_ASSERT_TRUE(u.has_value());
                total_out += *u;
            }
            auto ver = dec_op.verify(as_writable_bytes_view(dec + total_out, kSz + 16U - total_out),
                                     as_bytes_view(tag.data(), tag.size()));
            TEST_ASSERT_TRUE(ver.has_value());
            total_out += *ver;
            TEST_ASSERT_EQUAL(kSz, total_out);
        }
        TEST_ASSERT_EQUAL_HEX8_ARRAY(pt, dec, kSz);
    }

    std::free(pt);
    std::free(ct);
    std::free(dec);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_GCM_C && CONFIG_MBEDTLS_AES_C");
#endif
}

TEST_CASE("PSA AES-128-GCM plaintext lengths 10..12345 [TC-078]", "[sec][S0][QEMU][gcm][TC-078]") {
#if defined(CONFIG_MBEDTLS_GCM_C) && (CONFIG_MBEDTLS_GCM_C) && \
    defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C)
    static constexpr std::array<std::size_t, 5U> kLengths = {10U, 16U, 500U, 5000U, 12345U};
    static constexpr std::array<std::array<uint8_t, 16U>, 5U> kExpectedLastBlock = {{
        {0x37, 0x99, 0x4b, 0x16, 0x5f, 0x8d, 0x27, 0xb1, 0x60, 0x72, 0, 0, 0, 0, 0, 0},
        {0x37, 0x99, 0x4b, 0x16, 0x5f, 0x8d, 0x27, 0xb1, 0x60, 0x72, 0x9a, 0x81, 0x8d, 0x3c, 0x69, 0x66},
        {0x9d, 0x7a, 0xac, 0x84, 0xe3, 0x70, 0x43, 0x0f, 0xa7, 0x83, 0x43, 0xc9, 0x04, 0xf8, 0x7d, 0x48},
        {0xee, 0xfd, 0xab, 0x2a, 0x09, 0x44, 0x41, 0x6a, 0x91, 0xb0, 0x74, 0x24, 0xee, 0x35, 0xb1, 0x39},
        {0x51, 0xf7, 0x1f, 0x67, 0x1a, 0x4a, 0x12, 0x37, 0x60, 0x3b, 0x68, 0x01, 0x20, 0x4f, 0xf3, 0xd9},
    }};
    static constexpr std::array<std::array<uint8_t, 16U>, 5U> kExpectedTag = {{
        {0x06, 0x4f, 0xb5, 0x91, 0x12, 0x24, 0xb4, 0x24, 0x0b, 0xc2, 0x85, 0x59, 0x6a, 0x7c, 0x1f, 0xc9},
        {0x45, 0xc2, 0xa8, 0xfe, 0xff, 0x49, 0x1f, 0x45, 0x8e, 0x29, 0x74, 0x41, 0xed, 0x9b, 0x54, 0x28},
        {0xe1, 0xf9, 0x40, 0xfa, 0x29, 0x6f, 0x30, 0xae, 0xb6, 0x9b, 0x33, 0xdb, 0x8a, 0xf9, 0x70, 0xc4},
        {0x22, 0xe1, 0x22, 0x34, 0x0c, 0x91, 0x0b, 0xcf, 0xa3, 0x42, 0xe0, 0x48, 0xe6, 0xfe, 0x2e, 0x28},
        {0xfb, 0xfe, 0x5a, 0xed, 0x26, 0x5c, 0x5e, 0x66, 0x4e, 0xb2, 0x48, 0xce, 0xe9, 0x88, 0x1c, 0xe0},
    }};

    std::array<uint8_t, 16U> key{};
    std::array<uint8_t, 16U> iv{};
    std::array<uint8_t, 30U> aad{};
    key.fill(0x27U);
    iv.fill(0xB1U);
    aad.fill(0x90U);

    for (std::size_t i = 0U; i < kLengths.size(); ++i) {
        const std::size_t pt_len = kLengths[i];
        auto *pt = static_cast<uint8_t *>(
            heap_caps_malloc(pt_len, MALLOC_CAP_DMA | MALLOC_CAP_8BIT | MALLOC_CAP_INTERNAL));
        TEST_ASSERT_NOT_NULL(pt);
        std::memset(pt, 0x36, pt_len);

        const std::size_t tail_len = (pt_len < 16U) ? pt_len : 16U;
        gcm_vectors::run_gcm_roundtrip_check(
            key, iv, aad, {pt, pt_len}, 16U,
            {kExpectedLastBlock[i].data(), tail_len}, kExpectedTag[i]);
        std::free(pt);
    }
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_GCM_C && CONFIG_MBEDTLS_AES_C");
#endif
}

TEST_CASE("PSA AES-128-GCM AAD lengths 0..5000 [TC-079]", "[sec][S0][QEMU][gcm][TC-079]") {
#if defined(CONFIG_MBEDTLS_GCM_C) && (CONFIG_MBEDTLS_GCM_C) && \
    defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C)
    static constexpr std::array<std::size_t, 5U> kAadLengths = {0U, 10U, 16U, 500U, 5000U};
    static constexpr std::array<uint8_t, 16U> kExpectedLastBlock = {
        0xcd, 0xb9, 0xad, 0x6f, 0xc9, 0x35, 0x21, 0x0d,
        0xc9, 0x5d, 0xea, 0xd9, 0xf7, 0x1d, 0x43, 0xed,
    };
    static constexpr std::array<std::array<uint8_t, 16U>, 5U> kExpectedTag = {{
        {0xe3, 0x91, 0xad, 0x40, 0x96, 0xb7, 0x8c, 0x53, 0x4d, 0x15, 0x7d, 0x55, 0x15, 0xdf, 0x10, 0x69},
        {0xc2, 0x38, 0x36, 0xe9, 0x12, 0x72, 0x5b, 0x31, 0x0c, 0xde, 0xb5, 0xc9, 0x8c, 0xa3, 0xcb, 0xe7},
        {0x57, 0x10, 0x22, 0x91, 0x65, 0xfa, 0x89, 0xba, 0x0a, 0x3e, 0xc1, 0x7c, 0x93, 0x6e, 0x35, 0xac},
        {0x3c, 0x28, 0x03, 0xc2, 0x14, 0x40, 0xec, 0xb6, 0x25, 0xfb, 0xdd, 0x55, 0xa0, 0xb2, 0x47, 0x7b},
        {0xfa, 0x66, 0x4a, 0x97, 0x2d, 0x02, 0x32, 0x5b, 0x92, 0x94, 0xf1, 0x00, 0x1c, 0xfa, 0xe3, 0x07},
    }};

    std::array<uint8_t, 16U> key{};
    std::array<uint8_t, 16U> iv{};
    std::array<uint8_t, 160U> pt{};
    key.fill(0x48U);
    iv.fill(0xA2U);
    pt.fill(0x67U);

    for (std::size_t i = 0U; i < kAadLengths.size(); ++i) {
        const std::size_t aad_len = kAadLengths[i];
        uint8_t *aad_buf = nullptr;
        if (aad_len > 0U) {
            aad_buf = static_cast<uint8_t *>(
                heap_caps_malloc(aad_len, MALLOC_CAP_DMA | MALLOC_CAP_8BIT | MALLOC_CAP_INTERNAL));
            TEST_ASSERT_NOT_NULL(aad_buf);
            std::memset(aad_buf, 0x12, aad_len);
        }
        std::span<const uint8_t> aad_span =
            (aad_len > 0U) ? std::span<const uint8_t>{aad_buf, aad_len}
                           : std::span<const uint8_t>{};

        gcm_vectors::run_gcm_roundtrip_check(
            key, iv, aad_span, pt, 16U, kExpectedLastBlock, kExpectedTag[i]);
        std::free(aad_buf);
    }
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_GCM_C && CONFIG_MBEDTLS_AES_C");
#endif
}

TEST_CASE("PSA AES-GCM 24-case Key/IV/PT/AAD matrix [TC-080]", "[sec][S0][QEMU][gcm][TC-080]") {
#if defined(CONFIG_MBEDTLS_GCM_C) && (CONFIG_MBEDTLS_GCM_C) && \
    defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C)
    static constexpr std::array<std::size_t, 2U> kKeyLens = {16U, 32U};
    static constexpr std::array<std::size_t, 2U> kIvLens = {12U, 16U};
    static constexpr std::array<std::size_t, 2U> kPtLens = {160U, 321U};
    static constexpr std::array<std::size_t, 3U> kAadLens = {0U, 160U, 321U};

    static constexpr uint8_t kExpectedLast[2][2][2][16] = {
        {
            {
                {0xa2, 0x1e, 0x23, 0x3c, 0xfc, 0x7c, 0xec, 0x9a, 0x91, 0xe5, 0xdb, 0x3a, 0xe5, 0x0c, 0x3f, 0xc2},
                {0xa8, 0xeb, 0x40, 0x9b, 0x7b, 0x87, 0x07, 0x68, 0x17, 0x5c, 0xc0, 0xb7, 0xb4, 0xb3, 0x81, 0xbe},
            },
            {
                {0x9c, 0xe8, 0xfc, 0x3e, 0x98, 0x64, 0x70, 0x5c, 0x98, 0x0c, 0xbb, 0x88, 0xa6, 0x4c, 0x12, 0xbc},
                {0x8b, 0x66, 0xf5, 0xbc, 0x56, 0x59, 0xae, 0xf0, 0x9e, 0x5c, 0xdb, 0x6d, 0xfc, 0x1f, 0x2e, 0x00},
            },
        },
        {
            {
                {0xde, 0xc2, 0xd3, 0xeb, 0x5e, 0x03, 0x53, 0x4b, 0x04, 0x0d, 0x63, 0xf1, 0xd8, 0x5b, 0x1f, 0x85},
                {0xb5, 0x53, 0x8e, 0xd3, 0xab, 0x10, 0xf1, 0x77, 0x41, 0x92, 0xea, 0xdd, 0xdd, 0x9e, 0x5d, 0x40},
            },
            {
                {0x3b, 0xc7, 0xf0, 0x3f, 0xba, 0x97, 0xbd, 0xa0, 0xa5, 0x48, 0xf3, 0x7a, 0xde, 0x23, 0x19, 0x7a},
                {0x57, 0xc7, 0x4d, 0xe3, 0x79, 0x5e, 0xbd, 0x0d, 0xd7, 0x6a, 0xef, 0x1f, 0x54, 0x29, 0xa6, 0xd7},
            },
        },
    };

    static constexpr uint8_t kExpectedTag[2][2][2][3][16] = {
        {
            {
                {
                    {0x67, 0x92, 0xb1, 0x7f, 0x44, 0x1f, 0x95, 0xfb, 0x33, 0x76, 0x66, 0xb7, 0x4f, 0x3e, 0xec, 0x4d},
                    {0xb1, 0x99, 0xed, 0x1b, 0x4e, 0x12, 0x87, 0x5e, 0xf4, 0xe3, 0x81, 0xd8, 0x96, 0x07, 0xda, 0xff},
                    {0x73, 0x35, 0x0c, 0xf5, 0x70, 0x1e, 0xc0, 0x99, 0x34, 0xba, 0x1a, 0x50, 0x23, 0xac, 0x21, 0x33},
                },
                {
                    {0x2d, 0xf6, 0xd0, 0x7a, 0x75, 0x4d, 0x9d, 0xb5, 0x9d, 0x43, 0xbf, 0x57, 0x10, 0xa3, 0xff, 0x3d},
                    {0x06, 0x91, 0xe4, 0x38, 0x3a, 0xe1, 0x6e, 0x2d, 0x83, 0x68, 0x2e, 0xb0, 0x26, 0x2f, 0xe4, 0x78},
                    {0x1b, 0x58, 0x2f, 0x9b, 0xe9, 0xe0, 0xe0, 0x43, 0x83, 0x08, 0xec, 0x58, 0x3a, 0x78, 0xe9, 0x69},
                },
            },
            {
                {
                    {0x77, 0xe5, 0x2e, 0x2d, 0x94, 0xb8, 0x03, 0x61, 0x7a, 0xd5, 0x0c, 0x3c, 0x9c, 0x40, 0x92, 0x9b},
                    {0xa1, 0xee, 0x72, 0x49, 0x9e, 0xb5, 0x11, 0xc4, 0xbd, 0x40, 0xeb, 0x53, 0x45, 0x79, 0xa4, 0x29},
                    {0x63, 0x42, 0x93, 0xa7, 0xa0, 0xb9, 0x56, 0x03, 0x7d, 0x19, 0x70, 0xdb, 0xf0, 0xd2, 0x5f, 0xe5},
                },
                {
                    {0x50, 0xa3, 0x79, 0xfc, 0x17, 0xb8, 0xf4, 0xf6, 0x14, 0xaa, 0x4a, 0xe7, 0xd4, 0xa0, 0xea, 0xee},
                    {0x7b, 0xc4, 0x4d, 0xbe, 0x58, 0x14, 0x07, 0x6e, 0x0a, 0x81, 0xdb, 0x00, 0xe2, 0x2c, 0xf1, 0xab},
                    {0x66, 0x0d, 0x86, 0x1d, 0x8b, 0x15, 0x89, 0x00, 0x0a, 0xe1, 0x19, 0xe8, 0xfe, 0x7b, 0xfc, 0xba},
                },
            },
        },
        {
            {
                {
                    {0x04, 0x04, 0x15, 0xb1, 0xd3, 0x98, 0x15, 0x45, 0xa2, 0x44, 0xba, 0x4a, 0xde, 0xc2, 0x8d, 0xd6},
                    {0x94, 0x3e, 0xc3, 0x5d, 0xdc, 0x42, 0xf6, 0x4c, 0x80, 0x15, 0xe4, 0xb9, 0x0b, 0xc9, 0x87, 0x01},
                    {0x93, 0x6e, 0x26, 0x5b, 0x7e, 0x17, 0xc8, 0x73, 0x9b, 0x71, 0x31, 0x7a, 0x8b, 0x0e, 0x19, 0x89},
                },
                {
                    {0x99, 0x5e, 0x77, 0x28, 0x8b, 0xa8, 0x9b, 0xb3, 0x35, 0xc3, 0x99, 0x90, 0xd4, 0x5d, 0x63, 0xa7},
                    {0xbc, 0xc2, 0x9f, 0xe6, 0x38, 0xef, 0xf5, 0x11, 0x76, 0x09, 0x17, 0x3a, 0xd4, 0x91, 0xee, 0xfe},
                    {0x9f, 0xa6, 0x23, 0x5a, 0x4d, 0x78, 0xae, 0xce, 0x10, 0x35, 0xc1, 0x0c, 0x6e, 0xc2, 0x4e, 0xe8},
                },
            },
            {
                {
                    {0xfb, 0x74, 0x7e, 0x21, 0xf2, 0xe7, 0xe3, 0xf5, 0xfa, 0xc8, 0x23, 0xab, 0x54, 0x9a, 0xb9, 0xcf},
                    {0x6b, 0x4e, 0xa8, 0xcd, 0xfd, 0x3d, 0x00, 0xfc, 0xd8, 0x99, 0x7d, 0x58, 0x81, 0x91, 0xb3, 0x18},
                    {0x6c, 0x1e, 0x4d, 0xcb, 0x5f, 0x68, 0x3e, 0xc3, 0xc3, 0xfd, 0xa8, 0x9b, 0x01, 0x56, 0x2d, 0x90},
                },
                {
                    {0xcd, 0x49, 0x75, 0x4c, 0x2a, 0x62, 0x65, 0x6f, 0xfe, 0x14, 0xc2, 0x5d, 0x41, 0x07, 0x24, 0x55},
                    {0xe8, 0xd5, 0x9d, 0x82, 0x99, 0x25, 0x0b, 0xcd, 0xbd, 0xde, 0x4c, 0xf7, 0x41, 0xcb, 0xa9, 0x0c},
                    {0xcb, 0xb1, 0x21, 0x3e, 0xec, 0xb2, 0x50, 0x12, 0xdb, 0xe2, 0x9a, 0xc1, 0xfb, 0x98, 0x09, 0x1a},
                },
            },
        },
    };

    std::array<uint8_t, 32U> key{};
    std::array<uint8_t, 16U> iv{};
    std::array<uint8_t, 321U> pt{};
    std::array<uint8_t, 321U> aad{};
    key.fill(0x48U);
    iv.fill(0xA2U);
    pt.fill(0x36U);
    aad.fill(0x12U);

    for (std::size_t ki = 0U; ki < 2U; ++ki) {
        for (std::size_t ii = 0U; ii < 2U; ++ii) {
            for (std::size_t pi = 0U; pi < 2U; ++pi) {
                for (std::size_t ai = 0U; ai < 3U; ++ai) {
                    const std::size_t aad_len = kAadLens[ai];
                    const std::span<const uint8_t> aad_span =
                        (aad_len > 0U) ? std::span<const uint8_t>{aad.data(), aad_len}
                                       : std::span<const uint8_t>{};
                    gcm_vectors::run_gcm_roundtrip_check(
                        {key.data(), kKeyLens[ki]},
                        {iv.data(), kIvLens[ii]},
                        aad_span,
                        {pt.data(), kPtLens[pi]},
                        16U,
                        kExpectedLast[ki][ii][pi],
                        kExpectedTag[ki][ii][pi][ai]);
                }
            }
        }
    }
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_GCM_C && CONFIG_MBEDTLS_AES_C");
#endif
}

TEST_CASE("PSA AES-128-GCM shortened tags 4/8/12/16 [TC-081]", "[sec][S0][QEMU][gcm][TC-081]") {
#if defined(CONFIG_MBEDTLS_GCM_C) && (CONFIG_MBEDTLS_GCM_C) && \
    defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C)
    static constexpr std::array<std::size_t, 4U> kTagLens = {4U, 8U, 12U, 16U};
    static constexpr std::array<uint8_t, 16U> kExpectedLastBlock = {
        0xcd, 0xb9, 0xad, 0x6f, 0xc9, 0x35, 0x21, 0x0d,
        0xc9, 0x5d, 0xea, 0xd9, 0xf7, 0x1d, 0x43, 0xed,
    };
    static constexpr std::array<uint8_t, 16U> kExpectedFullTag = {
        0x57, 0x10, 0x22, 0x91, 0x65, 0xfa, 0x89, 0xba,
        0x0a, 0x3e, 0xc1, 0x7c, 0x93, 0x6e, 0x35, 0xac,
    };

    std::array<uint8_t, 16U> key{};
    std::array<uint8_t, 16U> iv{};
    std::array<uint8_t, 16U> aad{};
    std::array<uint8_t, 160U> pt{};
    key.fill(0x48U);
    iv.fill(0xA2U);
    aad.fill(0x12U);
    pt.fill(0x67U);

    for (const std::size_t tag_len : kTagLens) {
        gcm_vectors::run_gcm_roundtrip_check(
            key, iv, aad, pt, tag_len, kExpectedLastBlock,
            {kExpectedFullTag.data(), tag_len});
    }
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_GCM_C && CONFIG_MBEDTLS_AES_C");
#endif
}

TEST_CASE("PSA SHA-256 + AES-256-CBC parallel multithreading [TC-082]",
          "[sec][S0][QEMU][parallel][TC-082]") {
#if defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C) && \
    defined(CONFIG_MBEDTLS_CIPHER_MODE_CBC) && (CONFIG_MBEDTLS_CIPHER_MODE_CBC) && \
    defined(CONFIG_MBEDTLS_SHA256_C) && (CONFIG_MBEDTLS_SHA256_C)
    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());

    struct ParallelTaskState {
        SemaphoreHandle_t done{nullptr};
        std::atomic<bool> ok{true};
    };

    ParallelTaskState sha_state;
    ParallelTaskState aes_state;
    sha_state.done = xSemaphoreCreateBinary();
    aes_state.done = xSemaphoreCreateBinary();
    TEST_ASSERT_NOT_NULL(sha_state.done);
    TEST_ASSERT_NOT_NULL(aes_state.done);

    auto sha_task = +[](void *arg) {
        auto *st = static_cast<ParallelTaskState *>(arg);
        std::array<uint8_t, 256U> data{};
        data.fill(0x5AU);
        std::array<std::byte, 32U> ref{};
        auto r0 = idf_cpp::sec::hash_compute(idf_cpp::sec::HashAlg::Sha256,
                                         as_bytes_view(data.data(), data.size()), ref);
        if (!r0.has_value()) {
            st->ok.store(false, std::memory_order_relaxed);
        } else {
            for (int iter = 0; iter < 50; ++iter) {
                std::array<std::byte, 32U> digest{};
                auto r = idf_cpp::sec::hash_compute(idf_cpp::sec::HashAlg::Sha256,
                                                as_bytes_view(data.data(), data.size()), digest);
                if (!r.has_value() ||
                    !idf_cpp::sec::constant_time_equal(std::span<const std::byte>{ref},
                                                   std::span<const std::byte>{digest})) {
                    st->ok.store(false, std::memory_order_relaxed);
                    break;
                }
                if ((iter % 10) == 0) {
                    taskYIELD();
                }
            }
        }
        xSemaphoreGive(st->done);
        vTaskDelete(nullptr);
    };

    auto aes_task = +[](void *arg) {
        auto *st = static_cast<ParallelTaskState *>(arg);
        std::array<uint8_t, 32U> key_bytes{};
        key_bytes.fill(0x33U);
        idf_cpp::sec::KeyAttributes attrs;
        attrs.set_type(idf_cpp::sec::KeyType::aes())
            .set_bits(256U)
            .set_usage(idf_cpp::sec::KeyUsage::Encrypt | idf_cpp::sec::KeyUsage::Decrypt)
            .set_algorithm(idf_cpp::sec::CipherAlg::CbcNoPadding);
        auto key_res = idf_cpp::sec::PsaKeyHandle::import_key(attrs, std::as_bytes(std::span{key_bytes}));
        if (!key_res.has_value()) {
            st->ok.store(false, std::memory_order_relaxed);
        } else {
            auto key = std::move(*key_res);
            std::array<uint8_t, 128U> pt{};
            std::array<uint8_t, 160U> ct{};
            std::array<uint8_t, 160U> dec{};
            pt.fill(0x7CU);
            for (int iter = 0; iter < 40; ++iter) {
                auto enc = idf_cpp::sec::cipher_encrypt(
                    key.view(), idf_cpp::sec::CipherAlg::CbcNoPadding,
                    as_bytes_view(pt.data(), pt.size()),
                    as_writable_bytes_view(ct.data(), ct.size()));
                if (!enc.has_value() || *enc < pt.size()) {
                    st->ok.store(false, std::memory_order_relaxed);
                    break;
                }
                auto d = idf_cpp::sec::cipher_decrypt(
                    key.view(), idf_cpp::sec::CipherAlg::CbcNoPadding,
                    as_bytes_view(ct.data(), *enc),
                    as_writable_bytes_view(dec.data(), dec.size()));
                if (!d.has_value() || *d != pt.size() ||
                    std::memcmp(pt.data(), dec.data(), pt.size()) != 0) {
                    st->ok.store(false, std::memory_order_relaxed);
                    break;
                }
                if ((iter % 10) == 0) {
                    taskYIELD();
                }
            }
        }
        xSemaphoreGive(st->done);
        vTaskDelete(nullptr);
    };

#ifdef CONFIG_FREERTOS_UNICORE
    TEST_ASSERT_EQUAL(pdPASS, xTaskCreate(sha_task, "sha_par", 4096, &sha_state, 3, nullptr));
    TEST_ASSERT_EQUAL(pdPASS, xTaskCreate(aes_task, "aes_par", 4096, &aes_state, 3, nullptr));
#else
    TEST_ASSERT_EQUAL(pdPASS, xTaskCreatePinnedToCore(
                                  sha_task, "sha_par", 4096, &sha_state, 3, nullptr, 0));
    TEST_ASSERT_EQUAL(pdPASS, xTaskCreatePinnedToCore(
                                  aes_task, "aes_par", 4096, &aes_state, 3, nullptr, 1));
#endif

    TEST_ASSERT_TRUE(xSemaphoreTake(sha_state.done, pdMS_TO_TICKS(15000)));
    TEST_ASSERT_TRUE(xSemaphoreTake(aes_state.done, pdMS_TO_TICKS(15000)));
    TEST_ASSERT_TRUE(sha_state.ok.load(std::memory_order_relaxed));
    TEST_ASSERT_TRUE(aes_state.ok.load(std::memory_order_relaxed));
    vSemaphoreDelete(sha_state.done);
    vSemaphoreDelete(aes_state.done);
#else
    TEST_IGNORE_MESSAGE("Requires AES + CBC + SHA256");
#endif
}

#if defined(CONFIG_IDF_TARGET_ESP32) && (CONFIG_IDF_TARGET_ESP32)
namespace hw_crypto_concurrency {

struct BusyTaskConfig {
    bool run_aes{false};
    bool run_sha{false};
    bool run_psa_sha{false};
    bool run_rsa{false};
    std::atomic<bool> stop{false};
    std::atomic<bool> failed{false};
    SemaphoreHandle_t done{nullptr};
};

void aes_loop_once(std::atomic<bool> &failed) noexcept {
    constexpr std::size_t kLen = 1024U;
    std::array<uint8_t, 32U> key{};
    std::array<uint8_t, 16U> iv{};
    for (std::size_t i = 0U; i < key.size(); ++i) {
        key[i] = static_cast<uint8_t>(i);
    }
    iv.fill(0x55U);
    std::unique_ptr<uint8_t[]> pt(new (std::nothrow) uint8_t[kLen]{});
    std::unique_ptr<uint8_t[]> ct(new (std::nothrow) uint8_t[kLen]{});
    std::unique_ptr<uint8_t[]> dec(new (std::nothrow) uint8_t[kLen]{});
    if (!pt || !ct || !dec) {
        failed.store(true, std::memory_order_relaxed);
        return;
    }
    std::memset(pt.get(), 0xAA, kLen);

    esp_aes_context ctx;
    esp_aes_init(&ctx);
    if (esp_aes_setkey(&ctx, key.data(), 256) != 0) {
        failed.store(true, std::memory_order_relaxed);
    } else {
        auto iv_enc = iv;
        auto iv_dec = iv;
        if (esp_aes_crypt_cbc(&ctx, ESP_AES_ENCRYPT, kLen, iv_enc.data(), pt.get(), ct.get()) != 0 ||
            esp_aes_crypt_cbc(&ctx, ESP_AES_DECRYPT, kLen, iv_dec.data(), ct.get(), dec.get()) != 0 ||
            std::memcmp(pt.get(), dec.get(), kLen) != 0) {
            failed.store(true, std::memory_order_relaxed);
        }
    }
    esp_aes_free(&ctx);
}

void sha512_loop_once(std::atomic<bool> &failed) noexcept {
    constexpr std::string_view kInput =
        "The quick brown fox jumps over the lazy dog with ESP32 hardware SHA-512 concurrency";
    static constexpr std::array<uint8_t, 64U> kExpectedSha512 = {
        0x3a, 0xf0, 0xcd, 0xaa, 0xd6, 0x3e, 0xff, 0xb9, 0x72, 0xe5, 0x28, 0x89, 0x25, 0xb9, 0xf2, 0x0c,
        0x73, 0xf2, 0xfa, 0xe5, 0x9b, 0x1e, 0x97, 0x6f, 0xc2, 0x27, 0x69, 0x26, 0x7d, 0xd6, 0x80, 0x6e,
        0xeb, 0xe3, 0xe3, 0x48, 0xae, 0x58, 0x81, 0xf1, 0xc4, 0x40, 0x7c, 0x6c, 0x21, 0x04, 0x31, 0xe6,
        0x3e, 0xb8, 0x86, 0x47, 0x96, 0xe9, 0xa6, 0x9f, 0x3c, 0x16, 0x68, 0xea, 0x79, 0x87, 0xba, 0x81,
    };
    std::array<uint8_t, 64U> hw_out{};
    std::array<std::byte, 64U> psa_out{};
    esp_sha(SHA2_512, reinterpret_cast<const uint8_t *>(kInput.data()), kInput.size(), hw_out.data());
    auto r = idf_cpp::sec::hash_compute(idf_cpp::sec::HashAlg::Sha512, as_bytes_view(kInput), psa_out);
    if (!r.has_value() || *r != 64U ||
        std::memcmp(hw_out.data(), kExpectedSha512.data(), 64U) != 0 ||
        std::memcmp(psa_out.data(), kExpectedSha512.data(), 64U) != 0) {
        failed.store(true, std::memory_order_relaxed);
    }
}

void psa_sha256_loop_once(std::atomic<bool> &failed) noexcept {
    constexpr std::string_view kInput = "ESP32 PSA SHA-256 concurrency check payload";
    std::array<std::byte, 32U> out1{};
    std::array<std::byte, 32U> out2{};
    auto r1 = idf_cpp::sec::hash_compute(idf_cpp::sec::HashAlg::Sha256, as_bytes_view(kInput), out1);
    auto r2 = idf_cpp::sec::hash_compute(idf_cpp::sec::HashAlg::Sha256, as_bytes_view(kInput), out2);
    if (!r1.has_value() || !r2.has_value() ||
        !idf_cpp::sec::constant_time_equal(std::span<const std::byte>{out1},
                                       std::span<const std::byte>{out2})) {
        failed.store(true, std::memory_order_relaxed);
    }
}

void rsa_loop_once(std::atomic<bool> &failed) noexcept {
    mbedtls_mpi a;
    mbedtls_mpi e;
    mbedtls_mpi m;
    mbedtls_mpi res;
    mbedtls_mpi_init(&a);
    mbedtls_mpi_init(&e);
    mbedtls_mpi_init(&m);
    mbedtls_mpi_init(&res);

    std::array<char, 64U> hex_buf{};
    std::size_t olen = 0U;
    if (mbedtls_mpi_read_string(&a, 16, "123456789ABCDEF0123456789ABCDEF0") != 0 ||
        mbedtls_mpi_read_string(&e, 16, "10001") != 0 ||
        mbedtls_mpi_read_string(&m, 16, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFB") != 0 ||
        mbedtls_mpi_exp_mod(&res, &a, &e, &m, nullptr) != 0 ||
        mbedtls_mpi_write_string(&res, 16, hex_buf.data(), hex_buf.size(), &olen) != 0 ||
        std::strcmp(hex_buf.data(), "BBA1F5F56C4E5EC786A930B7FC441475") != 0) {
        failed.store(true, std::memory_order_relaxed);
    }

    mbedtls_mpi_free(&a);
    mbedtls_mpi_free(&e);
    mbedtls_mpi_free(&m);
    mbedtls_mpi_free(&res);
}

void worker_task(void *arg) {
    auto *cfg = static_cast<BusyTaskConfig *>(arg);
    while (!cfg->stop.load(std::memory_order_relaxed) &&
           !cfg->failed.load(std::memory_order_relaxed)) {
        if (cfg->run_aes) {
            aes_loop_once(cfg->failed);
        }
        if (cfg->run_sha) {
            sha512_loop_once(cfg->failed);
        }
        if (cfg->run_psa_sha) {
            psa_sha256_loop_once(cfg->failed);
        }
        if (cfg->run_rsa) {
            rsa_loop_once(cfg->failed);
        }
        vTaskDelay(1);
    }
    xSemaphoreGive(cfg->done);
    vTaskDelete(nullptr);
}

void run_shared_hw_crypto_test(bool aes, bool sha, bool psa_sha, bool rsa) noexcept {
    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());
    BusyTaskConfig cfg_a;
    BusyTaskConfig cfg_b;
    cfg_a.done = xSemaphoreCreateBinary();
    cfg_b.done = xSemaphoreCreateBinary();
    TEST_ASSERT_NOT_NULL(cfg_a.done);
    TEST_ASSERT_NOT_NULL(cfg_b.done);

    cfg_a.run_aes = aes;
    cfg_a.run_sha = sha;
    cfg_a.run_psa_sha = psa_sha;
    cfg_a.run_rsa = rsa;

    cfg_b.run_aes = aes;
    cfg_b.run_sha = sha;
    cfg_b.run_psa_sha = psa_sha;
    cfg_b.run_rsa = rsa;

#ifdef CONFIG_FREERTOS_UNICORE
    TEST_ASSERT_EQUAL(pdPASS, xTaskCreate(worker_task, "hw_c_a", 8192, &cfg_a, 3, nullptr));
    TEST_ASSERT_EQUAL(pdPASS, xTaskCreate(worker_task, "hw_c_b", 8192, &cfg_b, 3, nullptr));
#else
    TEST_ASSERT_EQUAL(pdPASS, xTaskCreatePinnedToCore(
                                  worker_task, "hw_c_a", 8192, &cfg_a, 3, nullptr, 0));
    TEST_ASSERT_EQUAL(pdPASS, xTaskCreatePinnedToCore(
                                  worker_task, "hw_c_b", 8192, &cfg_b, 3, nullptr, 1));
#endif

    // Bounded window (~1500 ms) with explicit task yields keeps TWDT happy while stressing lock contention
    vTaskDelay(pdMS_TO_TICKS(1500));
    cfg_a.stop.store(true, std::memory_order_relaxed);
    cfg_b.stop.store(true, std::memory_order_relaxed);

    TEST_ASSERT_TRUE(xSemaphoreTake(cfg_a.done, pdMS_TO_TICKS(10000)));
    TEST_ASSERT_TRUE(xSemaphoreTake(cfg_b.done, pdMS_TO_TICKS(10000)));
    TEST_ASSERT_FALSE(cfg_a.failed.load(std::memory_order_relaxed));
    TEST_ASSERT_FALSE(cfg_b.failed.load(std::memory_order_relaxed));
    vSemaphoreDelete(cfg_a.done);
    vSemaphoreDelete(cfg_b.done);
}

} // namespace hw_crypto_concurrency
#endif

TEST_CASE("Shared ESP32 AES + SHA-512 + PSA SHA-256 concurrency [TC-083]",
          "[sec][S0][QEMU][hw_crypto][TC-083]") {
#if defined(CONFIG_IDF_TARGET_ESP32) && (CONFIG_IDF_TARGET_ESP32)
    hw_crypto_concurrency::run_shared_hw_crypto_test(true, true, true, false);
#else
    TEST_IGNORE_MESSAGE("ESP32 shared AES/SHA/RSA concurrency test is S0-specific");
#endif
}

TEST_CASE("Shared ESP32 AES + RSA busy-loop concurrency [TC-084]",
          "[sec][S0][QEMU][hw_crypto][TC-084]") {
#if defined(CONFIG_IDF_TARGET_ESP32) && (CONFIG_IDF_TARGET_ESP32)
    hw_crypto_concurrency::run_shared_hw_crypto_test(true, false, false, true);
#else
    TEST_IGNORE_MESSAGE("ESP32 shared AES/SHA/RSA concurrency test is S0-specific");
#endif
}

TEST_CASE("Shared ESP32 SHA-512 + RSA busy-loop concurrency [TC-085]",
          "[sec][S0][QEMU][hw_crypto][TC-085]") {
#if defined(CONFIG_IDF_TARGET_ESP32) && (CONFIG_IDF_TARGET_ESP32)
    hw_crypto_concurrency::run_shared_hw_crypto_test(false, true, false, true);
#else
    TEST_IGNORE_MESSAGE("ESP32 shared AES/SHA/RSA concurrency test is S0-specific");
#endif
}

TEST_CASE("Shared ESP32 PSA SHA-256 + RSA busy-loop concurrency [TC-086]",
          "[sec][S0][QEMU][hw_crypto][TC-086]") {
#if defined(CONFIG_IDF_TARGET_ESP32) && (CONFIG_IDF_TARGET_ESP32)
    hw_crypto_concurrency::run_shared_hw_crypto_test(false, false, true, true);
#else
    TEST_IGNORE_MESSAGE("ESP32 shared AES/SHA/RSA concurrency test is S0-specific");
#endif
}

TEST_CASE("Shared ESP32 AES + SHA-512 + RSA concurrency [TC-087]",
          "[sec][S0][QEMU][hw_crypto][TC-087]") {
#if defined(CONFIG_IDF_TARGET_ESP32) && (CONFIG_IDF_TARGET_ESP32)
    hw_crypto_concurrency::run_shared_hw_crypto_test(true, true, false, true);
#else
    TEST_IGNORE_MESSAGE("ESP32 shared AES/SHA/RSA concurrency test is S0-specific");
#endif
}

// ===========================================================================
// Part 5: PSA CMAC, PSA HMAC, PSA SHA & esp_sha Tests (TC-088 .. TC-113)
// ===========================================================================

namespace mac_sha_vectors {

inline constexpr std::array<uint8_t, 16U> kCmacKey128 = {
    0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44,
    0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44,
};

inline constexpr std::array<uint8_t, 32U> kCmacKey256 = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
};

inline constexpr std::array<uint8_t, 32U> kMacTestData = {
    0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
    0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
    0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c,
    0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
};

inline constexpr std::array<uint8_t, 16U> kExpectedCmac128 = {
    0x93, 0xae, 0x18, 0x36, 0xdf, 0xbd, 0x91, 0x06,
    0xa5, 0xd1, 0x84, 0x5c, 0xe5, 0x61, 0x02, 0xe2,
};

inline constexpr std::array<uint8_t, 16U> kExpectedCmac256 = {
    0x35, 0x17, 0x99, 0xb0, 0xfd, 0xb1, 0x5b, 0x47,
    0x98, 0xe3, 0x47, 0xef, 0xa3, 0xb4, 0xe1, 0x89,
};

inline constexpr std::array<uint8_t, 16U> kExpectedCmacZeroLen = {
    0xd8, 0xa8, 0x58, 0x43, 0x62, 0xe9, 0x93, 0xf8,
    0xd5, 0x29, 0x24, 0xf6, 0x39, 0x07, 0xc4, 0x88,
};

inline constexpr std::array<uint8_t, 32U> kHmacKey256 = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
};

inline constexpr std::array<uint8_t, 20U> kExpectedHmacSha1 = {
    0xb7, 0xb4, 0x9b, 0xc1, 0x8a, 0x88, 0x43, 0xa2, 0xbb, 0x34,
    0xdf, 0x27, 0xfe, 0x6c, 0x9b, 0x1b, 0xbf, 0x4b, 0x57, 0xb5,
};

inline constexpr std::array<uint8_t, 32U> kExpectedHmacSha256 = {
    0xc4, 0x45, 0xa1, 0xfc, 0x3f, 0x7e, 0x1b, 0xfc,
    0x4a, 0x33, 0x19, 0xfc, 0x68, 0xa5, 0x8e, 0xf1,
    0x81, 0x0f, 0x99, 0x70, 0x32, 0x06, 0x2c, 0xcb,
    0x50, 0xd7, 0x15, 0x78, 0x82, 0x10, 0xbe, 0xc6,
};

inline constexpr std::array<uint8_t, 32U> kExpectedHmacSha256Empty = {
    0x46, 0x24, 0x76, 0xa8, 0x97, 0xdd, 0xfd, 0xbd,
    0x40, 0xd1, 0x42, 0x0e, 0x08, 0xa5, 0xbc, 0xfe,
    0xeb, 0x25, 0xc3, 0xe2, 0xad, 0xe6, 0xa0, 0xa9,
    0x08, 0x3b, 0x32, 0x7b, 0x9e, 0xf9, 0xfc, 0xa1,
};

inline constexpr std::array<uint8_t, 32U> kSha256ThousandAs = {
    0x41, 0xed, 0xec, 0xe4, 0x2d, 0x63, 0xe8, 0xd9,
    0xbf, 0x51, 0x5a, 0x9b, 0xa6, 0x93, 0x2e, 0x1c,
    0x20, 0xcb, 0xc9, 0xf5, 0xa5, 0xd1, 0x34, 0x64,
    0x5a, 0xdb, 0x5d, 0xb1, 0xb9, 0x73, 0x7e, 0xa3,
};

inline constexpr std::array<uint8_t, 32U> kSha256ThousandBs = {
    0xf6, 0xf1, 0x18, 0xe1, 0x20, 0xe5, 0x2b, 0xe0,
    0xbd, 0x0c, 0xfd, 0xf2, 0x79, 0x4c, 0xd1, 0x2c,
    0x07, 0x68, 0x6c, 0xc8, 0x71, 0x23, 0x5a, 0xc2,
    0xf1, 0x14, 0x59, 0x37, 0x8e, 0x6d, 0x23, 0x5b,
};

inline constexpr std::array<uint8_t, 64U> kSha512ThousandBs = {
    0xa6, 0x68, 0x68, 0xa3, 0x73, 0x53, 0x2a, 0x5c,
    0xc3, 0x3f, 0xbf, 0x43, 0x4e, 0xba, 0x10, 0x86,
    0xb3, 0x87, 0x09, 0xe9, 0x14, 0x3f, 0xbf, 0x37,
    0x67, 0x8d, 0x43, 0xd9, 0x9b, 0x95, 0x08, 0xd5,
    0x80, 0x2d, 0xbe, 0x9d, 0xe9, 0x1a, 0x54, 0xab,
    0x9e, 0xbc, 0x8a, 0x08, 0xa0, 0x1a, 0x89, 0xd8,
    0x72, 0x68, 0xdf, 0x52, 0x69, 0x7f, 0x1c, 0x70,
    0xda, 0xe8, 0x3f, 0xe5, 0xae, 0x5a, 0xfc, 0x9d,
};

inline constexpr std::array<uint8_t, 48U> kSha384ThousandBs = {
    0x6d, 0xe5, 0xf5, 0x88, 0x57, 0x60, 0x83, 0xff,
    0x7c, 0x94, 0x61, 0x5f, 0x8d, 0x96, 0xf2, 0x76,
    0xd5, 0x3f, 0x77, 0x0c, 0x8e, 0xc1, 0xbf, 0xb6,
    0x04, 0x27, 0xa4, 0xba, 0xea, 0x6c, 0x68, 0x44,
    0xbd, 0xb0, 0x9c, 0xef, 0x6a, 0x09, 0x28, 0xe8,
    0x1f, 0xfc, 0x95, 0x03, 0x69, 0x99, 0xab, 0x1a,
};

inline constexpr std::array<uint8_t, 20U> kSha1ThousandAs = {
    0x29, 0x1e, 0x9a, 0x6c, 0x66, 0x99, 0x49, 0x49, 0xb5, 0x7b,
    0xa5, 0xe6, 0x50, 0x36, 0x1e, 0x98, 0xfc, 0x36, 0xb1, 0xba,
};

[[nodiscard]] idf_cpp::sec::PsaKeyHandle import_cmac_key(std::span<const uint8_t> key_bytes) noexcept {
    return import_aes_key(
        key_bytes, idf_cpp::sec::KeyUsage::SignMessage | idf_cpp::sec::KeyUsage::VerifyMessage,
        idf_cpp::sec::MacAlg::cmac());
}

} // namespace mac_sha_vectors

TEST_CASE("PSA CMAC AES-128 compute & verify [TC-088]", "[sec][S0][QEMU][cmac][TC-088]") {
#if defined(CONFIG_MBEDTLS_CMAC_C) && (CONFIG_MBEDTLS_CMAC_C) && \
    defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C)
    auto key = mac_sha_vectors::import_cmac_key(mac_sha_vectors::kCmacKey128);
    std::array<std::byte, 16U> mac{};
    auto res = idf_cpp::sec::mac_compute(
        key.view(), idf_cpp::sec::MacAlg::cmac(),
        std::as_bytes(std::span{mac_sha_vectors::kMacTestData}), mac);
    TEST_ASSERT_TRUE(res.has_value());
    TEST_ASSERT_EQUAL(16U, *res);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(mac_sha_vectors::kExpectedCmac128.data(), mac.data(), 16U);

    auto ver = idf_cpp::sec::mac_verify(
        key.view(), idf_cpp::sec::MacAlg::cmac(),
        std::as_bytes(std::span{mac_sha_vectors::kMacTestData}), mac);
    TEST_ASSERT_TRUE(ver.has_value());
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_CMAC_C && CONFIG_MBEDTLS_AES_C");
#endif
}

TEST_CASE("PSA CMAC AES-256 compute & verify [TC-089]", "[sec][S0][QEMU][cmac][TC-089]") {
#if defined(CONFIG_MBEDTLS_CMAC_C) && (CONFIG_MBEDTLS_CMAC_C) && \
    defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C)
    auto key = mac_sha_vectors::import_cmac_key(mac_sha_vectors::kCmacKey256);
    std::array<std::byte, 16U> mac{};
    auto res = idf_cpp::sec::mac_compute(
        key.view(), idf_cpp::sec::MacAlg::cmac(),
        std::as_bytes(std::span{mac_sha_vectors::kMacTestData}), mac);
    TEST_ASSERT_TRUE(res.has_value());
    TEST_ASSERT_EQUAL(16U, *res);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(mac_sha_vectors::kExpectedCmac256.data(), mac.data(), 16U);

    auto ver = idf_cpp::sec::mac_verify(
        key.view(), idf_cpp::sec::MacAlg::cmac(),
        std::as_bytes(std::span{mac_sha_vectors::kMacTestData}), mac);
    TEST_ASSERT_TRUE(ver.has_value());
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_CMAC_C && CONFIG_MBEDTLS_AES_C");
#endif
}

TEST_CASE("PSA CMAC AES-128 multipart 1..31B chunks [TC-090]", "[sec][S0][QEMU][cmac][TC-090]") {
#if defined(CONFIG_MBEDTLS_CMAC_C) && (CONFIG_MBEDTLS_CMAC_C) && \
    defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C)
    auto key = mac_sha_vectors::import_cmac_key(mac_sha_vectors::kCmacKey128);
    constexpr std::size_t kTotal = mac_sha_vectors::kMacTestData.size();

    for (std::size_t chunk = 1U; chunk < kTotal; ++chunk) {
        auto op_res = idf_cpp::sec::MacOperation::start_sign(key.view(), idf_cpp::sec::MacAlg::cmac());
        TEST_ASSERT_TRUE(op_res.has_value());
        auto op = std::move(*op_res);
        TEST_ASSERT_TRUE(op.is_active());

        for (std::size_t off = 0U; off < kTotal; off += chunk) {
            const std::size_t part = (off + chunk > kTotal) ? (kTotal - off) : chunk;
            TEST_ASSERT_TRUE(
                op.update(as_bytes_view(mac_sha_vectors::kMacTestData.data() + off, part))
                    .has_value());
        }
        std::array<std::byte, 16U> mac{};
        auto fin = op.sign_finish(mac);
        TEST_ASSERT_TRUE(fin.has_value());
        TEST_ASSERT_EQUAL(16U, *fin);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(mac_sha_vectors::kExpectedCmac128.data(), mac.data(), 16U);
    }
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_CMAC_C && CONFIG_MBEDTLS_AES_C");
#endif
}

TEST_CASE("PSA CMAC AES-128 multipart verify & tamper fail [TC-091]",
          "[sec][S0][QEMU][cmac][TC-091]") {
#if defined(CONFIG_MBEDTLS_CMAC_C) && (CONFIG_MBEDTLS_CMAC_C) && \
    defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C)
    auto key = mac_sha_vectors::import_cmac_key(mac_sha_vectors::kCmacKey128);

    {
        auto op_res = idf_cpp::sec::MacOperation::start_verify(key.view(), idf_cpp::sec::MacAlg::cmac());
        TEST_ASSERT_TRUE(op_res.has_value());
        auto op = std::move(*op_res);
        TEST_ASSERT_TRUE(
            op.update(as_bytes_view(mac_sha_vectors::kMacTestData.data(), 11U)).has_value());
        TEST_ASSERT_TRUE(
            op.update(as_bytes_view(mac_sha_vectors::kMacTestData.data() + 11U, 21U)).has_value());
        TEST_ASSERT_TRUE(
            op.verify_finish(std::as_bytes(std::span{mac_sha_vectors::kExpectedCmac128}))
                .has_value());
    }

    {
        auto bad_mac = mac_sha_vectors::kExpectedCmac128;
        bad_mac[0] ^= 0x80U;
        auto op_res = idf_cpp::sec::MacOperation::start_verify(key.view(), idf_cpp::sec::MacAlg::cmac());
        TEST_ASSERT_TRUE(op_res.has_value());
        auto op = std::move(*op_res);
        TEST_ASSERT_TRUE(
            op.update(std::as_bytes(std::span{mac_sha_vectors::kMacTestData})).has_value());
        auto ver = op.verify_finish(std::as_bytes(std::span{bad_mac}));
        TEST_ASSERT_FALSE(ver.has_value());
        TEST_ASSERT_EQUAL(static_cast<int32_t>(idf_cpp::sec::PsaCode::InvalidSignature),
                          static_cast<int32_t>(ver.error().code()));
    }
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_CMAC_C && CONFIG_MBEDTLS_AES_C");
#endif
}

TEST_CASE("PSA CMAC zero-length input compute & verify [TC-092]",
          "[sec][S0][QEMU][cmac][TC-092]") {
#if defined(CONFIG_MBEDTLS_CMAC_C) && (CONFIG_MBEDTLS_CMAC_C) && \
    defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C)
    auto key = mac_sha_vectors::import_cmac_key(mac_sha_vectors::kCmacKey128);
    std::array<std::byte, 16U> mac{};
    auto res = idf_cpp::sec::mac_compute(
        key.view(), idf_cpp::sec::MacAlg::cmac(), std::span<const std::byte>{}, mac);
    TEST_ASSERT_TRUE(res.has_value());
    TEST_ASSERT_EQUAL(16U, *res);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(mac_sha_vectors::kExpectedCmacZeroLen.data(), mac.data(), 16U);

    auto ver = idf_cpp::sec::mac_verify(
        key.view(), idf_cpp::sec::MacAlg::cmac(), std::span<const std::byte>{}, mac);
    TEST_ASSERT_TRUE(ver.has_value());
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_CMAC_C && CONFIG_MBEDTLS_AES_C");
#endif
}

TEST_CASE("PSA CMAC internal vs DMA memory alignment [TC-093]",
          "[sec][S0][QEMU][cmac][TC-093]") {
#if defined(CONFIG_MBEDTLS_CMAC_C) && (CONFIG_MBEDTLS_CMAC_C) && \
    defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C)
    auto key = mac_sha_vectors::import_cmac_key(mac_sha_vectors::kCmacKey128);
    constexpr std::size_t kDataSz = mac_sha_vectors::kMacTestData.size();
    auto *dma_buf = static_cast<uint8_t *>(
        heap_caps_malloc(kDataSz + 8U, MALLOC_CAP_DMA | MALLOC_CAP_8BIT | MALLOC_CAP_INTERNAL));
    auto *int_buf = static_cast<uint8_t *>(
        heap_caps_malloc(kDataSz + 8U, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT));
    TEST_ASSERT_NOT_NULL(dma_buf);
    TEST_ASSERT_NOT_NULL(int_buf);

    for (std::size_t align = 0U; align < 4U; ++align) {
        std::memcpy(dma_buf + align, mac_sha_vectors::kMacTestData.data(), kDataSz);
        std::memcpy(int_buf + align, mac_sha_vectors::kMacTestData.data(), kDataSz);

        std::array<std::byte, 16U> mac_dma{};
        std::array<std::byte, 16U> mac_int{};
        TEST_ASSERT_TRUE(idf_cpp::sec::mac_compute(key.view(), idf_cpp::sec::MacAlg::cmac(),
                                               as_bytes_view(dma_buf + align, kDataSz), mac_dma)
                             .has_value());
        TEST_ASSERT_TRUE(idf_cpp::sec::mac_compute(key.view(), idf_cpp::sec::MacAlg::cmac(),
                                               as_bytes_view(int_buf + align, kDataSz), mac_int)
                             .has_value());
        TEST_ASSERT_EQUAL_HEX8_ARRAY(
            mac_sha_vectors::kExpectedCmac128.data(), mac_dma.data(), 16U);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(
            mac_sha_vectors::kExpectedCmac128.data(), mac_int.data(), 16U);
    }

    std::free(dma_buf);
    std::free(int_buf);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_CMAC_C && CONFIG_MBEDTLS_AES_C");
#endif
}

TEST_CASE("PSA CMAC single-bit tamper verify failure [TC-094]", "[sec][S0][QEMU][cmac][TC-094]") {
#if defined(CONFIG_MBEDTLS_CMAC_C) && (CONFIG_MBEDTLS_CMAC_C) && \
    defined(CONFIG_MBEDTLS_AES_C) && (CONFIG_MBEDTLS_AES_C)
    auto key = mac_sha_vectors::import_cmac_key(mac_sha_vectors::kCmacKey128);

    auto tampered_data = mac_sha_vectors::kMacTestData;
    tampered_data[15] ^= 0x01U;
    auto ver_data = idf_cpp::sec::mac_verify(
        key.view(), idf_cpp::sec::MacAlg::cmac(),
        std::as_bytes(std::span{tampered_data}),
        std::as_bytes(std::span{mac_sha_vectors::kExpectedCmac128}));
    TEST_ASSERT_FALSE(ver_data.has_value());
    TEST_ASSERT_EQUAL(static_cast<int32_t>(idf_cpp::sec::PsaCode::InvalidSignature),
                      static_cast<int32_t>(ver_data.error().code()));

    auto tampered_mac = mac_sha_vectors::kExpectedCmac128;
    tampered_mac[15] ^= 0x01U;
    auto ver_mac = idf_cpp::sec::mac_verify(
        key.view(), idf_cpp::sec::MacAlg::cmac(),
        std::as_bytes(std::span{mac_sha_vectors::kMacTestData}),
        std::as_bytes(std::span{tampered_mac}));
    TEST_ASSERT_FALSE(ver_mac.has_value());
    TEST_ASSERT_EQUAL(static_cast<int32_t>(idf_cpp::sec::PsaCode::InvalidSignature),
                      static_cast<int32_t>(ver_mac.error().code()));
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_CMAC_C && CONFIG_MBEDTLS_AES_C");
#endif
}

TEST_CASE("PSA HMAC SHA-1 compute & verify [TC-095]", "[sec][S0][QEMU][hmac][TC-095]") {
#if defined(CONFIG_MBEDTLS_SHA1_C) && (CONFIG_MBEDTLS_SHA1_C)
    const auto alg = idf_cpp::sec::MacAlg::hmac(idf_cpp::sec::HashAlg::Sha1);
    auto key = import_hmac_key(mac_sha_vectors::kHmacKey256, alg);
    std::array<std::byte, 20U> mac{};
    auto res = idf_cpp::sec::mac_compute(
        key.view(), alg, std::as_bytes(std::span{mac_sha_vectors::kMacTestData}), mac);
    TEST_ASSERT_TRUE(res.has_value());
    TEST_ASSERT_EQUAL(20U, *res);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(mac_sha_vectors::kExpectedHmacSha1.data(), mac.data(), 20U);

    TEST_ASSERT_TRUE(
        idf_cpp::sec::mac_verify(
            key.view(), alg, std::as_bytes(std::span{mac_sha_vectors::kMacTestData}), mac)
            .has_value());
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_SHA1_C");
#endif
}

TEST_CASE("PSA HMAC SHA-256 compute & verify [TC-096]", "[sec][S0][QEMU][hmac][TC-096]") {
#if defined(CONFIG_MBEDTLS_SHA256_C) && (CONFIG_MBEDTLS_SHA256_C)
    const auto alg = idf_cpp::sec::MacAlg::hmac(idf_cpp::sec::HashAlg::Sha256);
    auto key = import_hmac_key(mac_sha_vectors::kHmacKey256, alg);
    std::array<std::byte, 32U> mac{};
    auto res = idf_cpp::sec::mac_compute(
        key.view(), alg, std::as_bytes(std::span{mac_sha_vectors::kMacTestData}), mac);
    TEST_ASSERT_TRUE(res.has_value());
    TEST_ASSERT_EQUAL(32U, *res);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(mac_sha_vectors::kExpectedHmacSha256.data(), mac.data(), 32U);

    TEST_ASSERT_TRUE(
        idf_cpp::sec::mac_verify(
            key.view(), alg, std::as_bytes(std::span{mac_sha_vectors::kMacTestData}), mac)
            .has_value());
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_SHA256_C");
#endif
}

TEST_CASE("PSA HMAC SHA-256 empty input [TC-097]", "[sec][S0][QEMU][hmac][TC-097]") {
#if defined(CONFIG_MBEDTLS_SHA256_C) && (CONFIG_MBEDTLS_SHA256_C)
    const auto alg = idf_cpp::sec::MacAlg::hmac(idf_cpp::sec::HashAlg::Sha256);
    auto key = import_hmac_key(mac_sha_vectors::kHmacKey256, alg);
    std::array<std::byte, 32U> mac{};
    auto res = idf_cpp::sec::mac_compute(key.view(), alg, std::span<const std::byte>{}, mac);
    TEST_ASSERT_TRUE(res.has_value());
    TEST_ASSERT_EQUAL(32U, *res);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(
        mac_sha_vectors::kExpectedHmacSha256Empty.data(), mac.data(), 32U);

    TEST_ASSERT_TRUE(
        idf_cpp::sec::mac_verify(key.view(), alg, std::span<const std::byte>{}, mac).has_value());
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_SHA256_C");
#endif
}

TEST_CASE("PSA HMAC SHA-256 multipart sign & verify [TC-098]", "[sec][S0][QEMU][hmac][TC-098]") {
#if defined(CONFIG_MBEDTLS_SHA256_C) && (CONFIG_MBEDTLS_SHA256_C)
    const auto alg = idf_cpp::sec::MacAlg::hmac(idf_cpp::sec::HashAlg::Sha256);
    auto key = import_hmac_key(mac_sha_vectors::kHmacKey256, alg);

    std::array<std::byte, 32U> mac{};
    {
        auto op_res = idf_cpp::sec::MacOperation::start_sign(key.view(), alg);
        TEST_ASSERT_TRUE(op_res.has_value());
        auto op = std::move(*op_res);
        TEST_ASSERT_TRUE(
            op.update(as_bytes_view(mac_sha_vectors::kMacTestData.data(), 7U)).has_value());
        TEST_ASSERT_TRUE(
            op.update(as_bytes_view(mac_sha_vectors::kMacTestData.data() + 7U, 13U)).has_value());
        TEST_ASSERT_TRUE(
            op.update(as_bytes_view(mac_sha_vectors::kMacTestData.data() + 20U, 12U)).has_value());
        auto fin = op.sign_finish(mac);
        TEST_ASSERT_TRUE(fin.has_value());
        TEST_ASSERT_EQUAL(32U, *fin);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(mac_sha_vectors::kExpectedHmacSha256.data(), mac.data(), 32U);
    }

    {
        auto op_res = idf_cpp::sec::MacOperation::start_verify(key.view(), alg);
        TEST_ASSERT_TRUE(op_res.has_value());
        auto op = std::move(*op_res);
        TEST_ASSERT_TRUE(
            op.update(as_bytes_view(mac_sha_vectors::kMacTestData.data(), 16U)).has_value());
        TEST_ASSERT_TRUE(
            op.update(as_bytes_view(mac_sha_vectors::kMacTestData.data() + 16U, 16U)).has_value());
        TEST_ASSERT_TRUE(op.verify_finish(mac).has_value());
    }

    mac[0] ^= std::byte{0xFFU};
    {
        auto op_res = idf_cpp::sec::MacOperation::start_verify(key.view(), alg);
        TEST_ASSERT_TRUE(op_res.has_value());
        auto op = std::move(*op_res);
        TEST_ASSERT_TRUE(
            op.update(std::as_bytes(std::span{mac_sha_vectors::kMacTestData})).has_value());
        auto ver_bad = op.verify_finish(mac);
        TEST_ASSERT_FALSE(ver_bad.has_value());
        TEST_ASSERT_EQUAL(static_cast<int32_t>(idf_cpp::sec::PsaCode::InvalidSignature),
                          static_cast<int32_t>(ver_bad.error().code()));
    }
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_SHA256_C");
#endif
}

TEST_CASE("PSA HMAC SHA-256 16-byte truncated MAC [TC-099]", "[sec][S0][QEMU][hmac][TC-099]") {
#if defined(CONFIG_MBEDTLS_SHA256_C) && (CONFIG_MBEDTLS_SHA256_C)
    const auto alg = idf_cpp::sec::MacAlg::hmac(idf_cpp::sec::HashAlg::Sha256).truncated(16U);
    auto key = import_hmac_key(mac_sha_vectors::kHmacKey256, alg);

    std::array<std::byte, 16U> trunc_mac{};
    auto res = idf_cpp::sec::mac_compute(
        key.view(), alg, std::as_bytes(std::span{mac_sha_vectors::kMacTestData}), trunc_mac);
    TEST_ASSERT_TRUE(res.has_value());
    TEST_ASSERT_EQUAL(16U, *res);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(
        mac_sha_vectors::kExpectedHmacSha256.data(), trunc_mac.data(), 16U);

    TEST_ASSERT_TRUE(
        idf_cpp::sec::mac_verify(
            key.view(), alg, std::as_bytes(std::span{mac_sha_vectors::kMacTestData}), trunc_mac)
            .has_value());

    trunc_mac[15] ^= std::byte{0x01U};
    auto ver_trunc_bad = idf_cpp::sec::mac_verify(
        key.view(), alg, std::as_bytes(std::span{mac_sha_vectors::kMacTestData}), trunc_mac);
    TEST_ASSERT_FALSE(ver_trunc_bad.has_value());
    TEST_ASSERT_EQUAL(static_cast<int32_t>(idf_cpp::sec::PsaCode::InvalidSignature),
                      static_cast<int32_t>(ver_trunc_bad.error().code()));
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_MBEDTLS_SHA256_C");
#endif
}

TEST_CASE("PSA SHA-1 / SHA-256 / SHA-512 interleaving [TC-100]", "[sec][S0][QEMU][sha][TC-100]") {
    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());

    std::array<uint8_t, 100U> as{};
    std::array<uint8_t, 100U> bs{};
    as.fill('a');
    bs.fill('b');

    std::array<std::byte, 32U> sha256_as{};
    auto op_sha256 = idf_cpp::sec::HashOperation::start(idf_cpp::sec::HashAlg::Sha256);
    TEST_ASSERT_TRUE(op_sha256.has_value());

#if defined(CONFIG_MBEDTLS_SHA1_C) && (CONFIG_MBEDTLS_SHA1_C)
    auto op_sha1 = idf_cpp::sec::HashOperation::start(idf_cpp::sec::HashAlg::Sha1);
    TEST_ASSERT_TRUE(op_sha1.has_value());
#endif
#if defined(SOC_SHA_SUPPORT_SHA512) && (SOC_SHA_SUPPORT_SHA512) && \
    defined(CONFIG_MBEDTLS_SHA512_C) && (CONFIG_MBEDTLS_SHA512_C)
    auto op_sha512 = idf_cpp::sec::HashOperation::start(idf_cpp::sec::HashAlg::Sha512);
    TEST_ASSERT_TRUE(op_sha512.has_value());
#endif

    for (int i = 0; i < 10; ++i) {
        TEST_ASSERT_TRUE(op_sha256->update(std::as_bytes(std::span{as})).has_value());
#if defined(CONFIG_MBEDTLS_SHA1_C) && (CONFIG_MBEDTLS_SHA1_C)
        TEST_ASSERT_TRUE(op_sha1->update(std::as_bytes(std::span{as})).has_value());
#endif
#if defined(SOC_SHA_SUPPORT_SHA512) && (SOC_SHA_SUPPORT_SHA512) && \
    defined(CONFIG_MBEDTLS_SHA512_C) && (CONFIG_MBEDTLS_SHA512_C)
        TEST_ASSERT_TRUE(op_sha512->update(std::as_bytes(std::span{bs})).has_value());
#endif
    }

    auto fin256 = op_sha256->finish(sha256_as);
    TEST_ASSERT_TRUE(fin256.has_value());
    TEST_ASSERT_EQUAL(32U, *fin256);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(
        mac_sha_vectors::kSha256ThousandAs.data(), sha256_as.data(), 32U);

#if defined(CONFIG_MBEDTLS_SHA1_C) && (CONFIG_MBEDTLS_SHA1_C)
    std::array<std::byte, 20U> sha1_as{};
    auto fin1 = op_sha1->finish(sha1_as);
    TEST_ASSERT_TRUE(fin1.has_value());
    TEST_ASSERT_EQUAL(20U, *fin1);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(
        mac_sha_vectors::kSha1ThousandAs.data(), sha1_as.data(), 20U);
#endif

#if defined(SOC_SHA_SUPPORT_SHA512) && (SOC_SHA_SUPPORT_SHA512) && \
    defined(CONFIG_MBEDTLS_SHA512_C) && (CONFIG_MBEDTLS_SHA512_C)
    std::array<std::byte, 64U> sha512_bs{};
    auto fin512 = op_sha512->finish(sha512_bs);
    TEST_ASSERT_TRUE(fin512.has_value());
    TEST_ASSERT_EQUAL(64U, *fin512);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(
        mac_sha_vectors::kSha512ThousandBs.data(), sha512_bs.data(), 64U);
#endif
}

TEST_CASE("PSA SHA-1 / SHA-256 multithreading [TC-101]", "[sec][S0][QEMU][sha][TC-101]") {
    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());

    struct ShaTaskState {
        SemaphoreHandle_t done{nullptr};
        bool sha1_mode{false};
        std::atomic<bool> ok{true};
    };

    auto worker = +[](void *arg) {
        auto *st = static_cast<ShaTaskState *>(arg);
        std::array<uint8_t, 100U> buf{};
        buf.fill(st->sha1_mode ? 'a' : 'b');
        bool all_ok = true;

        for (int iter = 0; iter < 30; ++iter) {
            if (st->sha1_mode) {
#if defined(CONFIG_MBEDTLS_SHA1_C) && (CONFIG_MBEDTLS_SHA1_C)
                auto op = idf_cpp::sec::HashOperation::start(idf_cpp::sec::HashAlg::Sha1);
                if (!op.has_value()) {
                    all_ok = false;
                    break;
                }
                for (int j = 0; j < 10; ++j) {
                    if (!op->update(std::as_bytes(std::span{buf})).has_value()) {
                        all_ok = false;
                        break;
                    }
                }
                if (!all_ok) {
                    break;
                }
                std::array<std::byte, 20U> digest{};
                auto f = op->finish(digest);
                if (!f.has_value() || *f != 20U ||
                    std::memcmp(digest.data(), mac_sha_vectors::kSha1ThousandAs.data(), 20U) != 0) {
                    all_ok = false;
                    break;
                }
#endif
            } else {
                auto op = idf_cpp::sec::HashOperation::start(idf_cpp::sec::HashAlg::Sha256);
                if (!op.has_value()) {
                    all_ok = false;
                    break;
                }
                for (int j = 0; j < 10; ++j) {
                    if (!op->update(std::as_bytes(std::span{buf})).has_value()) {
                        all_ok = false;
                        break;
                    }
                }
                if (!all_ok) {
                    break;
                }
                std::array<std::byte, 32U> digest{};
                auto f = op->finish(digest);
                if (!f.has_value() || *f != 32U ||
                    std::memcmp(digest.data(), mac_sha_vectors::kSha256ThousandBs.data(), 32U) != 0) {
                    all_ok = false;
                    break;
                }
            }
            taskYIELD();
        }
        st->ok.store(all_ok, std::memory_order_release);
        xSemaphoreGive(st->done);
        vTaskDelete(nullptr);
    };

    SemaphoreHandle_t done = xSemaphoreCreateCounting(4, 0);
    TEST_ASSERT_NOT_NULL(done);
    std::array<ShaTaskState, 4U> states = {{
        {done, true, false},
        {done, false, false},
        {done, true, false},
        {done, false, false},
    }};
    for (std::size_t i = 0U; i < states.size(); ++i) {
        TEST_ASSERT_EQUAL(pdPASS, xTaskCreate(worker, "sha_mt", 4096, &states[i], 3, nullptr));
    }
    for (std::size_t i = 0U; i < states.size(); ++i) {
        TEST_ASSERT_TRUE(xSemaphoreTake(done, pdMS_TO_TICKS(20000)));
    }
    for (std::size_t i = 0U; i < states.size(); ++i) {
        TEST_ASSERT_TRUE(states[i].ok.load(std::memory_order_acquire));
    }
    vSemaphoreDelete(done);
}

TEST_CASE("PSA SHA-1 / SHA-256 / SHA-512 multithreaded validation [TC-102]",
          "[sec][S0][QEMU][sha][TC-102]") {
    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());

    struct SelfTaskState {
        SemaphoreHandle_t done{nullptr};
        std::atomic<bool> ok{true};
    };

    auto worker = +[](void *arg) {
        auto *st = static_cast<SelfTaskState *>(arg);
        std::array<uint8_t, 100U> bs{};
        bs.fill('b');
        std::array<std::byte, 64U> out{};

        for (int iter = 0; iter < 50; ++iter) {
#if defined(CONFIG_MBEDTLS_SHA1_C) && (CONFIG_MBEDTLS_SHA1_C)
            auto op1 = idf_cpp::sec::HashOperation::start(idf_cpp::sec::HashAlg::Sha1);
            if (!op1.has_value() ||
                !op1->update(std::as_bytes(std::span{bs})).has_value() ||
                !op1->finish(std::span<std::byte>{out.data(), 20U}).has_value()) {
                st->ok.store(false, std::memory_order_relaxed);
                break;
            }
#endif
            auto op256 = idf_cpp::sec::HashOperation::start(idf_cpp::sec::HashAlg::Sha256);
            if (!op256.has_value() ||
                !op256->update(std::as_bytes(std::span{bs})).has_value() ||
                !op256->finish(std::span<std::byte>{out.data(), 32U}).has_value()) {
                st->ok.store(false, std::memory_order_relaxed);
                break;
            }
#if defined(SOC_SHA_SUPPORT_SHA512) && (SOC_SHA_SUPPORT_SHA512) && \
    defined(CONFIG_MBEDTLS_SHA512_C) && (CONFIG_MBEDTLS_SHA512_C)
            auto op512 = idf_cpp::sec::HashOperation::start(idf_cpp::sec::HashAlg::Sha512);
            if (!op512.has_value() ||
                !op512->update(std::as_bytes(std::span{bs})).has_value() ||
                !op512->finish(out).has_value()) {
                st->ok.store(false, std::memory_order_relaxed);
                break;
            }
#endif
            if ((iter % 10) == 0) {
                taskYIELD();
            }
        }
        xSemaphoreGive(st->done);
        vTaskDelete(nullptr);
    };

    SemaphoreHandle_t done = xSemaphoreCreateCounting(2, 0);
    TEST_ASSERT_NOT_NULL(done);
    SelfTaskState st1{done};
    SelfTaskState st2{done};
    TEST_ASSERT_EQUAL(pdPASS, xTaskCreate(worker, "sha_st1", 4096, &st1, 3, nullptr));
    TEST_ASSERT_EQUAL(pdPASS, xTaskCreate(worker, "sha_st2", 4096, &st2, 3, nullptr));
    TEST_ASSERT_TRUE(xSemaphoreTake(done, pdMS_TO_TICKS(30000)));
    TEST_ASSERT_TRUE(xSemaphoreTake(done, pdMS_TO_TICKS(30000)));
    TEST_ASSERT_TRUE(st1.ok.load(std::memory_order_relaxed));
    TEST_ASSERT_TRUE(st2.ok.load(std::memory_order_relaxed));
    vSemaphoreDelete(done);
}

TEST_CASE("PSA SHA-512 clone via HashOperation::clone [TC-103]", "[sec][S0][QEMU][sha][TC-103]") {
#if defined(SOC_SHA_SUPPORT_SHA512) && (SOC_SHA_SUPPORT_SHA512) && \
    defined(CONFIG_MBEDTLS_SHA512_C) && (CONFIG_MBEDTLS_SHA512_C)
    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());
    std::array<uint8_t, 100U> bs{};
    std::array<uint8_t, 100U> cs{};
    bs.fill('b');
    cs.fill('c');

    auto op_res = idf_cpp::sec::HashOperation::start(idf_cpp::sec::HashAlg::Sha512);
    TEST_ASSERT_TRUE(op_res.has_value());
    auto op = std::move(*op_res);
    for (int i = 0; i < 5; ++i) {
        TEST_ASSERT_TRUE(op.update(std::as_bytes(std::span{bs})).has_value());
    }

    auto clone_res = op.clone();
    TEST_ASSERT_TRUE(clone_res.has_value());
    auto clone = std::move(*clone_res);

    for (int i = 0; i < 5; ++i) {
        TEST_ASSERT_TRUE(op.update(std::as_bytes(std::span{bs})).has_value());
        TEST_ASSERT_TRUE(clone.update(std::as_bytes(std::span{cs})).has_value());
    }

    std::array<std::byte, 64U> digest_b{};
    std::array<std::byte, 64U> digest_bc{};
    auto fb = op.finish(digest_b);
    auto fbc = clone.finish(digest_bc);
    TEST_ASSERT_TRUE(fb.has_value());
    TEST_ASSERT_TRUE(fbc.has_value());
    TEST_ASSERT_EQUAL(64U, *fb);
    TEST_ASSERT_EQUAL(64U, *fbc);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(mac_sha_vectors::kSha512ThousandBs.data(), digest_b.data(), 64U);
    TEST_ASSERT_FALSE(idf_cpp::sec::constant_time_equal(std::span<const std::byte>{digest_b},
                                                    std::span<const std::byte>{digest_bc}));
#else
    TEST_IGNORE_MESSAGE("Requires SOC_SHA_SUPPORT_SHA512 && CONFIG_MBEDTLS_SHA512_C");
#endif
}

TEST_CASE("PSA SHA-384 clone via HashOperation::clone [TC-104]", "[sec][S0][QEMU][sha][TC-104]") {
#if defined(SOC_SHA_SUPPORT_SHA512) && (SOC_SHA_SUPPORT_SHA512) && \
    defined(CONFIG_MBEDTLS_SHA512_C) && (CONFIG_MBEDTLS_SHA512_C)
    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());
    std::array<uint8_t, 100U> bs{};
    std::array<uint8_t, 100U> cs{};
    bs.fill('b');
    cs.fill('c');

    auto op_res = idf_cpp::sec::HashOperation::start(idf_cpp::sec::HashAlg::Sha384);
    TEST_ASSERT_TRUE(op_res.has_value());
    auto op = std::move(*op_res);
    for (int i = 0; i < 5; ++i) {
        TEST_ASSERT_TRUE(op.update(std::as_bytes(std::span{bs})).has_value());
    }

    auto clone_res = op.clone();
    TEST_ASSERT_TRUE(clone_res.has_value());
    auto clone = std::move(*clone_res);

    for (int i = 0; i < 5; ++i) {
        TEST_ASSERT_TRUE(op.update(std::as_bytes(std::span{bs})).has_value());
        TEST_ASSERT_TRUE(clone.update(std::as_bytes(std::span{cs})).has_value());
    }

    std::array<std::byte, 48U> digest_b{};
    std::array<std::byte, 48U> digest_bc{};
    auto fb = op.finish(digest_b);
    auto fbc = clone.finish(digest_bc);
    TEST_ASSERT_TRUE(fb.has_value());
    TEST_ASSERT_TRUE(fbc.has_value());
    TEST_ASSERT_EQUAL(48U, *fb);
    TEST_ASSERT_EQUAL(48U, *fbc);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(mac_sha_vectors::kSha384ThousandBs.data(), digest_b.data(), 48U);
    TEST_ASSERT_FALSE(idf_cpp::sec::constant_time_equal(std::span<const std::byte>{digest_b},
                                                    std::span<const std::byte>{digest_bc}));
#else
    TEST_IGNORE_MESSAGE("Requires SOC_SHA_SUPPORT_SHA512 && CONFIG_MBEDTLS_SHA512_C");
#endif
}

TEST_CASE("PSA SHA-256 clone via HashOperation::clone [TC-105]", "[sec][S0][QEMU][sha][TC-105]") {
    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());
    std::array<uint8_t, 100U> bs{};
    std::array<uint8_t, 100U> cs{};
    bs.fill('b');
    cs.fill('c');

    auto op_res = idf_cpp::sec::HashOperation::start(idf_cpp::sec::HashAlg::Sha256);
    TEST_ASSERT_TRUE(op_res.has_value());
    auto op = std::move(*op_res);
    for (int i = 0; i < 5; ++i) {
        TEST_ASSERT_TRUE(op.update(std::as_bytes(std::span{bs})).has_value());
    }

    auto clone_res = op.clone();
    TEST_ASSERT_TRUE(clone_res.has_value());
    auto clone = std::move(*clone_res);

    for (int i = 0; i < 5; ++i) {
        TEST_ASSERT_TRUE(op.update(std::as_bytes(std::span{bs})).has_value());
        TEST_ASSERT_TRUE(clone.update(std::as_bytes(std::span{cs})).has_value());
    }

    std::array<std::byte, 32U> digest_b{};
    std::array<std::byte, 32U> digest_bc{};
    auto fb = op.finish(digest_b);
    auto fbc = clone.finish(digest_bc);
    TEST_ASSERT_TRUE(fb.has_value());
    TEST_ASSERT_TRUE(fbc.has_value());
    TEST_ASSERT_EQUAL(32U, *fb);
    TEST_ASSERT_EQUAL(32U, *fbc);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(mac_sha_vectors::kSha256ThousandBs.data(), digest_b.data(), 32U);
    TEST_ASSERT_FALSE(idf_cpp::sec::constant_time_equal(std::span<const std::byte>{digest_b},
                                                    std::span<const std::byte>{digest_bc}));
}

TEST_CASE("PSA SHA-256 HashOperation moved across FreeRTOS tasks [TC-106]",
          "[sec][S0][QEMU][sha][TC-106]") {
    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());
    std::array<uint8_t, 100U> as{};
    as.fill('a');

    auto op_res = idf_cpp::sec::HashOperation::start(idf_cpp::sec::HashAlg::Sha256);
    TEST_ASSERT_TRUE(op_res.has_value());
    auto op = std::move(*op_res);
    for (int i = 0; i < 5; ++i) {
        TEST_ASSERT_TRUE(op.update(std::as_bytes(std::span{as})).has_value());
    }

    struct FinaliseParam {
        idf_cpp::sec::HashOperation op;
        std::array<std::byte, 32U> result{};
        bool ok{false};
        SemaphoreHandle_t done{nullptr};
    };

    FinaliseParam param;
    param.op = std::move(op);
    param.done = xSemaphoreCreateBinary();
    TEST_ASSERT_NOT_NULL(param.done);
    TEST_ASSERT_FALSE(op.is_active());
    TEST_ASSERT_TRUE(param.op.is_active());

    auto task_fn = +[](void *arg) {
        auto *p = static_cast<FinaliseParam *>(arg);
        std::array<uint8_t, 100U> chunk{};
        chunk.fill('a');
        bool all_ok = true;
        for (int i = 0; i < 5; ++i) {
            if (!p->op.update(std::as_bytes(std::span{chunk})).has_value()) {
                all_ok = false;
                break;
            }
        }
        if (all_ok) {
            auto fin = p->op.finish(p->result);
            all_ok = fin.has_value() && (*fin == 32U);
        }
        p->ok = all_ok;
        xSemaphoreGive(p->done);
        vTaskDelete(nullptr);
    };

    TEST_ASSERT_EQUAL(pdPASS, xTaskCreate(task_fn, "sha_move", 4096, &param, 3, nullptr));
    TEST_ASSERT_TRUE(xSemaphoreTake(param.done, pdMS_TO_TICKS(10000)));
    TEST_ASSERT_TRUE(param.ok);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(
        mac_sha_vectors::kSha256ThousandAs.data(), param.result.data(), 32U);
    vSemaphoreDelete(param.done);
}

TEST_CASE("PSA SHA-256 input in flash .rodata [TC-107]", "[sec][S0][QEMU][sha][TC-107]") {
    static const std::array<uint8_t, 150U> kFlashVector = {
        0xe4, 0x1a, 0x1a, 0x30, 0x71, 0xd3, 0x94, 0xb0, 0xc3, 0x7e, 0x99, 0x9f, 0x1a, 0xde, 0x4a,
        0x36, 0xb1, 0x01, 0x81, 0x2b, 0x41, 0x91, 0x11, 0x7f, 0xd8, 0xe1, 0xd5, 0xe5, 0x52, 0x6d,
        0x92, 0xee, 0x6c, 0xf7, 0x70, 0xea, 0x3a, 0x0b, 0xc9, 0x97, 0xc0, 0x12, 0x6f, 0x10, 0x5b,
        0x90, 0xd8, 0x52, 0x91, 0x69, 0xea, 0xc4, 0x1f, 0x0c, 0xcf, 0xc6, 0xf0, 0x43, 0xc6, 0xa3,
        0x1f, 0x46, 0x3c, 0x3d, 0x25, 0xe5, 0xa8, 0x27, 0x86, 0x85, 0x32, 0x3f, 0x33, 0xd8, 0x40,
        0xc4, 0x41, 0xf6, 0x4b, 0x12, 0xd8, 0x5e, 0x04, 0x27, 0x42, 0x90, 0x73, 0x04, 0x08, 0x42,
        0xd1, 0x64, 0x0d, 0x84, 0x03, 0x01, 0x76, 0x88, 0xe4, 0x95, 0xdf, 0xe7, 0x62, 0xb4, 0xb3,
        0xb2, 0x7e, 0x6d, 0x78, 0xca, 0x79, 0x82, 0xcc, 0xba, 0x22, 0xd2, 0x90, 0x2e, 0xe3, 0xa8,
        0x2a, 0x53, 0x3a, 0xb1, 0x9a, 0x7f, 0xb7, 0x8b, 0xfa, 0x32, 0x47, 0xc1, 0x5c, 0x06, 0x4f,
        0x7b, 0xcd, 0xb3, 0xf4, 0xf1, 0xd0, 0xb5, 0xbf, 0xfb, 0x7c, 0xc3, 0xa5, 0xb2, 0xc4, 0xd4,
    };
    static constexpr std::array<uint8_t, 32U> kExpectedDigest = {
        0xff, 0x1c, 0x60, 0xcb, 0x21, 0xf0, 0x63, 0x68,
        0xb9, 0xfc, 0xfe, 0xad, 0x3e, 0xb0, 0x2e, 0xd1,
        0xf9, 0x08, 0x82, 0x82, 0x83, 0x06, 0xc1, 0x8a,
        0x98, 0x5d, 0x36, 0xc0, 0xb7, 0xeb, 0x35, 0xe0,
    };
    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());
    TEST_ASSERT_TRUE(esp_ptr_in_drom(kFlashVector.data()));

    std::array<std::byte, 32U> digest{};
    auto res = idf_cpp::sec::hash_compute(
        idf_cpp::sec::HashAlg::Sha256, std::as_bytes(std::span{kFlashVector}), digest);
    TEST_ASSERT_TRUE(res.has_value());
    TEST_ASSERT_EQUAL(32U, *res);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(kExpectedDigest.data(), digest.data(), 32U);
}

TEST_CASE("PSA SHA-256 PSRAM DMA [TC-108]", "[sec][S0][sha][psram][TC-108]") {
#if defined(CONFIG_SPIRAM_USE_MALLOC) && (CONFIG_SPIRAM_USE_MALLOC)
    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());
    constexpr std::size_t kChunk = 16U * 1024U;
    auto *psram_buf = static_cast<uint8_t *>(
        heap_caps_malloc(kChunk, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    TEST_ASSERT_NOT_NULL(psram_buf);
    TEST_ASSERT_TRUE(esp_ptr_external_ram(psram_buf));
    std::memset(psram_buf, 0x54, kChunk);

    auto op_res = idf_cpp::sec::HashOperation::start(idf_cpp::sec::HashAlg::Sha256);
    TEST_ASSERT_TRUE(op_res.has_value());
    auto op = std::move(*op_res);
    for (int i = 0; i < 256; ++i) {
        TEST_ASSERT_TRUE(op.update(as_bytes_view(psram_buf, kChunk)).has_value());
    }
    std::array<uint8_t, 32U> digest{};
    auto fin = op.finish(as_writable_bytes_view(digest.data(), digest.size()));
    TEST_ASSERT_TRUE(fin.has_value());
    TEST_ASSERT_EQUAL(32U, *fin);

    std::array<char, 65U> hex{};
    bin_to_hex(hex, digest);
    TEST_ASSERT_EQUAL_STRING(
        "8d031167bd706ac337e07aa9129c34ae4ae792d0a79a2c70e7f012102e8adc3d", hex.data());
    std::free(psram_buf);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_SPIRAM_USE_MALLOC");
#endif
}

TEST_CASE("PSA SHA-256 task stack in RTC RAM [TC-109]", "[sec][S0][sha][rtc][TC-109]") {
#if defined(CONFIG_ESP_SYSTEM_RTC_FAST_MEM_AS_HEAP_DEPCHECK) && \
    (CONFIG_ESP_SYSTEM_RTC_FAST_MEM_AS_HEAP_DEPCHECK)
    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());
    static StaticTask_t s_rtc_task;
    constexpr std::size_t kStackSize = 3072U;
    auto *rtc_stack = static_cast<uint8_t *>(heap_caps_calloc(kStackSize, 1U, MALLOC_CAP_RTCRAM));
    TEST_ASSERT_NOT_NULL(rtc_stack);
    TEST_ASSERT_TRUE(esp_ptr_in_rtc_dram_fast(rtc_stack));

    struct RtcShaParam {
        SemaphoreHandle_t done{nullptr};
        bool ok{false};
    };
    RtcShaParam param{xSemaphoreCreateBinary(), false};
    TEST_ASSERT_NOT_NULL(param.done);

    auto task_fn = +[](void *arg) {
        auto *p = static_cast<RtcShaParam *>(arg);
        std::array<uint8_t, 100U> bs{};
        bs.fill('b');
        auto op = idf_cpp::sec::HashOperation::start(idf_cpp::sec::HashAlg::Sha256);
        bool ok = op.has_value();
        for (int i = 0; ok && (i < 10); ++i) {
            ok = op->update(std::as_bytes(std::span{bs})).has_value();
        }
        std::array<std::byte, 32U> out{};
        if (ok) {
            auto f = op->finish(out);
            ok = f.has_value() && (*f == 32U) &&
                 (std::memcmp(out.data(), mac_sha_vectors::kSha256ThousandBs.data(), 32U) == 0);
        }
        p->ok = ok;
        xSemaphoreGive(p->done);
        vTaskDelete(nullptr);
    };

    TEST_ASSERT_NOT_NULL(
        xTaskCreateStatic(task_fn, "sha_rtc", kStackSize, &param, 3, rtc_stack, &s_rtc_task));
    TEST_ASSERT_TRUE(xSemaphoreTake(param.done, pdMS_TO_TICKS(10000)));
    TEST_ASSERT_TRUE(param.ok);
    vTaskDelay(pdMS_TO_TICKS(200));
    std::free(rtc_stack);
    vSemaphoreDelete(param.done);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_ESP_SYSTEM_RTC_FAST_MEM_AS_HEAP_DEPCHECK");
#endif
}

TEST_CASE("PSA SHA-256 task stack in PSRAM [TC-110]", "[sec][S0][sha][psram][TC-110]") {
#if defined(CONFIG_FREERTOS_TASK_CREATE_ALLOW_EXT_MEM) && \
    (CONFIG_FREERTOS_TASK_CREATE_ALLOW_EXT_MEM) && \
    defined(CONFIG_SPIRAM_USE_MALLOC) && (CONFIG_SPIRAM_USE_MALLOC)
    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());
    static StaticTask_t s_psram_task;
    constexpr std::size_t kStackSize = 3072U;
    auto *psram_stack = static_cast<uint8_t *>(heap_caps_calloc(kStackSize, 1U, MALLOC_CAP_SPIRAM));
    TEST_ASSERT_NOT_NULL(psram_stack);
    TEST_ASSERT_TRUE(esp_ptr_external_ram(psram_stack));

    struct PsramShaParam {
        SemaphoreHandle_t done{nullptr};
        bool ok{false};
    };
    PsramShaParam param{xSemaphoreCreateBinary(), false};
    TEST_ASSERT_NOT_NULL(param.done);

    auto task_fn = +[](void *arg) {
        auto *p = static_cast<PsramShaParam *>(arg);
        std::array<uint8_t, 100U> bs{};
        bs.fill('b');
        auto op = idf_cpp::sec::HashOperation::start(idf_cpp::sec::HashAlg::Sha256);
        bool ok = op.has_value();
        for (int i = 0; ok && (i < 10); ++i) {
            ok = op->update(std::as_bytes(std::span{bs})).has_value();
        }
        std::array<std::byte, 32U> out{};
        if (ok) {
            auto f = op->finish(out);
            ok = f.has_value() && (*f == 32U) &&
                 (std::memcmp(out.data(), mac_sha_vectors::kSha256ThousandBs.data(), 32U) == 0);
        }
        p->ok = ok;
        xSemaphoreGive(p->done);
        vTaskDelete(nullptr);
    };

    TEST_ASSERT_NOT_NULL(
        xTaskCreateStatic(task_fn, "sha_psram", kStackSize, &param, 3, psram_stack, &s_psram_task));
    TEST_ASSERT_TRUE(xSemaphoreTake(param.done, pdMS_TO_TICKS(10000)));
    TEST_ASSERT_TRUE(param.ok);
    vTaskDelay(pdMS_TO_TICKS(200));
    std::free(psram_stack);
    vSemaphoreDelete(param.done);
#else
    TEST_IGNORE_MESSAGE("Requires CONFIG_FREERTOS_TASK_CREATE_ALLOW_EXT_MEM && CONFIG_SPIRAM_USE_MALLOC");
#endif
}

TEST_CASE("PSA SHA-384 hello world clone [TC-111]", "[sec][S0][QEMU][sha][TC-111]") {
#if defined(SOC_SHA_SUPPORT_SHA512) && (SOC_SHA_SUPPORT_SHA512) && \
    defined(CONFIG_MBEDTLS_SHA512_C) && (CONFIG_MBEDTLS_SHA512_C)
    static constexpr std::array<uint8_t, 48U> kExpectedHelloWorld = {
        0xfd, 0xbd, 0x8e, 0x75, 0xa6, 0x7f, 0x29, 0xf7,
        0x01, 0xa4, 0xe0, 0x40, 0x38, 0x5e, 0x2e, 0x23,
        0x98, 0x63, 0x03, 0xea, 0x10, 0x23, 0x92, 0x11,
        0xaf, 0x90, 0x7f, 0xcb, 0xb8, 0x35, 0x78, 0xb3,
        0xe4, 0x17, 0xcb, 0x71, 0xce, 0x64, 0x6e, 0xfd,
        0x08, 0x19, 0xdd, 0x8c, 0x08, 0x8d, 0xe1, 0xbd,
    };

    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());
    auto op_res = idf_cpp::sec::HashOperation::start(idf_cpp::sec::HashAlg::Sha384);
    TEST_ASSERT_TRUE(op_res.has_value());
    auto op = std::move(*op_res);
    TEST_ASSERT_TRUE(op.update(as_bytes_view(std::string_view{"hello"})).has_value());

    auto clone_res = op.clone();
    TEST_ASSERT_TRUE(clone_res.has_value());
    auto clone = std::move(*clone_res);
    TEST_ASSERT_TRUE(clone.update(as_bytes_view(std::string_view{" world"})).has_value());

    std::array<std::byte, 48U> out_clone{};
    auto fin = clone.finish(out_clone);
    TEST_ASSERT_TRUE(fin.has_value());
    TEST_ASSERT_EQUAL(48U, *fin);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(kExpectedHelloWorld.data(), out_clone.data(), 48U);
#else
    TEST_IGNORE_MESSAGE("Requires SOC_SHA_SUPPORT_SHA512 && CONFIG_MBEDTLS_SHA512_C");
#endif
}

TEST_CASE("esp_sha() 32KB+6B SHA-1/224/384/512 [TC-112]", "[sec][S0][QEMU][sha][TC-112]") {
#if defined(SOC_SHA_SUPPORTED) && (SOC_SHA_SUPPORTED) && \
    defined(CONFIG_MBEDTLS_HARDWARE_SHA) && (CONFIG_MBEDTLS_HARDWARE_SHA)
    constexpr std::size_t kLen = (32U * 1024U) + 6U;
    auto *input = static_cast<uint8_t *>(
        heap_caps_malloc(kLen, MALLOC_CAP_DMA | MALLOC_CAP_8BIT | MALLOC_CAP_INTERNAL));
    TEST_ASSERT_NOT_NULL(input);
    std::memset(input, 0xEE, kLen);

#if defined(CONFIG_MBEDTLS_SHA1_C) && (CONFIG_MBEDTLS_SHA1_C)
    static constexpr std::array<uint8_t, 20U> kExpectedSha1 = {
        0xc7, 0xbb, 0xd3, 0x74, 0xf2, 0xf6, 0x20, 0x86, 0x61, 0xf4,
        0x50, 0xd5, 0xf5, 0x18, 0x44, 0xcc, 0x7a, 0xb7, 0xa5, 0x4a,
    };
    std::array<uint8_t, 20U> sha1_out{};
    esp_sha(SHA1, input, kLen, sha1_out.data());
    TEST_ASSERT_EQUAL_HEX8_ARRAY(kExpectedSha1.data(), sha1_out.data(), 20U);
#endif

#if defined(SOC_SHA_SUPPORT_SHA224) && (SOC_SHA_SUPPORT_SHA224) && \
    (!defined(CONFIG_MBEDTLS_USE_CRYPTO_ROM_IMPL) || !(CONFIG_MBEDTLS_USE_CRYPTO_ROM_IMPL))
    static constexpr std::array<uint8_t, 28U> kExpectedSha224 = {
        0xc0, 0x2a, 0x54, 0x2f, 0x70, 0x93, 0xaa, 0x3e, 0xb6, 0xec, 0xe6, 0xb2, 0xb8, 0xe6,
        0x57, 0x27, 0xf9, 0x34, 0x9e, 0xb7, 0xbc, 0x96, 0x0d, 0xf5, 0xd9, 0x87, 0xa8, 0x17,
    };
    std::array<uint8_t, 28U> sha224_out{};
    esp_sha(SHA2_224, input, kLen, sha224_out.data());
    TEST_ASSERT_EQUAL_HEX8_ARRAY(kExpectedSha224.data(), sha224_out.data(), 28U);
#endif

#if defined(SOC_SHA_SUPPORT_SHA384) && (SOC_SHA_SUPPORT_SHA384) && \
    defined(CONFIG_MBEDTLS_SHA512_C) && (CONFIG_MBEDTLS_SHA512_C)
    static constexpr std::array<uint8_t, 48U> kExpectedSha384 = {
        0x72, 0x13, 0xc8, 0x09, 0x7b, 0xbc, 0x9e, 0x65, 0x02, 0xf8, 0x1d, 0xd2,
        0x02, 0xd3, 0xd1, 0x80, 0x48, 0xb9, 0xfb, 0x10, 0x2f, 0x1b, 0xd1, 0x40,
        0x4c, 0xc6, 0x3c, 0xfe, 0xcf, 0xa0, 0x83, 0x1b, 0x6e, 0xfb, 0x97, 0x17,
        0x65, 0x08, 0x28, 0x04, 0x2f, 0x06, 0x2c, 0x97, 0x4e, 0xf8, 0x26, 0x86,
    };
    std::array<uint8_t, 48U> sha384_out{};
    esp_sha(SHA2_384, input, kLen, sha384_out.data());
    TEST_ASSERT_EQUAL_HEX8_ARRAY(kExpectedSha384.data(), sha384_out.data(), 48U);
#endif

#if defined(SOC_SHA_SUPPORT_SHA512) && (SOC_SHA_SUPPORT_SHA512) && \
    defined(CONFIG_MBEDTLS_SHA512_C) && (CONFIG_MBEDTLS_SHA512_C)
    static constexpr std::array<uint8_t, 64U> kExpectedSha512 = {
        0xc7, 0x7f, 0xda, 0x8c, 0xb3, 0x58, 0x14, 0x8a, 0x52, 0x3b, 0x46, 0x04, 0xc0, 0x85, 0xc5, 0xf0,
        0x46, 0x64, 0x14, 0xd5, 0x96, 0x7a, 0xa2, 0x80, 0x20, 0x9c, 0x04, 0x27, 0x7d, 0x3b, 0xf9, 0x1f,
        0xb2, 0xa3, 0x45, 0x3c, 0xa1, 0x6a, 0x8d, 0xdd, 0x35, 0x5e, 0x35, 0x57, 0x76, 0x22, 0x74, 0xd8,
        0x1e, 0x07, 0xc6, 0xa2, 0x9e, 0x3b, 0x65, 0x75, 0x80, 0x7d, 0xe6, 0x6e, 0x47, 0x61, 0x2c, 0x94,
    };
    std::array<uint8_t, 64U> sha512_out{};
    esp_sha(SHA2_512, input, kLen, sha512_out.data());
    TEST_ASSERT_EQUAL_HEX8_ARRAY(kExpectedSha512.data(), sha512_out.data(), 64U);
#endif

    std::free(input);
#else
    TEST_IGNORE_MESSAGE("Requires SOC_SHA_SUPPORTED && CONFIG_MBEDTLS_HARDWARE_SHA");
#endif
}

TEST_CASE("esp_sha() 1MB mmap flash vs hash_compute [TC-113]", "[sec][S0][QEMU][sha][TC-113]") {
#if defined(SOC_SHA_SUPPORTED) && (SOC_SHA_SUPPORTED) && \
    defined(CONFIG_MBEDTLS_HARDWARE_SHA) && (CONFIG_MBEDTLS_HARDWARE_SHA) && \
    (!defined(CONFIG_SECURE_ENABLE_TEE) || !(CONFIG_SECURE_ENABLE_TEE))
    constexpr std::size_t kLen = 1024U * 1024U;
    const void *ptr = nullptr;
    spi_flash_mmap_handle_t handle{};
    const esp_err_t err = spi_flash_mmap(
        0x0, kLen, SPI_FLASH_MMAP_FLAG_DATA | SPI_FLASH_MMAP_FLAG_BLOCKS_WRITE, &ptr, &handle);
    TEST_ASSERT_EQUAL_HEX32(ESP_OK, err);
    TEST_ASSERT_NOT_NULL(ptr);

    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());
    const auto *flash_u8 = static_cast<const uint8_t *>(ptr);
    const auto flash_bytes = as_bytes_view(flash_u8, kLen);

#if defined(CONFIG_MBEDTLS_SHA1_C) && (CONFIG_MBEDTLS_SHA1_C)
    std::array<uint8_t, 20U> sha1_hw{};
    std::array<std::byte, 20U> sha1_psa{};
    esp_sha(SHA1, flash_u8, kLen, sha1_hw.data());
    auto r1 = idf_cpp::sec::hash_compute(idf_cpp::sec::HashAlg::Sha1, flash_bytes, sha1_psa);
    TEST_ASSERT_TRUE(r1.has_value());
    TEST_ASSERT_EQUAL(20U, *r1);
    TEST_ASSERT_EQUAL_MEMORY(sha1_hw.data(), sha1_psa.data(), 20U);
    vTaskDelay(1);
#endif

    std::array<uint8_t, 32U> sha256_hw{};
    std::array<std::byte, 32U> sha256_psa{};
    esp_sha(SHA2_256, flash_u8, kLen, sha256_hw.data());
    auto r256 = idf_cpp::sec::hash_compute(idf_cpp::sec::HashAlg::Sha256, flash_bytes, sha256_psa);
    TEST_ASSERT_TRUE(r256.has_value());
    TEST_ASSERT_EQUAL(32U, *r256);
    TEST_ASSERT_EQUAL_MEMORY(sha256_hw.data(), sha256_psa.data(), 32U);
    vTaskDelay(1);

#if defined(SOC_SHA_SUPPORT_SHA512) && (SOC_SHA_SUPPORT_SHA512) && \
    defined(CONFIG_MBEDTLS_SHA512_C) && (CONFIG_MBEDTLS_SHA512_C)
    std::array<uint8_t, 64U> sha512_hw{};
    std::array<std::byte, 64U> sha512_psa{};
    esp_sha(SHA2_512, flash_u8, kLen, sha512_hw.data());
    auto r512 = idf_cpp::sec::hash_compute(idf_cpp::sec::HashAlg::Sha512, flash_bytes, sha512_psa);
    TEST_ASSERT_TRUE(r512.has_value());
    TEST_ASSERT_EQUAL(64U, *r512);
    TEST_ASSERT_EQUAL_MEMORY(sha512_hw.data(), sha512_psa.data(), 64U);
#endif

    spi_flash_munmap(handle);
#else
    TEST_IGNORE_MESSAGE("Requires SOC_SHA_SUPPORTED && CONFIG_MBEDTLS_HARDWARE_SHA && !TEE");
#endif
}

// ===========================================================================
// Part 6: C++26 RAII, Seam #5, Polyfill #6 & Lifecycle Tests (CPP-01 .. CPP-10)
// ===========================================================================

TEST_CASE("ensure_psa_initialized idempotency, PsaError & random_bytes [CPP-01]",
          "[sec][S0][QEMU][cpp][CPP-01]") {
    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());
    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());
    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());

    constexpr auto ok = idf_cpp::sec::PsaError::ok();
    static_assert(ok.is_ok());
    static_assert(ok.raw() == 0);

    const auto err_bad = idf_cpp::sec::PsaError::from_raw(-135 /* PSA_ERROR_INVALID_ARGUMENT */);
    TEST_ASSERT_FALSE(err_bad.is_ok());
    TEST_ASSERT_NOT_NULL(err_bad.name());
    TEST_ASSERT_FALSE(err_bad.to_error().is_ok());

    const auto status_ok = idf_cpp::sec::make_psa_status(0);
    TEST_ASSERT_TRUE(status_ok.has_value());
    const auto status_err = idf_cpp::sec::make_psa_status(-134 /* PSA_ERROR_NOT_SUPPORTED */);
    TEST_ASSERT_FALSE(status_err.has_value());

    TEST_ASSERT_FALSE(idf_cpp::sec::is_ds_error(ESP_OK));
    TEST_ASSERT_TRUE(idf_cpp::sec::is_ds_error(idf_cpp::sec::kErrDsInvalidPadding));
    TEST_ASSERT_FALSE(idf_cpp::sec::is_nvs_sec_error(ESP_OK));
    TEST_ASSERT_TRUE(idf_cpp::sec::is_nvs_sec_error(idf_cpp::sec::kErrNvsSecHmacKeyNotFound));

    std::array<std::byte, 32U> rnd_a{};
    std::array<std::byte, 32U> rnd_b{};
    TEST_ASSERT_TRUE(idf_cpp::sec::random_bytes(rnd_a).has_value());
    TEST_ASSERT_TRUE(idf_cpp::sec::random_bytes(rnd_b).has_value());
    TEST_ASSERT_FALSE(idf_cpp::sec::constant_time_equal(std::span<const std::byte>{rnd_a},
                                                    std::span<const std::byte>{rnd_b}));
}

TEST_CASE("PsaKeyHandle move-only, rvalue view deletion & release/adopt [CPP-02]",
          "[sec][S0][QEMU][cpp][CPP-02]") {
    static_assert(!std::is_copy_constructible_v<idf_cpp::sec::PsaKeyHandle>);
    static_assert(!std::is_copy_assignable_v<idf_cpp::sec::PsaKeyHandle>);
    static_assert(std::is_nothrow_move_constructible_v<idf_cpp::sec::PsaKeyHandle>);
    static_assert(std::is_nothrow_move_assignable_v<idf_cpp::sec::PsaKeyHandle>);

    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());

    idf_cpp::sec::KeyAttributes attrs;
    attrs.set_type(idf_cpp::sec::KeyType::aes())
        .set_bits(128U)
        .set_usage(idf_cpp::sec::KeyUsage::Export | idf_cpp::sec::KeyUsage::Copy |
                   idf_cpp::sec::KeyUsage::Encrypt | idf_cpp::sec::KeyUsage::Decrypt)
        .set_algorithm(idf_cpp::sec::CipherAlg::Ctr);

    auto gen_res = idf_cpp::sec::PsaKeyHandle::generate(attrs);
    TEST_ASSERT_TRUE(gen_res.has_value());
    auto key_a = std::move(*gen_res);
    TEST_ASSERT_TRUE(key_a.is_valid());
    TEST_ASSERT_TRUE(static_cast<bool>(key_a));

    std::array<std::byte, 16U> exported_a{};
    auto exp_a = key_a.export_key(exported_a);
    TEST_ASSERT_TRUE(exp_a.has_value());
    TEST_ASSERT_EQUAL(16U, *exp_a);

    // Move construction transfers ownership and invalidates moved-from handle
    const idf_cpp::sec::KeyId orig_id = key_a.id();
    idf_cpp::sec::PsaKeyHandle key_b = std::move(key_a);
    TEST_ASSERT_FALSE(key_a.is_valid());
    TEST_ASSERT_TRUE(key_b.is_valid());
    TEST_ASSERT_EQUAL(orig_id.raw(), key_b.id().raw());

    // Copy creates an independent key handle with matching raw secret
    idf_cpp::sec::KeyAttributes copy_attrs;
    copy_attrs.set_type(idf_cpp::sec::KeyType::aes())
        .set_bits(128U)
        .set_usage(idf_cpp::sec::KeyUsage::Export)
        .set_algorithm(idf_cpp::sec::CipherAlg::Ctr);
    auto copy_res = idf_cpp::sec::PsaKeyHandle::copy(key_b.view(), copy_attrs);
    TEST_ASSERT_TRUE(copy_res.has_value());
    std::array<std::byte, 16U> exported_copy{};
    auto exp_copy = copy_res->export_key(exported_copy);
    TEST_ASSERT_TRUE(exp_copy.has_value());
    TEST_ASSERT_EQUAL(16U, *exp_copy);
    TEST_ASSERT_TRUE(idf_cpp::sec::constant_time_equal(std::span<const std::byte>{exported_a},
                                                   std::span<const std::byte>{exported_copy}));
    TEST_ASSERT_TRUE(copy_res->destroy().has_value());

    // Release -> adopt -> destroy roundtrip
    const idf_cpp::sec::KeyId raw_released = key_b.release();
    TEST_ASSERT_FALSE(key_b.is_valid());
    auto adopted = idf_cpp::sec::PsaKeyHandle::adopt(raw_released);
    TEST_ASSERT_TRUE(adopted.is_valid());
    TEST_ASSERT_EQUAL(raw_released.raw(), adopted.id().raw());
    TEST_ASSERT_TRUE(adopted.destroy().has_value());
    TEST_ASSERT_FALSE(adopted.is_valid());
}

TEST_CASE("ZeroizedArray & ZeroizedVector self-overlap assign & wipe [CPP-03]",
          "[sec][S0][QEMU][cpp][CPP-03]") {
    // ZeroizedArray wipe on clear() & move-from
    {
        idf_cpp::sec::ZeroizedArray<16U, uint8_t> arr;
        TEST_ASSERT_EQUAL(16U, arr.size());
        TEST_ASSERT_FALSE(arr.empty());
        for (std::size_t i = 0U; i < arr.size(); ++i) {
            arr[i] = static_cast<uint8_t>(0xA0U + i);
        }
        idf_cpp::sec::ZeroizedArray<16U, uint8_t> moved = std::move(arr);
        for (std::size_t i = 0U; i < arr.size(); ++i) {
            TEST_ASSERT_EQUAL_HEX8(0x00U, arr[i]);
            TEST_ASSERT_EQUAL_HEX8(static_cast<uint8_t>(0xA0U + i), moved[i]);
        }
        moved.clear();
        for (std::size_t i = 0U; i < moved.size(); ++i) {
            TEST_ASSERT_EQUAL_HEX8(0x00U, moved[i]);
        }
    }

    // ZeroizedVector creation, self-overlapping assign(), clone(), resize(), clear()
    {
        static constexpr std::array<uint8_t, 16U> kInit = {
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        };
        auto vec_res = idf_cpp::sec::ZeroizedVector<uint8_t>::from_span(kInit);
        TEST_ASSERT_TRUE(vec_res.has_value());
        auto vec = std::move(*vec_res);
        TEST_ASSERT_EQUAL(16U, vec.size());

        // Overlapping subspan assign from middle of own buffer [4..12)
        TEST_ASSERT_TRUE(vec.assign(vec.span().subspan(4U, 8U)).has_value());
        TEST_ASSERT_EQUAL(8U, vec.size());
        for (std::size_t i = 0U; i < 8U; ++i) {
            TEST_ASSERT_EQUAL_UINT8(static_cast<uint8_t>(4U + i), vec[i]);
        }

        auto clone_res = vec.clone();
        TEST_ASSERT_TRUE(clone_res.has_value());
        TEST_ASSERT_TRUE(idf_cpp::sec::constant_time_equal(vec.bytes(), clone_res->bytes()));

        TEST_ASSERT_TRUE(vec.resize(24U).has_value());
        TEST_ASSERT_EQUAL(24U, vec.size());
        TEST_ASSERT_TRUE(vec.reserve(64U).has_value());
        TEST_ASSERT_TRUE(vec.capacity() >= 64U);

        vec.clear();
        TEST_ASSERT_TRUE(vec.empty());
    }
}

TEST_CASE("constant_time_equal() byte/u8/string_view edge cases [CPP-04]",
          "[sec][S0][QEMU][cpp][CPP-04]") {
    TEST_ASSERT_TRUE(idf_cpp::sec::constant_time_equal(std::string_view{}, std::string_view{}));
    TEST_ASSERT_TRUE(idf_cpp::sec::constant_time_equal(std::span<const uint8_t>{},
                                                   std::span<const uint8_t>{}));

    TEST_ASSERT_TRUE(
        idf_cpp::sec::constant_time_equal(std::string_view{"secret-mac-123"},
                                      std::string_view{"secret-mac-123"}));
    TEST_ASSERT_FALSE(
        idf_cpp::sec::constant_time_equal(std::string_view{"secret-mac-123"},
                                      std::string_view{"secret-mac-124"}));
    TEST_ASSERT_FALSE(
        idf_cpp::sec::constant_time_equal(std::string_view{"secret-mac-123"},
                                      std::string_view{"aecret-mac-123"}));
    TEST_ASSERT_FALSE(
        idf_cpp::sec::constant_time_equal(std::string_view{"short"}, std::string_view{"longer"}));

    static constexpr std::array<uint8_t, 4U> kA = {0x11, 0x22, 0x33, 0x44};
    static constexpr std::array<uint8_t, 4U> kB = {0x11, 0x22, 0x33, 0x44};
    static constexpr std::array<uint8_t, 4U> kC = {0x11, 0x20, 0x33, 0x44};
    TEST_ASSERT_TRUE(idf_cpp::sec::constant_time_equal(std::span<const uint8_t>{kA},
                                                   std::span<const uint8_t>{kB}));
    TEST_ASSERT_FALSE(idf_cpp::sec::constant_time_equal(std::span<const uint8_t>{kA},
                                                    std::span<const uint8_t>{kC}));
}

TEST_CASE("Multipart operations abort-on-drop, move stability & HKDF-SHA256 [CPP-05]",
          "[sec][S0][QEMU][cpp][CPP-05]") {
    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());

    // HashOperation move + abort-on-drop + explicit abort()
    {
        auto h1 = idf_cpp::sec::HashOperation::start(idf_cpp::sec::HashAlg::Sha256);
        TEST_ASSERT_TRUE(h1.has_value());
        TEST_ASSERT_TRUE(h1->is_active());
        auto h2 = std::move(*h1);
        TEST_ASSERT_FALSE(h1->is_active());
        TEST_ASSERT_TRUE(h2.is_active());
        TEST_ASSERT_TRUE(h2.update(as_bytes_view(std::string_view{"abc"})).has_value());
        TEST_ASSERT_TRUE(h2.abort().has_value());
        TEST_ASSERT_FALSE(h2.is_active());
    }

    // Dropped unfinished CipherOperation / AeadOperation / MacOperation safely aborts C state
    {
        std::array<uint8_t, 16U> k{};
        k.fill(0x22U);
        auto aes_key = import_aes_key(k, idf_cpp::sec::KeyUsage::Encrypt, idf_cpp::sec::CipherAlg::Ctr);
        auto c = idf_cpp::sec::CipherOperation::start_encrypt(aes_key.view(), idf_cpp::sec::CipherAlg::Ctr);
        TEST_ASSERT_TRUE(c.has_value());
        TEST_ASSERT_TRUE(c->is_active());
    }

    // RFC 5869 HKDF-SHA256 Test Case 1 via KeyDerivation
#if defined(CONFIG_MBEDTLS_SHA256_C) && (CONFIG_MBEDTLS_SHA256_C)
    static constexpr std::array<uint8_t, 22U> kIkm = {
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
    };
    static constexpr std::array<uint8_t, 13U> kSalt = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
    };
    static constexpr std::array<uint8_t, 10U> kInfo = {
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9,
    };
    static constexpr std::array<uint8_t, 42U> kExpectedOkm = {
        0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
        0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
        0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65,
    };

    auto kdf_res = idf_cpp::sec::KeyDerivation::start(idf_cpp::sec::KdfAlg::hkdf(idf_cpp::sec::HashAlg::Sha256));
    TEST_ASSERT_TRUE(kdf_res.has_value());
    auto kdf = std::move(*kdf_res);
    TEST_ASSERT_TRUE(kdf.is_active());
    TEST_ASSERT_TRUE(
        kdf.input_bytes(idf_cpp::sec::KdfStep::Salt, std::as_bytes(std::span{kSalt})).has_value());
    TEST_ASSERT_TRUE(
        kdf.input_bytes(idf_cpp::sec::KdfStep::Secret, std::as_bytes(std::span{kIkm})).has_value());
    TEST_ASSERT_TRUE(
        kdf.input_bytes(idf_cpp::sec::KdfStep::Info, std::as_bytes(std::span{kInfo})).has_value());

    std::array<std::byte, 42U> okm{};
    TEST_ASSERT_TRUE(kdf.output_bytes(okm).has_value());
    TEST_ASSERT_EQUAL_HEX8_ARRAY(kExpectedOkm.data(), okm.data(), 42U);
#endif
}

TEST_CASE("Polyfill #6 MacEngine & Signer S0 PSA path [CPP-06]",
          "[sec][S0][QEMU][cpp][CPP-06]") {
    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());

#if defined(CONFIG_MBEDTLS_SHA256_C) && (CONFIG_MBEDTLS_SHA256_C)
    {
        auto engine_res = idf_cpp::sec::MacEngine::from_raw_hmac_sha256(
            std::as_bytes(std::span{mac_sha_vectors::kHmacKey256}));
        TEST_ASSERT_TRUE(engine_res.has_value());
        auto engine = std::move(*engine_res);
        TEST_ASSERT_FALSE(engine.is_hw_accelerated());
        TEST_ASSERT_TRUE(engine.supports_multipart());

        std::array<std::byte, 32U> mac{};
        auto mac_len = engine.compute(
            std::as_bytes(std::span{mac_sha_vectors::kMacTestData}), mac);
        TEST_ASSERT_TRUE(mac_len.has_value());
        TEST_ASSERT_EQUAL(32U, *mac_len);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(
            mac_sha_vectors::kExpectedHmacSha256.data(), mac.data(), 32U);
        TEST_ASSERT_TRUE(
            engine.verify(std::as_bytes(std::span{mac_sha_vectors::kMacTestData}), mac).has_value());

        mac[0] ^= std::byte{0x01U};
        TEST_ASSERT_FALSE(
            engine.verify(std::as_bytes(std::span{mac_sha_vectors::kMacTestData}), mac).has_value());

        // Exercise MacEngine::from_psa_key alongside from_raw_hmac_sha256
        const auto hmac_alg = idf_cpp::sec::MacAlg::hmac(idf_cpp::sec::HashAlg::Sha256);
        auto hmac_key = import_hmac_key(mac_sha_vectors::kHmacKey256, hmac_alg);
        auto psa_engine_res = idf_cpp::sec::MacEngine::from_psa_key(hmac_key.view(), hmac_alg);
        TEST_ASSERT_TRUE(psa_engine_res.has_value());
        TEST_ASSERT_FALSE(psa_engine_res->is_hw_accelerated());
        TEST_ASSERT_TRUE(psa_engine_res->supports_multipart());
        std::array<std::byte, 32U> psa_mac{};
        auto psa_mac_len = psa_engine_res->compute(
            std::as_bytes(std::span{mac_sha_vectors::kMacTestData}), psa_mac);
        TEST_ASSERT_TRUE(psa_mac_len.has_value());
        TEST_ASSERT_EQUAL(32U, *psa_mac_len);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(
            mac_sha_vectors::kExpectedHmacSha256.data(), psa_mac.data(), 32U);
        TEST_ASSERT_TRUE(
            psa_engine_res
                ->verify(std::as_bytes(std::span{mac_sha_vectors::kMacTestData}), psa_mac)
                .has_value());
    }
#endif

#if defined(CONFIG_MBEDTLS_ECDSA_C) && (CONFIG_MBEDTLS_ECDSA_C) && \
    defined(CONFIG_MBEDTLS_ECP_DP_SECP256R1_ENABLED) && (CONFIG_MBEDTLS_ECP_DP_SECP256R1_ENABLED) && \
    defined(CONFIG_MBEDTLS_SHA256_C) && (CONFIG_MBEDTLS_SHA256_C)
    {
        const auto sig_alg = idf_cpp::sec::AsymmetricSigAlg::ecdsa(idf_cpp::sec::HashAlg::Sha256);
        idf_cpp::sec::KeyAttributes attrs;
        attrs.set_type(idf_cpp::sec::KeyType::ecc_key_pair(idf_cpp::sec::EccFamily::SecpR1))
            .set_bits(256U)
            .set_usage(idf_cpp::sec::KeyUsage::SignHash | idf_cpp::sec::KeyUsage::VerifyHash |
                       idf_cpp::sec::KeyUsage::Export)
            .set_algorithm(sig_alg);

        auto kp_res = idf_cpp::sec::PsaKeyHandle::generate(attrs);
        TEST_ASSERT_TRUE(kp_res.has_value());
        auto kp = std::move(*kp_res);

        std::array<std::byte, 65U> pub_bytes{};
        auto pub_len_res = kp.export_public_key(pub_bytes);
        TEST_ASSERT_TRUE(pub_len_res.has_value());

        std::array<std::byte, 32U> digest{};
        TEST_ASSERT_TRUE(
            idf_cpp::sec::hash_compute(idf_cpp::sec::HashAlg::Sha256,
                                   as_bytes_view(std::string_view{"signer-test-digest"}), digest)
                .has_value());

        auto signer_view_res = idf_cpp::sec::Signer::from_psa_key(kp.view(), sig_alg);
        TEST_ASSERT_TRUE(signer_view_res.has_value());
        TEST_ASSERT_FALSE(signer_view_res->is_hw_accelerated());
        std::array<std::byte, 72U> sig1{};
        auto s1 = signer_view_res->sign_hash(digest, sig1);
        TEST_ASSERT_TRUE(s1.has_value());
        TEST_ASSERT_TRUE(
            idf_cpp::sec::verify_hash(kp.view(), sig_alg, digest,
                                  std::span<const std::byte>{sig1.data(), *s1})
                .has_value());

        // Move ownership into Signer::from_owned_psa_key and verify sig2 against exported public key
        auto signer_owned_res = idf_cpp::sec::Signer::from_owned_psa_key(std::move(kp), sig_alg);
        TEST_ASSERT_TRUE(signer_owned_res.has_value());
        TEST_ASSERT_FALSE(kp.is_valid());
        std::array<std::byte, 72U> sig2{};
        auto s2 = signer_owned_res->sign_hash(digest, sig2);
        TEST_ASSERT_TRUE(s2.has_value());
        TEST_ASSERT_TRUE(*s2 >= 64U);

        idf_cpp::sec::KeyAttributes pub_attrs;
        pub_attrs.set_type(idf_cpp::sec::KeyType::ecc_public_key(idf_cpp::sec::EccFamily::SecpR1))
            .set_bits(256U)
            .set_usage(idf_cpp::sec::KeyUsage::VerifyHash)
            .set_algorithm(sig_alg);
        auto pub_key_res = idf_cpp::sec::PsaKeyHandle::import_key(
            pub_attrs, std::span<const std::byte>{pub_bytes.data(), *pub_len_res});
        TEST_ASSERT_TRUE(pub_key_res.has_value());
        TEST_ASSERT_TRUE(
            idf_cpp::sec::verify_hash(pub_key_res->view(), sig_alg, digest,
                                  std::span<const std::byte>{sig2.data(), *s2})
                .has_value());
    }
#endif
}

TEST_CASE("BootloaderRandomEntropyGuard nested refcount & fill_random [CPP-07]",
          "[sec][S0][QEMU][cpp][CPP-07]") {
    {
        auto g1 = idf_cpp::sec::BootloaderRandomEntropyGuard::acquire();
        TEST_ASSERT_TRUE(g1.is_active());
        {
            auto g2 = idf_cpp::sec::BootloaderRandomEntropyGuard::acquire();
            TEST_ASSERT_TRUE(g2.is_active());

            std::array<std::byte, 16U> entropy_a{};
            std::array<std::byte, 16U> entropy_b{};
            idf_cpp::sec::bootloader_fill_random(entropy_a);
            idf_cpp::sec::bootloader_fill_random(entropy_b);
            TEST_ASSERT_FALSE(idf_cpp::sec::constant_time_equal(
                std::span<const std::byte>{entropy_a}, std::span<const std::byte>{entropy_b}));

            auto g3 = std::move(g2);
            TEST_ASSERT_FALSE(g2.is_active());
            TEST_ASSERT_TRUE(g3.is_active());
            g3.release();
            TEST_ASSERT_FALSE(g3.is_active());
        }
        TEST_ASSERT_TRUE(g1.is_active());
        g1.release();
        TEST_ASSERT_FALSE(g1.is_active());
    }
}

TEST_CASE("CryptoLockGuard & CryptoPeriphClockGuard move/release/disable [CPP-08]",
          "[sec][S0][QEMU][cpp][CPP-08]") {
#if defined(SOC_SHA_SUPPORTED) || defined(SOC_AES_SUPPORTED)
    {
        auto lk1 = idf_cpp::sec::CryptoLockGuard<idf_cpp::sec::CryptoLockKind::ShaAes>::acquire();
        TEST_ASSERT_TRUE(lk1.is_locked());
        auto lk2 = std::move(lk1);
        TEST_ASSERT_FALSE(lk1.is_locked());
        TEST_ASSERT_TRUE(lk2.is_locked());
        lk2.release();
        TEST_ASSERT_FALSE(lk2.is_locked());
    }
#endif

#if defined(SOC_MPI_SUPPORTED) && (SOC_MPI_SUPPORTED)
    {
        auto mpi_lk = idf_cpp::sec::CryptoLockGuard<idf_cpp::sec::CryptoLockKind::Mpi>::acquire();
        TEST_ASSERT_TRUE(mpi_lk.is_locked());
        auto mpi_clk = idf_cpp::sec::CryptoPeriphClockGuard<idf_cpp::sec::CryptoPeriphClockKind::Mpi>::enable();
        TEST_ASSERT_TRUE(mpi_clk.is_enabled());
        auto mpi_clk2 = std::move(mpi_clk);
        TEST_ASSERT_FALSE(mpi_clk.is_enabled());
        TEST_ASSERT_TRUE(mpi_clk2.is_enabled());
        mpi_clk2.disable();
        TEST_ASSERT_FALSE(mpi_clk2.is_enabled());
    }
#endif

#if defined(SOC_HMAC_SUPPORTED) && (SOC_HMAC_SUPPORTED)
    {
        auto hmac_lk = idf_cpp::sec::CryptoLockGuard<idf_cpp::sec::CryptoLockKind::Hmac>::acquire();
        TEST_ASSERT_TRUE(hmac_lk.is_locked());
    }
#endif
}

TEST_CASE("NvsSecScheme & NvsSecKeys RAII & Kconfig guards [CPP-09]",
          "[sec][S0][QEMU][cpp][CPP-09]") {
    static_assert(!std::is_copy_constructible_v<idf_cpp::sec::NvsSecScheme>);
    static_assert(!std::is_copy_assignable_v<idf_cpp::sec::NvsSecScheme>);

    idf_cpp::sec::NvsSecKeys keys;
    keys.eky[0] = 0xAAU;
    keys.tky[0] = 0x55U;
    keys.eky.clear();
    keys.tky.clear();
    TEST_ASSERT_EQUAL_HEX8(0x00U, keys.eky[0]);
    TEST_ASSERT_EQUAL_HEX8(0x00U, keys.tky[0]);

    auto reg = idf_cpp::sec::NvsSecScheme::register_flash_enc({});
    if constexpr (!idf_cpp::sec::kHasNvsSecFlashEnc) {
        TEST_ASSERT_FALSE(reg.has_value());
        TEST_ASSERT_EQUAL(ESP_ERR_NOT_SUPPORTED, reg.error().code());
    } else if (reg.has_value()) {
        TEST_ASSERT_TRUE(reg->is_valid());
        TEST_ASSERT_NOT_NULL(reg->native_scheme());
        TEST_ASSERT_TRUE(reg->deregister().has_value());
        TEST_ASSERT_FALSE(reg->is_valid());
    }
}

TEST_CASE("KeyType/Alg sizes, ECDH key agreement & RSA OAEP roundtrip [CPP-10]",
          "[sec][S0][QEMU][cpp][CPP-10]") {
    TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());

    static_assert(idf_cpp::sec::sizes::hash_length(idf_cpp::sec::HashAlg::Md5) == 16U);
    static_assert(idf_cpp::sec::sizes::hash_length(idf_cpp::sec::HashAlg::Sha1) == 20U);
    static_assert(idf_cpp::sec::sizes::hash_length(idf_cpp::sec::HashAlg::Sha256) == 32U);
    static_assert(idf_cpp::sec::sizes::hash_length(idf_cpp::sec::HashAlg::Sha384) == 48U);
    static_assert(idf_cpp::sec::sizes::hash_length(idf_cpp::sec::HashAlg::Sha512) == 64U);
    static_assert(idf_cpp::sec::sizes::sign_output_size(idf_cpp::sec::KeyType::ecc_key_pair(idf_cpp::sec::EccFamily::SecpR1), 256U) >= 64U);

#if defined(CONFIG_MBEDTLS_ECDH_C) && (CONFIG_MBEDTLS_ECDH_C) && \
    defined(CONFIG_MBEDTLS_ECP_DP_SECP256R1_ENABLED) && (CONFIG_MBEDTLS_ECP_DP_SECP256R1_ENABLED)
    {
        idf_cpp::sec::KeyAttributes ecdh_attrs;
        ecdh_attrs.set_type(idf_cpp::sec::KeyType::ecc_key_pair(idf_cpp::sec::EccFamily::SecpR1))
            .set_bits(256U)
            .set_usage(idf_cpp::sec::KeyUsage::Derive)
            .set_algorithm(idf_cpp::sec::KeyAgreementAlg::ecdh());

        auto alice_res = idf_cpp::sec::PsaKeyHandle::generate(ecdh_attrs);
        auto bob_res = idf_cpp::sec::PsaKeyHandle::generate(ecdh_attrs);
        TEST_ASSERT_TRUE(alice_res.has_value());
        TEST_ASSERT_TRUE(bob_res.has_value());

        std::array<std::byte, 65U> alice_pub{};
        std::array<std::byte, 65U> bob_pub{};
        auto ap_len = alice_res->export_public_key(alice_pub);
        auto bp_len = bob_res->export_public_key(bob_pub);
        TEST_ASSERT_TRUE(ap_len.has_value());
        TEST_ASSERT_TRUE(bp_len.has_value());

        std::array<std::byte, 32U> secret_ab{};
        std::array<std::byte, 32U> secret_ba{};
        auto sab = idf_cpp::sec::key_agreement(
            idf_cpp::sec::KeyAgreementAlg::ecdh(), alice_res->view(),
            std::span<const std::byte>{bob_pub.data(), *bp_len}, secret_ab);
        auto sba = idf_cpp::sec::key_agreement(
            idf_cpp::sec::KeyAgreementAlg::ecdh(), bob_res->view(),
            std::span<const std::byte>{alice_pub.data(), *ap_len}, secret_ba);
        TEST_ASSERT_TRUE(sab.has_value());
        TEST_ASSERT_TRUE(sba.has_value());
        TEST_ASSERT_EQUAL(32U, *sab);
        TEST_ASSERT_EQUAL(32U, *sba);
        TEST_ASSERT_TRUE(idf_cpp::sec::constant_time_equal(std::span<const std::byte>{secret_ab},
                                                       std::span<const std::byte>{secret_ba}));
    }
#endif

#if defined(CONFIG_MBEDTLS_RSA_C) && (CONFIG_MBEDTLS_RSA_C) && \
    defined(CONFIG_MBEDTLS_PKCS1_V21) && (CONFIG_MBEDTLS_PKCS1_V21) && \
    defined(CONFIG_MBEDTLS_SHA256_C) && (CONFIG_MBEDTLS_SHA256_C)
    {
        // Pre-generated 1024-bit PKCS#1 RSAPrivateKey DER executed in an 8192 B worker task
        // to stay well clear of main's 3584 B stack and avoid slow on-device prime generation.
        struct RsaOaepTaskState {
            SemaphoreHandle_t done{nullptr};
            std::atomic<bool> ok{false};
        };
        RsaOaepTaskState state{xSemaphoreCreateBinary(), false};
        TEST_ASSERT_NOT_NULL(state.done);

        auto rsa_task = +[](void *arg) {
            static constexpr std::array<uint8_t, 609U> kRsa1024Pkcs1Der = {
                0x30, 0x82, 0x02, 0x5d, 0x02, 0x01, 0x00, 0x02, 0x81, 0x81, 0x00, 0xd7, 0x3a, 0x44, 0x78, 0x97,
                0x76, 0xf4, 0x36, 0x20, 0xaa, 0xf9, 0x1e, 0x1b, 0xb3, 0xc0, 0x6c, 0x6b, 0xfa, 0x4c, 0x3a, 0xb7,
                0x0e, 0xf8, 0x45, 0xd3, 0x28, 0xee, 0xbb, 0x78, 0xf4, 0xae, 0xd5, 0x27, 0x73, 0xf0, 0xb3, 0x52,
                0xbc, 0x86, 0x6d, 0x6a, 0xc8, 0x6b, 0x08, 0xbc, 0xdb, 0x44, 0x77, 0x05, 0x40, 0x04, 0xef, 0x5e,
                0x3c, 0x0a, 0x89, 0x90, 0x24, 0x81, 0x19, 0xc6, 0x9b, 0x8f, 0xc1, 0xb3, 0xeb, 0x6c, 0x01, 0x4c,
                0xcb, 0xf7, 0x2a, 0xa9, 0x22, 0x9c, 0x27, 0x46, 0x00, 0x46, 0x0c, 0x05, 0x18, 0xf7, 0x09, 0xb3,
                0xe3, 0xfb, 0xc3, 0x61, 0x07, 0x00, 0x92, 0x53, 0xd5, 0xeb, 0x0b, 0x93, 0xd2, 0x0b, 0xd3, 0x3f,
                0x50, 0x96, 0x43, 0xaa, 0x25, 0x0f, 0xd6, 0xf9, 0x2b, 0x8c, 0xf8, 0xe9, 0x63, 0x6c, 0xee, 0x19,
                0x33, 0xc3, 0xcb, 0xe6, 0x64, 0xf9, 0xa7, 0xf6, 0x68, 0x5d, 0xdf, 0x02, 0x03, 0x01, 0x00, 0x01,
                0x02, 0x81, 0x80, 0x17, 0x95, 0x35, 0xdd, 0x74, 0xd3, 0x3e, 0xed, 0x13, 0x65, 0x48, 0x88, 0xa9,
                0x06, 0x68, 0x26, 0x39, 0x2a, 0xa2, 0xe1, 0xa8, 0x1f, 0x46, 0xca, 0xf7, 0xd9, 0x3b, 0x57, 0x65,
                0x68, 0x82, 0x23, 0xaf, 0x00, 0x00, 0x36, 0xd5, 0xf0, 0xfc, 0x55, 0xce, 0xe6, 0x88, 0xfb, 0xdb,
                0x1d, 0xb7, 0x81, 0xc7, 0x1c, 0x7d, 0xad, 0xf0, 0xc8, 0x69, 0x6b, 0x2b, 0x55, 0x24, 0xa4, 0x3b,
                0x63, 0xde, 0x3b, 0x6a, 0xcd, 0x57, 0x4b, 0x18, 0xfb, 0x4b, 0x61, 0x87, 0xc4, 0xcd, 0x33, 0x1e,
                0x26, 0x73, 0x49, 0x19, 0x82, 0xd2, 0x23, 0xbb, 0x26, 0xa8, 0x84, 0x5d, 0x13, 0xa1, 0x64, 0x78,
                0x8e, 0xcf, 0x4a, 0x93, 0x19, 0x4d, 0x14, 0x8f, 0xe2, 0x86, 0xad, 0xb4, 0xa5, 0xa2, 0x9d, 0xd8,
                0x6b, 0x22, 0xbc, 0x0d, 0x32, 0x5d, 0x91, 0x77, 0x7d, 0x90, 0xd6, 0x0c, 0x7a, 0x49, 0x40, 0x25,
                0xc4, 0xe6, 0x21, 0x02, 0x41, 0x00, 0xf4, 0x3e, 0xa3, 0x41, 0x9b, 0x6d, 0x59, 0x85, 0xd5, 0x46,
                0x5a, 0x66, 0x14, 0x00, 0x98, 0xd9, 0x30, 0xcf, 0x38, 0xde, 0x64, 0x3e, 0xf6, 0x5f, 0x0e, 0x1f,
                0xf9, 0xd2, 0x48, 0x42, 0xaa, 0x72, 0x4b, 0x76, 0x87, 0x65, 0x7e, 0xb0, 0xaa, 0xeb, 0x60, 0xb8,
                0xeb, 0xa1, 0xa6, 0x5c, 0x9c, 0x4b, 0x3c, 0x3d, 0xdd, 0x6e, 0xd6, 0xaf, 0xd9, 0x55, 0x9b, 0x5b,
                0x78, 0x64, 0xd2, 0x49, 0x9e, 0x31, 0x02, 0x41, 0x00, 0xe1, 0x96, 0x1b, 0x8c, 0x19, 0x18, 0x96,
                0x45, 0x47, 0xfe, 0xbb, 0x2e, 0x20, 0xcb, 0x9c, 0xd0, 0xd5, 0xee, 0x47, 0x42, 0x0b, 0x93, 0x59,
                0xc6, 0x16, 0xf0, 0xa2, 0x92, 0x33, 0x99, 0x88, 0x34, 0x85, 0xdb, 0x87, 0x5b, 0x5b, 0xc4, 0xcb,
                0xed, 0xe5, 0x8e, 0x3f, 0xad, 0x51, 0xa1, 0xf1, 0xe2, 0x43, 0x12, 0xfe, 0xd6, 0x3e, 0x2a, 0x35,
                0xb2, 0x50, 0xdf, 0x29, 0xb0, 0xfa, 0x16, 0x69, 0x0f, 0x02, 0x41, 0x00, 0xe9, 0xaa, 0xff, 0x6f,
                0x65, 0xee, 0x80, 0xc6, 0x3c, 0x5b, 0x99, 0x62, 0xad, 0x62, 0x40, 0xd9, 0x11, 0x0c, 0x3f, 0x60,
                0xec, 0x51, 0x1c, 0x4d, 0xa6, 0x6a, 0xcb, 0x0b, 0xf5, 0xdb, 0xe9, 0xcb, 0x7d, 0x0c, 0xc1, 0xce,
                0x45, 0x1d, 0x69, 0xf7, 0xd4, 0x4a, 0x36, 0x0c, 0x29, 0xe7, 0xd2, 0x13, 0x5c, 0x67, 0xe7, 0x70,
                0x01, 0xee, 0xac, 0xa3, 0x6d, 0x05, 0x5e, 0xb2, 0x3e, 0x48, 0xf6, 0x11, 0x02, 0x40, 0x77, 0xa3,
                0x49, 0x66, 0xca, 0xa4, 0x7c, 0x85, 0xaf, 0xc2, 0x0b, 0xf9, 0x51, 0xd1, 0x4a, 0x90, 0x82, 0xf4,
                0xc4, 0xfb, 0xe4, 0xf1, 0xb7, 0xc9, 0xd3, 0xbe, 0xb9, 0x29, 0x7a, 0x8e, 0x31, 0x6b, 0x51, 0x96,
                0x74, 0xb9, 0xe1, 0xf8, 0x84, 0x02, 0xde, 0x1c, 0xcb, 0xee, 0x9a, 0x7d, 0x9d, 0xaf, 0xd6, 0xcc,
                0xcb, 0x34, 0x4a, 0x71, 0xce, 0x5a, 0x8c, 0x83, 0x5e, 0x34, 0x0a, 0xde, 0x39, 0xc7, 0x02, 0x41,
                0x00, 0xef, 0x5d, 0x6e, 0x76, 0x84, 0x89, 0x08, 0x4f, 0x4b, 0x4b, 0xc0, 0x85, 0x81, 0x52, 0x13,
                0x01, 0xf4, 0x52, 0x73, 0xab, 0x75, 0xdc, 0xe6, 0xda, 0xbf, 0x71, 0xd1, 0xf5, 0xae, 0xc5, 0x46,
                0x27, 0xc9, 0xbc, 0x4b, 0x54, 0xc6, 0xec, 0xe6, 0xa9, 0x2a, 0x4f, 0x14, 0x97, 0x5c, 0x67, 0x02,
                0xb4, 0xd5, 0xb9, 0xbf, 0x2b, 0x6a, 0x61, 0xbe, 0xb4, 0x39, 0x05, 0xe1, 0x67, 0x48, 0xbf, 0x92,
                0xfc,
            };
            auto *st = static_cast<RsaOaepTaskState *>(arg);
            const auto enc_alg = idf_cpp::sec::AsymmetricEncAlg::rsa_oaep(idf_cpp::sec::HashAlg::Sha256);
            idf_cpp::sec::KeyAttributes rsa_attrs;
            rsa_attrs.set_type(idf_cpp::sec::KeyType::rsa_key_pair())
                .set_bits(1024U)
                .set_usage(idf_cpp::sec::KeyUsage::Encrypt | idf_cpp::sec::KeyUsage::Decrypt)
                .set_algorithm(enc_alg);

            auto rsa_res = idf_cpp::sec::PsaKeyHandle::import_key(
                rsa_attrs, std::as_bytes(std::span{kRsa1024Pkcs1Der}));
            bool ok = rsa_res.has_value();
            if (ok) {
                constexpr std::string_view kPlain = "cpp-rsa-oaep-secret";
                std::unique_ptr<std::byte[]> ct(new (std::nothrow) std::byte[128U]{});
                std::unique_ptr<std::byte[]> pt_out(new (std::nothrow) std::byte[128U]{});
                const auto label = as_bytes_view(std::string_view{"esp32-label"});
                if (!ct || !pt_out) {
                    ok = false;
                } else {
                    auto enc_len = idf_cpp::sec::asymmetric_encrypt(
                        rsa_res->view(), enc_alg, as_bytes_view(kPlain), label,
                        std::span<std::byte>{ct.get(), 128U});
                    if (!enc_len.has_value() || *enc_len != 128U) {
                        ok = false;
                    } else {
                        auto dec_len = idf_cpp::sec::asymmetric_decrypt(
                            rsa_res->view(), enc_alg,
                            std::span<const std::byte>{ct.get(), *enc_len}, label,
                            std::span<std::byte>{pt_out.get(), 128U});
                        ok = dec_len.has_value() && (*dec_len == kPlain.size()) &&
                             idf_cpp::sec::constant_time_equal(
                                 as_bytes_view(kPlain),
                                 std::span<const std::byte>{pt_out.get(), *dec_len});
                    }
                }
            }
            st->ok.store(ok, std::memory_order_release);
            xSemaphoreGive(st->done);
            vTaskDelete(nullptr);
        };

        TEST_ASSERT_EQUAL(pdPASS, xTaskCreate(rsa_task, "rsa_oaep", 8192, &state, 3, nullptr));
        TEST_ASSERT_TRUE(xSemaphoreTake(state.done, pdMS_TO_TICKS(10000)));
        TEST_ASSERT_TRUE(state.ok.load(std::memory_order_acquire));
        vSemaphoreDelete(state.done);
    }
#endif
}
