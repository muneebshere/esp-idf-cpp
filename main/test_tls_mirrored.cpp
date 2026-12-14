// Leg 3 Independent Blind Test Mirror (ADR-007) — Wave 1B.1 TLS & Bootloader Support (`idf_cpp_tls`)
//
// Mirrored Coverage Mapping (13 / 13 active S0-compatible `bootloader_support` + `esp-tls` TEST_CASEs,
// `esp_crt_bundle` TC-034..TC-044 accounting, `idf_cpp::tls::crypto`, and C++26/Seam #5 contracts):
// +--------+------------------------------------------+---------------------------------------------------------------------+---------------------------------------------------+
// | ID     | Original ESP-IDF v6.1 Source             | Mirrored C++26 TEST_CASE / Static Proof                             | Tags                                              |
// +--------+------------------------------------------+---------------------------------------------------------------------+---------------------------------------------------+
// | TC-001 | test_verify_image.c:57                   | boot::verify_image + boot::verify_bootloader + verify_bootloader_data| [tls][bootloader_support][S0][QEMU][TC-001]       |
// | TC-002 | test_verify_image.c:72                   | boot::verify_image on running app partition                         | [tls][bootloader_support][S0][QEMU][TC-002]       |
// | TC-003 | test_verify_image.c:89                   | boot::verify_image + get_image_metadata + non-aligned seg0 (--wrap) | [tls][bootloader_support][S0][QEMU][TC-003]       |
// | TC-004 | test_verify_image.c:138                  | boot::label_search across all 21 cases + 16-char truncation + null  | [tls][bootloader_support][S0][QEMU][TC-004]       |
// | TC-005 | test_verify_image.c:169                  | boot::regions_overlap across all 11 cases (constexpr + runtime)     | [tls][bootloader_support][S0][QEMU][TC-005]       |
// | TC-006 | test_esp_tls.c:66                        | static_assert(!requires): NULL session handle eliminated at compile | [tls][S0][QEMU][static_assert][TC-006]            |
// | TC-007 | test_esp_tls.c:73                        | static_assert(!requires): (NULL, nonzero_len) write/read eliminated | [tls][S0][QEMU][static_assert][TC-007]            |
// | TC-008 | test_esp_tls.c:81                        | Valid-session zero-length read error / write(0) / write_all(0)      | [tls][S0][QEMU][TC-008]                           |
// | TC-009 | test_esp_tls.c:93                        | Unconnected TlsClientSession/TlsServerSession write/read rejection  | [tls][S0][QEMU][TC-009]                           |
// | TC-010 | test_esp_tls.c:105                       | TlsServerSession::init_async(999) + state/move/close & zero-leak    | [tls][S0][QEMU][TC-010]                           |
// | TC-011 | test_esp_tls.c:113                       | GlobalCaStore & ScopedGlobalCaStore + ARB-TLS-010 active-session UAF| [tls][S0][QEMU][TC-011]                           |
// | TC-012 | test_esp_tls.c:122                       | TlsServerSession::create_sync(-1 & 999 handshake fail) & zero-leak  | [tls][S0][QEMU][TC-012]                           |
// | TC-013 | test_esp_tls.c:174                       | Custom TLS stack registration state machine & ScopedCustomTlsStack  | [tls][custom-stack][S0][QEMU][TC-013]             |
// | TC-034 | test_esp_crt_bundle.c:380                | Loopback 127.0.0.1 CrtBundle default-fail / custom-pass / reset-fail| [tls][crt_bundle][S0][QEMU][TC-034]               |
// | TC-035 | test_esp_crt_bundle.c:421                | Excluded per AUD-L3L4-003 (raw mbedtls_x509_crt_verify omitted)     | N/A (AUD-L3L4-003 MbedTLS isolation)              |
// | TC-036 | test_esp_crt_bundle.c:441                | Excluded per AUD-L3L4-003 (keyless PEM verify callback omitted)     | N/A (AUD-L3L4-003 MbedTLS isolation)              |
// | TC-037 | test_esp_crt_bundle.c:467                | Excluded per AUD-L3L4-003 (keyless ECDSA verify callback omitted)   | N/A (AUD-L3L4-003 MbedTLS isolation)              |
// | TC-038 | test_esp_crt_bundle.c:509                | static_assert(!requires) + CrtBundle::set_custom({}) empty rejection| [tls][crt_bundle][S0][QEMU][TC-038]..[TC-042]     |
// | ..042  | test_esp_crt_bundle.c:518..574           | CrtBundle::set_custom invalid size/align/offset/overflow + reset    | [tls][crt_bundle][S0][QEMU][TC-038]..[TC-042]     |
// | TC-043 | test_esp_crt_bundle.c:614                | Excluded per AUD-L3L4-003 (raw mbedtls_x509_crt_verify omitted)     | N/A (AUD-L3L4-003 MbedTLS isolation)              |
// | TC-044 | test_esp_crt_bundle.c:714                | Cross-signed CrtBundle loopback (guarded CROSS_SIGNED_VERIFY+TIME)  | [tls][crt_bundle][S0][TC-044]                     |
// | CRYPTO | esp_tls_crypto.h / RFC 3174 / RFC 4648   | sha1() / sha1_into() & base64_encode() / base64_encoded_buffer_size | [tls][crypto][S0][QEMU]                           |
// | CPP-01 | ADR-003 / RAII ownership                 | Move-only RAII checks across all 7 RAII classes + default invalid   | [tls][cpp][raii][S0][QEMU][CPP-01]              |
// | CPP-02 | session.hpp TlsConfig / TlsServerConfig  | Contradiction validation (plain_tcp, skip_cn, auth, timeout, TLS1.3)| [tls][cpp][config][S0][QEMU][CPP-02]            |
// | CPP-03 | session.hpp OwnedSocketFd                | OwnedSocketFd move/release/reset & invalid fd lifecycle             | [tls][cpp][raii][S0][QEMU][CPP-03]              |
// | CPP-04 | credentials.hpp PemView / DerView        | PemView::from_literal(""), from_embedded, DerView validation        | [tls][cpp][credentials][S0][QEMU][CPP-04]       |
// | CPP-05 | Seam #5 PsaKeyView & supported_ciphers   | PrivateKeyCredential variant, PsaKeyView (fd=999), ciphersuites()   | [tls][cpp][seam5][S0][QEMU][CPP-05]             |
// | CPP-06 | image_verify.hpp flash_enc / sec_boot    | Flash encryption, secure boot, OTA CRC, verify_partition_table()    | [tls][bootloader_support][S0][QEMU][CPP-06]       |
// +--------+------------------------------------------+---------------------------------------------------------------------+---------------------------------------------------+

#include "freertos/FreeRTOS.h" // IWYU pragma: keep
#include "freertos/semphr.h"
#include "freertos/task.h"

#include <array>
#include <atomic>
#include <chrono>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>

#if defined(CONFIG_MBEDTLS_HAVE_TIME_DATE) && (CONFIG_MBEDTLS_HAVE_TIME_DATE)
#include <ctime>
#include <sys/time.h>
#endif

#include "esp_err.h"
#include "esp_heap_caps.h"
#include "esp_netif.h"
#include "esp_partition.h"
#if __has_include("esp_ota_ops.h")
#include "esp_ota_ops.h"
#endif
#include "esp_system.h"
#include "idf_cpp/core/core.hpp"
#include "idf_cpp/sec/sec.hpp"
#include "idf_cpp/tls/tls.hpp"
#include "lwip/sockets.h"
#include "sdkconfig.h"
#include "unity.h"

namespace {

// ---------------------------------------------------------------------------
// Test Certificates, Keys & Sorted Single-Cert Bundle (from test_esp_tls.c)
// ---------------------------------------------------------------------------

constexpr char kTestCertPem[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIICrDCCAZQCCQD88gCs5AFs/jANBgkqhkiG9w0BAQsFADAYMRYwFAYDVQQDDA1F\n"
    "U1AtVExTIFRlc3RzMB4XDTIxMDEwNzAxMTc1OVoXDTMxMDEwNTAxMTc1OVowGDEW\n"
    "MBQGA1UEAwwNRVNQLVRMUyBUZXN0czCCASIwDQYJKoZIhvcNAQEBBQADggEPADCC\n"
    "AQoCggEBAMn4KrV9M40PcxDNdmwfFMXI5cydrV3nm1o1QzcDDuYn1YfxoCCcaIc0\n"
    "JgHox948u94z32vnJU5qXVgEvwkD3nWGzWqjkwB1NlnIuF10XQFLa8cIas7Db/hd\n"
    "KygbIbYwhtwQAQFEt0/MiUbA+m+rjzvffV9pDcPRlCOE6pC+X3iC7Ft3aevkEBtR\n"
    "EPPN0sxGx0iFRIsglpDcEKUONYjF46q90LDmjA4EbqvK7XBuXjZ1QRGcQ871/8Ht\n"
    "LzHjZKc5IcIxBVoVNJo0sgHHBOaG7J8x2eAJX8DfK6GseGZDbuptiJyZoj4nmOXx\n"
    "iToEPG08DPlMHy90TDHXZbVeXNHzFV8CAwEAATANBgkqhkiG9w0BAQsFAAOCAQEA\n"
    "n3oD/VONY9WIf0jvlAn62+VheABHFQqMrH02ucDxj0lRlgS4Z6+gRN2ITkzs8eNN\n"
    "UglqVZCjU1mstL10tD8mwH8ShelxTWzHavc+GmAiEQx9C9zpMa7Oa+t6xFZCF6mi\n"
    "c9h+3oNeql7zugcHjFXnlPd+oFhDTzH8R4Y+drZyR5LZsT5SNeEvLs7DEBMHNdKC\n"
    "GOuWb7JNNhZKvNTymfCtM98s+7cbukwPogfWbaI+CjT49v4NOQlHNSN2Ldxpg9eh\n"
    "fDgV8LqpUghnYjpe5lHgEqSZxV57z+amv5DRJNsH5+hB4k6HnRjfjQZqHUPlQ7Bk\n"
    "pC4dhDzYsU8L1MN9e2i5Ig==\n"
    "-----END CERTIFICATE-----\n";

constexpr char kTestKeyPem[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDJ+Cq1fTOND3MQ\n"
    "zXZsHxTFyOXMna1d55taNUM3Aw7mJ9WH8aAgnGiHNCYB6MfePLveM99r5yVOal1Y\n"
    "BL8JA951hs1qo5MAdTZZyLhddF0BS2vHCGrOw2/4XSsoGyG2MIbcEAEBRLdPzIlG\n"
    "wPpvq487331faQ3D0ZQjhOqQvl94guxbd2nr5BAbURDzzdLMRsdIhUSLIJaQ3BCl\n"
    "DjWIxeOqvdCw5owOBG6ryu1wbl42dUERnEPO9f/B7S8x42SnOSHCMQVaFTSaNLIB\n"
    "xwTmhuyfMdngCV/A3yuhrHhmQ27qbYicmaI+J5jl8Yk6BDxtPAz5TB8vdEwx12W1\n"
    "XlzR8xVfAgMBAAECggEAMPHNF9JRjduynN3N1wHpPM0ks2N6wgkAounJcilxkOES\n"
    "ZDFwBrcgtbMzir7owLijJoQXnsSTS9+G42+zA/JGFOEoIrGlTDUbiMKVu0AZ0dh/\n"
    "M+qcR6MhHWUmsj9w+f/kjqvqMm5+pf4BPn5BspI20eGlNlv1FAFUDw+E8LLR3Bgf\n"
    "6Wl1BfuKHvdIRUd8nnJlDd0eeFap7yI/b2RDdvkOl4ounlKQhwpyJue2fbYJ2Z2v\n"
    "pCIc1Nt3lZv4KE14nBRNH95nfakA+BmIos/pN78QRtSkSQN/9drDik46+t5Bz1Lm\n"
    "kjFaujF73szV9mOx2O1JekziyfSJkVOJGqFSrzeIUQKBgQDvNpade0PlV+4Mh+Ra\n"
    "p66OhsZGisl92GZZztK660pixzXoC6cAllxutBHSmu6GM9ISa5GoXMIgmD8d16p0\n"
    "eXtBHuKysi/0iLkbfl1EtztB8vcChdzT0JCWD2vSqGq3772GT3TV1+2OZFsnpiON\n"
    "3Jy0UbHAclMHZrBknYHEOkpTpQKBgQDYJIBeUya5y0MtvcR+hu+Hku8eJq9Tr8jx\n"
    "Yuw5ihlg9rtsEhiWf8O0gnG9e5RrJiOAHcbDcAFx3AbB8ks8CpZ+7Cu9+Wq0VQND\n"
    "ySJwuWXHZfgPEIvj5MlSuaaYP52k7tAF1HJhP5H8DyHMEkmUaPvk9cYRIQNsnADD\n"
    "a3KDPgjlswKBgQCMTALYCCSRDRojpUvL046wLuF5HAsC0PlucLvtPvRYrKe0Galv\n"
    "0cASeW/+ijmc4iWyAf7itMxyW3ihIwzo1Rrx3ZBt583yaIHQWzOOirypeDtg8mvK\n"
    "mwdBy3ecjIRSrrwEWvOWO9cq7Tb9MRanLB2IMGXFDggeTh7kU/B4ywsutQKBgEpJ\n"
    "uWkyESRYjV1iVO/b9uXVBaSKTUZpK5pzkpdwNKrUArTxP0wy25PmJaunluqA8ECv\n"
    "e0pe69AzfIsaeOtJBFLZX2trF1alxXp93f16a1XuYSTkXgBU+TEap/y6GLfAcPUg\n"
    "ALQWAlns5YPbYTjGIJWgN5RZkXC56bVA79nV737rAoGBAM9swaysVULI6A9lofIH\n"
    "w/AgsIH0SotZt+1d7PJBww4ztrcqt66z56p13mUw0/zsIDxvPrhOS20hv3tymJyM\n"
    "v3bwMnszsoZ1Kkj881GmnFtpMb6cwPfkbRJuY5DHfTdRhq+Tik5uYdRthlWM92Sf\n"
    "Aogx44Fozd1t2hYcozPuZD4s\n"
    "-----END PRIVATE KEY-----\n";

// 4-byte-aligned esp_crt_bundle binary containing kTestCertPem (DER subject 26 B + SPKI 294 B).
alignas(4) constexpr std::array<std::byte, 328U> kTestCertCustomBundle{
    std::byte{0x04}, std::byte{0x00}, std::byte{0x00}, std::byte{0x00}, std::byte{0x1a}, std::byte{0x00},
    std::byte{0x26}, std::byte{0x01}, std::byte{0x30}, std::byte{0x18}, std::byte{0x31}, std::byte{0x16},
    std::byte{0x30}, std::byte{0x14}, std::byte{0x06}, std::byte{0x03}, std::byte{0x55}, std::byte{0x04},
    std::byte{0x03}, std::byte{0x0c}, std::byte{0x0d}, std::byte{0x45}, std::byte{0x53}, std::byte{0x50},
    std::byte{0x2d}, std::byte{0x54}, std::byte{0x4c}, std::byte{0x53}, std::byte{0x20}, std::byte{0x54},
    std::byte{0x65}, std::byte{0x73}, std::byte{0x74}, std::byte{0x73}, std::byte{0x30}, std::byte{0x82},
    std::byte{0x01}, std::byte{0x22}, std::byte{0x30}, std::byte{0x0d}, std::byte{0x06}, std::byte{0x09},
    std::byte{0x2a}, std::byte{0x86}, std::byte{0x48}, std::byte{0x86}, std::byte{0xf7}, std::byte{0x0d},
    std::byte{0x01}, std::byte{0x01}, std::byte{0x01}, std::byte{0x05}, std::byte{0x00}, std::byte{0x03},
    std::byte{0x82}, std::byte{0x01}, std::byte{0x0f}, std::byte{0x00}, std::byte{0x30}, std::byte{0x82},
    std::byte{0x01}, std::byte{0x0a}, std::byte{0x02}, std::byte{0x82}, std::byte{0x01}, std::byte{0x01},
    std::byte{0x00}, std::byte{0xc9}, std::byte{0xf8}, std::byte{0x2a}, std::byte{0xb5}, std::byte{0x7d},
    std::byte{0x33}, std::byte{0x8d}, std::byte{0x0f}, std::byte{0x73}, std::byte{0x10}, std::byte{0xcd},
    std::byte{0x76}, std::byte{0x6c}, std::byte{0x1f}, std::byte{0x14}, std::byte{0xc5}, std::byte{0xc8},
    std::byte{0xe5}, std::byte{0xcc}, std::byte{0x9d}, std::byte{0xad}, std::byte{0x5d}, std::byte{0xe7},
    std::byte{0x9b}, std::byte{0x5a}, std::byte{0x35}, std::byte{0x43}, std::byte{0x37}, std::byte{0x03},
    std::byte{0x0e}, std::byte{0xe6}, std::byte{0x27}, std::byte{0xd5}, std::byte{0x87}, std::byte{0xf1},
    std::byte{0xa0}, std::byte{0x20}, std::byte{0x9c}, std::byte{0x68}, std::byte{0x87}, std::byte{0x34},
    std::byte{0x26}, std::byte{0x01}, std::byte{0xe8}, std::byte{0xc7}, std::byte{0xde}, std::byte{0x3c},
    std::byte{0xbb}, std::byte{0xde}, std::byte{0x33}, std::byte{0xdf}, std::byte{0x6b}, std::byte{0xe7},
    std::byte{0x25}, std::byte{0x4e}, std::byte{0x6a}, std::byte{0x5d}, std::byte{0x58}, std::byte{0x04},
    std::byte{0xbf}, std::byte{0x09}, std::byte{0x03}, std::byte{0xde}, std::byte{0x75}, std::byte{0x86},
    std::byte{0xcd}, std::byte{0x6a}, std::byte{0xa3}, std::byte{0x93}, std::byte{0x00}, std::byte{0x75},
    std::byte{0x36}, std::byte{0x59}, std::byte{0xc8}, std::byte{0xb8}, std::byte{0x5d}, std::byte{0x74},
    std::byte{0x5d}, std::byte{0x01}, std::byte{0x4b}, std::byte{0x6b}, std::byte{0xc7}, std::byte{0x08},
    std::byte{0x6a}, std::byte{0xce}, std::byte{0xc3}, std::byte{0x6f}, std::byte{0xf8}, std::byte{0x5d},
    std::byte{0x2b}, std::byte{0x28}, std::byte{0x1b}, std::byte{0x21}, std::byte{0xb6}, std::byte{0x30},
    std::byte{0x86}, std::byte{0xdc}, std::byte{0x10}, std::byte{0x01}, std::byte{0x01}, std::byte{0x44},
    std::byte{0xb7}, std::byte{0x4f}, std::byte{0xcc}, std::byte{0x89}, std::byte{0x46}, std::byte{0xc0},
    std::byte{0xfa}, std::byte{0x6f}, std::byte{0xab}, std::byte{0x8f}, std::byte{0x3b}, std::byte{0xdf},
    std::byte{0x7d}, std::byte{0x5f}, std::byte{0x69}, std::byte{0x0d}, std::byte{0xc3}, std::byte{0xd1},
    std::byte{0x94}, std::byte{0x23}, std::byte{0x84}, std::byte{0xea}, std::byte{0x90}, std::byte{0xbe},
    std::byte{0x5f}, std::byte{0x78}, std::byte{0x82}, std::byte{0xec}, std::byte{0x5b}, std::byte{0x77},
    std::byte{0x69}, std::byte{0xeb}, std::byte{0xe4}, std::byte{0x10}, std::byte{0x1b}, std::byte{0x51},
    std::byte{0x10}, std::byte{0xf3}, std::byte{0xcd}, std::byte{0xd2}, std::byte{0xcc}, std::byte{0x46},
    std::byte{0xc7}, std::byte{0x48}, std::byte{0x85}, std::byte{0x44}, std::byte{0x8b}, std::byte{0x20},
    std::byte{0x96}, std::byte{0x90}, std::byte{0xdc}, std::byte{0x10}, std::byte{0xa5}, std::byte{0x0e},
    std::byte{0x35}, std::byte{0x88}, std::byte{0xc5}, std::byte{0xe3}, std::byte{0xaa}, std::byte{0xbd},
    std::byte{0xd0}, std::byte{0xb0}, std::byte{0xe6}, std::byte{0x8c}, std::byte{0x0e}, std::byte{0x04},
    std::byte{0x6e}, std::byte{0xab}, std::byte{0xca}, std::byte{0xed}, std::byte{0x70}, std::byte{0x6e},
    std::byte{0x5e}, std::byte{0x36}, std::byte{0x75}, std::byte{0x41}, std::byte{0x11}, std::byte{0x9c},
    std::byte{0x43}, std::byte{0xce}, std::byte{0xf5}, std::byte{0xff}, std::byte{0xc1}, std::byte{0xed},
    std::byte{0x2f}, std::byte{0x31}, std::byte{0xe3}, std::byte{0x64}, std::byte{0xa7}, std::byte{0x39},
    std::byte{0x21}, std::byte{0xc2}, std::byte{0x31}, std::byte{0x05}, std::byte{0x5a}, std::byte{0x15},
    std::byte{0x34}, std::byte{0x9a}, std::byte{0x34}, std::byte{0xb2}, std::byte{0x01}, std::byte{0xc7},
    std::byte{0x04}, std::byte{0xe6}, std::byte{0x86}, std::byte{0xec}, std::byte{0x9f}, std::byte{0x31},
    std::byte{0xd9}, std::byte{0xe0}, std::byte{0x09}, std::byte{0x5f}, std::byte{0xc0}, std::byte{0xdf},
    std::byte{0x2b}, std::byte{0xa1}, std::byte{0xac}, std::byte{0x78}, std::byte{0x66}, std::byte{0x43},
    std::byte{0x6e}, std::byte{0xea}, std::byte{0x6d}, std::byte{0x88}, std::byte{0x9c}, std::byte{0x99},
    std::byte{0xa2}, std::byte{0x3e}, std::byte{0x27}, std::byte{0x98}, std::byte{0xe5}, std::byte{0xf1},
    std::byte{0x89}, std::byte{0x3a}, std::byte{0x04}, std::byte{0x3c}, std::byte{0x6d}, std::byte{0x3c},
    std::byte{0x0c}, std::byte{0xf9}, std::byte{0x4c}, std::byte{0x1f}, std::byte{0x2f}, std::byte{0x74},
    std::byte{0x4c}, std::byte{0x31}, std::byte{0xd7}, std::byte{0x65}, std::byte{0xb5}, std::byte{0x5e},
    std::byte{0x5c}, std::byte{0xd1}, std::byte{0xf3}, std::byte{0x15}, std::byte{0x5f}, std::byte{0x02},
    std::byte{0x03}, std::byte{0x01}, std::byte{0x00}, std::byte{0x01},
};

// ---------------------------------------------------------------------------
// Compile-Time Safety & Positive/Negative Proofs (`AUD-TLS-L4-004`)
// ---------------------------------------------------------------------------

// TC-006: NULL esp_tls_t* handle eliminated by RAII non-null member methods
static_assert(!std::is_constructible_v<idf_cpp::tls::TlsClientSession, std::nullptr_t>,
              "TC-006: TlsClientSession must not be constructible from nullptr");
static_assert(!std::is_constructible_v<idf_cpp::tls::TlsServerSession, std::nullptr_t>,
              "TC-006: TlsServerSession must not be constructible from nullptr");

template <typename NullT>
concept CanInvokeTlsIoOnNull =
    requires(NullT null_tls, std::span<std::byte> rw_buf, std::span<const std::byte> ro_buf) {
        null_tls.read(rw_buf);
    } || requires(NullT null_tls, std::span<const std::byte> ro_buf) {
        null_tls.write(ro_buf);
    } || requires(NullT null_tls, std::span<const std::byte> ro_buf) {
        null_tls.write_all(ro_buf);
    };

static_assert(!CanInvokeTlsIoOnNull<std::nullptr_t>,
              "TC-006: Cannot invoke read/write/write_all on nullptr TLS handle");
static_assert(CanInvokeTlsIoOnNull<idf_cpp::tls::TlsClientSession>,
              "TC-006 positive: TlsClientSession supports read/write/write_all");
static_assert(CanInvokeTlsIoOnNull<idf_cpp::tls::TlsServerSession>,
              "TC-006 positive: TlsServerSession supports read/write/write_all");

template <typename SessionT>
concept CanPassNullSessionArg = requires(SessionT& s, std::nullptr_t n, std::span<std::byte> buf) {
    s.read(n, buf);
};
static_assert(!CanPassNullSessionArg<idf_cpp::tls::TlsClientSession>,
              "TC-006: TlsClientSession::read does not accept an extra handle arg");
static_assert(!CanPassNullSessionArg<idf_cpp::tls::TlsServerSession>,
              "TC-006: TlsServerSession::read does not accept an extra handle arg");

// TC-006 positive exact member-function signatures
static_assert(std::is_same_v<
              decltype(&idf_cpp::tls::TlsClientSession::read),
              idf_cpp::tls::TlsResult<idf_cpp::tls::IoResult> (idf_cpp::tls::TlsClientSession::*)(
                  std::span<std::byte>) noexcept>);
static_assert(std::is_same_v<
              decltype(&idf_cpp::tls::TlsClientSession::write),
              idf_cpp::tls::TlsResult<idf_cpp::tls::IoResult> (idf_cpp::tls::TlsClientSession::*)(
                  std::span<const std::byte>) noexcept>);
static_assert(std::is_same_v<
              decltype(&idf_cpp::tls::TlsClientSession::write_all),
              idf_cpp::tls::TlsResult<std::size_t> (idf_cpp::tls::TlsClientSession::*)(
                  std::span<const std::byte>) noexcept>);
static_assert(std::is_same_v<
              decltype(&idf_cpp::tls::TlsServerSession::read),
              idf_cpp::tls::TlsResult<idf_cpp::tls::IoResult> (idf_cpp::tls::TlsServerSession::*)(
                  std::span<std::byte>) noexcept>);
static_assert(std::is_same_v<
              decltype(&idf_cpp::tls::TlsServerSession::write),
              idf_cpp::tls::TlsResult<idf_cpp::tls::IoResult> (idf_cpp::tls::TlsServerSession::*)(
                  std::span<const std::byte>) noexcept>);
static_assert(std::is_same_v<
              decltype(&idf_cpp::tls::TlsServerSession::write_all),
              idf_cpp::tls::TlsResult<std::size_t> (idf_cpp::tls::TlsServerSession::*)(
                  std::span<const std::byte>) noexcept>);

// TC-007: (NULL, nonzero_len) write/read eliminated by std::span (both const and mutable byte spans)
static_assert(!std::is_constructible_v<std::span<const std::byte>, std::nullptr_t>,
              "TC-007: std::span<const std::byte> cannot be constructed from nullptr");
static_assert(!std::is_constructible_v<std::span<std::byte>, std::nullptr_t>,
              "TC-007: std::span<std::byte> cannot be constructed from nullptr");
static_assert(!std::is_constructible_v<std::span<const std::byte>, std::nullptr_t, std::size_t>,
              "TC-007: std::span<const std::byte> cannot be constructed from (nullptr, size)");
static_assert(!std::is_constructible_v<std::span<std::byte>, std::nullptr_t, std::size_t>,
              "TC-007: std::span<std::byte> cannot be constructed from (nullptr, size)");
static_assert(std::is_constructible_v<std::span<const std::byte>, const std::byte*, std::size_t>,
              "TC-007 positive: std::span<const std::byte> accepts (const std::byte*, size)");
static_assert(std::is_constructible_v<std::span<std::byte>, std::byte*, std::size_t>,
              "TC-007 positive: std::span<std::byte> accepts (std::byte*, size)");

template <typename SessionT>
concept CanWriteNullAndLen = requires(SessionT& s) {
    s.write(nullptr, std::size_t{16U});
};
template <typename SessionT>
concept CanWriteNullptr = requires(SessionT& s) {
    s.write(nullptr);
};
template <typename SessionT>
concept CanWriteAllNullAndLen = requires(SessionT& s) {
    s.write_all(nullptr, std::size_t{16U});
};
template <typename SessionT>
concept CanReadNullAndLen = requires(SessionT& s) {
    s.read(nullptr, std::size_t{16U});
};
template <typename SessionT>
concept CanReadNullptr = requires(SessionT& s) {
    s.read(nullptr);
};
template <typename SessionT>
concept CanInvokeSpanIo = requires(SessionT& s,
                                   std::span<std::byte> rw_buf,
                                   std::span<const std::byte> ro_buf) {
    s.read(rw_buf);
    s.write(ro_buf);
    s.write_all(ro_buf);
};

static_assert(!CanWriteNullAndLen<idf_cpp::tls::TlsClientSession>,
              "TC-007: TlsClientSession::write(nullptr, 16) rejected at compile time");
static_assert(!CanWriteNullptr<idf_cpp::tls::TlsClientSession>,
              "TC-007: TlsClientSession::write(nullptr) rejected at compile time");
static_assert(!CanWriteAllNullAndLen<idf_cpp::tls::TlsClientSession>,
              "TC-007: TlsClientSession::write_all(nullptr, 16) rejected at compile time");
static_assert(!CanReadNullAndLen<idf_cpp::tls::TlsClientSession>,
              "TC-007: TlsClientSession::read(nullptr, 16) rejected at compile time");
static_assert(!CanReadNullptr<idf_cpp::tls::TlsClientSession>,
              "TC-007: TlsClientSession::read(nullptr) rejected at compile time");
static_assert(CanInvokeSpanIo<idf_cpp::tls::TlsClientSession>,
              "TC-007 positive: TlsClientSession accepts typed spans");

static_assert(!CanWriteNullAndLen<idf_cpp::tls::TlsServerSession>,
              "TC-007: TlsServerSession::write(nullptr, 16) rejected at compile time");
static_assert(!CanWriteNullptr<idf_cpp::tls::TlsServerSession>,
              "TC-007: TlsServerSession::write(nullptr) rejected at compile time");
static_assert(!CanWriteAllNullAndLen<idf_cpp::tls::TlsServerSession>,
              "TC-007: TlsServerSession::write_all(nullptr, 16) rejected at compile time");
static_assert(!CanReadNullAndLen<idf_cpp::tls::TlsServerSession>,
              "TC-007: TlsServerSession::read(nullptr, 16) rejected at compile time");
static_assert(!CanReadNullptr<idf_cpp::tls::TlsServerSession>,
              "TC-007: TlsServerSession::read(nullptr) rejected at compile time");
static_assert(CanInvokeSpanIo<idf_cpp::tls::TlsServerSession>,
              "TC-007 positive: TlsServerSession accepts typed spans");

// TC-038: CrtBundle::set_custom rejects NULL pointer / (NULL, 0) at compile time + positive signature
template <typename ArgT>
concept CanCrtBundleSetArg = requires(ArgT ptr) {
    idf_cpp::tls::CrtBundle::set_custom(ptr);
};
template <typename NullT>
concept CanCrtBundleSetNullLen = requires(NullT ptr, std::size_t len) {
    idf_cpp::tls::CrtBundle::set_custom(ptr, len);
};
static_assert(!CanCrtBundleSetArg<std::nullptr_t>,
              "TC-038: CrtBundle::set_custom(nullptr) rejected at compile time");
static_assert(!CanCrtBundleSetNullLen<std::nullptr_t>,
              "TC-038: CrtBundle::set_custom(nullptr, 0) rejected at compile time");
static_assert(CanCrtBundleSetArg<std::span<const std::byte>>,
              "TC-038 positive: CrtBundle::set_custom accepts std::span<const std::byte>");
static_assert(std::is_same_v<decltype(&idf_cpp::tls::CrtBundle::set_custom),
                             idf_cpp::core::Status (*)(std::span<const std::byte>) noexcept>);

// TC-013: Custom stack registration rejects nullptr ops + positive signatures
template <typename ArgT>
concept CanRegisterCustomStackArg = requires(ArgT arg) {
    idf_cpp::tls::register_custom_stack(arg);
};
template <typename ArgT>
concept CanScopedCustomStackArg = requires(ArgT arg) {
    idf_cpp::tls::ScopedCustomTlsStack::register_ops(arg);
};
static_assert(!CanRegisterCustomStackArg<std::nullptr_t>,
              "TC-013: register_custom_stack(nullptr) rejected at compile time");
static_assert(!CanScopedCustomStackArg<std::nullptr_t>,
              "TC-013: ScopedCustomTlsStack::register_ops(nullptr) rejected at compile time");
static_assert(CanRegisterCustomStackArg<const idf_cpp::tls::CustomTlsStackOps&>,
              "TC-013 positive: register_custom_stack accepts const CustomTlsStackOps&");
static_assert(CanScopedCustomStackArg<const idf_cpp::tls::CustomTlsStackOps&>,
              "TC-013 positive: ScopedCustomTlsStack::register_ops accepts const CustomTlsStackOps&");
static_assert(std::is_same_v<decltype(&idf_cpp::tls::register_custom_stack),
                             idf_cpp::core::Status (*)(const idf_cpp::tls::CustomTlsStackOps&) noexcept>);
static_assert(
    std::is_same_v<decltype(&idf_cpp::tls::ScopedCustomTlsStack::register_ops),
                   idf_cpp::core::Result<idf_cpp::tls::ScopedCustomTlsStack> (*)(
                       const idf_cpp::tls::CustomTlsStackOps&) noexcept>);

// TC-004: boot::label_search rejects nullptr/string_view + positive exact signature
template <typename ArgT>
concept CanLabelSearchFirstArg = requires(ArgT first) {
    idf_cpp::tls::boot::label_search(first, "nvs");
};
template <typename ArgT>
concept CanLabelSearchSecondArg = requires(ArgT second) {
    idf_cpp::tls::boot::label_search("nvs", second);
};
static_assert(!CanLabelSearchFirstArg<std::nullptr_t>,
              "TC-004: boot::label_search(nullptr, ...) rejected by zstring_view");
static_assert(!CanLabelSearchSecondArg<std::nullptr_t>,
              "TC-004: boot::label_search(..., nullptr) rejected by zstring_view");
static_assert(!CanLabelSearchFirstArg<std::string_view>,
              "TC-004: boot::label_search(std::string_view, ...) rejected by zstring_view");
static_assert(!CanLabelSearchSecondArg<std::string_view>,
              "TC-004: boot::label_search(..., std::string_view) rejected by zstring_view");
static_assert(CanLabelSearchFirstArg<idf_cpp::core::zstring_view>,
              "TC-004 positive: boot::label_search accepts zstring_view first arg");
static_assert(CanLabelSearchSecondArg<idf_cpp::core::zstring_view>,
              "TC-004 positive: boot::label_search accepts zstring_view second arg");
static_assert(std::is_same_v<
              decltype(&idf_cpp::tls::boot::label_search),
              bool (*)(idf_cpp::core::zstring_view, idf_cpp::core::zstring_view) noexcept>);

// PemView::from_literal("") consteval rejection & pointer/string_view safety + positive signature
template <std::size_t N>
concept CanPemFromLiteralSize = requires(const char (&lit)[N]) {
    idf_cpp::tls::PemView::from_literal(lit);
};
template <typename PtrT>
concept CanPemFromLiteralPtr = requires(PtrT ptr) {
    idf_cpp::tls::PemView::from_literal(ptr);
};
template <typename ArgT>
concept CanPemFromArg = requires(ArgT arg) {
    idf_cpp::tls::PemView::from(arg);
};
static_assert(!CanPemFromLiteralSize<1U>,
              "PemView::from_literal(\"\") must be rejected at compile time (N == 1)");
static_assert(CanPemFromLiteralSize<2U>,
              "PemView::from_literal with non-empty literal (N > 1) must be accepted");
static_assert(!CanPemFromLiteralPtr<const char*>,
              "PemView::from_literal must reject raw const char*");
static_assert(!CanPemFromArg<std::string_view>,
              "PemView::from must reject arbitrary non-NUL std::string_view");
static_assert(!CanPemFromArg<std::nullptr_t>,
              "PemView::from must reject nullptr");
static_assert(CanPemFromArg<idf_cpp::core::zstring_view>,
              "PemView::from positive: accepts zstring_view");
static_assert(std::is_same_v<
              decltype(&idf_cpp::tls::PemView::from),
              idf_cpp::core::Result<idf_cpp::tls::PemView> (*)(idf_cpp::core::zstring_view) noexcept>);

// TlsLastError non-bool-convertible & DomainErrorConvertible proofs + non-vacuous positive check
template <typename E>
concept CanBoolConvert = requires(const E& e) { static_cast<bool>(e); };
static_assert(CanBoolConvert<idf_cpp::Status>,
              "Positive check: CanBoolConvert detects explicit operator bool() on idf_cpp::Status");
static_assert(!std::is_convertible_v<idf_cpp::tls::TlsLastError, bool>,
              "TlsLastError must not be implicitly convertible to bool");
static_assert(!CanBoolConvert<idf_cpp::tls::TlsLastError>,
              "TlsLastError must not be explicitly convertible to bool");
static_assert(std::is_trivially_copyable_v<idf_cpp::tls::TlsLastError>);
static_assert(idf_cpp::core::DomainErrorConvertible<idf_cpp::tls::TlsLastError>);
static_assert(std::is_trivially_copyable_v<idf_cpp::tls::IoResult>);

// S0 vs S1 compile-time capability gating proofs
template <typename Cred>
concept CanCreateRsaDsCredential = requires(idf_cpp::sec::RsaDsDataContext ctx) {
    Cred::from(std::move(ctx));
};

template <typename KeyRef>
concept CanCreateEcdsaEfuseKeyRef = requires(std::uint8_t blk) {
    KeyRef::from_efuse(blk);
};

template <typename RevT>
concept CanCheckEfuseBlkValidity = requires(RevT min_rev, RevT max_rev) {
    idf_cpp::tls::boot::check_efuse_blk_validity(min_rev, max_rev);
};

template <typename RangeT>
concept CanVerifyWithEfuseDigestIndex = requires(int idx, RangeT part) {
    idf_cpp::tls::boot::verify_with_efuse_digest_index(idx, part);
};

#if defined(CONFIG_IDF_TARGET_ESP32) && (CONFIG_IDF_TARGET_ESP32)
static_assert(!idf_cpp::tls::caps::kHasDigSign, "S0 esp32 has no DS peripheral");
static_assert(!CanCreateRsaDsCredential<idf_cpp::tls::RsaDsCredential>,
              "RsaDsCredential::from() must be rejected at compile time on S0 esp32");
static_assert(!CanCheckEfuseBlkValidity<std::uint32_t>,
              "boot::check_efuse_blk_validity() must be rejected at compile time on S0 esp32");
static_assert(!idf_cpp::tls::caps::kSecureBootRevokeKeySupported,
              "S0 esp32 does not support key-revocation digest index");
static_assert(!CanVerifyWithEfuseDigestIndex<idf_cpp::tls::boot::PartitionRange>,
              "boot::verify_with_efuse_digest_index() must be rejected at compile time on S0 esp32");
#else
static_assert(idf_cpp::tls::caps::kHasDigSign, "S1 esp32s2/esp32s3 has DS peripheral");
static_assert(CanCreateRsaDsCredential<idf_cpp::tls::RsaDsCredential> == idf_cpp::tls::caps::kHasDigSign,
              "RsaDsCredential::from() must match kHasDigSign on S1");
static_assert(CanCheckEfuseBlkValidity<std::uint32_t>,
              "boot::check_efuse_blk_validity() must be available on S1");
static_assert(CanVerifyWithEfuseDigestIndex<idf_cpp::tls::boot::PartitionRange> ==
                  idf_cpp::tls::caps::kSecureBootRevokeKeySupported,
              "boot::verify_with_efuse_digest_index() must match kSecureBootRevokeKeySupported");
#endif

static_assert(!idf_cpp::tls::caps::kHasEcdsaPeripheral,
              "S0 and S1 targets lack ECDSA peripheral");
static_assert(!CanCreateEcdsaEfuseKeyRef<idf_cpp::tls::EcdsaEfuseKeyRef>,
              "EcdsaEfuseKeyRef::from_efuse() must be rejected at compile time on all S0+S1");

// CPP-01: Move-only RAII invariants across all RAII classes + Seam #5 variant
static_assert(!std::is_copy_constructible_v<idf_cpp::tls::TlsClientSession>);
static_assert(!std::is_copy_assignable_v<idf_cpp::tls::TlsClientSession>);
static_assert(std::is_nothrow_move_constructible_v<idf_cpp::tls::TlsClientSession>);
static_assert(std::is_nothrow_move_assignable_v<idf_cpp::tls::TlsClientSession>);

static_assert(!std::is_copy_constructible_v<idf_cpp::tls::TlsServerSession>);
static_assert(!std::is_copy_assignable_v<idf_cpp::tls::TlsServerSession>);
static_assert(std::is_nothrow_move_constructible_v<idf_cpp::tls::TlsServerSession>);
static_assert(std::is_nothrow_move_assignable_v<idf_cpp::tls::TlsServerSession>);

static_assert(!std::is_copy_constructible_v<idf_cpp::tls::OwnedSocketFd>);
static_assert(!std::is_copy_assignable_v<idf_cpp::tls::OwnedSocketFd>);
static_assert(std::is_nothrow_move_constructible_v<idf_cpp::tls::OwnedSocketFd>);
static_assert(std::is_nothrow_move_assignable_v<idf_cpp::tls::OwnedSocketFd>);

static_assert(!std::is_copy_constructible_v<idf_cpp::tls::ClientSessionTicket>);
static_assert(!std::is_copy_assignable_v<idf_cpp::tls::ClientSessionTicket>);
static_assert(std::is_nothrow_move_constructible_v<idf_cpp::tls::ClientSessionTicket>);
static_assert(std::is_nothrow_move_assignable_v<idf_cpp::tls::ClientSessionTicket>);

static_assert(!std::is_copy_constructible_v<idf_cpp::tls::ServerSessionTicketContext>);
static_assert(!std::is_copy_assignable_v<idf_cpp::tls::ServerSessionTicketContext>);
static_assert(std::is_nothrow_move_constructible_v<idf_cpp::tls::ServerSessionTicketContext>);
static_assert(std::is_nothrow_move_assignable_v<idf_cpp::tls::ServerSessionTicketContext>);

static_assert(!std::is_copy_constructible_v<idf_cpp::tls::ScopedGlobalCaStore>);
static_assert(!std::is_copy_assignable_v<idf_cpp::tls::ScopedGlobalCaStore>);
static_assert(std::is_nothrow_move_constructible_v<idf_cpp::tls::ScopedGlobalCaStore>);
static_assert(std::is_nothrow_move_assignable_v<idf_cpp::tls::ScopedGlobalCaStore>);

static_assert(!std::is_copy_constructible_v<idf_cpp::tls::ScopedCustomTlsStack>);
static_assert(!std::is_copy_assignable_v<idf_cpp::tls::ScopedCustomTlsStack>);
static_assert(std::is_nothrow_move_constructible_v<idf_cpp::tls::ScopedCustomTlsStack>);
static_assert(std::is_nothrow_move_assignable_v<idf_cpp::tls::ScopedCustomTlsStack>);

static_assert(std::variant_size_v<idf_cpp::tls::PrivateKeyCredential> == 3U);
static_assert(std::variant_size_v<idf_cpp::tls::CertificateData> == 2U);

// TC-005: Constexpr compile-time proofs for all 11 boot::regions_overlap intervals
static_assert(idf_cpp::tls::boot::regions_overlap(1U, 2U, 1U, 2U));
static_assert(idf_cpp::tls::boot::regions_overlap(1U, 2U, 0U, 2U));
static_assert(idf_cpp::tls::boot::regions_overlap(1U, 2U, 1U, 3U));
static_assert(idf_cpp::tls::boot::regions_overlap(1U, 2U, 0U, 3U));
static_assert(idf_cpp::tls::boot::regions_overlap(0U, 2U, 1U, 2U));
static_assert(idf_cpp::tls::boot::regions_overlap(1U, 3U, 1U, 2U));
static_assert(idf_cpp::tls::boot::regions_overlap(0U, 3U, 1U, 2U));

static_assert(!idf_cpp::tls::boot::regions_overlap(2U, 3U, 1U, 2U));
static_assert(!idf_cpp::tls::boot::regions_overlap(1U, 2U, 2U, 3U));
static_assert(!idf_cpp::tls::boot::regions_overlap(3U, 4U, 1U, 2U));
static_assert(!idf_cpp::tls::boot::regions_overlap(1U, 2U, 3U, 4U));

constexpr idf_cpp::core::zstring_view kTag{"test_tls_mirrored"};
constexpr std::uint32_t kTlsWorkerStackBytes = 8192U;

// ---------------------------------------------------------------------------
// Shared Helpers & 8192 B Worker Task Runner (`AUD-TLS-L4-001`)
// ---------------------------------------------------------------------------

void ensure_tcpip_initialized() noexcept {
    static bool s_netif_initialized = false;
    if (!s_netif_initialized) {
        const esp_err_t err = esp_netif_init();
        TEST_ASSERT_EQUAL_HEX32(ESP_OK, err);
        s_netif_initialized = true;
    }
}

struct WorkerOutcome {
    bool ok{false};
    const char* fail_msg{"Worker task did not complete"};
    esp_err_t detail_err{ESP_OK};
    SemaphoreHandle_t done_sem{nullptr};

    void fail(const char* msg, esp_err_t err = ESP_OK) noexcept {
        ok = false;
        fail_msg = msg;
        detail_err = err;
    }

    void succeed() noexcept {
        ok = true;
        fail_msg = nullptr;
        detail_err = ESP_OK;
    }
};

struct WorkerDispatch {
    void (*fn)(void*) noexcept {nullptr};
    void* arg{nullptr};
    SemaphoreHandle_t done_sem{nullptr};
};

void worker_trampoline(void* param) noexcept {
    auto* dispatch = static_cast<WorkerDispatch*>(param);
    dispatch->fn(dispatch->arg);
    if (dispatch->done_sem != nullptr) {
        (void)xSemaphoreGive(dispatch->done_sem);
    }
    vTaskDelete(nullptr);
}

template <typename Ctx>
void run_in_tls_worker(const char* task_name, void (*fn)(Ctx&) noexcept, Ctx& ctx) noexcept {
    SemaphoreHandle_t sem = xSemaphoreCreateBinary();
    TEST_ASSERT_NOT_NULL(sem);
    ctx.outcome.done_sem = sem;

    struct Adapter {
        void (*typed_fn)(Ctx&) noexcept;
        Ctx* typed_ctx;
    } adapter{.typed_fn = fn, .typed_ctx = &ctx};

    WorkerDispatch dispatch{
        .fn =
            [](void* raw) noexcept {
                auto* ad = static_cast<Adapter*>(raw);
                ad->typed_fn(*ad->typed_ctx);
            },
        .arg = &adapter,
        .done_sem = sem,
    };

    const BaseType_t created =
        xTaskCreate(worker_trampoline, task_name, kTlsWorkerStackBytes, &dispatch, 5, nullptr);
    if (created != pdPASS) {
        vSemaphoreDelete(sem);
        TEST_FAIL_MESSAGE("Failed to create 8192 B TLS worker task");
    }

    const BaseType_t taken = xSemaphoreTake(sem, pdMS_TO_TICKS(15000));
    vSemaphoreDelete(sem);
    // Allow FreeRTOS idle task to reclaim the deleted worker TCB/stack before heap checks.
    vTaskDelay(pdMS_TO_TICKS(20));

    TEST_ASSERT_EQUAL_MESSAGE(pdTRUE, taken, "TLS worker task timed out");
    if (!ctx.outcome.ok) {
        idf_cpp::log::error(kTag, "Worker %s failed: %s (err=0x%x)", task_name, ctx.outcome.fail_msg,
                        static_cast<unsigned>(ctx.outcome.detail_err));
    }
    TEST_ASSERT_TRUE_MESSAGE(ctx.outcome.ok, ctx.outcome.fail_msg);
}

[[nodiscard]] const esp_partition_t* find_running_app_partition() noexcept {
#if __has_include("esp_ota_ops.h")
    if (const esp_partition_t* running = esp_ota_get_running_partition(); running != nullptr) {
        return running;
    }
#endif
    return esp_partition_find_first(ESP_PARTITION_TYPE_APP, ESP_PARTITION_SUBTYPE_ANY, nullptr);
}

[[nodiscard]] std::span<const std::byte> as_bytes_view(std::string_view sv) noexcept {
    return std::as_bytes(std::span<const char>{sv.data(), sv.size()});
}

void check_label_search_case(int num_test, const char* list, const char* t_label, bool expected) noexcept {
    // Mirror gen_esp32part.py 16-char partition label truncation from test_verify_image.c
    char label[16U + 1U] = {};
    std::strncpy(label, t_label, sizeof(label) - 1U);

    const bool ret = idf_cpp::tls::boot::label_search(idf_cpp::core::zstring_view::from_c_str(list),
                                                  idf_cpp::core::zstring_view::from_c_str(label));
    if (ret != expected) {
        idf_cpp::log::error(kTag, "TC-004 case %d failed: list=\"%s\" label=\"%s\" expected=%d actual=%d",
                        num_test, list, label, static_cast<int>(expected), static_cast<int>(ret));
    }
    TEST_ASSERT_EQUAL(expected, ret);
}

[[nodiscard]] idf_cpp::tls::PemView make_test_cert_pem() noexcept {
    const auto res = idf_cpp::tls::PemView::from(idf_cpp::core::zstring_view{kTestCertPem});
    TEST_ASSERT_TRUE(res.has_value());
    return *res;
}

[[nodiscard]] idf_cpp::tls::PemView make_test_key_pem() noexcept {
    const auto res = idf_cpp::tls::PemView::from(idf_cpp::core::zstring_view{kTestKeyPem});
    TEST_ASSERT_TRUE(res.has_value());
    return *res;
}

void write_u32_le(std::span<std::byte> dst, std::size_t offset, std::uint32_t value) noexcept {
    TEST_ASSERT_TRUE(offset + sizeof(value) <= dst.size());
    std::memcpy(dst.data() + offset, &value, sizeof(value));
}

void write_u16_le(std::span<std::byte> dst, std::size_t offset, std::uint16_t value) noexcept {
    TEST_ASSERT_TRUE(offset + sizeof(value) <= dst.size());
    std::memcpy(dst.data() + offset, &value, sizeof(value));
}

[[nodiscard]] bool create_loopback_listener(idf_cpp::tls::OwnedSocketFd& out_fd,
                                            std::uint16_t& out_port) noexcept {
    const int raw_fd = lwip_socket(AF_INET, SOCK_STREAM, 0);
    if (raw_fd < 0) {
        return false;
    }
    idf_cpp::tls::OwnedSocketFd sock{raw_fd};

    const int opt = 1;
    (void)lwip_setsockopt(sock.get(), SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(0);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (lwip_bind(sock.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
        return false;
    }
    if (lwip_listen(sock.get(), 2) != 0) {
        return false;
    }

    sockaddr_in bound{};
    socklen_t len = sizeof(bound);
    if (lwip_getsockname(sock.get(), reinterpret_cast<sockaddr*>(&bound), &len) != 0) {
        return false;
    }
    out_port = ntohs(bound.sin_port);
    out_fd = std::move(sock);
    return out_port != 0U;
}

[[nodiscard]] int accept_with_cancel(int listen_fd,
                                     const std::atomic<bool>& stop_flag,
                                     std::uint32_t timeout_ms = 10000U) noexcept {
    const std::uint32_t max_iters = timeout_ms / 50U;
    for (std::uint32_t i = 0U; i < max_iters; ++i) {
        if (stop_flag.load(std::memory_order_acquire)) {
            return -1;
        }
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(listen_fd, &rfds);
        timeval tv{.tv_sec = 0, .tv_usec = 50000};
        const int ready = lwip_select(listen_fd + 1, &rfds, nullptr, nullptr, &tv);
        if (ready > 0 && FD_ISSET(listen_fd, &rfds)) {
            return lwip_accept(listen_fd, nullptr, nullptr);
        }
        if (ready < 0) {
            return -1;
        }
    }
    return -1;
}

template <typename SessionT>
[[nodiscard]] bool read_exact_tls(SessionT& session, std::span<std::byte> dst) noexcept {
    std::size_t total = 0U;
    while (total < dst.size()) {
        const auto res = session.read(dst.subspan(total));
        if (!res.has_value()) {
            return false;
        }
        if (res->is_eof() || res->bytes == 0U) {
            return false;
        }
        total += res->bytes;
    }
    return true;
}

#if defined(CONFIG_MBEDTLS_HAVE_TIME_DATE) && (CONFIG_MBEDTLS_HAVE_TIME_DATE)
void set_system_time_valid_for_test_cert() noexcept {
    struct tm t {};
    t.tm_year = 2026 - 1900;
    t.tm_mon = 0;
    t.tm_mday = 15;
    t.tm_hour = 12;
    const timeval tv{.tv_sec = std::mktime(&t), .tv_usec = 0};
    (void)settimeofday(&tv, nullptr);
}
#endif

// Stubs for TC-013 custom TLS stack registration
idf_cpp::Status stub_create_ssl_handle(void* /*user_ctx*/,
                                   std::string_view /*hostname*/,
                                   idf_cpp::tls::CustomClientConfigView /*client_cfg*/,
                                   idf_cpp::tls::CustomServerConfigView /*server_cfg*/,
                                   idf_cpp::tls::CustomConnectionRef /*conn*/) noexcept {
    return {};
}

idf_cpp::tls::TlsResult<idf_cpp::tls::HandshakeProgress> stub_handshake(
    void* /*user_ctx*/,
    idf_cpp::tls::CustomConnectionRef /*conn*/,
    idf_cpp::tls::CustomClientConfigView /*cfg*/) noexcept {
    return idf_cpp::tls::HandshakeProgress::Complete;
}

idf_cpp::tls::TlsResult<idf_cpp::tls::IoResult> stub_read(void* /*user_ctx*/,
                                                  idf_cpp::tls::CustomConnectionRef /*conn*/,
                                                  std::span<std::byte> /*dst*/) noexcept {
    return idf_cpp::tls::IoResult{.status = idf_cpp::tls::IoStatus::Eof, .bytes = 0U};
}

idf_cpp::tls::TlsResult<idf_cpp::tls::IoResult> stub_write(void* /*user_ctx*/,
                                                   idf_cpp::tls::CustomConnectionRef /*conn*/,
                                                   std::span<const std::byte> src) noexcept {
    return idf_cpp::tls::IoResult{.status = idf_cpp::tls::IoStatus::Ok, .bytes = src.size()};
}

void stub_conn_delete(void* /*user_ctx*/, idf_cpp::tls::CustomConnectionRef /*conn*/) noexcept {}
void stub_net_init(void* /*user_ctx*/, idf_cpp::tls::CustomConnectionRef /*conn*/) noexcept {}
void* stub_get_ssl_context(void* /*user_ctx*/, idf_cpp::tls::CustomConnectionRef /*conn*/) noexcept {
    return nullptr;
}
idf_cpp::Result<std::size_t> stub_get_bytes_avail(void* /*user_ctx*/,
                                              idf_cpp::tls::CustomConnectionRef /*conn*/) noexcept {
    return std::size_t{0U};
}
idf_cpp::Status stub_init_global_ca_store(void* /*user_ctx*/) noexcept { return {}; }
idf_cpp::Status stub_set_global_ca_store(void* /*user_ctx*/,
                                     std::span<const std::byte> /*ca_bytes*/) noexcept {
    return {};
}
void* stub_get_global_ca_store(void* /*user_ctx*/) noexcept { return nullptr; }
void stub_free_global_ca_store(void* /*user_ctx*/) noexcept {}

constexpr std::array<int, 1U> kStubCiphersuites{0};
const int* stub_get_ciphersuites_list(void* /*user_ctx*/) noexcept {
    return kStubCiphersuites.data();
}

const idf_cpp::tls::CustomTlsStackOps kStubOps = []() consteval noexcept {
    idf_cpp::tls::CustomTlsStackOps ops{};
    ops.create_ssl_handle = stub_create_ssl_handle;
    ops.handshake = stub_handshake;
    ops.read = stub_read;
    ops.write = stub_write;
    ops.conn_delete = stub_conn_delete;
    ops.net_init = stub_net_init;
    ops.get_ssl_context = stub_get_ssl_context;
    ops.get_bytes_avail = stub_get_bytes_avail;
    ops.init_global_ca_store = stub_init_global_ca_store;
    ops.set_global_ca_store = stub_set_global_ca_store;
    ops.get_global_ca_store = stub_get_global_ca_store;
    ops.free_global_ca_store = stub_free_global_ca_store;
    ops.get_ciphersuites_list = stub_get_ciphersuites_list;
    return ops;
}();

} // namespace

// ===========================================================================
// TC-001: Verify bootloader image in flash
// ===========================================================================
TEST_CASE("Verify bootloader image in flash [TC-001]",
          "[tls][bootloader_support][S0][QEMU][TC-001]") {
    if constexpr (!idf_cpp::tls::caps::kAppBuild2ndBoot) {
        TEST_IGNORE_MESSAGE("CONFIG_APP_BUILD_TYPE_APP_2NDBOOT=n; bootloader flash verification skipped");
    } else {
        const std::uint32_t bl_offset = idf_cpp::tls::boot::bootloader_offset();
        TEST_ASSERT_EQUAL_HEX32(CONFIG_BOOTLOADER_OFFSET_IN_FLASH, bl_offset);

        const idf_cpp::tls::boot::PartitionRange bootloader_range{
            .offset = bl_offset,
            .size = static_cast<std::uint32_t>(CONFIG_PARTITION_TABLE_OFFSET) - bl_offset,
        };

        const auto verify_res =
            idf_cpp::tls::boot::verify_image(bootloader_range, idf_cpp::tls::boot::VerifyMode::Verify);
        TEST_ASSERT_TRUE(verify_res.has_value());
        TEST_ASSERT_NOT_EQUAL_UINT32(0U, verify_res->image_len);

        const auto bl_len_res = idf_cpp::tls::boot::verify_bootloader();
        TEST_ASSERT_TRUE(bl_len_res.has_value());
        TEST_ASSERT_EQUAL_UINT32(verify_res->image_len, *bl_len_res);

        const auto bl_data_res = idf_cpp::tls::boot::verify_bootloader_data();
        TEST_ASSERT_TRUE(bl_data_res.has_value());
        TEST_ASSERT_EQUAL_UINT32(verify_res->image_len, bl_data_res->image_len);
        TEST_ASSERT_TRUE(
            idf_cpp::tls::boot::check_chip_validity(bl_data_res->image, idf_cpp::tls::boot::ImageType::Bootloader)
                .has_value());
    }
}

// ===========================================================================
// TC-002: Verify unit test app image
// ===========================================================================
TEST_CASE("Verify unit test app image [TC-002]",
          "[tls][bootloader_support][S0][QEMU][TC-002]") {
    const esp_partition_t* running = find_running_app_partition();
    TEST_ASSERT_NOT_NULL(running);
    TEST_ASSERT_GREATER_THAN_UINT32(0U, running->address);
    TEST_ASSERT_GREATER_THAN_UINT32(0U, running->size);

    const idf_cpp::tls::boot::PartitionRange running_pos{
        .offset = running->address,
        .size = running->size,
    };

    const auto res = idf_cpp::tls::boot::verify_image(running_pos, idf_cpp::tls::boot::VerifyMode::Verify);
    TEST_ASSERT_TRUE(res.has_value());
    TEST_ASSERT_NOT_EQUAL_UINT32(0U, res->image_len);
    TEST_ASSERT_TRUE(res->image_len <= running->size);

    const auto silent_res =
        idf_cpp::tls::boot::verify_image(running_pos, idf_cpp::tls::boot::VerifyMode::VerifySilent);
    TEST_ASSERT_TRUE(silent_res.has_value());
    TEST_ASSERT_EQUAL_UINT32(res->image_len, silent_res->image_len);
}

// ===========================================================================
// TC-003: Verify unit test app image metadata (split-segment --wrap harness note)
// ===========================================================================
TEST_CASE("Verify unit test app image metadata and split-segment harness note [TC-003]",
          "[tls][bootloader_support][S0][QEMU][TC-003]") {
    // Note: IDF's standalone bootloader_support test_app uses link-time
    // `-Wl,--wrap=bootloader_mmap_get_free_pages` (and `--wrap=bootloader_common_check_efuse_blk_validity`
    // on !ESP32) to simulate 2 free MMU pages during split-first-segment verification.
    // In the unified `main/` harness without `--wrap` overrides, we verify `boot::verify_image`,
    // `boot::get_image_metadata`, chip validity, and non-page-aligned segment 0 data offset.
    const esp_partition_t* running = find_running_app_partition();
    TEST_ASSERT_NOT_NULL(running);

    const idf_cpp::tls::boot::PartitionRange running_pos{
        .offset = running->address,
        .size = running->size,
    };

    const auto verify_res =
        idf_cpp::tls::boot::verify_image(running_pos, idf_cpp::tls::boot::VerifyMode::Verify);
    TEST_ASSERT_TRUE(verify_res.has_value());

    const auto meta_res = idf_cpp::tls::boot::get_image_metadata(running_pos);
    TEST_ASSERT_TRUE(meta_res.has_value());
    TEST_ASSERT_EQUAL_UINT32(running_pos.offset, meta_res->start_addr);
    TEST_ASSERT_EQUAL_UINT32(verify_res->image_len, meta_res->image_len);
    TEST_ASSERT_NOT_EQUAL_UINT32(0U, meta_res->image_len);
    TEST_ASSERT_GREATER_THAN_UINT8(0U, meta_res->image.segment_count);
    TEST_ASSERT_EQUAL_UINT32(static_cast<std::uint32_t>(CONFIG_MMU_PAGE_SIZE),
                             meta_res->mmu_page_size);
    TEST_ASSERT_GREATER_THAN_UINT32(0U, meta_res->segments[0].data_len);
    TEST_ASSERT_GREATER_THAN_UINT32(0U, meta_res->segment_data_offsets[0]);
    TEST_ASSERT_NOT_EQUAL_UINT32(
        0U, meta_res->segment_data_offsets[0] &
                (static_cast<std::uint32_t>(CONFIG_MMU_PAGE_SIZE) - 1U));
    TEST_ASSERT_TRUE(
        idf_cpp::tls::boot::check_chip_validity(meta_res->image, idf_cpp::tls::boot::ImageType::Application)
            .has_value());
    TEST_ASSERT_TRUE(idf_cpp::tls::boot::check_chip_revision_validity(meta_res->image, false));
}

// ===========================================================================
// TC-004: Test boot::label_search (21 cases + 16-char truncation + empty/NULL)
// ===========================================================================
TEST_CASE("Test boot::label_search across 21 cases and 16-char truncation [TC-004]",
          "[tls][bootloader_support][S0][QEMU][TC-004]") {
    TEST_ASSERT_FALSE(idf_cpp::tls::boot::label_search(idf_cpp::core::zstring_view::from_c_str(nullptr),
                                                   idf_cpp::core::zstring_view::from_c_str(nullptr)));
    TEST_ASSERT_FALSE(
        idf_cpp::tls::boot::label_search("nvs", idf_cpp::core::zstring_view::from_c_str(nullptr)));
    TEST_ASSERT_FALSE(idf_cpp::tls::boot::label_search("", "nvs"));
    TEST_ASSERT_FALSE(idf_cpp::tls::boot::label_search("nvs", ""));

    check_label_search_case(1, "nvs", "nvs", true);
    check_label_search_case(2, "nvs, ", "nvs", true);
    check_label_search_case(3, "nvs1", "nvs", false);
    check_label_search_case(3, "nvs1, ", "nvs", false);
    check_label_search_case(4, "nvs1nvs1, phy", "nvs1", false);
    check_label_search_case(5, "nvs1, nvs1, phy", "nvs1", true);
    check_label_search_case(6, "nvs12, nvs12, phy", "nvs1", false);
    check_label_search_case(7, "nvs12, nvs1, phy", "nvs1", true);
    check_label_search_case(8, "nvs12, nvs3, phy, nvs1", "nvs1", true);
    check_label_search_case(9, "nvs1nvs1, phy, nvs", "nvs", true);
    check_label_search_case(10, "nvs1nvs1, phy, nvs1", "nvs", false);
    check_label_search_case(11, "nvs1,  nvs, phy, nvs1", "nvs", true);
    check_label_search_case(12, "nvs1, nvs2,  phy,  nvs", "nvs", true);
    check_label_search_case(13, "ota_data, backup_nvs", "nvs", false);
    check_label_search_case(14, "nvs1, nvs2, ota, nvs", "vs1", false);

    check_label_search_case(20, "12345678901234, phy, nvs1", "12345678901234", true);
    check_label_search_case(21, "123456789012345, phy, nvs1", "123456789012345", true);
    check_label_search_case(22, "1234567890123456, phy, nvs1", "1234567890123456", true);
    check_label_search_case(23, "12345678901234567, phy, nvs1", "12345678901234567", false);
    check_label_search_case(24, "1234567890123456, phy, nvs1", "12345678901234567", true);
    check_label_search_case(25, "phy, 1234567890123456, nvs1", "12345678901234567", true);
}

// ===========================================================================
// TC-005: Test boot::regions_overlap (all 11 cases + edge cases)
// ===========================================================================
TEST_CASE("Test boot::regions_overlap across 11 intervals and edge cases [TC-005]",
          "[tls][bootloader_support][S0][QEMU][TC-005]") {
    struct OverlapCase {
        std::uint32_t s1;
        std::uint32_t e1;
        std::uint32_t s2;
        std::uint32_t e2;
        bool expected;
    };

    constexpr std::array<OverlapCase, 11U> kCanonicalCases{{
        {.s1 = 1U, .e1 = 2U, .s2 = 1U, .e2 = 2U, .expected = true},
        {.s1 = 1U, .e1 = 2U, .s2 = 0U, .e2 = 2U, .expected = true},
        {.s1 = 1U, .e1 = 2U, .s2 = 1U, .e2 = 3U, .expected = true},
        {.s1 = 1U, .e1 = 2U, .s2 = 0U, .e2 = 3U, .expected = true},
        {.s1 = 0U, .e1 = 2U, .s2 = 1U, .e2 = 2U, .expected = true},
        {.s1 = 1U, .e1 = 3U, .s2 = 1U, .e2 = 2U, .expected = true},
        {.s1 = 0U, .e1 = 3U, .s2 = 1U, .e2 = 2U, .expected = true},
        {.s1 = 2U, .e1 = 3U, .s2 = 1U, .e2 = 2U, .expected = false},
        {.s1 = 1U, .e1 = 2U, .s2 = 2U, .e2 = 3U, .expected = false},
        {.s1 = 3U, .e1 = 4U, .s2 = 1U, .e2 = 2U, .expected = false},
        {.s1 = 1U, .e1 = 2U, .s2 = 3U, .e2 = 4U, .expected = false},
    }};

    for (const auto& tc : kCanonicalCases) {
        TEST_ASSERT_EQUAL(tc.expected,
                          idf_cpp::tls::boot::regions_overlap(tc.s1, tc.e1, tc.s2, tc.e2));
    }

    // Total predicate safety: empty/inverted intervals never abort and return false
    TEST_ASSERT_FALSE(idf_cpp::tls::boot::regions_overlap(2U, 2U, 1U, 3U));
    TEST_ASSERT_FALSE(idf_cpp::tls::boot::regions_overlap(1U, 3U, 2U, 2U));
    TEST_ASSERT_FALSE(idf_cpp::tls::boot::regions_overlap(5U, 2U, 1U, 4U));
}

// ===========================================================================
// TC-006 & TC-007: Compile-time elimination of NULL handle and NULL buffer
// ===========================================================================
TEST_CASE("esp_tls NULL handle and NULL buffer eliminated at compile time [TC-006][TC-007]",
          "[tls][S0][QEMU][static_assert][TC-006][TC-007]") {
    const idf_cpp::tls::TlsClientSession empty_client{};
    const idf_cpp::tls::TlsServerSession empty_server{};
    TEST_ASSERT_FALSE(empty_client.is_valid());
    TEST_ASSERT_FALSE(static_cast<bool>(empty_client));
    TEST_ASSERT_FALSE(empty_server.is_valid());
    TEST_ASSERT_FALSE(static_cast<bool>(empty_server));
}

// ===========================================================================
// TC-008: Valid-session zero-length span handling (`AUD-TLS-L4-005`)
// ===========================================================================
TEST_CASE("esp_tls valid-session zero-length read and write semantics [TC-008]",
          "[tls][S0][QEMU][TC-008]") {
    if constexpr (!idf_cpp::tls::caps::kUsingMbedtls) {
        TEST_IGNORE_MESSAGE("CONFIG_ESP_TLS_USING_MBEDTLS=n; valid-session TC-008 skipped");
    } else {
        struct Context {
            WorkerOutcome outcome{};
        } ctx{};

        run_in_tls_worker(
            "tls_tc008",
            +[](Context& c) noexcept {
                if (!idf_cpp::sec::ensure_psa_initialized().has_value()) {
                    c.outcome.fail("PSA init failed");
                    return;
                }
                const auto cert_res = idf_cpp::tls::PemView::from(idf_cpp::core::zstring_view{kTestCertPem});
                const auto key_res = idf_cpp::tls::PemView::from(idf_cpp::core::zstring_view{kTestKeyPem});
                if (!cert_res.has_value() || !key_res.has_value()) {
                    c.outcome.fail("PEM view parse failed");
                    return;
                }
                idf_cpp::tls::TlsServerConfig srv_cfg{};
                srv_cfg.server_cert = *cert_res;
                srv_cfg.server_key =
                    idf_cpp::tls::PemOrDerPrivateKey{.key = *key_res, .password = std::nullopt};

                auto sess_res = idf_cpp::tls::TlsServerSession::init_async(srv_cfg, 999);
                if (!sess_res.has_value() || !sess_res->is_valid()) {
                    c.outcome.fail("TlsServerSession::init_async(999) failed");
                    return;
                }

                // Valid session: read({}) must fail with ESP_ERR_INVALID_ARG; write({}) and
                // write_all({}) must succeed cleanly with 0 bytes transferred.
                const auto r_empty = sess_res->read(std::span<std::byte>{});
                if (r_empty.has_value() || r_empty.error().esp_err != ESP_ERR_INVALID_ARG) {
                    c.outcome.fail("read({}) on valid session did not return ESP_ERR_INVALID_ARG",
                                   r_empty.has_value() ? ESP_OK : r_empty.error().esp_err);
                    return;
                }

                const auto w_empty = sess_res->write(std::span<const std::byte>{});
                if (!w_empty.has_value() || w_empty->status != idf_cpp::tls::IoStatus::Ok ||
                    w_empty->bytes != 0U) {
                    c.outcome.fail("write({}) on valid session did not return Ok/0 bytes",
                                   w_empty.has_value() ? ESP_OK : w_empty.error().esp_err);
                    return;
                }

                const auto wall_empty = sess_res->write_all(std::span<const std::byte>{});
                if (!wall_empty.has_value() || *wall_empty != 0U) {
                    c.outcome.fail("write_all({}) on valid session did not return 0U",
                                   wall_empty.has_value() ? ESP_OK : wall_empty.error().esp_err);
                    return;
                }

                sess_res->close();
                c.outcome.succeed();
            },
            ctx);
    }
}

// ===========================================================================
// TC-009: Unconnected TlsClientSession / TlsServerSession write & read rejection
// ===========================================================================
TEST_CASE("esp_tls write/read reject unconnected session [TC-009]",
          "[tls][S0][QEMU][TC-009]") {
    std::array<std::byte, 16U> rw_buf{};
    const std::array<std::byte, 16U> ro_buf{};

    idf_cpp::tls::TlsClientSession client{};
    TEST_ASSERT_FALSE(client.is_valid());

    const auto c_write = client.write(ro_buf);
    TEST_ASSERT_FALSE(c_write.has_value());
    TEST_ASSERT_TRUE(c_write.error().is_error());
    TEST_ASSERT_NOT_EQUAL_HEX32(ESP_OK, c_write.error().esp_err);

    const auto c_write_all = client.write_all(ro_buf);
    TEST_ASSERT_FALSE(c_write_all.has_value());
    TEST_ASSERT_TRUE(c_write_all.error().is_error());

    const auto c_read = client.read(rw_buf);
    TEST_ASSERT_FALSE(c_read.has_value());
    TEST_ASSERT_TRUE(c_read.error().is_error());
    TEST_ASSERT_NOT_EQUAL_HEX32(ESP_OK, c_read.error().esp_err);

    TEST_ASSERT_FALSE(client.bytes_available().has_value());
    TEST_ASSERT_FALSE(client.sock_fd().has_value());
    TEST_ASSERT_FALSE(client.state().has_value());
    TEST_ASSERT_FALSE(client.take_last_error().has_value());
    TEST_ASSERT_FALSE(client.extract_session_ticket().has_value());

    idf_cpp::tls::TlsServerSession server{};
    TEST_ASSERT_FALSE(server.is_valid());

    const auto s_write = server.write(ro_buf);
    TEST_ASSERT_FALSE(s_write.has_value());
    TEST_ASSERT_TRUE(s_write.error().is_error());

    const auto s_write_all = server.write_all(ro_buf);
    TEST_ASSERT_FALSE(s_write_all.has_value());
    TEST_ASSERT_TRUE(s_write_all.error().is_error());

    const auto s_read = server.read(rw_buf);
    TEST_ASSERT_FALSE(s_read.has_value());
    TEST_ASSERT_TRUE(s_read.error().is_error());

    TEST_ASSERT_FALSE(server.bytes_available().has_value());
    TEST_ASSERT_FALSE(server.sock_fd().has_value());
    TEST_ASSERT_FALSE(server.state().has_value());
    TEST_ASSERT_FALSE(server.take_last_error().has_value());
}

// ===========================================================================
// TC-010: Real esp_tls_init / MbedTLS lifecycle & zero-leak check (`AUD-TLS-L4-002`)
// ===========================================================================
TEST_CASE("esp-tls session lifecycle and zero-leak check [TC-010]",
          "[tls][S0][QEMU][TC-010]") {
    if constexpr (!idf_cpp::tls::caps::kUsingMbedtls) {
        TEST_IGNORE_MESSAGE("CONFIG_ESP_TLS_USING_MBEDTLS=n; MbedTLS lifecycle test skipped");
    } else {
        struct Context {
            WorkerOutcome outcome{};
            std::uint32_t before_free{0U};
            std::uint32_t after_free{0U};
        } ctx{};

        run_in_tls_worker(
            "tls_tc010",
            +[](Context& c) noexcept {
                if (!idf_cpp::sec::ensure_psa_initialized().has_value()) {
                    c.outcome.fail("PSA init failed");
                    return;
                }
                const auto cert_res = idf_cpp::tls::PemView::from(idf_cpp::core::zstring_view{kTestCertPem});
                const auto key_res = idf_cpp::tls::PemView::from(idf_cpp::core::zstring_view{kTestKeyPem});
                if (!cert_res.has_value() || !key_res.has_value()) {
                    c.outcome.fail("PEM view parse failed");
                    return;
                }
                idf_cpp::tls::TlsServerConfig srv_cfg{};
                srv_cfg.server_cert = *cert_res;
                srv_cfg.server_key =
                    idf_cpp::tls::PemOrDerPrivateKey{.key = *key_res, .password = std::nullopt};

                // Warm up esp_tls_init() + MbedTLS/PSA lazy state before baseline heap capture.
                {
                    auto warmup = idf_cpp::tls::TlsServerSession::init_async(srv_cfg, 999);
                    if (!warmup.has_value()) {
                        c.outcome.fail("Warmup init_async failed", warmup.error().esp_err);
                        return;
                    }
                    warmup->close();
                }
                vTaskDelay(pdMS_TO_TICKS(10));
                c.before_free = esp_get_free_heap_size();

                {
                    auto sess_res = idf_cpp::tls::TlsServerSession::init_async(srv_cfg, 999);
                    if (!sess_res.has_value() || !sess_res->is_valid()) {
                        c.outcome.fail("init_async(999) failed",
                                       sess_res.has_value() ? ESP_OK : sess_res.error().esp_err);
                        return;
                    }
                    const auto fd_res = sess_res->sock_fd();
                    const auto st_res = sess_res->state();
                    if (!fd_res.has_value() || *fd_res != 999 || !st_res.has_value() ||
                        *st_res != idf_cpp::tls::TlsConnState::Handshake) {
                        c.outcome.fail("Unexpected fd/state after init_async");
                        return;
                    }
                    idf_cpp::tls::TlsServerSession moved = std::move(*sess_res);
                    if (sess_res->is_valid() || !moved.is_valid()) {
                        c.outcome.fail("Move ownership transfer invariant violated");
                        return;
                    }
                    moved.close();
                    if (moved.is_valid()) {
                        c.outcome.fail("Session still valid after close()");
                        return;
                    }
                }

                if constexpr (idf_cpp::tls::caps::kServerSessionTicketsEnabled) {
                    auto ticket_res = idf_cpp::tls::ServerSessionTicketContext::create();
                    if (!ticket_res.has_value() || !ticket_res->is_valid()) {
                        c.outcome.fail("ServerSessionTicketContext::create() failed");
                        return;
                    }
                    ticket_res->reset();
                    if (ticket_res->is_valid()) {
                        c.outcome.fail("ServerSessionTicketContext still valid after reset");
                        return;
                    }
                }

                vTaskDelay(pdMS_TO_TICKS(10));
                c.after_free = esp_get_free_heap_size();
                c.outcome.succeed();
            },
            ctx);

        TEST_ASSERT_TRUE(heap_caps_check_integrity_all(true));
        // Allow up to 16 B for TLSF heap allocator coalescing/alignment metadata.
        TEST_ASSERT_GREATER_OR_EQUAL_UINT32(ctx.before_free, ctx.after_free + 16U);
    }
}

// ===========================================================================
// TC-011: GlobalCaStore / ScopedGlobalCaStore + ARB-TLS-010 UAF guard & zero-leak
// ===========================================================================
TEST_CASE("esp-tls GlobalCaStore set/free, active-session UAF guard, and zero-leak [TC-011]",
          "[tls][S0][QEMU][TC-011]") {
    if constexpr (!idf_cpp::tls::caps::kUsingMbedtls) {
        TEST_IGNORE_MESSAGE("CONFIG_ESP_TLS_USING_MBEDTLS=n; GlobalCaStore test skipped");
    } else if constexpr (idf_cpp::tls::caps::kDynamicFreeCaCertConflict) {
        TEST_ASSERT_TRUE(idf_cpp::tls::GlobalCaStore::has_dynamic_free_conflict());
        TEST_IGNORE_MESSAGE(
            "CONFIG_MBEDTLS_DYNAMIC_FREE_CA_CERT=y; esp_tls_set_global_ca_store() fails by design");
    } else {
        TEST_ASSERT_FALSE(idf_cpp::tls::GlobalCaStore::has_dynamic_free_conflict());
        ensure_tcpip_initialized();

        const idf_cpp::tls::PemView cert_pem = make_test_cert_pem();
        TEST_ASSERT_EQUAL_UINT32(static_cast<std::uint32_t>(std::strlen(kTestCertPem) + 1U),
                                 static_cast<std::uint32_t>(cert_pem.wire_bytes_with_nul()));

        // Warmup PSA/GlobalCaStore before recording heap baseline
        TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());
        TEST_ASSERT_TRUE(idf_cpp::tls::GlobalCaStore::init().has_value());
        TEST_ASSERT_TRUE(idf_cpp::tls::GlobalCaStore::set(cert_pem).has_value());
        TEST_ASSERT_TRUE(idf_cpp::tls::GlobalCaStore::free().has_value());
        vTaskDelay(pdMS_TO_TICKS(10));
        const std::uint32_t before_free = esp_get_free_heap_size();

        // Direct GlobalCaStore init -> set(PEM) -> free lifecycle
        TEST_ASSERT_TRUE(idf_cpp::tls::GlobalCaStore::init().has_value());
        TEST_ASSERT_TRUE(idf_cpp::tls::GlobalCaStore::set(cert_pem).has_value());
        TEST_ASSERT_TRUE(idf_cpp::tls::GlobalCaStore::free().has_value());

        // ScopedGlobalCaStore RAII lifecycle + move + reset
        {
            auto scoped_res = idf_cpp::tls::ScopedGlobalCaStore::create(cert_pem);
            TEST_ASSERT_TRUE(scoped_res.has_value());
            TEST_ASSERT_TRUE(scoped_res->is_valid());
            TEST_ASSERT_TRUE(static_cast<bool>(*scoped_res));

            idf_cpp::tls::ScopedGlobalCaStore moved = std::move(*scoped_res);
            TEST_ASSERT_FALSE(scoped_res->is_valid());
            TEST_ASSERT_TRUE(moved.is_valid());
            TEST_ASSERT_TRUE(moved.reset().has_value());
            TEST_ASSERT_FALSE(moved.is_valid());
        }

        // Malformed DER fails cleanly without leaving store corrupted
        const std::array<std::byte, 4U> bad_der{
            std::byte{0x01}, std::byte{0x02}, std::byte{0x03}, std::byte{0x04}};
        const auto der_res = idf_cpp::tls::DerView::from(bad_der);
        TEST_ASSERT_TRUE(der_res.has_value());
        TEST_ASSERT_TRUE(idf_cpp::tls::GlobalCaStore::init().has_value());
        TEST_ASSERT_FALSE(idf_cpp::tls::GlobalCaStore::set(*der_res).has_value());
        TEST_ASSERT_TRUE(idf_cpp::tls::GlobalCaStore::free().has_value());

        // ARB-TLS-010: Active-session GlobalCaStore UAF guard over 127.0.0.1 loopback
        struct LoopbackGlobalCaContext {
            WorkerOutcome outcome{};
            idf_cpp::tls::OwnedSocketFd listen_fd{};
            std::uint16_t port{0U};
            SemaphoreHandle_t server_done_sem{nullptr};
            std::atomic<bool> stop_server{false};
            bool server_ok{false};
        } lb_ctx{};

        TEST_ASSERT_TRUE(create_loopback_listener(lb_ctx.listen_fd, lb_ctx.port));
        lb_ctx.server_done_sem = xSemaphoreCreateBinary();
        TEST_ASSERT_NOT_NULL(lb_ctx.server_done_sem);

        // Populate GlobalCaStore for the live loopback handshake
        TEST_ASSERT_TRUE(idf_cpp::tls::GlobalCaStore::init().has_value());
        TEST_ASSERT_TRUE(idf_cpp::tls::GlobalCaStore::set(cert_pem).has_value());

        WorkerDispatch srv_dispatch{
            .fn =
                [](void* raw) noexcept {
                    auto* c = static_cast<LoopbackGlobalCaContext*>(raw);
#if defined(CONFIG_MBEDTLS_HAVE_TIME_DATE) && (CONFIG_MBEDTLS_HAVE_TIME_DATE)
                    set_system_time_valid_for_test_cert();
#endif
                    const int client_fd_raw =
                        accept_with_cancel(c->listen_fd.get(), c->stop_server);
                    if (client_fd_raw >= 0) {
                        idf_cpp::tls::OwnedSocketFd accepted{client_fd_raw};
                        const auto cert_r =
                            idf_cpp::tls::PemView::from(idf_cpp::core::zstring_view{kTestCertPem});
                        const auto key_r =
                            idf_cpp::tls::PemView::from(idf_cpp::core::zstring_view{kTestKeyPem});
                        if (cert_r.has_value() && key_r.has_value()) {
                            idf_cpp::tls::TlsServerConfig srv_cfg{};
                            srv_cfg.server_cert = *cert_r;
                            srv_cfg.server_key = idf_cpp::tls::PemOrDerPrivateKey{
                                .key = *key_r, .password = std::nullopt};
                            auto srv = idf_cpp::tls::TlsServerSession::create_sync(srv_cfg, accepted.get());
                            if (srv.has_value()) {
                                std::array<std::byte, 4U> ping{};
                                c->server_ok = read_exact_tls(*srv, ping);
                                srv->close();
                            }
                        }
                    }
                    (void)xSemaphoreGive(c->server_done_sem);
                },
            .arg = &lb_ctx,
            .done_sem = nullptr,
        };
        const BaseType_t srv_created = xTaskCreate(worker_trampoline, "tls_tc011_srv",
                                                   kTlsWorkerStackBytes, &srv_dispatch, 5, nullptr);
        if (srv_created != pdPASS) {
            vSemaphoreDelete(lb_ctx.server_done_sem);
            (void)idf_cpp::tls::GlobalCaStore::free();
            TEST_FAIL_MESSAGE("Failed to create TC-011 server worker task");
        }

        run_in_tls_worker(
            "tls_tc011_cli",
            +[](LoopbackGlobalCaContext& c) noexcept {
#if defined(CONFIG_MBEDTLS_HAVE_TIME_DATE) && (CONFIG_MBEDTLS_HAVE_TIME_DATE)
                set_system_time_valid_for_test_cert();
#endif
                const auto cert_r = idf_cpp::tls::PemView::from(idf_cpp::core::zstring_view{kTestCertPem});
                if (!cert_r.has_value()) {
                    c.stop_server.store(true, std::memory_order_release);
                    c.outcome.fail("Client PEM view failed");
                    return;
                }
                idf_cpp::tls::TlsConfig cli_cfg{};
                cli_cfg.use_global_ca_store = true;
                cli_cfg.skip_common_name = true;
                auto cli = idf_cpp::tls::TlsClientSession::connect_sync("127.0.0.1", c.port, cli_cfg);
                if (!cli.has_value()) {
                    c.stop_server.store(true, std::memory_order_release);
                    (void)idf_cpp::tls::GlobalCaStore::free();
                    c.outcome.fail("Loopback client connect with GlobalCaStore failed",
                                   cli.error().esp_err);
                    return;
                }

                // While session is live, set() and free() must return ESP_ERR_INVALID_STATE
                const idf_cpp::Status busy_set = idf_cpp::tls::GlobalCaStore::set(*cert_r);
                if (busy_set.has_value() || busy_set.error().code() != ESP_ERR_INVALID_STATE) {
                    cli->close();
                    (void)idf_cpp::tls::GlobalCaStore::free();
                    c.outcome.fail("GlobalCaStore::set() allowed while session active");
                    return;
                }
                const idf_cpp::Status busy_free = idf_cpp::tls::GlobalCaStore::free();
                if (busy_free.has_value() || busy_free.error().code() != ESP_ERR_INVALID_STATE) {
                    cli->close();
                    (void)idf_cpp::tls::GlobalCaStore::free();
                    c.outcome.fail("GlobalCaStore::free() allowed while session active");
                    return;
                }

                (void)cli->write_all(as_bytes_view("PING"));
                cli->close();

                // After client close(), set() and free() must succeed cleanly
                if (!idf_cpp::tls::GlobalCaStore::set(*cert_r).has_value() ||
                    !idf_cpp::tls::GlobalCaStore::free().has_value()) {
                    c.outcome.fail("GlobalCaStore set/free failed after session close");
                    return;
                }
                c.outcome.succeed();
            },
            lb_ctx);

        lb_ctx.stop_server.store(true, std::memory_order_release);
        const BaseType_t srv_done = xSemaphoreTake(lb_ctx.server_done_sem, pdMS_TO_TICKS(15000));
        vSemaphoreDelete(lb_ctx.server_done_sem);
        lb_ctx.listen_fd.reset();
        vTaskDelay(pdMS_TO_TICKS(50));

        TEST_ASSERT_EQUAL(pdTRUE, srv_done);
        TEST_ASSERT_TRUE(lb_ctx.server_ok);

        const std::uint32_t after_free = esp_get_free_heap_size();
        TEST_ASSERT_TRUE(heap_caps_check_integrity_all(true));
        // Allow up to 256 B for a residual LwIP TIME_WAIT TCP PCB from the loopback socket.
        constexpr std::uint32_t kLwipTimeWaitToleranceBytes = 256U;
        TEST_ASSERT_GREATER_OR_EQUAL_UINT32(before_free, after_free + kLwipTimeWaitToleranceBytes);
    }
}

// ===========================================================================
// TC-012: esp_tls_server session create_sync (-1 & 999 handshake fail) & zero leaks
// ===========================================================================
TEST_CASE("esp_tls_server session create_sync invalid fd and handshake fail cleanup [TC-012]",
          "[tls][S0][QEMU][TC-012]") {
    if constexpr (!idf_cpp::tls::caps::kUsingMbedtls) {
        TEST_IGNORE_MESSAGE("CONFIG_ESP_TLS_USING_MBEDTLS=n; TlsServerSession test skipped");
    } else {
        struct Context {
            WorkerOutcome outcome{};
            std::uint32_t before_free{0U};
            std::uint32_t after_free{0U};
        } ctx{};

        run_in_tls_worker(
            "tls_tc012",
            +[](Context& c) noexcept {
                if (!idf_cpp::sec::ensure_psa_initialized().has_value()) {
                    c.outcome.fail("PSA init failed");
                    return;
                }
                const auto cert_r = idf_cpp::tls::PemView::from(idf_cpp::core::zstring_view{kTestCertPem});
                const auto key_r = idf_cpp::tls::PemView::from(idf_cpp::core::zstring_view{kTestKeyPem});
                if (!cert_r.has_value() || !key_r.has_value()) {
                    c.outcome.fail("PEM view parse failed");
                    return;
                }
                idf_cpp::tls::TlsServerConfig cfg{};
                cfg.server_cert = *cert_r;
                cfg.server_key =
                    idf_cpp::tls::PemOrDerPrivateKey{.key = *key_r, .password = std::nullopt};

                // Negative FD rejected upfront with ESP_ERR_INVALID_ARG
                const auto neg_res = idf_cpp::tls::TlsServerSession::create_sync(cfg, -1);
                if (neg_res.has_value() || neg_res.error().esp_err != ESP_ERR_INVALID_ARG) {
                    c.outcome.fail("create_sync(-1) did not fail with ESP_ERR_INVALID_ARG");
                    return;
                }

                // Warmup non-negative unconnected FD (999) so lazy crypto locks initialize
                {
                    const auto warmup_res = idf_cpp::tls::TlsServerSession::create_sync(cfg, 999);
                    if (warmup_res.has_value() || !warmup_res.error().is_error()) {
                        c.outcome.fail("Warmup create_sync(999) unexpectedly succeeded");
                        return;
                    }
                }
                vTaskDelay(pdMS_TO_TICKS(10));
                c.before_free = esp_get_free_heap_size();

                // Real create_sync(cfg, 999): allocates TLS state, parses cert/key, fails handshake
                {
                    const auto res = idf_cpp::tls::TlsServerSession::create_sync(cfg, 999);
                    if (res.has_value() || !res.error().is_error() ||
                        res.error().esp_err != idf_cpp::tls::errc::kMbedtlsSslHandshakeFailed ||
                        !res.error().to_error().is_error()) {
                        c.outcome.fail("create_sync(999) did not fail with kMbedtlsSslHandshakeFailed",
                                       res.has_value() ? ESP_OK : res.error().esp_err);
                        return;
                    }
                }

                vTaskDelay(pdMS_TO_TICKS(10));
                c.after_free = esp_get_free_heap_size();
                c.outcome.succeed();
            },
            ctx);

        TEST_ASSERT_TRUE(heap_caps_check_integrity_all(true));
        // Allow up to 16 B for TLSF heap allocator coalescing/alignment metadata.
        TEST_ASSERT_GREATER_OR_EQUAL_UINT32(ctx.before_free, ctx.after_free + 16U);
    }
}

// ===========================================================================
// TC-013: esp_tls custom stack registration state machine
// ===========================================================================
TEST_CASE("esp_tls custom stack registration state machine [TC-013]",
          "[tls][custom-stack][S0][QEMU][TC-013]") {
    if constexpr (!idf_cpp::tls::caps::kCustomStackEnabled) {
        TEST_ASSERT_FALSE(idf_cpp::tls::is_custom_stack_registered());
        const idf_cpp::Status reg_res = idf_cpp::tls::register_custom_stack(kStubOps);
        TEST_ASSERT_FALSE(reg_res.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_NOT_SUPPORTED, reg_res.error().code());

        const idf_cpp::Status unreg_res = idf_cpp::tls::unregister_custom_stack();
        TEST_ASSERT_FALSE(unreg_res.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_NOT_SUPPORTED, unreg_res.error().code());

        const auto scoped_res = idf_cpp::tls::ScopedCustomTlsStack::register_ops(kStubOps);
        TEST_ASSERT_FALSE(scoped_res.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_NOT_SUPPORTED, scoped_res.error().code());

        TEST_IGNORE_MESSAGE(
            "CONFIG_ESP_TLS_CUSTOM_STACK=n (mutually exclusive with MbedTLS); custom stack test skipped");
    } else {
        // Incomplete ops table (missing required callbacks) must be rejected with invalid_arg
        const idf_cpp::tls::CustomTlsStackOps incomplete_ops{};
        const idf_cpp::Status incomplete_res = idf_cpp::tls::register_custom_stack(incomplete_ops);
        TEST_ASSERT_FALSE(incomplete_res.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, incomplete_res.error().code());

        // Initially no custom stack registered
        TEST_ASSERT_FALSE(idf_cpp::tls::is_custom_stack_registered());

        // Unregister when none registered -> invalid_state
        const idf_cpp::Status prem_unreg = idf_cpp::tls::unregister_custom_stack();
        TEST_ASSERT_FALSE(prem_unreg.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_STATE, prem_unreg.error().code());

        // Valid registration -> succeeds
        TEST_ASSERT_TRUE(idf_cpp::tls::register_custom_stack(kStubOps).has_value());
        TEST_ASSERT_TRUE(idf_cpp::tls::is_custom_stack_registered());

        // Duplicate registration -> invalid_state
        const idf_cpp::Status dup_reg = idf_cpp::tls::register_custom_stack(kStubOps);
        TEST_ASSERT_FALSE(dup_reg.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_STATE, dup_reg.error().code());

        // Unregister -> succeeds
        TEST_ASSERT_TRUE(idf_cpp::tls::unregister_custom_stack().has_value());
        TEST_ASSERT_FALSE(idf_cpp::tls::is_custom_stack_registered());

        // RAII ScopedCustomTlsStack lifecycle
        {
            auto scoped = idf_cpp::tls::ScopedCustomTlsStack::register_ops(kStubOps);
            TEST_ASSERT_TRUE(scoped.has_value());
            TEST_ASSERT_TRUE(scoped->is_valid());
            TEST_ASSERT_TRUE(static_cast<bool>(*scoped));
            TEST_ASSERT_TRUE(idf_cpp::tls::is_custom_stack_registered());
        }
        TEST_ASSERT_FALSE(idf_cpp::tls::is_custom_stack_registered());
    }
}

// ===========================================================================
// TC-034: CrtBundle real loopback TLS handshake (default fail -> custom pass -> reset fail)
// ===========================================================================
TEST_CASE("CrtBundle loopback TLS handshake default fail, custom pass, and reset fail [TC-034]",
          "[tls][crt_bundle][S0][QEMU][TC-034]") {
    if constexpr (!idf_cpp::tls::caps::kUsingMbedtls || !idf_cpp::tls::caps::kCrtBundleEnabled) {
        TEST_IGNORE_MESSAGE(
            "CONFIG_ESP_TLS_USING_MBEDTLS or CONFIG_MBEDTLS_CERTIFICATE_BUNDLE disabled");
    } else {
        ensure_tcpip_initialized();
        TEST_ASSERT_TRUE(idf_cpp::sec::ensure_psa_initialized().has_value());

        struct LoopbackCrtContext {
            WorkerOutcome outcome{};
            idf_cpp::tls::OwnedSocketFd listen_fd{};
            std::uint16_t port{0U};
            SemaphoreHandle_t server_done_sem{nullptr};
            std::atomic<bool> stop_server{false};
            bool server_ok{false};
        } lb_ctx{};

        TEST_ASSERT_TRUE(create_loopback_listener(lb_ctx.listen_fd, lb_ctx.port));
        lb_ctx.server_done_sem = xSemaphoreCreateBinary();
        TEST_ASSERT_NOT_NULL(lb_ctx.server_done_sem);

        WorkerDispatch srv_dispatch{
            .fn =
                [](void* raw) noexcept {
                    auto* c = static_cast<LoopbackCrtContext*>(raw);
#if defined(CONFIG_MBEDTLS_HAVE_TIME_DATE) && (CONFIG_MBEDTLS_HAVE_TIME_DATE)
                    set_system_time_valid_for_test_cert();
#endif
                    const auto cert_r =
                        idf_cpp::tls::PemView::from(idf_cpp::core::zstring_view{kTestCertPem});
                    const auto key_r =
                        idf_cpp::tls::PemView::from(idf_cpp::core::zstring_view{kTestKeyPem});
                    if (!cert_r.has_value() || !key_r.has_value()) {
                        (void)xSemaphoreGive(c->server_done_sem);
                        return;
                    }
                    idf_cpp::tls::TlsServerConfig srv_cfg{};
                    srv_cfg.server_cert = *cert_r;
                    srv_cfg.server_key =
                        idf_cpp::tls::PemOrDerPrivateKey{.key = *key_r, .password = std::nullopt};

                    bool pass2_ok = false;
                    for (int pass = 0; pass < 3; ++pass) {
                        const int raw_cli =
                            accept_with_cancel(c->listen_fd.get(), c->stop_server);
                        if (raw_cli < 0) {
                            break;
                        }
                        idf_cpp::tls::OwnedSocketFd accepted{raw_cli};
                        auto srv = idf_cpp::tls::TlsServerSession::create_sync(srv_cfg, accepted.get());
                        if (pass == 1 && srv.has_value()) {
                            const auto st = srv->state();
                            std::array<std::byte, 4U> rx{};
                            if (st.has_value() && *st == idf_cpp::tls::TlsConnState::Done &&
                                read_exact_tls(*srv, rx) &&
                                std::memcmp(rx.data(), "PING", 4U) == 0 &&
                                srv->write_all(as_bytes_view("PONG")).has_value()) {
                                pass2_ok = true;
                            }
                            srv->close();
                        }
                    }
                    c->server_ok = pass2_ok;
                    (void)xSemaphoreGive(c->server_done_sem);
                },
            .arg = &lb_ctx,
            .done_sem = nullptr,
        };

        const BaseType_t srv_created = xTaskCreate(worker_trampoline, "tls_tc034_srv",
                                                   kTlsWorkerStackBytes, &srv_dispatch, 5, nullptr);
        if (srv_created != pdPASS) {
            vSemaphoreDelete(lb_ctx.server_done_sem);
            TEST_FAIL_MESSAGE("Failed to create TC-034 server worker task");
        }

        run_in_tls_worker(
            "tls_tc034_cli",
            +[](LoopbackCrtContext& c) noexcept {
#if defined(CONFIG_MBEDTLS_HAVE_TIME_DATE) && (CONFIG_MBEDTLS_HAVE_TIME_DATE)
                set_system_time_valid_for_test_cert();
#endif
                idf_cpp::tls::TlsConfig cfg{};
                cfg.use_crt_bundle = true;
                cfg.skip_common_name = true;

                // Pass 1: Default bundle lacks kTestCertPem -> handshake must fail
                idf_cpp::tls::CrtBundle::reset_to_default();
                {
                    auto fail1 = idf_cpp::tls::TlsClientSession::connect_sync("127.0.0.1", c.port, cfg);
                    if (fail1.has_value()) {
                        c.stop_server.store(true, std::memory_order_release);
                        c.outcome.fail("Default bundle unexpectedly verified self-signed server");
                        return;
                    }
                }

                // Pass 2: Install custom bundle containing kTestCertPem -> handshake + echo pass
                const idf_cpp::Status set_st =
                    idf_cpp::tls::CrtBundle::set_custom(kTestCertCustomBundle);
                if (!set_st.has_value()) {
                    c.stop_server.store(true, std::memory_order_release);
                    c.outcome.fail("CrtBundle::set_custom(kTestCertCustomBundle) failed",
                                   set_st.error().code());
                    return;
                }
                {
                    auto cli = idf_cpp::tls::TlsClientSession::connect_sync("127.0.0.1", c.port, cfg);
                    if (!cli.has_value()) {
                        idf_cpp::tls::CrtBundle::reset_to_default();
                        c.stop_server.store(true, std::memory_order_release);
                        c.outcome.fail("Custom bundle connect_sync failed", cli.error().esp_err);
                        return;
                    }
                    const auto st = cli->state();
                    if (!st.has_value() || *st != idf_cpp::tls::TlsConnState::Done) {
                        idf_cpp::tls::CrtBundle::reset_to_default();
                        c.stop_server.store(true, std::memory_order_release);
                        c.outcome.fail("Client state != Done after custom bundle handshake");
                        return;
                    }
                    if (!cli->write_all(as_bytes_view("PING")).has_value()) {
                        idf_cpp::tls::CrtBundle::reset_to_default();
                        c.stop_server.store(true, std::memory_order_release);
                        c.outcome.fail("Client write_all(PING) failed");
                        return;
                    }
                    std::array<std::byte, 4U> pong{};
                    if (!read_exact_tls(*cli, pong) || std::memcmp(pong.data(), "PONG", 4U) != 0) {
                        idf_cpp::tls::CrtBundle::reset_to_default();
                        c.stop_server.store(true, std::memory_order_release);
                        c.outcome.fail("Client read(PONG) mismatch");
                        return;
                    }
                    cli->close();
                }

                // Pass 3: Reset back to default bundle -> handshake must fail again
                idf_cpp::tls::CrtBundle::reset_to_default();
                {
                    auto fail3 = idf_cpp::tls::TlsClientSession::connect_sync("127.0.0.1", c.port, cfg);
                    if (fail3.has_value()) {
                        c.stop_server.store(true, std::memory_order_release);
                        c.outcome.fail("Reset bundle unexpectedly verified self-signed server");
                        return;
                    }
                }
                c.outcome.succeed();
            },
            lb_ctx);

        lb_ctx.stop_server.store(true, std::memory_order_release);
        const BaseType_t srv_done = xSemaphoreTake(lb_ctx.server_done_sem, pdMS_TO_TICKS(15000));
        vSemaphoreDelete(lb_ctx.server_done_sem);
        lb_ctx.listen_fd.reset();
        vTaskDelay(pdMS_TO_TICKS(20));

        TEST_ASSERT_EQUAL(pdTRUE, srv_done);
        TEST_ASSERT_TRUE(lb_ctx.server_ok);
    }
}

// ===========================================================================
// TC-044: Cross-signed certificate bundle verification (guarded)
// ===========================================================================
TEST_CASE("CrtBundle cross-signed certificate verification [TC-044]",
          "[tls][crt_bundle][S0][TC-044]") {
#if defined(CONFIG_MBEDTLS_CERTIFICATE_BUNDLE_CROSS_SIGNED_VERIFY) && \
    (CONFIG_MBEDTLS_CERTIFICATE_BUNDLE_CROSS_SIGNED_VERIFY) && \
    defined(CONFIG_MBEDTLS_HAVE_TIME_DATE) && (CONFIG_MBEDTLS_HAVE_TIME_DATE)
    if constexpr (!idf_cpp::tls::caps::kUsingMbedtls || !idf_cpp::tls::caps::kCrtBundleEnabled) {
        TEST_IGNORE_MESSAGE("MbedTLS or CrtBundle disabled");
    } else {
        ensure_tcpip_initialized();
        set_system_time_valid_for_test_cert();

        struct CrossSignContext {
            WorkerOutcome outcome{};
            idf_cpp::tls::OwnedSocketFd listen_fd{};
            std::uint16_t port{0U};
            SemaphoreHandle_t server_done_sem{nullptr};
            bool server_ok{false};
        } cs_ctx{};

        TEST_ASSERT_TRUE(create_loopback_listener(cs_ctx.listen_fd, cs_ctx.port));
        cs_ctx.server_done_sem = xSemaphoreCreateBinary();
        TEST_ASSERT_NOT_NULL(cs_ctx.server_done_sem);

        WorkerDispatch srv_dispatch{
            .fn =
                [](void* raw) noexcept {
                    auto* c = static_cast<CrossSignContext*>(raw);
                    const int raw_cli = lwip_accept(c->listen_fd.get(), nullptr, nullptr);
                    if (raw_cli >= 0) {
                        idf_cpp::tls::OwnedSocketFd accepted{raw_cli};
                        const auto cert_r =
                            idf_cpp::tls::PemView::from(idf_cpp::core::zstring_view{kTestCertPem});
                        const auto key_r =
                            idf_cpp::tls::PemView::from(idf_cpp::core::zstring_view{kTestKeyPem});
                        if (cert_r.has_value() && key_r.has_value()) {
                            idf_cpp::tls::TlsServerConfig srv_cfg{};
                            srv_cfg.server_cert = *cert_r;
                            srv_cfg.server_key = idf_cpp::tls::PemOrDerPrivateKey{
                                .key = *key_r, .password = std::nullopt};
                            auto srv = idf_cpp::tls::TlsServerSession::create_sync(srv_cfg, accepted.get());
                            if (srv.has_value()) {
                                c->server_ok = true;
                                srv->close();
                            }
                        }
                    }
                    (void)xSemaphoreGive(c->server_done_sem);
                },
            .arg = &cs_ctx,
            .done_sem = nullptr,
        };
        const BaseType_t srv_created = xTaskCreate(worker_trampoline, "tls_tc044_srv",
                                                   kTlsWorkerStackBytes, &srv_dispatch, 5, nullptr);
        if (srv_created != pdPASS) {
            vSemaphoreDelete(cs_ctx.server_done_sem);
            TEST_FAIL_MESSAGE("Failed to create TC-044 server worker task");
        }

        run_in_tls_worker(
            "tls_tc044_cli",
            +[](CrossSignContext& c) noexcept {
                if (!idf_cpp::tls::CrtBundle::set_custom(kTestCertCustomBundle).has_value()) {
                    c.outcome.fail("CrtBundle::set_custom failed");
                    return;
                }
                idf_cpp::tls::TlsConfig cfg{};
                cfg.use_crt_bundle = true;
                cfg.skip_common_name = true;
                auto cli = idf_cpp::tls::TlsClientSession::connect_sync("127.0.0.1", c.port, cfg);
                idf_cpp::tls::CrtBundle::reset_to_default();
                if (!cli.has_value()) {
                    c.outcome.fail("Cross-signed loopback handshake failed", cli.error().esp_err);
                    return;
                }
                cli->close();
                c.outcome.succeed();
            },
            cs_ctx);

        const BaseType_t srv_done = xSemaphoreTake(cs_ctx.server_done_sem, pdMS_TO_TICKS(15000));
        vSemaphoreDelete(cs_ctx.server_done_sem);
        cs_ctx.listen_fd.reset();
        vTaskDelay(pdMS_TO_TICKS(20));

        TEST_ASSERT_EQUAL(pdTRUE, srv_done);
        TEST_ASSERT_TRUE(cs_ctx.server_ok);
    }
#else
    TEST_IGNORE_MESSAGE(
        "CONFIG_MBEDTLS_CERTIFICATE_BUNDLE_CROSS_SIGNED_VERIFY or CONFIG_MBEDTLS_HAVE_TIME_DATE=n; TC-044 skipped");
#endif
}

// ===========================================================================
// TC-038..TC-042: CrtBundle bound checking & reset_to_default (`AUD-TLS-L4-001` / `007`)
// ===========================================================================
TEST_CASE("CrtBundle set_custom bound checking and reset_to_default [TC-038][TC-039][TC-040][TC-041][TC-042]",
          "[tls][crt_bundle][S0][QEMU][TC-038][TC-039][TC-040][TC-041][TC-042]") {
    if constexpr (!idf_cpp::tls::caps::kCrtBundleEnabled) {
        TEST_ASSERT_FALSE(idf_cpp::tls::CrtBundle::is_enabled());
        TEST_IGNORE_MESSAGE("CONFIG_MBEDTLS_CERTIFICATE_BUNDLE=n; CrtBundle tests skipped");
    } else {
        TEST_ASSERT_TRUE(idf_cpp::tls::CrtBundle::is_enabled());
        TEST_ASSERT_NOT_NULL(idf_cpp::tls::CrtBundle::native_attach_fn());

        // TC-038: Empty span rejected (NULL pointer already eliminated at compile time)
        const idf_cpp::Status empty_res = idf_cpp::tls::CrtBundle::set_custom(std::span<const std::byte>{});
        TEST_ASSERT_FALSE(empty_res.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, empty_res.error().code());

        // Heap-allocate 1024-byte aligned bundle buffer to keep main task stack shallow.
        constexpr std::size_t kBundleBufSize = 1024U;
        std::unique_ptr<std::byte[]> bundle_mem(new (std::nothrow) std::byte[kBundleBufSize]{});
        TEST_ASSERT_NOT_NULL(bundle_mem.get());
        const std::span<std::byte> test_bundle{bundle_mem.get(), kBundleBufSize};

        // TC-039: Invalid size (1 byte) and unaligned pointer
        const idf_cpp::Status size1_res = idf_cpp::tls::CrtBundle::set_custom(test_bundle.first(1U));
        TEST_ASSERT_FALSE(size1_res.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, size1_res.error().code());

        const idf_cpp::Status unaligned_res = idf_cpp::tls::CrtBundle::set_custom(test_bundle.subspan(1U));
        TEST_ASSERT_FALSE(unaligned_res.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, unaligned_res.error().code());

        // TC-040: Invalid first certificate offset (0, 1, and > bundle size)
        std::memset(test_bundle.data(), 0, test_bundle.size());
        const idf_cpp::Status off0_res = idf_cpp::tls::CrtBundle::set_custom(test_bundle);
        TEST_ASSERT_FALSE(off0_res.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, off0_res.error().code());

        test_bundle[0] = std::byte{1};
        const idf_cpp::Status off1_res = idf_cpp::tls::CrtBundle::set_custom(test_bundle);
        TEST_ASSERT_FALSE(off1_res.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, off1_res.error().code());

        write_u32_le(test_bundle, 0U, static_cast<std::uint32_t>(test_bundle.size() + 4U));
        const idf_cpp::Status off_oob_res = idf_cpp::tls::CrtBundle::set_custom(test_bundle);
        TEST_ASSERT_FALSE(off_oob_res.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, off_oob_res.error().code());

        // TC-041: Certificates count overflow (> CONFIG_MBEDTLS_CERTIFICATE_BUNDLE_MAX_CERTS)
#if defined(CONFIG_MBEDTLS_CERTIFICATE_BUNDLE_MAX_CERTS)
        std::memset(test_bundle.data(), 0, test_bundle.size());
        const std::uint32_t overflow_offset =
            static_cast<std::uint32_t>(CONFIG_MBEDTLS_CERTIFICATE_BUNDLE_MAX_CERTS + 1U) *
            static_cast<std::uint32_t>(sizeof(std::uint32_t));
        write_u32_le(test_bundle, 0U, overflow_offset);
        const idf_cpp::Status overflow_res = idf_cpp::tls::CrtBundle::set_custom(test_bundle);
        TEST_ASSERT_FALSE(overflow_res.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, overflow_res.error().code());
#endif

        // TC-042: Inconsistent certificate 2 offset & offset exceeding bundle size
        std::memset(test_bundle.data(), 0, test_bundle.size());
        write_u32_le(test_bundle, 0U, 2U * static_cast<std::uint32_t>(sizeof(std::uint32_t)));
        write_u16_le(test_bundle, 8U, 2U);  // Cert 1 name len
        write_u16_le(test_bundle, 10U, 4U); // Cert 1 key len
        write_u32_le(test_bundle, 4U, 16U); // Incorrect cert 2 offset (expected 18)
        const idf_cpp::Status bad_off_res = idf_cpp::tls::CrtBundle::set_custom(test_bundle);
        TEST_ASSERT_FALSE(bad_off_res.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, bad_off_res.error().code());

        write_u32_le(test_bundle, 4U, static_cast<std::uint32_t>(test_bundle.size() + 1U));
        const idf_cpp::Status oob_off_res = idf_cpp::tls::CrtBundle::set_custom(test_bundle);
        TEST_ASSERT_FALSE(oob_off_res.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, oob_off_res.error().code());

        idf_cpp::tls::CrtBundle::reset_to_default();
        TEST_ASSERT_NOT_NULL(idf_cpp::tls::CrtBundle::native_attach_fn());
    }
}

// ===========================================================================
// CRYPTO: idf_cpp::tls::crypto SHA-1 (RFC 3174) & Base64 (RFC 4648)
// ===========================================================================
TEST_CASE("idf_cpp::tls::crypto SHA-1 and Base64 RFC vectors and size bounds [crypto]",
          "[tls][crypto][S0][QEMU]") {
    constexpr std::array<std::byte, idf_cpp::tls::caps::kSha1DigestBytes> kSha1EmptyExpected{
        std::byte{0xda}, std::byte{0x39}, std::byte{0xa3}, std::byte{0xee}, std::byte{0x5e},
        std::byte{0x6b}, std::byte{0x4b}, std::byte{0x0d}, std::byte{0x32}, std::byte{0x55},
        std::byte{0xbf}, std::byte{0xef}, std::byte{0x95}, std::byte{0x60}, std::byte{0x18},
        std::byte{0x90}, std::byte{0xaf}, std::byte{0xd8}, std::byte{0x07}, std::byte{0x09},
    };
    constexpr std::array<std::byte, idf_cpp::tls::caps::kSha1DigestBytes> kSha1AbcExpected{
        std::byte{0xa9}, std::byte{0x99}, std::byte{0x3e}, std::byte{0x36}, std::byte{0x47},
        std::byte{0x06}, std::byte{0x81}, std::byte{0x6a}, std::byte{0xba}, std::byte{0x3e},
        std::byte{0x25}, std::byte{0x71}, std::byte{0x78}, std::byte{0x50}, std::byte{0xc2},
        std::byte{0x6c}, std::byte{0x9c}, std::byte{0xd0}, std::byte{0xd8}, std::byte{0x9d},
    };

    if constexpr (idf_cpp::tls::caps::kCryptoSha1Enabled) {
        const auto empty_sha = idf_cpp::tls::crypto::sha1(std::span<const std::byte>{});
        TEST_ASSERT_TRUE(empty_sha.has_value());
        TEST_ASSERT_EQUAL_MEMORY(kSha1EmptyExpected.data(), empty_sha->data(),
                                 kSha1EmptyExpected.size());

        std::array<std::byte, idf_cpp::tls::caps::kSha1DigestBytes> out_sha{};
        TEST_ASSERT_TRUE(
            idf_cpp::tls::crypto::sha1_into(as_bytes_view("abc"), out_sha).has_value());
        TEST_ASSERT_EQUAL_MEMORY(kSha1AbcExpected.data(), out_sha.data(), out_sha.size());

        const auto abc_sha = idf_cpp::tls::crypto::sha1(as_bytes_view("abc"));
        TEST_ASSERT_TRUE(abc_sha.has_value());
        TEST_ASSERT_EQUAL_MEMORY(kSha1AbcExpected.data(), abc_sha->data(), abc_sha->size());
    } else {
        const auto disabled_sha = idf_cpp::tls::crypto::sha1(as_bytes_view("abc"));
        TEST_ASSERT_FALSE(disabled_sha.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_NOT_SUPPORTED, disabled_sha.error().code());
    }

    struct Base64Vector {
        std::string_view input;
        std::string_view expected;
    };
    constexpr std::array<Base64Vector, 7U> kRfc4648Vectors{{
        {.input = "", .expected = ""},
        {.input = "f", .expected = "Zg=="},
        {.input = "fo", .expected = "Zm8="},
        {.input = "foo", .expected = "Zm9v"},
        {.input = "foob", .expected = "Zm9vYg=="},
        {.input = "fooba", .expected = "Zm9vYmE="},
        {.input = "foobar", .expected = "Zm9vYmFy"},
    }};

    for (const auto& vec : kRfc4648Vectors) {
        const auto req_sz = idf_cpp::tls::crypto::base64_encoded_buffer_size(vec.input.size());
        TEST_ASSERT_TRUE(req_sz.has_value());
        TEST_ASSERT_EQUAL_UINT32(static_cast<std::uint32_t>(vec.expected.size() + 1U),
                                 static_cast<std::uint32_t>(*req_sz));

        std::array<char, 16U> dst{};
        const auto enc_res = idf_cpp::tls::crypto::base64_encode(
            as_bytes_view(vec.input), std::span<char>{dst}.first(*req_sz));
        TEST_ASSERT_TRUE(enc_res.has_value());
        TEST_ASSERT_EQUAL_UINT32(static_cast<std::uint32_t>(vec.expected.size()),
                                 static_cast<std::uint32_t>(*enc_res));
        TEST_ASSERT_EQUAL_CHAR('\0', dst[*enc_res]);
        const std::string_view encoded{dst.data(), *enc_res};
        TEST_ASSERT_TRUE(encoded == vec.expected);
    }

    TEST_ASSERT_FALSE(
        idf_cpp::tls::crypto::base64_encoded_buffer_size(std::numeric_limits<std::size_t>::max())
            .has_value());

    std::array<char, 8U> too_small{};
    const auto small_res =
        idf_cpp::tls::crypto::base64_encode(as_bytes_view("foobar"), std::span<char>{too_small});
    TEST_ASSERT_FALSE(small_res.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_SIZE, small_res.error().code());

    const auto empty_dst_res =
        idf_cpp::tls::crypto::base64_encode(std::span<const std::byte>{}, std::span<char>{});
    TEST_ASSERT_FALSE(empty_dst_res.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_SIZE, empty_dst_res.error().code());
}

// ===========================================================================
// CPP-01: Move-only RAII default invalid state & reset across all RAII classes
// ===========================================================================
TEST_CASE("idf_cpp::tls move-only RAII default invalid state and reset [CPP-01]",
          "[tls][cpp][raii][S0][QEMU][CPP-01]") {
    idf_cpp::tls::TlsClientSession client{};
    TEST_ASSERT_FALSE(client.is_valid());
    client.close();
    idf_cpp::tls::TlsClientSession client_moved = std::move(client);
    TEST_ASSERT_FALSE(client_moved.is_valid());

    idf_cpp::tls::TlsServerSession server{};
    TEST_ASSERT_FALSE(server.is_valid());
    server.close();
    idf_cpp::tls::TlsServerSession server_moved = std::move(server);
    TEST_ASSERT_FALSE(server_moved.is_valid());

    idf_cpp::tls::ClientSessionTicket client_ticket{};
    TEST_ASSERT_FALSE(client_ticket.is_valid());
    TEST_ASSERT_FALSE(static_cast<bool>(client_ticket));
    client_ticket.reset();

    idf_cpp::tls::ServerSessionTicketContext server_ticket{};
    TEST_ASSERT_FALSE(server_ticket.is_valid());
    TEST_ASSERT_FALSE(static_cast<bool>(server_ticket));
    server_ticket.reset();

    idf_cpp::tls::ScopedGlobalCaStore ca_guard{};
    TEST_ASSERT_FALSE(ca_guard.is_valid());
    TEST_ASSERT_FALSE(static_cast<bool>(ca_guard));
    TEST_ASSERT_TRUE(ca_guard.reset().has_value());

    idf_cpp::tls::ScopedCustomTlsStack stack_guard{};
    TEST_ASSERT_FALSE(stack_guard.is_valid());
    TEST_ASSERT_FALSE(static_cast<bool>(stack_guard));
    TEST_ASSERT_TRUE(stack_guard.reset().has_value());

    idf_cpp::tls::OwnedSocketFd fd_guard{};
    TEST_ASSERT_FALSE(fd_guard.is_valid());
    TEST_ASSERT_FALSE(static_cast<bool>(fd_guard));
}

// ===========================================================================
// CPP-02: TlsConfig and TlsServerConfig contradiction validation (`ARB-TLS-011`)
// ===========================================================================
TEST_CASE("TlsConfig and TlsServerConfig contradiction validation [CPP-02]",
          "[tls][cpp][config][S0][QEMU][CPP-02]") {
    const idf_cpp::tls::PemView cert_pem = make_test_cert_pem();
    const idf_cpp::tls::PemView key_pem = make_test_key_pem();

    // 1. plain_tcp + TLS options (ca_cert / use_crt_bundle / tls_version)
    {
        idf_cpp::tls::TlsConfig cfg{};
        cfg.ca_cert = cert_pem;
        cfg.plain_tcp = true;
        const auto res = idf_cpp::tls::TlsClientSession::init_async("127.0.0.1", 443U, cfg);
        TEST_ASSERT_FALSE(res.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, res.error().esp_err);
    }
    {
        idf_cpp::tls::TlsConfig cfg{};
        cfg.use_crt_bundle = true;
        cfg.plain_tcp = true;
        const auto res = idf_cpp::tls::TlsClientSession::init_async("127.0.0.1", 443U, cfg);
        TEST_ASSERT_FALSE(res.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, res.error().esp_err);
    }
    {
        idf_cpp::tls::TlsConfig cfg{};
        cfg.plain_tcp = true;
        cfg.tls_version = idf_cpp::tls::TlsVersion::Tls1_2;
        const auto res = idf_cpp::tls::TlsClientSession::init_async("127.0.0.1", 443U, cfg);
        TEST_ASSERT_FALSE(res.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, res.error().esp_err);
    }

    // 2. skip_common_name && common_name specified
    {
        idf_cpp::tls::TlsConfig cfg{};
        cfg.common_name = idf_cpp::core::zstring_view{"example.com"};
        cfg.skip_common_name = true;
        const auto res = idf_cpp::tls::TlsClientSession::init_async("127.0.0.1", 443U, cfg);
        TEST_ASSERT_FALSE(res.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, res.error().esp_err);
    }

    // 3. Unmatched client_cert / client_key & negative timeout on TlsConfig
    {
        idf_cpp::tls::TlsConfig cert_only{};
        cert_only.client_cert = cert_pem;
        const auto res = idf_cpp::tls::TlsClientSession::init_async("127.0.0.1", 443U, cert_only);
        TEST_ASSERT_FALSE(res.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, res.error().esp_err);

        idf_cpp::tls::TlsConfig key_only{};
        key_only.client_key =
            idf_cpp::tls::PemOrDerPrivateKey{.key = key_pem, .password = std::nullopt};
        const auto res2 = idf_cpp::tls::TlsClientSession::init_async("127.0.0.1", 443U, key_only);
        TEST_ASSERT_FALSE(res2.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, res2.error().esp_err);

        idf_cpp::tls::TlsConfig neg_timeout{};
        neg_timeout.timeout = std::chrono::milliseconds{-1};
        const auto res3 = idf_cpp::tls::TlsClientSession::init_async("127.0.0.1", 443U, neg_timeout);
        TEST_ASSERT_FALSE(res3.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, res3.error().esp_err);
    }

    // 4. TlsVersion::Tls1_3 when CONFIG_MBEDTLS_SSL_PROTO_TLS1_3=n (client & server)
    if constexpr (!idf_cpp::tls::caps::kTls13Enabled) {
        idf_cpp::tls::TlsConfig cfg{};
        cfg.tls_version = idf_cpp::tls::TlsVersion::Tls1_3;
        const auto res = idf_cpp::tls::TlsClientSession::init_async("127.0.0.1", 443U, cfg);
        TEST_ASSERT_FALSE(res.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_NOT_SUPPORTED, res.error().esp_err);

        idf_cpp::tls::TlsServerConfig srv_cfg{};
        srv_cfg.server_cert = cert_pem;
        srv_cfg.server_key =
            idf_cpp::tls::PemOrDerPrivateKey{.key = key_pem, .password = std::nullopt};
        srv_cfg.tls_version = idf_cpp::tls::TlsVersion::Tls1_3;
        const auto srv_res = idf_cpp::tls::TlsServerSession::create_sync(srv_cfg, 999);
        TEST_ASSERT_FALSE(srv_res.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_NOT_SUPPORTED, srv_res.error().esp_err);
    }

    // 5. ciphersuites containing non-positive / trailing 0 sentinel
    {
        constexpr std::array<int, 2U> kInvalidSuites{0x002F, 0};
        idf_cpp::tls::TlsConfig cfg{};
        cfg.ciphersuites = kInvalidSuites;
        const auto res = idf_cpp::tls::TlsClientSession::init_async("127.0.0.1", 443U, cfg);
        TEST_ASSERT_FALSE(res.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, res.error().esp_err);
    }

    // 6. Empty host / zero port / invalid HTTP URL
    {
        const auto empty_host = idf_cpp::tls::TlsClientSession::init_async("", 443U);
        TEST_ASSERT_FALSE(empty_host.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, empty_host.error().esp_err);

        const auto zero_port = idf_cpp::tls::TlsClientSession::init_async("127.0.0.1", 0U);
        TEST_ASSERT_FALSE(zero_port.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, zero_port.error().esp_err);

        const auto bad_url = idf_cpp::tls::TlsClientSession::init_http_async("not-a-valid-url");
        TEST_ASSERT_FALSE(bad_url.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, bad_url.error().esp_err);
    }

    // 7. TlsServerConfig contradictions: missing creds, unmatched cert/key, authmode without CA, negative timeout
    {
        const idf_cpp::tls::TlsServerConfig empty_srv{};
        const auto empty_res = idf_cpp::tls::TlsServerSession::create_sync(empty_srv, 999);
        TEST_ASSERT_FALSE(empty_res.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, empty_res.error().esp_err);

        idf_cpp::tls::TlsServerConfig cert_only{};
        cert_only.server_cert = cert_pem;
        const auto co_res = idf_cpp::tls::TlsServerSession::create_sync(cert_only, 999);
        TEST_ASSERT_FALSE(co_res.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, co_res.error().esp_err);

        idf_cpp::tls::TlsServerConfig key_only{};
        key_only.server_key =
            idf_cpp::tls::PemOrDerPrivateKey{.key = key_pem, .password = std::nullopt};
        const auto ko_res = idf_cpp::tls::TlsServerSession::create_sync(key_only, 999);
        TEST_ASSERT_FALSE(ko_res.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, ko_res.error().esp_err);

        idf_cpp::tls::TlsServerConfig opt_auth_no_ca{};
        opt_auth_no_ca.server_cert = cert_pem;
        opt_auth_no_ca.server_key =
            idf_cpp::tls::PemOrDerPrivateKey{.key = key_pem, .password = std::nullopt};
        opt_auth_no_ca.client_cert_authmode_optional = true;
        const auto oa_res = idf_cpp::tls::TlsServerSession::create_sync(opt_auth_no_ca, 999);
        TEST_ASSERT_FALSE(oa_res.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, oa_res.error().esp_err);

        idf_cpp::tls::TlsServerConfig neg_to{};
        neg_to.server_cert = cert_pem;
        neg_to.server_key =
            idf_cpp::tls::PemOrDerPrivateKey{.key = key_pem, .password = std::nullopt};
        neg_to.handshake_timeout = std::chrono::milliseconds{-1};
        const auto nto_res = idf_cpp::tls::TlsServerSession::create_sync(neg_to, 999);
        TEST_ASSERT_FALSE(nto_res.has_value());
        TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, nto_res.error().esp_err);
    }
}

// ===========================================================================
// CPP-03: OwnedSocketFd move, release, and invalid fd lifecycle
// ===========================================================================
TEST_CASE("OwnedSocketFd move, release, and invalid fd lifecycle [CPP-03]",
          "[tls][cpp][raii][S0][QEMU][CPP-03]") {
    idf_cpp::tls::OwnedSocketFd invalid_fd{};
    TEST_ASSERT_FALSE(invalid_fd.is_valid());
    TEST_ASSERT_EQUAL_INT(-1, invalid_fd.get());
    TEST_ASSERT_EQUAL_INT(-1, invalid_fd.release());

    // Adopt a synthetic descriptor and release before destruction (avoid closing real LWIP fd)
    idf_cpp::tls::OwnedSocketFd owned{42};
    TEST_ASSERT_TRUE(owned.is_valid());
    TEST_ASSERT_TRUE(static_cast<bool>(owned));
    TEST_ASSERT_EQUAL_INT(42, owned.get());

    idf_cpp::tls::OwnedSocketFd moved{std::move(owned)};
    TEST_ASSERT_FALSE(owned.is_valid());
    TEST_ASSERT_EQUAL_INT(-1, owned.get());
    TEST_ASSERT_TRUE(moved.is_valid());
    TEST_ASSERT_EQUAL_INT(42, moved.get());

    idf_cpp::tls::OwnedSocketFd move_assigned{};
    move_assigned = std::move(moved);
    TEST_ASSERT_FALSE(moved.is_valid());
    TEST_ASSERT_EQUAL_INT(42, move_assigned.release());
    TEST_ASSERT_FALSE(move_assigned.is_valid());
    move_assigned.reset();
}

// ===========================================================================
// CPP-04: PemView, DerView, and from_embedded validation
// ===========================================================================
TEST_CASE("PemView, DerView, and from_embedded validation [CPP-04]",
          "[tls][cpp][credentials][S0][QEMU][CPP-04]") {
    const auto empty_pem = idf_cpp::tls::PemView::from("");
    TEST_ASSERT_FALSE(empty_pem.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, empty_pem.error().code());

    constexpr idf_cpp::tls::PemView kLitPem = idf_cpp::tls::PemView::from_literal("PEM");
    TEST_ASSERT_EQUAL_UINT32(3U, static_cast<std::uint32_t>(kLitPem.text_length()));
    TEST_ASSERT_EQUAL_UINT32(4U, static_cast<std::uint32_t>(kLitPem.wire_bytes_with_nul()));
    TEST_ASSERT_TRUE(kLitPem.native_buffer().is_pem);
    TEST_ASSERT_EQUAL_UINT32(4U, static_cast<std::uint32_t>(kLitPem.native_buffer().size));

    TEST_ASSERT_FALSE(
        idf_cpp::tls::PemView::from_embedded(std::span<const std::byte>{}).has_value());

    constexpr std::array<std::byte, 2U> kNoNul{std::byte{'A'}, std::byte{'B'}};
    const auto no_nul_res = idf_cpp::tls::PemView::from_embedded(kNoNul);
    TEST_ASSERT_FALSE(no_nul_res.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, no_nul_res.error().code());

    constexpr std::array<std::byte, 1U> kNulOnly{std::byte{'\0'}};
    const auto nul_only_res = idf_cpp::tls::PemView::from_embedded(kNulOnly);
    TEST_ASSERT_FALSE(nul_only_res.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_ARG, nul_only_res.error().code());

    constexpr std::array<std::byte, 3U> kValidEmbedded{
        std::byte{'A'}, std::byte{'B'}, std::byte{'\0'}};
    const auto emb_res = idf_cpp::tls::PemView::from_embedded(kValidEmbedded);
    TEST_ASSERT_TRUE(emb_res.has_value());
    TEST_ASSERT_EQUAL_UINT32(2U, static_cast<std::uint32_t>(emb_res->text_length()));
    TEST_ASSERT_EQUAL_UINT32(3U, static_cast<std::uint32_t>(emb_res->wire_bytes_with_nul()));
    TEST_ASSERT_EQUAL_STRING("AB", emb_res->c_str());

    TEST_ASSERT_FALSE(idf_cpp::tls::DerView::from(std::span<const std::byte>{}).has_value());
    constexpr std::array<std::byte, 3U> kValidDer{
        std::byte{0x30}, std::byte{0x82}, std::byte{0x01}};
    const auto der_res = idf_cpp::tls::DerView::from(kValidDer);
    TEST_ASSERT_TRUE(der_res.has_value());
    TEST_ASSERT_FALSE(der_res->native_buffer().is_pem);
    TEST_ASSERT_EQUAL_UINT32(3U, static_cast<std::uint32_t>(der_res->native_buffer().size));

    const idf_cpp::tls::CertificateData cert_var = *der_res;
    const idf_cpp::tls::NativeBufferView nbv = idf_cpp::tls::to_native_buffer(cert_var);
    TEST_ASSERT_FALSE(nbv.is_pem);
    TEST_ASSERT_EQUAL_UINT32(3U, static_cast<std::uint32_t>(nbv.size));
}

// ===========================================================================
// CPP-05: Seam #5 PsaKeyView credential variant & supported_ciphersuites() (`AUD-TLS-L4-002`)
// ===========================================================================
TEST_CASE("Seam #5 PsaKeyView credential variant and supported_ciphersuites [CPP-05]",
          "[tls][cpp][seam5][S0][QEMU][CPP-05]") {
    const idf_cpp::sec::PsaKeyView persistent_view =
        idf_cpp::sec::PsaKeyView::persistent(idf_cpp::sec::KeyId::user(1U));
    TEST_ASSERT_TRUE(persistent_view.is_valid());

    const idf_cpp::tls::PrivateKeyCredential cred{persistent_view};
    TEST_ASSERT_TRUE(std::holds_alternative<idf_cpp::sec::PsaKeyView>(cred));

    if constexpr (idf_cpp::tls::caps::kUsingMbedtls) {
        const std::span<const int> suites = idf_cpp::tls::supported_ciphersuites();
        TEST_ASSERT_FALSE(suites.empty());
        for (const int id : suites) {
            TEST_ASSERT_GREATER_THAN_INT(0, id);
        }

        struct Context {
            WorkerOutcome outcome{};
            idf_cpp::tls::PrivateKeyCredential key_cred;
        } ctx{.outcome = {}, .key_cred = cred};

        run_in_tls_worker(
            "tls_cpp05",
            +[](Context& c) noexcept {
                if (!idf_cpp::sec::ensure_psa_initialized().has_value()) {
                    c.outcome.fail("PSA init failed");
                    return;
                }
                const auto cert_r = idf_cpp::tls::PemView::from(idf_cpp::core::zstring_view{kTestCertPem});
                if (!cert_r.has_value()) {
                    c.outcome.fail("PEM view parse failed");
                    return;
                }
                idf_cpp::tls::TlsServerConfig srv_cfg{};
                srv_cfg.server_cert = *cert_r;
                srv_cfg.server_key = c.key_cred;

                // Pass non-negative sockfd = 999 so config validation passes and Seam #5 PsaKeyView
                // reaches TLS key setup (not rejected upfront as ESP_ERR_INVALID_ARG).
                const auto res = idf_cpp::tls::TlsServerSession::create_sync(srv_cfg, 999);
                if (res.has_value() || !res.error().is_error() ||
                    res.error().esp_err == ESP_ERR_INVALID_ARG) {
                    c.outcome.fail("PsaKeyView create_sync(999) unexpectedly returned ok or INVALID_ARG",
                                   res.has_value() ? ESP_OK : res.error().esp_err);
                    return;
                }
                c.outcome.succeed();
            },
            ctx);
    }
}

// ===========================================================================
// CPP-06: Flash encryption, secure boot, OTA CRC, and heap-backed partition table verify
// ===========================================================================
TEST_CASE("boot flash encryption, secure boot, OTA select CRC, and partition table verify [CPP-06]",
          "[tls][bootloader_support][S0][QEMU][CPP-06]") {
    const bool fe_enabled = idf_cpp::tls::boot::is_flash_encryption_enabled();
    const idf_cpp::tls::boot::FlashEncryptionMode fe_mode = idf_cpp::tls::boot::flash_encryption_mode();
    TEST_ASSERT_EQUAL(fe_enabled, fe_mode != idf_cpp::tls::boot::FlashEncryptionMode::Disabled);
    TEST_ASSERT_EQUAL(idf_cpp::tls::caps::kFlashEncryptionEnabled, fe_enabled);
    if (!fe_enabled) {
        TEST_ASSERT_FALSE(idf_cpp::tls::boot::verify_flash_encryption_release_mode());
    }

    const bool sb_enabled = idf_cpp::tls::boot::is_secure_boot_enabled();
    TEST_ASSERT_EQUAL(idf_cpp::tls::caps::kSecureBootV1Enabled || idf_cpp::tls::caps::kSecureBootV2Enabled,
                      sb_enabled);
    TEST_ASSERT_FALSE(idf_cpp::tls::boot::secure_boot_scheme_name().empty());
    if (!sb_enabled) {
        TEST_ASSERT_FALSE(idf_cpp::tls::boot::verify_secure_boot_release_mode());
    }

    idf_cpp::tls::boot::OtaSelectEntry entry{};
    entry.ota_seq = 1U;
    entry.ota_state = idf_cpp::tls::boot::OtaImageState::Valid;
    entry.crc = idf_cpp::tls::boot::ota_select_crc(entry);
    TEST_ASSERT_TRUE(idf_cpp::tls::boot::is_ota_select_valid(entry));
    TEST_ASSERT_FALSE(idf_cpp::tls::boot::is_ota_select_invalid(entry));

    const std::array<idf_cpp::tls::boot::OtaSelectEntry, 2U> ota_pair{entry, idf_cpp::tls::boot::OtaSelectEntry{}};
    const std::optional<int> active_slot = idf_cpp::tls::boot::active_otadata(ota_pair);
    TEST_ASSERT_TRUE(active_slot.has_value());
    TEST_ASSERT_EQUAL_INT(0, *active_slot);

    // Heap-allocate 3072-byte partition table buffer to avoid blowing main's 3584 B stack (`AUD-TLS-L4-001`).
    std::unique_ptr<std::byte[]> part_mem(
        new (std::nothrow) std::byte[idf_cpp::tls::caps::kPartitionTableMaxBytes]{});
    TEST_ASSERT_NOT_NULL(part_mem.get());
    const std::span<std::byte, idf_cpp::tls::caps::kPartitionTableMaxBytes> part_buf{
        part_mem.get(), idf_cpp::tls::caps::kPartitionTableMaxBytes};

    const auto zero_res = idf_cpp::tls::boot::verify_partition_table(part_buf, false);
    TEST_ASSERT_FALSE(zero_res.has_value());

    std::memset(part_buf.data(), 0xFF, part_buf.size());
    write_u16_le(part_buf, 0U, 0x50AAU); // ESP_PARTITION_MAGIC
    part_buf[2] = std::byte{0x00};       // PART_TYPE_APP
    part_buf[3] = std::byte{0x00};       // PART_SUBTYPE_FACTORY
    write_u32_le(part_buf, 4U, 0x10000U);
    write_u32_le(part_buf, 8U, 0x100000U);
    std::memcpy(part_buf.data() + 12U, "factory", 8U);
    write_u32_le(part_buf, 28U, 0U);

    const auto valid_tbl_res = idf_cpp::tls::boot::verify_partition_table(part_buf, false);
    TEST_ASSERT_TRUE(valid_tbl_res.has_value());
    TEST_ASSERT_EQUAL_UINT32(1U, static_cast<std::uint32_t>(*valid_tbl_res));

    write_u32_le(part_buf, 4U, 0x80000000U);
    const auto oob_tbl_res = idf_cpp::tls::boot::verify_partition_table(part_buf, false);
    TEST_ASSERT_FALSE(oob_tbl_res.has_value());
    TEST_ASSERT_EQUAL_HEX32(ESP_ERR_INVALID_SIZE, oob_tbl_res.error().code());

    TEST_ASSERT_FALSE(idf_cpp::tls::boot::is_main_flash_region_safe(0U, 0x1000U));
    TEST_ASSERT_TRUE(idf_cpp::tls::boot::is_flash_region_writable(0x100000U, 0x1000U));
}
