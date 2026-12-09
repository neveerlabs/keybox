#ifndef KEYBOX_VAULT_CRYPTO_H
#define KEYBOX_VAULT_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#  if defined(KB_BUILD)
#    define KB_API __declspec(dllexport)
#  else
#    define KB_API __declspec(dllimport)
#  endif
#else
#  define KB_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define KB_VAULT_HEADER_SIZE 64u
#define KB_VAULT_TAG_SIZE 16u
#define KB_VAULT_SALT_SIZE 16u
#define KB_VAULT_NONCE_SIZE 12u
#define KB_VAULT_KEY_SIZE 32u

typedef struct kb_session kb_session;
typedef void (*kb_platform_event_callback)(int event_code);

typedef enum kb_platform_event {
  KB_EVENT_SCREEN_LOCK = 1,
  KB_EVENT_SYSTEM_SUSPEND = 2
} kb_platform_event;

typedef enum kb_status {
  KB_OK = 0,
  KB_ERR_INVALID_ARGUMENT = 1,
  KB_ERR_INITIALIZATION = 2,
  KB_ERR_AES_UNAVAILABLE = 3,
  KB_ERR_KDF_PARAMETERS = 4,
  KB_ERR_FORMAT = 5,
  KB_ERR_AUTHENTICATION = 6,
  KB_ERR_MEMORY = 7,
  KB_ERR_KDF = 8,
  KB_ERR_SESSION_MISMATCH = 9,
  KB_ERR_SECURE_MEMORY = 10,
  KB_ERR_ATOMIC_REPLACE = 11
} kb_status;

KB_API kb_status kb_init(void);

/*
 * Pass header == NULL and header_len == 0 to create a fresh key/header.
 * Otherwise pass the first 64 bytes of an existing vault. The derived key
 * remains inside the opaque native session and is not returned to the caller.
 * For an existing vault, password correctness is confirmed by a successful
 * kb_decrypt_vault call. Operations on one session must be serialized.
 */
KB_API kb_status kb_unlock_or_create_key(
    kb_session **out_session,
    const uint8_t *password,
    size_t password_len,
    const uint8_t *header,
    size_t header_len,
    uint8_t out_header[KB_VAULT_HEADER_SIZE]);

KB_API kb_status kb_encrypt_vault(
    kb_session *session,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t **out_file,
    size_t *out_file_len);

KB_API kb_status kb_decrypt_vault(
    kb_session *session,
    const uint8_t *file,
    size_t file_len,
    uint8_t **out_plaintext,
    size_t *out_plaintext_len);

KB_API kb_status kb_seal_secret(
    kb_session *session,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t **out_sealed,
    size_t *out_sealed_len);
KB_API kb_status kb_unseal_secret(
    kb_session *session,
    const uint8_t *sealed,
    size_t sealed_len,
    uint8_t **out_plaintext,
    size_t *out_plaintext_len);

KB_API kb_status kb_lock_and_wipe(kb_session **session);
KB_API int kb_is_unlocked(const kb_session *session);
KB_API kb_status kb_buffer_alloc(size_t buffer_len, uint8_t **out_buffer);
KB_API void kb_buffer_free(uint8_t *buffer, size_t buffer_len);
KB_API kb_status kb_atomic_replace(
    const char *temporary_path,
    const char *destination_path,
    int *out_os_error);
KB_API kb_status kb_platform_events_start(kb_platform_event_callback callback);
KB_API void kb_platform_events_stop(void);
KB_API const char *kb_status_string(kb_status status);

#ifdef __cplusplus
}
#endif

#endif
