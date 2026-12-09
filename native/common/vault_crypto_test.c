#include "vault_crypto.h"

#include <stdio.h>
#include <string.h>

#define CHECK(condition)                                      \
  do {                                                        \
    if (!(condition)) {                                       \
      fprintf(stderr, "test failure at line %d\n", __LINE__); \
      return 1;                                               \
    }                                                         \
  } while (0)

int main(void) {
  static const uint8_t password[] = "test-only-password";
  static const uint8_t plaintext[] = "{\"schema_version\":1}";
  kb_session *session = NULL;
  kb_session *wrong_session = NULL;
  uint8_t header[KB_VAULT_HEADER_SIZE];
  uint8_t wrong_header[KB_VAULT_HEADER_SIZE];
  uint8_t *encrypted = NULL;
  size_t encrypted_len = 0;
  uint8_t *decrypted = NULL;
  size_t decrypted_len = 0;
  uint8_t *sealed = NULL;
  size_t sealed_len = 0;
  uint8_t *unsealed = NULL;
  size_t unsealed_len = 0;
  kb_status status;

  status = kb_init();
  if (status == KB_ERR_AES_UNAVAILABLE) {
    fprintf(stderr, "skipping crypto tests: AES-256-GCM unavailable\n");
    return 77;
  }
  CHECK(status == KB_OK);

  CHECK(kb_unlock_or_create_key(
            &session, password, sizeof(password) - 1, NULL, 0, header) == KB_OK);
  CHECK(kb_is_unlocked(session) == 1);
  CHECK(kb_encrypt_vault(
            session,
            plaintext,
            sizeof(plaintext) - 1,
            &encrypted,
            &encrypted_len) == KB_OK);
  CHECK(encrypted_len == KB_VAULT_HEADER_SIZE + sizeof(plaintext) - 1 +
                             KB_VAULT_TAG_SIZE);

  CHECK(kb_decrypt_vault(
            session, encrypted, encrypted_len, &decrypted, &decrypted_len) == KB_OK);
  CHECK(decrypted_len == sizeof(plaintext) - 1);
  CHECK(memcmp(decrypted, plaintext, decrypted_len) == 0);
  kb_buffer_free(decrypted, decrypted_len);
  decrypted = NULL;

  CHECK(kb_seal_secret(
            session,
            (const uint8_t *)"private-key-der",
            sizeof("private-key-der") - 1,
            &sealed,
            &sealed_len) == KB_OK);
  CHECK(sealed_len > sizeof("private-key-der") - 1);
  CHECK(kb_unseal_secret(
            session, sealed, sealed_len, &unsealed, &unsealed_len) == KB_OK);
  CHECK(unsealed_len == sizeof("private-key-der") - 1);
  CHECK(memcmp(unsealed, "private-key-der", unsealed_len) == 0);
  kb_buffer_free(unsealed, unsealed_len);
  unsealed = NULL;
  sealed[sealed_len - 1] ^= 0x01;
  CHECK(kb_unseal_secret(
            session, sealed, sealed_len, &unsealed, &unsealed_len) ==
        KB_ERR_AUTHENTICATION);
  CHECK(unsealed == NULL);
  sealed[sealed_len - 1] ^= 0x01;
  kb_buffer_free(sealed, sealed_len);
  sealed = NULL;

  CHECK(kb_unlock_or_create_key(
            &wrong_session,
            (const uint8_t *)"wrong-password",
            sizeof("wrong-password") - 1,
            encrypted,
            KB_VAULT_HEADER_SIZE,
            wrong_header) == KB_OK);
  CHECK(kb_decrypt_vault(
            wrong_session, encrypted, encrypted_len, &decrypted, &decrypted_len) ==
        KB_ERR_AUTHENTICATION);
  CHECK(decrypted == NULL);
  CHECK(kb_lock_and_wipe(&wrong_session) == KB_OK);
  CHECK(wrong_session == NULL);

  encrypted[KB_VAULT_HEADER_SIZE] ^= 0x01;
  CHECK(kb_decrypt_vault(
            session, encrypted, encrypted_len, &decrypted, &decrypted_len) ==
        KB_ERR_AUTHENTICATION);
  CHECK(decrypted == NULL);
  encrypted[KB_VAULT_HEADER_SIZE] ^= 0x01;

  encrypted[48] = 0;
  encrypted[49] = 0;
  encrypted[50] = 0;
  encrypted[51] = 1;
  CHECK(kb_decrypt_vault(
            session, encrypted, encrypted_len, &decrypted, &decrypted_len) ==
        KB_ERR_KDF_PARAMETERS);
  encrypted[48] = 0;
  encrypted[49] = 0;
  encrypted[50] = 0;
  encrypted[51] = 3;

  kb_buffer_free(encrypted, encrypted_len);
  CHECK(kb_lock_and_wipe(&session) == KB_OK);
  CHECK(session == NULL);
  CHECK(kb_is_unlocked(session) == 0);
  return 0;
}
