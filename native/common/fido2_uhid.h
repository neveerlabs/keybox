#ifndef KEYBOX_FIDO2_UHID_H
#define KEYBOX_FIDO2_UHID_H

#include "vault_crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define KB_FIDO2_RP_ID_SIZE 256u
#define KB_FIDO2_RP_NAME_SIZE 128u
#define KB_FIDO2_USER_ID_SIZE 64u
#define KB_FIDO2_USER_NAME_SIZE 128u
#define KB_FIDO2_CREDENTIAL_ID_SIZE 256u
#define KB_FIDO2_PUBLIC_KEY_SIZE 256u
#define KB_FIDO2_MAX_ALLOW_LIST 16u

typedef enum kb_fido2_request_type {
  KB_FIDO2_MAKE_CREDENTIAL = 1,
  KB_FIDO2_GET_ASSERTION = 2
} kb_fido2_request_type;

typedef void (*kb_fido2_event_callback)(uint64_t request_id, int request_type);

typedef struct kb_fido2_request {
  uint64_t id;
  int request_type;
  char relying_party_id[KB_FIDO2_RP_ID_SIZE];
  char relying_party_name[KB_FIDO2_RP_NAME_SIZE];
  uint8_t user_id[KB_FIDO2_USER_ID_SIZE];
  size_t user_id_len;
  char user_name[KB_FIDO2_USER_NAME_SIZE];
  uint8_t client_data_hash[32];
  uint8_t allowed_credential_id[KB_FIDO2_CREDENTIAL_ID_SIZE];
  size_t allowed_credential_id_len;
  uint8_t allowed_credential_ids[KB_FIDO2_MAX_ALLOW_LIST]
                                [KB_FIDO2_CREDENTIAL_ID_SIZE];
  size_t allowed_credential_id_lengths[KB_FIDO2_MAX_ALLOW_LIST];
  size_t allowed_credential_count;
} kb_fido2_request;

typedef struct kb_fido2_new_credential {
  uint8_t credential_id[KB_FIDO2_CREDENTIAL_ID_SIZE];
  size_t credential_id_len;
  uint8_t public_key_cose[KB_FIDO2_PUBLIC_KEY_SIZE];
  size_t public_key_cose_len;
  uint8_t *sealed_private_key;
  size_t sealed_private_key_len;
} kb_fido2_new_credential;

KB_API int kb_fido2_attach(kb_fido2_event_callback callback);
KB_API void kb_fido2_detach(void);
KB_API int kb_fido2_is_attached(void);
KB_API int kb_fido2_encode_get_info(
    uint8_t *out,
    size_t out_capacity,
    size_t *out_length);
KB_API int kb_fido2_copy_request(uint64_t request_id, kb_fido2_request *out);
KB_API int kb_fido2_prepare_make_credential(
    uint64_t request_id,
    kb_session *session,
    kb_fido2_new_credential *out);
KB_API void kb_fido2_release_credential(kb_fido2_new_credential *credential);
KB_API int kb_fido2_complete_make_credential(
    uint64_t request_id,
    int approved);
KB_API int kb_fido2_complete_get_assertion(
    uint64_t request_id,
    kb_session *session,
    const uint8_t *credential_id,
    size_t credential_id_len,
    const uint8_t *user_id,
    size_t user_id_len,
    const char *user_name,
    const uint8_t *public_key_cose,
    size_t public_key_cose_len,
    const uint8_t *sealed_private_key,
    size_t sealed_private_key_len,
    uint32_t sign_count,
    int approved);

#ifdef __cplusplus
}
#endif

#endif
