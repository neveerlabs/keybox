#define _GNU_SOURCE
#include "fido2_uhid.h"

#include <errno.h>

#ifndef _WIN32

#include <errno.h>
#include <fcntl.h>
#include <linux/uhid.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <sodium.h>

#define KB_FIDO2_RESPONSE_CAPACITY 4096u
#define KB_FIDO2_TIMEOUT_SECONDS 90
#define KB_FIDO2_CTAPHID_INIT 0x86u
#define KB_FIDO2_CTAPHID_PING 0x81u
#define KB_FIDO2_CTAPHID_CBOR 0x90u
#define KB_FIDO2_CTAPHID_ERROR 0xbfu
#define KB_FIDO2_CTAPHID_CAP_CBOR 0x04u
#define KB_FIDO2_CTAP_OK 0x00u
#define KB_FIDO2_CTAP_INVALID_COMMAND 0x01u
#define KB_FIDO2_CTAP_INVALID_PARAMETER 0x02u
#define KB_FIDO2_CTAP_OPERATION_DENIED 0x27u
#define KB_FIDO2_CTAP_NO_CREDENTIALS 0x2eu
#define KB_FIDO2_CTAP_OTHER 0x7fu

typedef struct kb_cbor_reader {
  const uint8_t *data;
  size_t length;
  size_t offset;
  unsigned depth;
} kb_cbor_reader;

typedef struct kb_cbor_writer {
  uint8_t *data;
  size_t capacity;
  size_t length;
  int failed;
} kb_cbor_writer;

typedef struct kb_fido2_pending {
  int active;
  int completed;
  int approved;
  uint64_t id;
  kb_fido2_request request;
  EVP_PKEY *private_key;
  uint8_t response[KB_FIDO2_RESPONSE_CAPACITY];
  size_t response_len;
} kb_fido2_pending;

static const uint8_t kb_fido2_report_descriptor[] = {
    0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x20, 0x15, 0x00,
    0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x81, 0x02, 0x09, 0x21,
    0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x91, 0x02,
    0xc0};

static pthread_mutex_t kb_fido2_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t kb_fido2_condition = PTHREAD_COND_INITIALIZER;
static pthread_t kb_fido2_thread;
static int kb_fido2_fd = -1;
static int kb_fido2_stopping = 0;
static int kb_fido2_running = 0;
static uint32_t kb_fido2_channel = 0;
static uint64_t kb_fido2_next_id = 1;
static kb_fido2_event_callback kb_fido2_callback = NULL;
static kb_fido2_pending kb_pending;

static int kb_cbor_read_head(kb_cbor_reader *reader, unsigned *major,
                             uint64_t *value) {
  uint8_t initial;
  unsigned additional;
  size_t count;
  uint64_t decoded = 0;
  size_t i;

  if (reader == NULL || major == NULL || value == NULL ||
      reader->offset >= reader->length) {
    return 0;
  }
  initial = reader->data[reader->offset++];
  *major = initial >> 5;
  additional = initial & 0x1fu;
  if (additional < 24u) {
    *value = additional;
    return 1;
  }
  if (additional == 24u) {
    count = 1;
  } else if (additional == 25u) {
    count = 2;
  } else if (additional == 26u) {
    count = 4;
  } else if (additional == 27u) {
    count = 8;
  } else {
    return 0;
  }
  if (count > reader->length - reader->offset) {
    return 0;
  }
  for (i = 0; i < count; ++i) {
    decoded = (decoded << 8) | reader->data[reader->offset++];
  }
  *value = decoded;
  return 1;
}

static int kb_cbor_skip(kb_cbor_reader *reader) {
  unsigned major;
  uint64_t value;
  uint64_t i;

  if (reader->depth++ > 12 || !kb_cbor_read_head(reader, &major, &value)) {
    reader->depth--;
    return 0;
  }
  if (major == 2 || major == 3) {
    if (value > reader->length - reader->offset) {
      reader->depth--;
      return 0;
    }
    reader->offset += (size_t)value;
  } else if (major == 4) {
    for (i = 0; i < value; ++i) {
      if (!kb_cbor_skip(reader)) {
        reader->depth--;
        return 0;
      }
    }
  } else if (major == 5) {
    if (value > UINT64_MAX / 2) {
      reader->depth--;
      return 0;
    }
    for (i = 0; i < value * 2; ++i) {
      if (!kb_cbor_skip(reader)) {
        reader->depth--;
        return 0;
      }
    }
  } else if (major > 1 && major != 7) {
    reader->depth--;
    return 0;
  }
  reader->depth--;
  return 1;
}

static int kb_cbor_slice_item(kb_cbor_reader *reader,
                              kb_cbor_reader *item) {
  size_t start = reader->offset;
  if (!kb_cbor_skip(reader)) {
    return 0;
  }
  item->data = reader->data + start;
  item->length = reader->offset - start;
  item->offset = 0;
  item->depth = 0;
  return 1;
}

static int kb_cbor_map_value(const uint8_t *data, size_t length,
                             const char *name, kb_cbor_reader *value_reader) {
  kb_cbor_reader reader = {data, length, 0, 0};
  unsigned major;
  uint64_t count;
  uint64_t i;

  if (!kb_cbor_read_head(&reader, &major, &count) || major != 5) {
    return 0;
  }
  for (i = 0; i < count; ++i) {
    unsigned key_major;
    uint64_t key_length;
    size_t key_offset;
    size_t key_bytes;

    if (!kb_cbor_read_head(&reader, &key_major, &key_length) ||
        key_major != 3 || key_length > reader.length - reader.offset) {
      return 0;
    }
    key_offset = reader.offset;
    key_bytes = (size_t)key_length;
    reader.offset += key_bytes;
    if (strlen(name) == key_bytes &&
        memcmp(reader.data + key_offset, name, key_bytes) == 0) {
      return kb_cbor_slice_item(&reader, value_reader);
    }
    if (!kb_cbor_skip(&reader)) {
      return 0;
    }
  }
  return 0;
}

static int kb_cbor_map_integer_value(const uint8_t *data, size_t length,
                                     uint64_t wanted,
                                     kb_cbor_reader *value_reader) {
  kb_cbor_reader reader = {data, length, 0, 0};
  unsigned major;
  uint64_t count;
  uint64_t i;
  if (!kb_cbor_read_head(&reader, &major, &count) || major != 5) {
    return 0;
  }
  for (i = 0; i < count; ++i) {
    unsigned key_major;
    uint64_t key;
    if (!kb_cbor_read_head(&reader, &key_major, &key)) {
      return 0;
    }
    if (key_major == 0 && key == wanted) {
      return kb_cbor_slice_item(&reader, value_reader);
    }
    if (!kb_cbor_skip(&reader)) {
      return 0;
    }
  }
  return 0;
}

static int kb_cbor_reader_text(kb_cbor_reader value, char *out,
                               size_t capacity) {
  unsigned major;
  uint64_t text_length;
  if (capacity == 0 ||
      !kb_cbor_read_head(&value, &major, &text_length) || major != 3 ||
      text_length >= capacity || text_length > value.length - value.offset) {
    return 0;
  }
  memcpy(out, value.data + value.offset, (size_t)text_length);
  out[text_length] = '\0';
  return text_length != 0;
}

static int kb_cbor_reader_bytes(kb_cbor_reader value, uint8_t *out,
                                size_t capacity, size_t *out_length) {
  unsigned major;
  uint64_t bytes_length;
  if (!kb_cbor_read_head(&value, &major, &bytes_length) || major != 2 ||
      bytes_length > capacity || bytes_length > value.length - value.offset) {
    return 0;
  }
  memcpy(out, value.data + value.offset, (size_t)bytes_length);
  *out_length = (size_t)bytes_length;
  return 1;
}

static int kb_cbor_map_text(const uint8_t *data, size_t length,
                            const char *name, char *out, size_t capacity) {
  kb_cbor_reader value;
  return kb_cbor_map_value(data, length, name, &value) &&
         kb_cbor_reader_text(value, out, capacity);
}

static int kb_cbor_map_bytes(const uint8_t *data, size_t length,
                             const char *name, uint8_t *out, size_t capacity,
                             size_t *out_length) {
  kb_cbor_reader value;
  return kb_cbor_map_value(data, length, name, &value) &&
         kb_cbor_reader_bytes(value, out, capacity, out_length);
}

static int kb_cbor_map_integer_text(const uint8_t *data, size_t length,
                                    uint64_t key, char *out,
                                    size_t capacity) {
  kb_cbor_reader value;
  return kb_cbor_map_integer_value(data, length, key, &value) &&
         kb_cbor_reader_text(value, out, capacity);
}

static int kb_cbor_map_integer_bytes(const uint8_t *data, size_t length,
                                     uint64_t key, uint8_t *out,
                                     size_t capacity, size_t *out_length) {
  kb_cbor_reader value;
  return kb_cbor_map_integer_value(data, length, key, &value) &&
         kb_cbor_reader_bytes(value, out, capacity, out_length);
}

static int kb_cbor_map_integer_map(const uint8_t *data, size_t length,
                                   uint64_t key, kb_cbor_reader *value) {
  unsigned major;
  uint64_t count;
  if (!kb_cbor_map_integer_value(data, length, key, value) ||
      !kb_cbor_read_head(value, &major, &count) || major != 5) {
    return 0;
  }
  value->offset = 0;
  return 1;
}

static int kb_parse_allowed_credentials(const uint8_t *data, size_t length,
                                        kb_fido2_request *request) {
  kb_cbor_reader array;
  kb_cbor_reader item;
  unsigned major;
  uint64_t count;
  uint64_t index;
  if (!kb_cbor_map_integer_value(data, length, 3, &array)) {
    return 1;
  }
  if (!kb_cbor_read_head(&array, &major, &count) || major != 4 ||
      count > KB_FIDO2_MAX_ALLOW_LIST) {
    return 0;
  }
  request->allowed_credential_count = (size_t)count;
  for (index = 0; index < count; ++index) {
    size_t id_length = 0;
    char credential_type[16];
    if (!kb_cbor_slice_item(&array, &item) ||
        !kb_cbor_map_text(item.data, item.length, "type",
                          credential_type, sizeof(credential_type)) ||
        strcmp(credential_type, "public-key") != 0 ||
        !kb_cbor_map_bytes(item.data, item.length, "id",
                           request->allowed_credential_ids[index],
                           KB_FIDO2_CREDENTIAL_ID_SIZE, &id_length) ||
        id_length == 0) {
      return 0;
    }
    request->allowed_credential_id_lengths[index] = id_length;
  }
  if (count > 0) {
    request->allowed_credential_id_len =
        request->allowed_credential_id_lengths[0];
    memcpy(request->allowed_credential_id,
           request->allowed_credential_ids[0],
           request->allowed_credential_id_len);
  }
  return 1;
}

static int kb_cbor_has_es256_parameter(const uint8_t *data, size_t length) {
  kb_cbor_reader array;
  kb_cbor_reader item;
  unsigned major;
  uint64_t count;
  uint64_t index;
  if (!kb_cbor_map_integer_value(data, length, 4, &array) ||
      !kb_cbor_read_head(&array, &major, &count) || major != 4) {
    return 0;
  }
  for (index = 0; index < count; ++index) {
    kb_cbor_reader algorithm;
    char type[16];
    uint64_t algorithm_value;
    if (!kb_cbor_slice_item(&array, &item) ||
        !kb_cbor_map_text(item.data, item.length, "type", type, sizeof(type)) ||
        strcmp(type, "public-key") != 0 ||
        !kb_cbor_map_value(item.data, item.length, "alg", &algorithm) ||
        !kb_cbor_read_head(&algorithm, &major, &algorithm_value)) {
      continue;
    }
    if (major == 1 && algorithm_value == 6) {
      return 1;
    }
  }
  return 0;
}

static void kb_cbor_write_byte(kb_cbor_writer *writer, uint8_t value) {
  if (writer->length >= writer->capacity) {
    writer->failed = 1;
    return;
  }
  writer->data[writer->length++] = value;
}

static void kb_cbor_write_head(kb_cbor_writer *writer, unsigned major,
                               uint64_t value) {
  unsigned i;
  unsigned bytes;
  if (value < 24) {
    kb_cbor_write_byte(writer, (uint8_t)((major << 5) | value));
    return;
  }
  if (value <= UINT8_MAX) {
    kb_cbor_write_byte(writer, (uint8_t)((major << 5) | 24));
    kb_cbor_write_byte(writer, (uint8_t)value);
    return;
  }
  if (value <= UINT16_MAX) {
    bytes = 2;
  } else if (value <= UINT32_MAX) {
    bytes = 4;
  } else {
    bytes = 8;
  }
  kb_cbor_write_byte(writer, (uint8_t)((major << 5) | (bytes == 2 ? 25 :
                                                       bytes == 4 ? 26 : 27)));
  for (i = 0; i < bytes; ++i) {
    kb_cbor_write_byte(writer,
                       (uint8_t)(value >> ((bytes - i - 1) * 8)));
  }
}

static void kb_cbor_write_text(kb_cbor_writer *writer, const char *text) {
  size_t length = strlen(text);
  kb_cbor_write_head(writer, 3, length);
  if (length > writer->capacity - writer->length) {
    writer->failed = 1;
    return;
  }
  memcpy(writer->data + writer->length, text, length);
  writer->length += length;
}

static void kb_cbor_write_bytes(kb_cbor_writer *writer,
                                const uint8_t *bytes, size_t length) {
  kb_cbor_write_head(writer, 2, length);
  if (length > writer->capacity - writer->length) {
    writer->failed = 1;
    return;
  }
  memcpy(writer->data + writer->length, bytes, length);
  writer->length += length;
}

int kb_fido2_encode_get_info(uint8_t *out, size_t capacity, size_t *length) {
  kb_cbor_writer writer = {out, capacity, 0, 0};
  static const uint8_t aaguid[16] = {0};

  if (out == NULL || length == NULL) {
    return EINVAL;
  }
  *length = 0;
  kb_cbor_write_head(&writer, 5, 5);
  kb_cbor_write_head(&writer, 0, 1);
  kb_cbor_write_head(&writer, 4, 1);
  kb_cbor_write_text(&writer, "FIDO_2_0");
  kb_cbor_write_head(&writer, 0, 3);
  kb_cbor_write_head(&writer, 4, 0);
  kb_cbor_write_head(&writer, 0, 4);
  kb_cbor_write_bytes(&writer, aaguid, sizeof(aaguid));
  kb_cbor_write_head(&writer, 0, 5);
  kb_cbor_write_head(&writer, 5, 3);
  kb_cbor_write_text(&writer, "rk");
  kb_cbor_write_byte(&writer, 0xf5);
  kb_cbor_write_text(&writer, "up");
  kb_cbor_write_byte(&writer, 0xf5);
  kb_cbor_write_text(&writer, "uv");
  kb_cbor_write_byte(&writer, 0xf4);
  kb_cbor_write_head(&writer, 0, 10);
  kb_cbor_write_head(&writer, 4, 1);
  kb_cbor_write_head(&writer, 5, 2);
  kb_cbor_write_text(&writer, "type");
  kb_cbor_write_text(&writer, "public-key");
  kb_cbor_write_text(&writer, "alg");
  kb_cbor_write_head(&writer, 1, 6);

  if (!writer.failed) {
    *length = writer.length;
    return 0;
  }
  return ENOSPC;
}

static void kb_cbor_write_cose_key(EVP_PKEY *key, uint8_t *out,
                                   size_t capacity, size_t *out_length) {
  uint8_t x[32];
  uint8_t y[32];
  size_t x_length = sizeof(x);
  size_t y_length = sizeof(y);
  kb_cbor_writer writer = {out, capacity, 0, 0};
  if (EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_EC_PUB_X,
                                      x, sizeof(x), &x_length) != 1 ||
      EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_EC_PUB_Y,
                                      y, sizeof(y), &y_length) != 1 ||
      x_length != sizeof(x) || y_length != sizeof(y)) {
    sodium_memzero(x, sizeof(x));
    sodium_memzero(y, sizeof(y));
    writer.failed = 1;
    return;
  }
  kb_cbor_write_head(&writer, 5, 5);
  kb_cbor_write_head(&writer, 0, 1);
  kb_cbor_write_head(&writer, 0, 2);
  kb_cbor_write_head(&writer, 0, 3);
  kb_cbor_write_head(&writer, 1, 6);
  kb_cbor_write_head(&writer, 1, 0);
  kb_cbor_write_head(&writer, 0, 1);
  kb_cbor_write_head(&writer, 1, 1);
  kb_cbor_write_bytes(&writer, x, sizeof(x));
  kb_cbor_write_head(&writer, 1, 2);
  kb_cbor_write_bytes(&writer, y, sizeof(y));
  sodium_memzero(x, sizeof(x));
  sodium_memzero(y, sizeof(y));
  if (!writer.failed) {
    *out_length = writer.length;
  }
}

static int kb_fido2_make_key(EVP_PKEY **out_key) {
  EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
  OSSL_PARAM params[2];
  char curve[] = "prime256v1";
  int result = 0;

  if (context == NULL) {
    return 0;
  }
  params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                               curve, 0);
  params[1] = OSSL_PARAM_construct_end();
  if (EVP_PKEY_keygen_init(context) == 1 &&
      EVP_PKEY_CTX_set_params(context, params) == 1 &&
      EVP_PKEY_generate(context, out_key) == 1) {
    result = 1;
  }
  EVP_PKEY_CTX_free(context);
  return result;
}

static void kb_cbor_write_auth_data(
    kb_cbor_writer *writer,
    const kb_fido2_request *request,
    uint8_t flags,
    uint32_t sign_count,
    const uint8_t *credential_id,
    size_t credential_id_len,
    EVP_PKEY *public_key) {
  uint8_t auth_data[1024];
  unsigned int hash_len = 0;
  uint8_t *cursor = auth_data;
  size_t cose_length = 0;

  memset(auth_data, 0, sizeof(auth_data));
  if (EVP_Digest(request->relying_party_id,
                 strlen(request->relying_party_id), cursor, &hash_len,
                 EVP_sha256(), NULL) != 1 || hash_len != 32) {
    writer->failed = 1;
    return;
  }
  cursor += 32;
  *cursor++ = flags;
  *cursor++ = (uint8_t)(sign_count >> 24);
  *cursor++ = (uint8_t)(sign_count >> 16);
  *cursor++ = (uint8_t)(sign_count >> 8);
  *cursor++ = (uint8_t)sign_count;
  if ((flags & 0x40u) != 0) {
    static const uint8_t aaguid[16] = {0};
    uint8_t cose[256];
    if (credential_id == NULL ||
        credential_id_len > KB_FIDO2_CREDENTIAL_ID_SIZE ||
        credential_id_len > UINT16_MAX) {
      writer->failed = 1;
      return;
    }
    memcpy(cursor, aaguid, sizeof(aaguid));
    cursor += sizeof(aaguid);
    *cursor++ = (uint8_t)(credential_id_len >> 8);
    *cursor++ = (uint8_t)credential_id_len;
    memcpy(cursor, credential_id, credential_id_len);
    cursor += credential_id_len;
    kb_cbor_write_cose_key(public_key, cose, sizeof(cose), &cose_length);
    if (cose_length == 0 || cose_length > sizeof(auth_data) -
                                           (size_t)(cursor - auth_data)) {
      writer->failed = 1;
      sodium_memzero(cose, sizeof(cose));
      return;
    }
    memcpy(cursor, cose, cose_length);
    cursor += cose_length;
    sodium_memzero(cose, sizeof(cose));
  }
  kb_cbor_write_bytes(writer, auth_data, (size_t)(cursor - auth_data));
  sodium_memzero(auth_data, sizeof(auth_data));
}

static int kb_fido2_make_response(kb_fido2_pending *pending) {
  kb_cbor_writer writer;
  uint8_t *out = pending->response;
  size_t capacity = sizeof(pending->response);

  writer.data = out + 1;
  writer.capacity = capacity - 1;
  writer.length = 0;
  writer.failed = 0;
  kb_cbor_write_head(&writer, 5, 3);
  kb_cbor_write_text(&writer, "fmt");
  kb_cbor_write_text(&writer, "none");
  kb_cbor_write_text(&writer, "authData");
  {
    kb_cbor_writer auth_writer;
    auth_writer.data = out + 1 + writer.length;
    auth_writer.capacity = writer.capacity - writer.length;
    auth_writer.length = 0;
    auth_writer.failed = 0;
    kb_cbor_write_auth_data(&auth_writer, &pending->request, 0x41u, 0,
                            pending->request.allowed_credential_id,
                            pending->request.allowed_credential_id_len,
                            pending->private_key);
    if (auth_writer.failed) {
      return 0;
    }
    writer.length += auth_writer.length;
    writer.failed |= auth_writer.failed;
  }
  kb_cbor_write_text(&writer, "attStmt");
  kb_cbor_write_head(&writer, 5, 0);

  if (writer.failed || writer.length + 1 > capacity) {
    return 0;
  }
  out[0] = KB_FIDO2_CTAP_OK;
  pending->response_len = writer.length + 1;
  return 1;
}

static int kb_fido2_assertion_response(
    kb_fido2_pending *pending,
    EVP_PKEY *private_key,
    const uint8_t *credential_id,
    size_t credential_id_len,
    const uint8_t *user_id,
    size_t user_id_len,
    const char *user_name,
    const uint8_t *public_key_cose,
    size_t public_key_cose_len,
    uint32_t sign_count) {
  uint8_t auth_data[64];
  uint8_t signed_data[96];
  uint8_t signature[256];
  size_t signature_len = sizeof(signature);
  unsigned int hash_len = 0;
  EVP_MD_CTX *digest = NULL;
  kb_cbor_writer writer = {pending->response + 1,
                           sizeof(pending->response) - 1, 0, 0};
  int result = 0;

  if (credential_id_len == 0 ||
      credential_id_len > KB_FIDO2_CREDENTIAL_ID_SIZE ||
      user_id_len > KB_FIDO2_USER_ID_SIZE ||
      public_key_cose_len == 0 || public_key_cose_len > KB_FIDO2_PUBLIC_KEY_SIZE ||
      public_key_cose == NULL || user_name == NULL) {
    return 0;
  }
  if (EVP_Digest(pending->request.relying_party_id,
                 strlen(pending->request.relying_party_id), auth_data,
                 &hash_len, EVP_sha256(), NULL) != 1 ||
      hash_len != 32) {
    return 0;
  }
  auth_data[32] = 0x01u;
  auth_data[33] = (uint8_t)(sign_count >> 24);
  auth_data[34] = (uint8_t)(sign_count >> 16);
  auth_data[35] = (uint8_t)(sign_count >> 8);
  auth_data[36] = (uint8_t)sign_count;
  memcpy(signed_data, auth_data, 37);
  memcpy(signed_data + 37, pending->request.client_data_hash, 32);

  digest = EVP_MD_CTX_new();
  if (digest == NULL ||
      EVP_DigestSignInit(digest, NULL, EVP_sha256(), NULL, private_key) != 1 ||
      EVP_DigestSign(digest, signature, &signature_len,
                     signed_data, 69) != 1) {
    goto cleanup;
  }

  kb_cbor_write_head(&writer, 5, 4);
  kb_cbor_write_head(&writer, 0, 1);
  kb_cbor_write_head(&writer, 5, 2);
  kb_cbor_write_text(&writer, "id");
  kb_cbor_write_bytes(&writer, credential_id, credential_id_len);
  kb_cbor_write_text(&writer, "type");
  kb_cbor_write_text(&writer, "public-key");
  kb_cbor_write_head(&writer, 0, 2);
  kb_cbor_write_bytes(&writer, auth_data, 37);
  kb_cbor_write_head(&writer, 0, 3);
  kb_cbor_write_bytes(&writer, signature, signature_len);
  kb_cbor_write_head(&writer, 0, 4);
  kb_cbor_write_head(&writer, 5, 2);
  kb_cbor_write_text(&writer, "id");
  kb_cbor_write_bytes(&writer, user_id, user_id_len);
  kb_cbor_write_text(&writer, "name");
  kb_cbor_write_text(&writer, user_name);

  if (!writer.failed && writer.length + 1 <= sizeof(pending->response)) {
    pending->response[0] = KB_FIDO2_CTAP_OK;
    pending->response_len = writer.length + 1;
    result = 1;
  }

cleanup:
  EVP_MD_CTX_free(digest);
  sodium_memzero(auth_data, sizeof(auth_data));
  sodium_memzero(signed_data, sizeof(signed_data));
  sodium_memzero(signature, sizeof(signature));
  return result;
}

static void kb_fido2_write_report(const uint8_t report[64]) {
  struct uhid_event event;
  if (report == NULL) {
    return;
  }
  pthread_mutex_lock(&kb_fido2_mutex);
  int fd = kb_fido2_fd;
  pthread_mutex_unlock(&kb_fido2_mutex);
  if (fd < 0) {
    return;
  }
  memset(&event, 0, sizeof(event));
  event.type = UHID_INPUT2;
  memcpy(event.u.input2.data, report, 64);
  event.u.input2.size = 64;
  if (write(fd, &event, sizeof(event)) < 0) {
    return;
  }
}

static void kb_fido2_send_response(uint32_t channel, uint8_t command,
                                   const uint8_t *data, size_t data_len) {
  uint8_t packet[KB_FIDO2_RESPONSE_CAPACITY];
  uint8_t frame[64];
  size_t offset = 0;
  uint8_t sequence = 0;
  int first = 1;

  if (data_len > sizeof(packet) - 3) {
    return;
  }
  if (data_len > 0) {
    memcpy(packet, data, data_len);
  }
  while (first || offset < data_len) {
    memset(frame, 0, sizeof(frame));
    frame[0] = (uint8_t)(channel >> 24);
    frame[1] = (uint8_t)(channel >> 16);
    frame[2] = (uint8_t)(channel >> 8);
    frame[3] = (uint8_t)channel;
    if (first) {
      frame[4] = command;
      frame[5] = (uint8_t)(data_len >> 8);
      frame[6] = (uint8_t)data_len;
      size_t n = data_len > 57 ? 57 : data_len;
      memcpy(frame + 7, packet, n);
      offset = n;
      first = 0;
    } else {
      frame[4] = sequence++;
      size_t n = data_len - offset > 59 ? 59 : data_len - offset;
      memcpy(frame + 5, packet + offset, n);
      offset += n;
    }
    kb_fido2_write_report(frame);
  }
  sodium_memzero(packet, sizeof(packet));
  sodium_memzero(frame, sizeof(frame));
}

static void kb_fido2_ctaphid_error(uint32_t channel, uint8_t error) {
  kb_fido2_send_response(channel, KB_FIDO2_CTAPHID_ERROR, &error, 1);
}

static void kb_fido2_ctap_error(uint32_t channel, uint8_t error) {
  kb_fido2_send_response(channel, (uint8_t)(KB_FIDO2_CTAPHID_CBOR | 0x80u),
                         &error, 1);
}

static int kb_fido2_parse_make(const uint8_t *data, size_t length,
                               kb_fido2_request *request) {
  kb_cbor_reader rp;
  kb_cbor_reader user;
  size_t hash_length = 0;
  if (!kb_cbor_map_integer_map(data, length, 2, &rp) ||
      !kb_cbor_map_integer_map(data, length, 3, &user) ||
      !kb_cbor_map_text(rp.data, rp.length, "id",
                        request->relying_party_id,
                        sizeof(request->relying_party_id)) ||
      !kb_cbor_map_bytes(user.data, user.length,
                         "id", request->user_id, sizeof(request->user_id),
                         &request->user_id_len) ||
      !kb_cbor_map_text(user.data, user.length,
                        "name", request->user_name,
                        sizeof(request->user_name)) ||
      !kb_cbor_map_integer_bytes(data, length, 1, request->client_data_hash,
                                 sizeof(request->client_data_hash),
                                 &hash_length)) {
    return 0;
  }
  if (hash_length != 32 || request->user_id_len == 0 ||
      !kb_cbor_has_es256_parameter(data, length)) {
    return 0;
  }
  if (!kb_cbor_map_text(rp.data, rp.length, "name",
                        request->relying_party_name,
                        sizeof(request->relying_party_name))) {
    size_t name_len = strnlen(request->relying_party_id,
                              sizeof(request->relying_party_name) - 1);
    memcpy(request->relying_party_name, request->relying_party_id, name_len);
    request->relying_party_name[name_len] = '\0';
  }
  request->id = 0;
  request->request_type = KB_FIDO2_MAKE_CREDENTIAL;
  return 1;
}

static int kb_fido2_parse_assertion(const uint8_t *data, size_t length,
                                    kb_fido2_request *request) {
  size_t hash_len = 0;
  if (!kb_cbor_map_integer_text(data, length, 1, request->relying_party_id,
                                sizeof(request->relying_party_id)) ||
      !kb_cbor_map_integer_bytes(data, length, 2, request->client_data_hash,
                                 sizeof(request->client_data_hash), &hash_len) ||
      hash_len != 32 ||
      !kb_parse_allowed_credentials(data, length, request)) {
    return 0;
  }
  request->request_type = KB_FIDO2_GET_ASSERTION;
  return 1;
}

static int kb_fido2_wait_for_approval(kb_fido2_request *request,
                                      uint8_t *response,
                                      size_t *response_len) {
  struct timespec deadline;
  kb_fido2_event_callback callback;
  EVP_PKEY *pending_key = NULL;
  uint64_t id;
  int wait_result = 0;

  clock_gettime(CLOCK_REALTIME, &deadline);
  deadline.tv_sec += KB_FIDO2_TIMEOUT_SECONDS;
  pthread_mutex_lock(&kb_fido2_mutex);
  if (kb_pending.active) {
    pthread_mutex_unlock(&kb_fido2_mutex);
    return 0;
  }
  memset(&kb_pending, 0, sizeof(kb_pending));
  kb_pending.active = 1;
  kb_pending.id = kb_fido2_next_id++;
  if (kb_fido2_next_id == 0) {
    kb_fido2_next_id = 1;
  }
  kb_pending.request = *request;
  kb_pending.request.id = kb_pending.id;
  id = kb_pending.id;
  callback = kb_fido2_callback;
  request->id = id;
  pthread_mutex_unlock(&kb_fido2_mutex);

  if (callback != NULL) {
    callback(id, request->request_type);
  }

  pthread_mutex_lock(&kb_fido2_mutex);
  while (!kb_pending.completed && !kb_fido2_stopping && wait_result == 0) {
    wait_result = pthread_cond_timedwait(
        &kb_fido2_condition, &kb_fido2_mutex, &deadline);
  }
  if (kb_pending.completed && kb_pending.approved &&
      kb_pending.response_len > 0) {
    *response_len = kb_pending.response_len;
    memcpy(response, kb_pending.response, *response_len);
    pending_key = kb_pending.private_key;
    kb_pending.private_key = NULL;
    sodium_memzero(&kb_pending, sizeof(kb_pending));
    pthread_mutex_unlock(&kb_fido2_mutex);
    EVP_PKEY_free(pending_key);
    return 1;
  }
  pending_key = kb_pending.private_key;
  kb_pending.private_key = NULL;
  sodium_memzero(&kb_pending, sizeof(kb_pending));
  pthread_mutex_unlock(&kb_fido2_mutex);
  EVP_PKEY_free(pending_key);
  return 0;
}

static int kb_fido2_handle_cbor(uint32_t channel, const uint8_t *data,
                                size_t length) {
  uint8_t response[KB_FIDO2_RESPONSE_CAPACITY];
  size_t response_len = 0;
  kb_fido2_request request;
  int approved;

  if (length == 0) {
    kb_fido2_ctap_error(channel, KB_FIDO2_CTAP_INVALID_PARAMETER);
    return 0;
  }
  if (data[0] == 0x04u) {
    if (kb_fido2_encode_get_info(response + 1, sizeof(response) - 1,
                                 &response_len) != 0 ||
        response_len == 0) {
      kb_fido2_ctap_error(channel, KB_FIDO2_CTAP_OTHER);
      return 0;
    }
    response[0] = KB_FIDO2_CTAP_OK;
    kb_fido2_send_response(channel, (uint8_t)(KB_FIDO2_CTAPHID_CBOR | 0x80u),
                           response, response_len + 1);
    return 1;
  }

  memset(&request, 0, sizeof(request));
  if (data[0] == 0x01u) {
    if (!kb_fido2_parse_make(data + 1, length - 1, &request)) {
      kb_fido2_ctap_error(channel, KB_FIDO2_CTAP_INVALID_PARAMETER);
      return 0;
    }
  } else if (data[0] == 0x02u) {
    if (!kb_fido2_parse_assertion(data + 1, length - 1, &request)) {
      kb_fido2_ctap_error(channel, KB_FIDO2_CTAP_INVALID_PARAMETER);
      return 0;
    }
  } else {
    kb_fido2_ctap_error(channel, KB_FIDO2_CTAP_INVALID_COMMAND);
    return 0;
  }

  approved = kb_fido2_wait_for_approval(&request, response, &response_len);
  if (!approved) {
    kb_fido2_ctap_error(channel, KB_FIDO2_CTAP_OPERATION_DENIED);
    return 0;
  }
  kb_fido2_send_response(channel, (uint8_t)(KB_FIDO2_CTAPHID_CBOR | 0x80u),
                         response, response_len);
  sodium_memzero(response, sizeof(response));
  sodium_memzero(&request, sizeof(request));
  return 1;
}

static void kb_fido2_handle_report(uint32_t channel, uint8_t command,
                                   const uint8_t *payload, size_t length) {
  if (command == KB_FIDO2_CTAPHID_INIT) {
    uint8_t response[17];
    uint32_t assigned = 0;
    if (length < 8) {
      kb_fido2_ctaphid_error(channel, 0x01u);
      return;
    }
    randombytes_buf(&assigned, sizeof(assigned));
    if (assigned == 0 || assigned == UINT32_MAX) {
      assigned = 1;
    }
    kb_fido2_channel = assigned;
    memcpy(response, payload, 8);
    response[8] = (uint8_t)(assigned >> 24);
    response[9] = (uint8_t)(assigned >> 16);
    response[10] = (uint8_t)(assigned >> 8);
    response[11] = (uint8_t)assigned;
    response[12] = 2;
    response[13] = 1;
    response[14] = 0;
    response[15] = 0;
    response[16] = KB_FIDO2_CTAPHID_CAP_CBOR;
    kb_fido2_send_response(channel, (uint8_t)(KB_FIDO2_CTAPHID_INIT | 0x80u),
                           response, sizeof(response));
    return;
  }
  if (channel != kb_fido2_channel && channel != UINT32_MAX) {
    kb_fido2_ctaphid_error(channel, 0x0bu);
    return;
  }
  if (command == KB_FIDO2_CTAPHID_PING) {
    kb_fido2_send_response(channel, (uint8_t)(KB_FIDO2_CTAPHID_PING | 0x80u),
                           payload, length);
  } else if (command == KB_FIDO2_CTAPHID_CBOR) {
    (void)kb_fido2_handle_cbor(channel, payload, length);
  } else {
    kb_fido2_ctaphid_error(channel, 0x01u);
  }
}

static void kb_fido2_process_input(uint8_t report[64],
                                   uint8_t *request,
                                   size_t *request_len,
                                   size_t *request_total,
                                   uint32_t *request_channel,
                                   uint8_t *request_command,
                                   uint8_t *next_sequence) {
  uint32_t channel = ((uint32_t)report[0] << 24) |
                     ((uint32_t)report[1] << 16) |
                     ((uint32_t)report[2] << 8) | report[3];
  size_t take;
  if ((report[4] & 0x80u) != 0) {
    *request_channel = channel;
    *request_command = report[4];
    *request_total = ((size_t)report[5] << 8) | report[6];
    *request_len = *request_total > 57 ? 57 : *request_total;
    if (*request_total > 4096) {
      *request_len = 0;
      *request_total = 0;
      kb_fido2_ctaphid_error(channel, 0x03u);
      return;
    }
    memcpy(request, report + 7, *request_len);
    *next_sequence = 0;
    if (*request_len >= *request_total) {
      kb_fido2_handle_report(channel, *request_command, request, *request_len);
      *request_len = 0;
      *request_total = 0;
    }
    return;
  }
  if (*request_total == 0 || channel != *request_channel ||
      report[4] != *next_sequence) {
    kb_fido2_ctaphid_error(channel, 0x04u);
    *request_len = 0;
    *request_total = 0;
    return;
  }
  ++*next_sequence;
  take = *request_total - *request_len;
  if (take > 59) {
    take = 59;
  }
  memcpy(request + *request_len, report + 5, take);
  *request_len += take;
  if (*request_len == *request_total) {
    kb_fido2_handle_report(*request_channel, *request_command, request,
                           *request_len);
    *request_len = 0;
    *request_total = 0;
  }
}

static void *kb_fido2_thread_main(void *unused) {
  uint8_t request_buffer[4096];
  size_t request_len = 0;
  size_t request_total = 0;
  uint32_t request_channel = 0;
  uint8_t request_command = 0;
  uint8_t next_sequence = 0;
  struct pollfd poll_fd;
  (void)unused;
  poll_fd.fd = kb_fido2_fd;
  poll_fd.events = POLLIN;

  while (1) {
    struct uhid_event event;
    int stopping;
    pthread_mutex_lock(&kb_fido2_mutex);
    stopping = kb_fido2_stopping;
    pthread_mutex_unlock(&kb_fido2_mutex);
    if (stopping) {
      break;
    }
    int ready = poll(&poll_fd, 1, 250);
    if (ready <= 0) {
      continue;
    }
    ssize_t count = read(kb_fido2_fd, &event, sizeof(event));
    if (count < (ssize_t)sizeof(event.type)) {
      continue;
    }
    if (event.type == UHID_OUTPUT) {
      uint8_t report[64] = {0};
      size_t n = event.u.output.size;
      if (n > sizeof(report)) {
        continue;
      }
      memcpy(report, event.u.output.data, n);
      if (n == sizeof(report)) {
        kb_fido2_process_input(report, request_buffer, &request_len,
                               &request_total, &request_channel,
                               &request_command, &next_sequence);
      }
    } else if (event.type == UHID_STOP) {
      break;
    }
  }
  sodium_memzero(request_buffer, sizeof(request_buffer));
  pthread_mutex_lock(&kb_fido2_mutex);
  kb_fido2_running = 0;
  pthread_cond_broadcast(&kb_fido2_condition);
  pthread_mutex_unlock(&kb_fido2_mutex);
  return NULL;
}

static int kb_fido2_create_device(int fd) {
  struct uhid_event event;
  memset(&event, 0, sizeof(event));
  event.type = UHID_CREATE2;
  (void)snprintf((char *)event.u.create2.name,
                 sizeof(event.u.create2.name), "Keybox FIDO2 Authenticator");
  (void)snprintf((char *)event.u.create2.phys,
                 sizeof(event.u.create2.phys), "keybox/uhid");
  event.u.create2.rd_size = sizeof(kb_fido2_report_descriptor);
  memcpy(event.u.create2.rd_data, kb_fido2_report_descriptor,
         sizeof(kb_fido2_report_descriptor));
  event.u.create2.bus = BUS_USB;
  event.u.create2.vendor = 0x1209;
  event.u.create2.product = 0x4b42;
  event.u.create2.version = 1;
  event.u.create2.country = 0;
  return write(fd, &event, sizeof(event)) == (ssize_t)sizeof(event);
}

int kb_fido2_attach(kb_fido2_event_callback callback) {
  int fd;
  if (callback == NULL) {
    return EINVAL;
  }
  pthread_mutex_lock(&kb_fido2_mutex);
  if (kb_fido2_running) {
    pthread_mutex_unlock(&kb_fido2_mutex);
    return EALREADY;
  }
  pthread_mutex_unlock(&kb_fido2_mutex);

  fd = open("/dev/uhid", O_RDWR | O_CLOEXEC);
  if (fd < 0) {
    return errno;
  }
  if (!kb_fido2_create_device(fd)) {
    int error = errno == 0 ? EIO : errno;
    close(fd);
    return error;
  }

  pthread_mutex_lock(&kb_fido2_mutex);
  kb_fido2_fd = fd;
  kb_fido2_callback = callback;
  kb_fido2_stopping = 0;
  kb_fido2_running = 1;
  if (pthread_create(&kb_fido2_thread, NULL, kb_fido2_thread_main, NULL) != 0) {
    int error = errno == 0 ? EAGAIN : errno;
    kb_fido2_running = 0;
    kb_fido2_fd = -1;
    kb_fido2_callback = NULL;
    pthread_mutex_unlock(&kb_fido2_mutex);
    close(fd);
    return error;
  }
  pthread_mutex_unlock(&kb_fido2_mutex);
  return 0;
}

void kb_fido2_detach(void) {
  struct uhid_event event;
  int fd;
  EVP_PKEY *pending_key;
  pthread_mutex_lock(&kb_fido2_mutex);
  if (!kb_fido2_running) {
    pthread_mutex_unlock(&kb_fido2_mutex);
    return;
  }
  kb_fido2_stopping = 1;
  kb_pending.completed = 1;
  kb_pending.approved = 0;
  pthread_cond_broadcast(&kb_fido2_condition);
  fd = kb_fido2_fd;
  pthread_mutex_unlock(&kb_fido2_mutex);

  if (fd >= 0) {
    memset(&event, 0, sizeof(event));
    event.type = UHID_DESTROY;
    (void)write(fd, &event, sizeof(event));
  }
  pthread_join(kb_fido2_thread, NULL);
  pthread_mutex_lock(&kb_fido2_mutex);
  kb_fido2_fd = -1;
  kb_fido2_callback = NULL;
  kb_fido2_stopping = 0;
  pending_key = kb_pending.private_key;
  kb_pending.private_key = NULL;
  memset(&kb_pending, 0, sizeof(kb_pending));
  pthread_mutex_unlock(&kb_fido2_mutex);
  EVP_PKEY_free(pending_key);
  if (fd >= 0) {
    close(fd);
  }
}

int kb_fido2_is_attached(void) {
  int attached;
  pthread_mutex_lock(&kb_fido2_mutex);
  attached = kb_fido2_running && !kb_fido2_stopping;
  pthread_mutex_unlock(&kb_fido2_mutex);
  return attached;
}

int kb_fido2_copy_request(uint64_t request_id, kb_fido2_request *out) {
  int result = 0;
  if (out == NULL) {
    return EINVAL;
  }
  pthread_mutex_lock(&kb_fido2_mutex);
  if (kb_pending.active && !kb_pending.completed &&
      kb_pending.id == request_id) {
    *out = kb_pending.request;
    result = 1;
  }
  pthread_mutex_unlock(&kb_fido2_mutex);
  return result;
}

int kb_fido2_prepare_make_credential(
    uint64_t request_id,
    kb_session *session,
    kb_fido2_new_credential *out) {
  EVP_PKEY *key = NULL;
  uint8_t *der = NULL;
  unsigned char *der_cursor;
  int der_length;
  int result = EINVAL;

  if (session == NULL || out == NULL) {
    return EINVAL;
  }
  memset(out, 0, sizeof(*out));
  pthread_mutex_lock(&kb_fido2_mutex);
  if (!kb_pending.active || kb_pending.completed ||
      kb_pending.id != request_id ||
      kb_pending.request.request_type != KB_FIDO2_MAKE_CREDENTIAL) {
    pthread_mutex_unlock(&kb_fido2_mutex);
    return ENOENT;
  }
  pthread_mutex_unlock(&kb_fido2_mutex);

  if (!kb_fido2_make_key(&key)) {
    return EIO;
  }
  der_length = i2d_PrivateKey(key, NULL);
  if (der_length <= 0 || der_length > 4096) {
    EVP_PKEY_free(key);
    return EIO;
  }
  der = (uint8_t *)sodium_malloc((size_t)der_length);
  if (der == NULL) {
    EVP_PKEY_free(key);
    return ENOMEM;
  }
  der_cursor = der;
  if (i2d_PrivateKey(key, &der_cursor) != der_length ||
      RAND_bytes(out->credential_id, 32) != 1) {
    goto cleanup;
  }
  out->credential_id_len = 32;
  kb_cbor_write_cose_key(key, out->public_key_cose,
                         sizeof(out->public_key_cose),
                         &out->public_key_cose_len);
  if (out->public_key_cose_len == 0 ||
      kb_seal_secret(session, der, (size_t)der_length,
                     &out->sealed_private_key,
                     &out->sealed_private_key_len) != KB_OK) {
    goto cleanup;
  }

  pthread_mutex_lock(&kb_fido2_mutex);
  if (!kb_pending.active || kb_pending.id != request_id ||
      kb_pending.completed) {
    pthread_mutex_unlock(&kb_fido2_mutex);
    result = ENOENT;
    goto cleanup;
  }
  EVP_PKEY_free(kb_pending.private_key);
  kb_pending.private_key = key;
  key = NULL;
  memcpy(kb_pending.request.allowed_credential_id, out->credential_id,
         out->credential_id_len);
  kb_pending.request.allowed_credential_id_len = out->credential_id_len;
  pthread_mutex_unlock(&kb_fido2_mutex);
  result = 0;

cleanup:
  if (der != NULL) {
    sodium_memzero(der, (size_t)der_length);
    sodium_free(der);
  }
  EVP_PKEY_free(key);
  if (result != 0) {
    kb_fido2_release_credential(out);
  }
  return result;
}

void kb_fido2_release_credential(kb_fido2_new_credential *credential) {
  if (credential == NULL) {
    return;
  }
  if (credential->sealed_private_key != NULL) {
    kb_buffer_free(credential->sealed_private_key,
                   credential->sealed_private_key_len);
  }
  sodium_memzero(credential, sizeof(*credential));
}

int kb_fido2_complete_make_credential(uint64_t request_id, int approved) {
  int result = ENOENT;
  pthread_mutex_lock(&kb_fido2_mutex);
  if (kb_pending.active && !kb_pending.completed &&
      kb_pending.id == request_id &&
      kb_pending.request.request_type == KB_FIDO2_MAKE_CREDENTIAL) {
    if (approved && kb_pending.private_key != NULL &&
        kb_pending.request.allowed_credential_id_len > 0) {
      result = kb_fido2_make_response(&kb_pending);
      if (!result) {
        pthread_mutex_unlock(&kb_fido2_mutex);
        return EIO;
      }
    } else {
      kb_pending.response[0] = KB_FIDO2_CTAP_OPERATION_DENIED;
      kb_pending.response_len = 1;
    }
    kb_pending.approved = 1;
    kb_pending.completed = 1;
    result = 0;
    pthread_cond_broadcast(&kb_fido2_condition);
  }
  pthread_mutex_unlock(&kb_fido2_mutex);
  return result;
}

int kb_fido2_complete_get_assertion(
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
    int approved) {
  uint8_t *der = NULL;
  size_t der_len = 0;
  const unsigned char *der_cursor;
  EVP_PKEY *private_key = NULL;
  int result = ENOENT;

  pthread_mutex_lock(&kb_fido2_mutex);
  if (!kb_pending.active || kb_pending.completed ||
      kb_pending.id != request_id ||
      kb_pending.request.request_type != KB_FIDO2_GET_ASSERTION) {
    pthread_mutex_unlock(&kb_fido2_mutex);
    return ENOENT;
  }
  pthread_mutex_unlock(&kb_fido2_mutex);

  if (approved) {
    if (session == NULL || credential_id == NULL || user_id == NULL ||
        user_name == NULL || public_key_cose == NULL ||
        sealed_private_key == NULL ||
        kb_unseal_secret(session, sealed_private_key, sealed_private_key_len,
                         &der, &der_len) != KB_OK) {
      return EINVAL;
    }
    if (kb_pending.request.allowed_credential_count > 0) {
      size_t index;
      int found = 0;
      for (index = 0;
           index < kb_pending.request.allowed_credential_count; ++index) {
        if (kb_pending.request.allowed_credential_id_lengths[index] ==
                credential_id_len &&
            sodium_memcmp(kb_pending.request.allowed_credential_ids[index],
                          credential_id, credential_id_len) == 0) {
          found = 1;
          break;
        }
      }
      if (!found) {
        return EACCES;
      }
    }
    der_cursor = der;
    private_key = d2i_AutoPrivateKey(NULL, &der_cursor, (long)der_len);
    if (private_key == NULL || der_cursor != der + der_len) {
      result = EIO;
      goto cleanup;
    }
    pthread_mutex_lock(&kb_fido2_mutex);
    if (!kb_pending.active || kb_pending.id != request_id ||
        kb_pending.completed) {
      pthread_mutex_unlock(&kb_fido2_mutex);
      result = ENOENT;
      goto cleanup;
    }
    if (!kb_fido2_assertion_response(
            &kb_pending, private_key, credential_id, credential_id_len,
            user_id, user_id_len, user_name, public_key_cose,
            public_key_cose_len, sign_count)) {
      pthread_mutex_unlock(&kb_fido2_mutex);
      result = EIO;
      goto cleanup;
    }
    kb_pending.approved = 1;
    kb_pending.completed = 1;
    pthread_cond_broadcast(&kb_fido2_condition);
    pthread_mutex_unlock(&kb_fido2_mutex);
    result = 0;
  } else {
    pthread_mutex_lock(&kb_fido2_mutex);
    if (kb_pending.active && kb_pending.id == request_id &&
        !kb_pending.completed) {
      kb_pending.response[0] = KB_FIDO2_CTAP_OPERATION_DENIED;
      kb_pending.response_len = 1;
      kb_pending.approved = 1;
      kb_pending.completed = 1;
      pthread_cond_broadcast(&kb_fido2_condition);
      result = 0;
    }
    pthread_mutex_unlock(&kb_fido2_mutex);
  }

cleanup:
  EVP_PKEY_free(private_key);
  if (der != NULL) {
    sodium_memzero(der, der_len);
    kb_buffer_free(der, der_len);
  }
  return result;
}

#else

int kb_fido2_attach(kb_fido2_event_callback callback) {
  (void)callback;
  return ENOTSUP;
}

void kb_fido2_detach(void) {}

int kb_fido2_is_attached(void) { return 0; }

int kb_fido2_encode_get_info(
    uint8_t *out, size_t out_capacity, size_t *out_length) {
  (void)out;
  (void)out_capacity;
  if (out_length != NULL) {
    *out_length = 0;
  }
  return ENOTSUP;
}

int kb_fido2_copy_request(uint64_t request_id, kb_fido2_request *out) {
  (void)request_id;
  (void)out;
  return ENOTSUP;
}

int kb_fido2_prepare_make_credential(
    uint64_t request_id, kb_session *session, kb_fido2_new_credential *out) {
  (void)request_id;
  (void)session;
  (void)out;
  return ENOTSUP;
}

void kb_fido2_release_credential(kb_fido2_new_credential *credential) {
  (void)credential;
}

int kb_fido2_complete_make_credential(uint64_t request_id, int approved) {
  (void)request_id;
  (void)approved;
  return ENOTSUP;
}

int kb_fido2_complete_get_assertion(
    uint64_t request_id, kb_session *session, const uint8_t *credential_id,
    size_t credential_id_len, const uint8_t *user_id, size_t user_id_len,
    const char *user_name, const uint8_t *public_key_cose,
    size_t public_key_cose_len, const uint8_t *sealed_private_key,
    size_t sealed_private_key_len, uint32_t sign_count, int approved) {
  (void)request_id;
  (void)session;
  (void)credential_id;
  (void)credential_id_len;
  (void)user_id;
  (void)user_id_len;
  (void)user_name;
  (void)public_key_cose;
  (void)public_key_cose_len;
  (void)sealed_private_key;
  (void)sealed_private_key_len;
  (void)sign_count;
  (void)approved;
  return ENOTSUP;
}

#endif
