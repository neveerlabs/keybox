#include "fido2_uhid.h"

#include <stdio.h>
#include <string.h>

static int contains(const uint8_t *data, size_t length,
                    const uint8_t *needle, size_t needle_length) {
  size_t i;
  if (needle_length > length) {
    return 0;
  }
  for (i = 0; i <= length - needle_length; ++i) {
    if (memcmp(data + i, needle, needle_length) == 0) {
      return 1;
    }
  }
  return 0;
}

int main(void) {
  static const uint8_t fido_version[] = "FIDO_2_0";
  static const uint8_t public_key[] = "public-key";
  static const uint8_t resident_key[] = "rk";
  static const uint8_t es256[] = {0x26};
  uint8_t encoded[512];
  size_t encoded_length = 0;

  if (kb_fido2_is_attached() != 0 ||
      kb_fido2_encode_get_info(encoded, sizeof(encoded), &encoded_length) != 0 ||
      encoded_length == 0 ||
      !contains(encoded, encoded_length, fido_version,
                sizeof(fido_version) - 1) ||
      !contains(encoded, encoded_length, public_key, sizeof(public_key) - 1) ||
      !contains(encoded, encoded_length, resident_key,
                sizeof(resident_key) - 1) ||
      !contains(encoded, encoded_length, es256, sizeof(es256))) {
    fprintf(stderr, "FIDO2 getInfo test failed\n");
    return 1;
  }

  if (kb_fido2_encode_get_info(encoded, 1, &encoded_length) == 0 ||
      encoded_length != 0) {
    fprintf(stderr, "FIDO2 getInfo capacity validation failed\n");
    return 1;
  }
  return 0;
}
