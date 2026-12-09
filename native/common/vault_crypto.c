#include "vault_crypto.h"

#include <limits.h>
#include <errno.h>
#include <string.h>

#include <sodium.h>

#ifdef _WIN32
#include <windows.h>
#include <wtsapi32.h>
#include <powrprof.h>
#else
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define KB_FORMAT_VERSION 1u
#define KB_KDF_ARGON2ID13 1u
#define KB_AEAD_AES256GCM 1u
#define KB_DEFAULT_MEMORY_KIB 65536u
#define KB_DEFAULT_ITERATIONS 3u
#define KB_DEFAULT_PARALLELISM 1u
#define KB_MIN_MEMORY_KIB 19456u
#define KB_MAX_MEMORY_KIB 524288u
#define KB_MIN_ITERATIONS 2u
#define KB_MAX_ITERATIONS 10u
#define KB_MAX_PASSWORD_SIZE (1024u * 1024u)
#define KB_MAX_PLAINTEXT_SIZE (1024u * 1024u * 1024u)
#define KB_MAX_SECRET_SIZE (1024u * 1024u)
#define KB_SECRET_NONCE_SIZE crypto_secretbox_NONCEBYTES
#define KB_SESSION_MAGIC UINT64_C(0x4b42534553533131)

#ifdef _WIN32
static HANDLE kb_event_thread = NULL;
static DWORD kb_event_thread_id = 0;
static HANDLE kb_event_ready = NULL;
static HWND kb_event_window = NULL;
static kb_platform_event_callback kb_event_callback = NULL;

static LRESULT CALLBACK kb_event_window_proc(
    HWND window,
    UINT message,
    WPARAM wparam,
    LPARAM lparam) {
  (void)lparam;
  if (message == WM_WTSSESSION_CHANGE && wparam == WTS_SESSION_LOCK) {
    if (kb_event_callback != NULL) {
      kb_event_callback(KB_EVENT_SCREEN_LOCK);
    }
    return 0;
  }
  if (message == WM_POWERBROADCAST && wparam == PBT_APMSUSPEND) {
    if (kb_event_callback != NULL) {
      kb_event_callback(KB_EVENT_SYSTEM_SUSPEND);
    }
    return TRUE;
  }
  return DefWindowProcW(window, message, wparam, lparam);
}

static DWORD WINAPI kb_event_thread_main(void *unused) {
  const wchar_t class_name[] = L"KeyboxPlatformEvents";
  WNDCLASSEXW window_class;
  MSG message;
  (void)unused;

  memset(&window_class, 0, sizeof(window_class));
  window_class.cbSize = sizeof(window_class);
  window_class.lpfnWndProc = kb_event_window_proc;
  window_class.hInstance = GetModuleHandleW(NULL);
  window_class.lpszClassName = class_name;
  if (RegisterClassExW(&window_class) == 0 &&
      GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
    SetEvent(kb_event_ready);
    return 1;
  }
  kb_event_window = CreateWindowExW(
      0, class_name, L"", WS_POPUP, 0, 0, 0, 0,
      NULL, NULL, window_class.hInstance, NULL);
  if (kb_event_window == NULL ||
      !WTSRegisterSessionNotification(
          kb_event_window, NOTIFY_FOR_THIS_SESSION)) {
    if (kb_event_window != NULL) {
      DestroyWindow(kb_event_window);
      kb_event_window = NULL;
    }
    SetEvent(kb_event_ready);
    return 1;
  }
  SetEvent(kb_event_ready);
  while (GetMessageW(&message, NULL, 0, 0) > 0) {
    TranslateMessage(&message);
    DispatchMessageW(&message);
  }
  WTSUnRegisterSessionNotification(kb_event_window);
  DestroyWindow(kb_event_window);
  kb_event_window = NULL;
  return 0;
}
#endif

enum {
  KB_OFF_MAGIC = 0,
  KB_OFF_VERSION = 8,
  KB_OFF_HEADER_LEN = 10,
  KB_OFF_KDF = 12,
  KB_OFF_AEAD = 13,
  KB_OFF_FLAGS = 14,
  KB_OFF_SALT = 16,
  KB_OFF_NONCE = 32,
  KB_OFF_MEMORY_KIB = 44,
  KB_OFF_ITERATIONS = 48,
  KB_OFF_PARALLELISM = 52,
  KB_OFF_CIPHERTEXT_LEN = 56
};

static const uint8_t kb_magic[8] = {'P', 'K', 'V', 'L', 'T', 0, '\r', '\n'};

struct kb_session {
  uint64_t magic;
  uint8_t key[KB_VAULT_KEY_SIZE];
  uint8_t salt[KB_VAULT_SALT_SIZE];
  uint32_t memory_kib;
  uint32_t iterations;
  uint32_t parallelism;
};

static uint16_t kb_read_u16_be(const uint8_t *data) {
  return (uint16_t)(((uint16_t)data[0] << 8) | data[1]);
}

static uint32_t kb_read_u32_be(const uint8_t *data) {
  return ((uint32_t)data[0] << 24) |
         ((uint32_t)data[1] << 16) |
         ((uint32_t)data[2] << 8) |
         (uint32_t)data[3];
}

static uint64_t kb_read_u64_be(const uint8_t *data) {
  return ((uint64_t)kb_read_u32_be(data) << 32) |
         (uint64_t)kb_read_u32_be(data + 4);
}

static void kb_write_u16_be(uint8_t *data, uint16_t value) {
  data[0] = (uint8_t)(value >> 8);
  data[1] = (uint8_t)value;
}

static void kb_write_u32_be(uint8_t *data, uint32_t value) {
  data[0] = (uint8_t)(value >> 24);
  data[1] = (uint8_t)(value >> 16);
  data[2] = (uint8_t)(value >> 8);
  data[3] = (uint8_t)value;
}

static void kb_write_u64_be(uint8_t *data, uint64_t value) {
  kb_write_u32_be(data, (uint32_t)(value >> 32));
  kb_write_u32_be(data + 4, (uint32_t)value);
}

static kb_status kb_check_kdf_params(
    uint32_t memory_kib,
    uint32_t iterations,
    uint32_t parallelism) {
  if (memory_kib < KB_MIN_MEMORY_KIB || memory_kib > KB_MAX_MEMORY_KIB ||
      iterations < KB_MIN_ITERATIONS || iterations > KB_MAX_ITERATIONS ||
      parallelism != KB_DEFAULT_PARALLELISM) {
    return KB_ERR_KDF_PARAMETERS;
  }
  return KB_OK;
}

static kb_status kb_parse_header(
    const uint8_t *header,
    uint32_t *memory_kib,
    uint32_t *iterations,
    uint32_t *parallelism,
    uint64_t *ciphertext_len) {
  if (header == NULL ||
      sodium_memcmp(header + KB_OFF_MAGIC, kb_magic, sizeof(kb_magic)) != 0 ||
      kb_read_u16_be(header + KB_OFF_VERSION) != KB_FORMAT_VERSION ||
      kb_read_u16_be(header + KB_OFF_HEADER_LEN) != KB_VAULT_HEADER_SIZE ||
      header[KB_OFF_KDF] != KB_KDF_ARGON2ID13 ||
      header[KB_OFF_AEAD] != KB_AEAD_AES256GCM ||
      kb_read_u16_be(header + KB_OFF_FLAGS) != 0) {
    return KB_ERR_FORMAT;
  }

  *memory_kib = kb_read_u32_be(header + KB_OFF_MEMORY_KIB);
  *iterations = kb_read_u32_be(header + KB_OFF_ITERATIONS);
  *parallelism = kb_read_u32_be(header + KB_OFF_PARALLELISM);
  *ciphertext_len = kb_read_u64_be(header + KB_OFF_CIPHERTEXT_LEN);
  return kb_check_kdf_params(*memory_kib, *iterations, *parallelism);
}

static int kb_session_valid(const kb_session *session) {
  return session != NULL && session->magic == KB_SESSION_MAGIC;
}

kb_status kb_init(void) {
  if (sodium_init() < 0) {
    return KB_ERR_INITIALIZATION;
  }
  if (crypto_aead_aes256gcm_is_available() == 0) {
    return KB_ERR_AES_UNAVAILABLE;
  }
  return KB_OK;
}

kb_status kb_unlock_or_create_key(
    kb_session **out_session,
    const uint8_t *password,
    size_t password_len,
    const uint8_t *header,
    size_t header_len,
    uint8_t out_header[KB_VAULT_HEADER_SIZE]) {
  kb_session *session;
  uint8_t local_header[KB_VAULT_HEADER_SIZE];
  uint32_t memory_kib;
  uint32_t iterations;
  uint32_t parallelism;
  uint64_t ciphertext_len = KB_VAULT_TAG_SIZE;
  kb_status status;

  if (out_session == NULL || out_header == NULL || password == NULL ||
      password_len == 0 || password_len > KB_MAX_PASSWORD_SIZE ||
      ((header == NULL) != (header_len == 0))) {
    return KB_ERR_INVALID_ARGUMENT;
  }
  *out_session = NULL;

  status = kb_init();
  if (status != KB_OK) {
    return status;
  }

  if (header == NULL) {
    memory_kib = KB_DEFAULT_MEMORY_KIB;
    iterations = KB_DEFAULT_ITERATIONS;
    parallelism = KB_DEFAULT_PARALLELISM;
    memset(local_header, 0, sizeof(local_header));
    memcpy(local_header + KB_OFF_MAGIC, kb_magic, sizeof(kb_magic));
    kb_write_u16_be(local_header + KB_OFF_VERSION, KB_FORMAT_VERSION);
    kb_write_u16_be(local_header + KB_OFF_HEADER_LEN, KB_VAULT_HEADER_SIZE);
    local_header[KB_OFF_KDF] = KB_KDF_ARGON2ID13;
    local_header[KB_OFF_AEAD] = KB_AEAD_AES256GCM;
    kb_write_u32_be(local_header + KB_OFF_MEMORY_KIB, memory_kib);
    kb_write_u32_be(local_header + KB_OFF_ITERATIONS, iterations);
    kb_write_u32_be(local_header + KB_OFF_PARALLELISM, parallelism);
    kb_write_u64_be(local_header + KB_OFF_CIPHERTEXT_LEN, ciphertext_len);
    randombytes_buf(local_header + KB_OFF_SALT, KB_VAULT_SALT_SIZE);
    randombytes_buf(local_header + KB_OFF_NONCE, KB_VAULT_NONCE_SIZE);
  } else {
    if (header_len != KB_VAULT_HEADER_SIZE) {
      return KB_ERR_FORMAT;
    }
    memcpy(local_header, header, sizeof(local_header));
    status = kb_parse_header(
        local_header, &memory_kib, &iterations, &parallelism, &ciphertext_len);
    if (status != KB_OK) {
      sodium_memzero(local_header, sizeof(local_header));
      return status;
    }
    if (ciphertext_len < KB_VAULT_TAG_SIZE ||
        ciphertext_len > KB_MAX_PLAINTEXT_SIZE + KB_VAULT_TAG_SIZE) {
      sodium_memzero(local_header, sizeof(local_header));
      return KB_ERR_FORMAT;
    }
  }

  session = (kb_session *)sodium_malloc(sizeof(*session));
  if (session == NULL) {
    sodium_memzero(local_header, sizeof(local_header));
    return KB_ERR_MEMORY;
  }
  memset(session, 0, sizeof(*session));
  if (sodium_mlock(session->key, sizeof(session->key)) != 0) {
    sodium_memzero(session, sizeof(*session));
    sodium_free(session);
    sodium_memzero(local_header, sizeof(local_header));
    return KB_ERR_SECURE_MEMORY;
  }

  memcpy(session->salt, local_header + KB_OFF_SALT, sizeof(session->salt));
  session->memory_kib = memory_kib;
  session->iterations = iterations;
  session->parallelism = parallelism;
  if (crypto_pwhash(
          session->key,
          sizeof(session->key),
          (const char *)password,
          (unsigned long long)password_len,
          session->salt,
          (unsigned long long)iterations,
          (size_t)memory_kib * 1024u,
          crypto_pwhash_ALG_ARGON2ID13) != 0) {
    sodium_memzero(session, sizeof(*session));
    sodium_munlock(session->key, sizeof(session->key));
    sodium_free(session);
    sodium_memzero(local_header, sizeof(local_header));
    return KB_ERR_KDF;
  }

  session->magic = KB_SESSION_MAGIC;
  memcpy(out_header, local_header, sizeof(local_header));
  *out_session = session;
  sodium_memzero(local_header, sizeof(local_header));
  return KB_OK;
}

kb_status kb_encrypt_vault(
    kb_session *session,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t **out_file,
    size_t *out_file_len) {
  uint8_t *file;
  uint8_t *ciphertext;
  unsigned long long ciphertext_len = 0;
  size_t total_len;
  uint8_t *header;

  if (out_file == NULL || out_file_len == NULL ||
      (plaintext == NULL && plaintext_len != 0)) {
    return KB_ERR_INVALID_ARGUMENT;
  }
  *out_file = NULL;
  *out_file_len = 0;
  if (!kb_session_valid(session)) {
    return KB_ERR_INVALID_ARGUMENT;
  }
  if (crypto_aead_aes256gcm_is_available() == 0) {
    return KB_ERR_AES_UNAVAILABLE;
  }
  if (plaintext_len > KB_MAX_PLAINTEXT_SIZE ||
      plaintext_len > SIZE_MAX - KB_VAULT_HEADER_SIZE - KB_VAULT_TAG_SIZE) {
    return KB_ERR_INVALID_ARGUMENT;
  }

  total_len = KB_VAULT_HEADER_SIZE + plaintext_len + KB_VAULT_TAG_SIZE;
  file = (uint8_t *)sodium_malloc(total_len);
  if (file == NULL) {
    return KB_ERR_MEMORY;
  }
  memset(file, 0, total_len);
  header = file;
  ciphertext = file + KB_VAULT_HEADER_SIZE;

  memcpy(header + KB_OFF_MAGIC, kb_magic, sizeof(kb_magic));
  kb_write_u16_be(header + KB_OFF_VERSION, KB_FORMAT_VERSION);
  kb_write_u16_be(header + KB_OFF_HEADER_LEN, KB_VAULT_HEADER_SIZE);
  header[KB_OFF_KDF] = KB_KDF_ARGON2ID13;
  header[KB_OFF_AEAD] = KB_AEAD_AES256GCM;
  memcpy(header + KB_OFF_SALT, session->salt, sizeof(session->salt));
  kb_write_u32_be(header + KB_OFF_MEMORY_KIB, session->memory_kib);
  kb_write_u32_be(header + KB_OFF_ITERATIONS, session->iterations);
  kb_write_u32_be(header + KB_OFF_PARALLELISM, session->parallelism);
  kb_write_u64_be(
      header + KB_OFF_CIPHERTEXT_LEN,
      (uint64_t)plaintext_len + KB_VAULT_TAG_SIZE);
  randombytes_buf(header + KB_OFF_NONCE, KB_VAULT_NONCE_SIZE);

  if (crypto_aead_aes256gcm_encrypt(
          ciphertext,
          &ciphertext_len,
          plaintext,
          (unsigned long long)plaintext_len,
          header,
          KB_VAULT_HEADER_SIZE,
          NULL,
          header + KB_OFF_NONCE,
          session->key) != 0 ||
      ciphertext_len != plaintext_len + KB_VAULT_TAG_SIZE) {
    sodium_memzero(file, total_len);
    sodium_free(file);
    return KB_ERR_INITIALIZATION;
  }

  *out_file = file;
  *out_file_len = total_len;
  return KB_OK;
}

kb_status kb_decrypt_vault(
    kb_session *session,
    const uint8_t *file,
    size_t file_len,
    uint8_t **out_plaintext,
    size_t *out_plaintext_len) {
  uint32_t memory_kib;
  uint32_t iterations;
  uint32_t parallelism;
  uint64_t ciphertext_len_64;
  size_t ciphertext_len;
  size_t plaintext_capacity;
  unsigned long long plaintext_len = 0;
  uint8_t *plaintext;
  const uint8_t *header;
  const uint8_t *ciphertext;
  kb_status status;

  if (out_plaintext == NULL || out_plaintext_len == NULL || file == NULL) {
    return KB_ERR_INVALID_ARGUMENT;
  }
  *out_plaintext = NULL;
  *out_plaintext_len = 0;
  if (!kb_session_valid(session)) {
    return KB_ERR_INVALID_ARGUMENT;
  }
  status = kb_init();
  if (status != KB_OK) {
    return status;
  }
  if (file_len < KB_VAULT_HEADER_SIZE + KB_VAULT_TAG_SIZE) {
    return KB_ERR_FORMAT;
  }

  header = file;
  status = kb_parse_header(
      header,
      &memory_kib,
      &iterations,
      &parallelism,
      &ciphertext_len_64);
  if (status != KB_OK) {
    return status;
  }
  if (ciphertext_len_64 > SIZE_MAX ||
      ciphertext_len_64 > KB_MAX_PLAINTEXT_SIZE + KB_VAULT_TAG_SIZE ||
      ciphertext_len_64 < KB_VAULT_TAG_SIZE ||
      file_len - KB_VAULT_HEADER_SIZE != (size_t)ciphertext_len_64) {
    return KB_ERR_FORMAT;
  }
  if (memory_kib != session->memory_kib ||
      iterations != session->iterations ||
      parallelism != session->parallelism ||
      sodium_memcmp(header + KB_OFF_SALT, session->salt, KB_VAULT_SALT_SIZE) != 0) {
    return KB_ERR_SESSION_MISMATCH;
  }

  ciphertext_len = (size_t)ciphertext_len_64;
  plaintext_capacity = ciphertext_len - KB_VAULT_TAG_SIZE;
  plaintext = (uint8_t *)sodium_malloc(plaintext_capacity == 0 ? 1 : plaintext_capacity);
  if (plaintext == NULL) {
    return KB_ERR_MEMORY;
  }
  memset(plaintext, 0, plaintext_capacity == 0 ? 1 : plaintext_capacity);
  ciphertext = file + KB_VAULT_HEADER_SIZE;

  if (crypto_aead_aes256gcm_decrypt(
          plaintext,
          &plaintext_len,
          NULL,
          ciphertext,
          (unsigned long long)ciphertext_len,
          header,
          KB_VAULT_HEADER_SIZE,
          header + KB_OFF_NONCE,
          session->key) != 0) {
    sodium_memzero(plaintext, plaintext_capacity == 0 ? 1 : plaintext_capacity);
    sodium_free(plaintext);
    return KB_ERR_AUTHENTICATION;
  }

  *out_plaintext = plaintext;
  *out_plaintext_len = (size_t)plaintext_len;
  return KB_OK;
}

kb_status kb_seal_secret(
    kb_session *session,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t **out_sealed,
    size_t *out_sealed_len) {
  uint8_t *sealed;
  size_t sealed_len;

  if (out_sealed == NULL || out_sealed_len == NULL ||
      (plaintext == NULL && plaintext_len != 0)) {
    return KB_ERR_INVALID_ARGUMENT;
  }
  *out_sealed = NULL;
  *out_sealed_len = 0;
  if (!kb_session_valid(session)) {
    return KB_ERR_INVALID_ARGUMENT;
  }
  if (plaintext_len > KB_MAX_SECRET_SIZE ||
      plaintext_len > SIZE_MAX - KB_SECRET_NONCE_SIZE -
                          crypto_secretbox_MACBYTES) {
    return KB_ERR_INVALID_ARGUMENT;
  }

  sealed_len = KB_SECRET_NONCE_SIZE + crypto_secretbox_MACBYTES +
               plaintext_len;
  sealed = (uint8_t *)sodium_malloc(sealed_len);
  if (sealed == NULL) {
    return KB_ERR_MEMORY;
  }
  randombytes_buf(sealed, KB_SECRET_NONCE_SIZE);
  if (crypto_secretbox_easy(
          sealed + KB_SECRET_NONCE_SIZE,
          plaintext,
          (unsigned long long)plaintext_len,
          sealed,
          session->key) != 0) {
    sodium_memzero(sealed, sealed_len);
    sodium_free(sealed);
    return KB_ERR_INITIALIZATION;
  }

  *out_sealed = sealed;
  *out_sealed_len = sealed_len;
  return KB_OK;
}

kb_status kb_unseal_secret(
    kb_session *session,
    const uint8_t *sealed,
    size_t sealed_len,
    uint8_t **out_plaintext,
    size_t *out_plaintext_len) {
  size_t plaintext_len;
  uint8_t *plaintext;

  if (out_plaintext == NULL || out_plaintext_len == NULL || sealed == NULL) {
    return KB_ERR_INVALID_ARGUMENT;
  }
  *out_plaintext = NULL;
  *out_plaintext_len = 0;
  if (!kb_session_valid(session)) {
    return KB_ERR_INVALID_ARGUMENT;
  }
  if (sealed_len < KB_SECRET_NONCE_SIZE + crypto_secretbox_MACBYTES ||
      sealed_len > KB_SECRET_NONCE_SIZE + crypto_secretbox_MACBYTES +
                       KB_MAX_SECRET_SIZE) {
    return KB_ERR_FORMAT;
  }

  plaintext_len =
      sealed_len - KB_SECRET_NONCE_SIZE - crypto_secretbox_MACBYTES;
  plaintext = (uint8_t *)sodium_malloc(plaintext_len == 0 ? 1 : plaintext_len);
  if (plaintext == NULL) {
    return KB_ERR_MEMORY;
  }
  if (crypto_secretbox_open_easy(
          plaintext,
          sealed + KB_SECRET_NONCE_SIZE,
          (unsigned long long)(sealed_len - KB_SECRET_NONCE_SIZE),
          sealed,
          session->key) != 0) {
    sodium_memzero(plaintext, plaintext_len == 0 ? 1 : plaintext_len);
    sodium_free(plaintext);
    return KB_ERR_AUTHENTICATION;
  }

  *out_plaintext = plaintext;
  *out_plaintext_len = plaintext_len;
  return KB_OK;
}

kb_status kb_lock_and_wipe(kb_session **session_ptr) {
  kb_session *session;

  if (session_ptr == NULL) {
    return KB_ERR_INVALID_ARGUMENT;
  }
  session = *session_ptr;
  if (session == NULL) {
    return KB_OK;
  }
  if (session->magic != KB_SESSION_MAGIC) {
    *session_ptr = NULL;
    return KB_ERR_INVALID_ARGUMENT;
  }

  session->magic = 0;
  sodium_memzero(session->key, sizeof(session->key));
  sodium_memzero(session->salt, sizeof(session->salt));
  session->memory_kib = 0;
  session->iterations = 0;
  session->parallelism = 0;
  sodium_munlock(session->key, sizeof(session->key));
  sodium_free(session);
  *session_ptr = NULL;
  return KB_OK;
}

int kb_is_unlocked(const kb_session *session) {
  return kb_session_valid(session) ? 1 : 0;
}

kb_status kb_buffer_alloc(size_t buffer_len, uint8_t **out_buffer) {
  if (out_buffer == NULL || buffer_len == 0 ||
      buffer_len > KB_MAX_PLAINTEXT_SIZE + KB_MAX_PASSWORD_SIZE) {
    return KB_ERR_INVALID_ARGUMENT;
  }
  *out_buffer = (uint8_t *)sodium_malloc(buffer_len);
  if (*out_buffer == NULL) {
    return KB_ERR_MEMORY;
  }
  memset(*out_buffer, 0, buffer_len);
  return KB_OK;
}

void kb_buffer_free(uint8_t *buffer, size_t buffer_len) {
  if (buffer != NULL) {
    sodium_memzero(buffer, buffer_len);
    sodium_free(buffer);
  }
}

kb_status kb_atomic_replace(
    const char *temporary_path,
    const char *destination_path,
    int *out_os_error) {
  if (out_os_error != NULL) {
    *out_os_error = 0;
  }
  if (temporary_path == NULL || destination_path == NULL) {
    return KB_ERR_INVALID_ARGUMENT;
  }
  if (sodium_init() < 0) {
    return KB_ERR_INITIALIZATION;
  }

#ifdef _WIN32
  {
    int temporary_len = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, temporary_path, -1, NULL, 0);
    int destination_len = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, destination_path, -1, NULL, 0);
    wchar_t *temporary_wide;
    wchar_t *destination_wide;
    BOOL replaced;

    if (temporary_len == 0 || destination_len == 0) {
      if (out_os_error != NULL) {
        *out_os_error = (int)GetLastError();
      }
      return KB_ERR_ATOMIC_REPLACE;
    }
    temporary_wide = (wchar_t *)sodium_malloc(
        (size_t)temporary_len * sizeof(wchar_t));
    destination_wide = (wchar_t *)sodium_malloc(
        (size_t)destination_len * sizeof(wchar_t));
    if (temporary_wide == NULL || destination_wide == NULL) {
      if (temporary_wide != NULL) sodium_free(temporary_wide);
      if (destination_wide != NULL) sodium_free(destination_wide);
      return KB_ERR_MEMORY;
    }
    if (MultiByteToWideChar(
            CP_UTF8, MB_ERR_INVALID_CHARS, temporary_path, -1,
            temporary_wide, temporary_len) == 0 ||
        MultiByteToWideChar(
            CP_UTF8, MB_ERR_INVALID_CHARS, destination_path, -1,
            destination_wide, destination_len) == 0) {
      if (out_os_error != NULL) {
        *out_os_error = (int)GetLastError();
      }
      sodium_free(temporary_wide);
      sodium_free(destination_wide);
      return KB_ERR_ATOMIC_REPLACE;
    }
    replaced = MoveFileExW(
        temporary_wide,
        destination_wide,
        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    if (!replaced && out_os_error != NULL) {
      *out_os_error = (int)GetLastError();
    }
    sodium_free(temporary_wide);
    sodium_free(destination_wide);
    return replaced ? KB_OK : KB_ERR_ATOMIC_REPLACE;
  }
#else
  {
    const char *last_separator = strrchr(destination_path, '/');
    size_t directory_len = last_separator == NULL
                               ? 1
                               : (size_t)(last_separator - destination_path);
    char *directory = (char *)sodium_malloc(directory_len + 1);
    int directory_fd;
    int sync_result;

    if (directory == NULL) {
      return KB_ERR_MEMORY;
    }
    if (last_separator == NULL) {
      directory[0] = '.';
      directory[1] = '\0';
    } else if (directory_len == 0) {
      directory[0] = '/';
      directory[1] = '\0';
    } else {
      memcpy(directory, destination_path, directory_len);
      directory[directory_len] = '\0';
    }
    directory_fd = open(directory, O_RDONLY | O_DIRECTORY);
    sodium_free(directory);
    if (directory_fd < 0) {
      if (out_os_error != NULL) *out_os_error = errno;
      return KB_ERR_ATOMIC_REPLACE;
    }
    if (chmod(temporary_path, S_IRUSR | S_IWUSR) != 0) {
      if (out_os_error != NULL) *out_os_error = errno;
      close(directory_fd);
      return KB_ERR_ATOMIC_REPLACE;
    }
    if (rename(temporary_path, destination_path) != 0) {
      if (out_os_error != NULL) *out_os_error = errno;
      close(directory_fd);
      return KB_ERR_ATOMIC_REPLACE;
    }
    sync_result = fsync(directory_fd);
    if (sync_result != 0 && out_os_error != NULL) {
      *out_os_error = errno;
    }
    close(directory_fd);
    return sync_result == 0 ? KB_OK : KB_ERR_ATOMIC_REPLACE;
  }
#endif
}

kb_status kb_platform_events_start(kb_platform_event_callback callback) {
  if (callback == NULL) {
    return KB_ERR_INVALID_ARGUMENT;
  }
#ifdef _WIN32
  if (kb_event_thread != NULL) {
    return KB_ERR_INITIALIZATION;
  }
  kb_event_callback = callback;
  kb_event_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
  if (kb_event_ready == NULL) {
    kb_event_callback = NULL;
    return KB_ERR_INITIALIZATION;
  }
  kb_event_thread = CreateThread(
      NULL, 0, kb_event_thread_main, NULL, 0, &kb_event_thread_id);
  if (kb_event_thread == NULL) {
    CloseHandle(kb_event_ready);
    kb_event_ready = NULL;
    kb_event_callback = NULL;
    return KB_ERR_INITIALIZATION;
  }
  WaitForSingleObject(kb_event_ready, INFINITE);
  CloseHandle(kb_event_ready);
  kb_event_ready = NULL;
  if (kb_event_window == NULL) {
    WaitForSingleObject(kb_event_thread, INFINITE);
    CloseHandle(kb_event_thread);
    kb_event_thread = NULL;
    kb_event_thread_id = 0;
    kb_event_callback = NULL;
    return KB_ERR_INITIALIZATION;
  }
  return KB_OK;
#else
  (void)callback;
  return KB_ERR_INITIALIZATION;
#endif
}

void kb_platform_events_stop(void) {
#ifdef _WIN32
  if (kb_event_thread != NULL) {
    PostThreadMessageW(kb_event_thread_id, WM_QUIT, 0, 0);
    WaitForSingleObject(kb_event_thread, INFINITE);
    CloseHandle(kb_event_thread);
    kb_event_thread = NULL;
    kb_event_thread_id = 0;
    kb_event_callback = NULL;
  }
#endif
}

const char *kb_status_string(kb_status status) {
  switch (status) {
    case KB_OK:
      return "success";
    case KB_ERR_INVALID_ARGUMENT:
      return "invalid argument";
    case KB_ERR_INITIALIZATION:
      return "libsodium initialization or encryption failure";
    case KB_ERR_AES_UNAVAILABLE:
      return "libsodium AES-256-GCM is unavailable on this CPU";
    case KB_ERR_KDF_PARAMETERS:
      return "unsupported or out-of-bounds Argon2id parameters";
    case KB_ERR_FORMAT:
      return "invalid or unsupported vault format";
    case KB_ERR_AUTHENTICATION:
      return "vault authentication failed (wrong password or modified data)";
    case KB_ERR_MEMORY:
      return "secure memory allocation failed";
    case KB_ERR_KDF:
      return "Argon2id key derivation failed";
    case KB_ERR_SESSION_MISMATCH:
      return "vault header does not match this unlocked session";
    case KB_ERR_SECURE_MEMORY:
      return "could not lock key memory";
    case KB_ERR_ATOMIC_REPLACE:
      return "atomic vault replacement failed";
    default:
      return "unknown Keybox crypto error";
  }
}
