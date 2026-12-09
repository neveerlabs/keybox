import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

final class _KbSession extends Opaque {}

typedef _InitNative = Int32 Function();
typedef _InitDart = int Function();
typedef _UnlockNative = Int32 Function(
  Pointer<Pointer<_KbSession>>,
  Pointer<Uint8>,
  IntPtr,
  Pointer<Uint8>,
  IntPtr,
  Pointer<Uint8>,
);
typedef _UnlockDart = int Function(
  Pointer<Pointer<_KbSession>>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
);
typedef _EncryptNative = Int32 Function(
  Pointer<_KbSession>,
  Pointer<Uint8>,
  IntPtr,
  Pointer<Pointer<Uint8>>,
  Pointer<IntPtr>,
);
typedef _EncryptDart = int Function(
  Pointer<_KbSession>,
  Pointer<Uint8>,
  int,
  Pointer<Pointer<Uint8>>,
  Pointer<IntPtr>,
);
typedef _DecryptNative = _EncryptNative;
typedef _DecryptDart = _EncryptDart;
typedef _WipeNative = Int32 Function(Pointer<Pointer<_KbSession>>);
typedef _WipeDart = int Function(Pointer<Pointer<_KbSession>>);
typedef _IsUnlockedNative = Int32 Function(Pointer<_KbSession>);
typedef _IsUnlockedDart = int Function(Pointer<_KbSession>);
typedef _AllocNative = Int32 Function(IntPtr, Pointer<Pointer<Uint8>>);
typedef _AllocDart = int Function(int, Pointer<Pointer<Uint8>>);
typedef _FreeNative = Void Function(Pointer<Uint8>, IntPtr);
typedef _FreeDart = void Function(Pointer<Uint8>, int);
typedef _AtomicReplaceNative = Int32 Function(
  Pointer<Utf8>,
  Pointer<Utf8>,
  Pointer<Int32>,
);
typedef _AtomicReplaceDart = int Function(
  Pointer<Utf8>,
  Pointer<Utf8>,
  Pointer<Int32>,
);
typedef _StatusStringNative = Pointer<Char> Function(Int32);
typedef _StatusStringDart = Pointer<Char> Function(int);

final class VaultCryptoException implements Exception {
  const VaultCryptoException(this.message);

  final String message;

  @override
  String toString() => 'VaultCryptoException: $message';
}

/// Thin FFI adapter. Session key bytes remain inside libsodium-owned memory.
final class VaultCrypto {
  VaultCrypto._(DynamicLibrary library)
      : _init = library.lookupFunction<_InitNative, _InitDart>('kb_init'),
        _unlock = library.lookupFunction<_UnlockNative, _UnlockDart>(
          'kb_unlock_or_create_key',
        ),
        _encrypt =
            library.lookupFunction<_EncryptNative, _EncryptDart>(
          'kb_encrypt_vault',
        ),
        _decrypt =
            library.lookupFunction<_DecryptNative, _DecryptDart>(
          'kb_decrypt_vault',
        ),
        _wipe = library.lookupFunction<_WipeNative, _WipeDart>(
          'kb_lock_and_wipe',
        ),
        _isUnlocked =
            library.lookupFunction<_IsUnlockedNative, _IsUnlockedDart>(
          'kb_is_unlocked',
        ),
        _alloc = library.lookupFunction<_AllocNative, _AllocDart>(
          'kb_buffer_alloc',
        ),
        _free = library.lookupFunction<_FreeNative, _FreeDart>(
          'kb_buffer_free',
        ),
        _atomicReplace =
            library.lookupFunction<_AtomicReplaceNative, _AtomicReplaceDart>(
          'kb_atomic_replace',
        ),
        _statusString =
            library.lookupFunction<_StatusStringNative, _StatusStringDart>(
          'kb_status_string',
        );

  static const headerSize = 64;

  final _InitDart _init;
  final _UnlockDart _unlock;
  final _EncryptDart _encrypt;
  final _DecryptDart _decrypt;
  final _WipeDart _wipe;
  final _IsUnlockedDart _isUnlocked;
  final _AllocDart _alloc;
  final _FreeDart _free;
  final _AtomicReplaceDart _atomicReplace;
  final _StatusStringDart _statusString;

  static VaultCrypto load() {
    final library = switch (Platform.operatingSystem) {
      'linux' => DynamicLibrary.open('libkeybox_vault_crypto.so'),
      'windows' => DynamicLibrary.open('keybox_vault_crypto.dll'),
      _ => throw UnsupportedError('Keybox currently supports Linux/Windows.'),
    };
    final crypto = VaultCrypto._(library);
    crypto._check(crypto._init());
    return crypto;
  }

  VaultSession unlockOrCreate({
    required String password,
    Uint8List? header,
  }) {
    if (header != null && header.length != headerSize) {
      throw const FormatException('Vault header must be exactly 64 bytes.');
    }

    final passwordBytes = Uint8List.fromList(utf8.encode(password));
    if (passwordBytes.isEmpty) {
      throw const FormatException('Master password must not be empty.');
    }

    final passwordPointer = _allocate(passwordBytes.length);
    final headerPointer =
        header == null ? nullptr : _allocate(header.length);
    final outputHeader = calloc<Uint8>(headerSize);
    final outputSession = calloc<Pointer<_KbSession>>();
    try {
      passwordPointer.asTypedList(passwordBytes.length).setAll(0, passwordBytes);
      if (header != null) {
        headerPointer.asTypedList(header.length).setAll(0, header);
      }
      _check(
        _unlock(
          outputSession,
          passwordPointer,
          passwordBytes.length,
          headerPointer,
          header?.length ?? 0,
          outputHeader,
        ),
      );
      final sessionPointer = outputSession.value;
      if (sessionPointer == nullptr) {
        throw const VaultCryptoException('Native crypto returned no session.');
      }
      return VaultSession._(
        this,
        sessionPointer,
        Uint8List.fromList(outputHeader.asTypedList(headerSize)),
      );
    } finally {
      _free(passwordPointer, passwordBytes.length);
      if (header != null) _free(headerPointer, header.length);
      calloc.free(outputHeader);
      calloc.free(outputSession);
      passwordBytes.fillRange(0, passwordBytes.length, 0);
    }
  }

  Pointer<Uint8> _allocate(int length) {
    final result = calloc<Pointer<Uint8>>();
    try {
      _check(_alloc(length, result));
      return result.value;
    } finally {
      calloc.free(result);
    }
  }

  Uint8List encrypt(VaultSession session, Uint8List plaintext) {
    session._ensureActive(this);
    final input = plaintext.isEmpty ? nullptr : _allocate(plaintext.length);
    final result = calloc<Pointer<Uint8>>();
    final resultLength = calloc<IntPtr>();
    try {
      if (plaintext.isNotEmpty) {
        input.asTypedList(plaintext.length).setAll(0, plaintext);
      }
      _check(_encrypt(
        session._pointer,
        input,
        plaintext.length,
        result,
        resultLength,
      ));
      return Uint8List.fromList(result.value.asTypedList(resultLength.value));
    } finally {
      if (plaintext.isNotEmpty) _free(input, plaintext.length);
      if (result.value != nullptr) _free(result.value, resultLength.value);
      calloc.free(result);
      calloc.free(resultLength);
    }
  }

  Uint8List decrypt(VaultSession session, Uint8List file) {
    session._ensureActive(this);
    final input = _allocate(file.length);
    final result = calloc<Pointer<Uint8>>();
    final resultLength = calloc<IntPtr>();
    try {
      input.asTypedList(file.length).setAll(0, file);
      _check(_decrypt(
        session._pointer,
        input,
        file.length,
        result,
        resultLength,
      ));
      return Uint8List.fromList(result.value.asTypedList(resultLength.value));
    } finally {
      _free(input, file.length);
      if (result.value != nullptr) _free(result.value, resultLength.value);
      calloc.free(result);
      calloc.free(resultLength);
    }
  }

  void atomicReplace(String temporaryPath, String destinationPath) {
    final temporary = temporaryPath.toNativeUtf8();
    final destination = destinationPath.toNativeUtf8();
    final osError = calloc<Int32>();
    try {
      final status = _atomicReplace(temporary, destination, osError);
      if (status != 0) {
        final detail = _statusString(status).cast<Utf8>().toDartString();
        throw VaultCryptoException(
          '$detail (OS error ${osError.value}).',
        );
      }
    } finally {
      calloc.free(temporary);
      calloc.free(destination);
      calloc.free(osError);
    }
  }

  void _lock(Pointer<Pointer<_KbSession>> session) {
    _check(_wipe(session));
  }

  bool _isSessionUnlocked(Pointer<_KbSession> session) =>
      _isUnlocked(session) == 1;

  void _check(int status) {
    if (status != 0) {
      throw VaultCryptoException(_statusString(status).cast<Utf8>().toDartString());
    }
  }
}

final class VaultSession {
  VaultSession._(this._crypto, this._pointer, this.initialHeader);

  final VaultCrypto _crypto;
  final Pointer<_KbSession> _pointer;
  final Uint8List initialHeader;
  bool _locked = false;

  bool get isUnlocked =>
      !_locked && _crypto._isSessionUnlocked(_pointer);

  Pointer<Void> get nativeHandle {
    _ensureActive(_crypto);
    return _pointer.cast<Void>();
  }

  Uint8List encrypt(Uint8List plaintext) => _crypto.encrypt(this, plaintext);

  Uint8List decrypt(Uint8List file) => _crypto.decrypt(this, file);

  void lockAndWipe() {
    if (_locked) return;
    final pointerPointer = calloc<Pointer<_KbSession>>();
    try {
      pointerPointer.value = _pointer;
      _crypto._lock(pointerPointer);
      _locked = true;
    } finally {
      calloc.free(pointerPointer);
    }
  }

  void _ensureActive(VaultCrypto crypto) {
    if (_locked || !identical(crypto, _crypto) || !isUnlocked) {
      throw const VaultCryptoException('Vault session is locked.');
    }
  }
}
