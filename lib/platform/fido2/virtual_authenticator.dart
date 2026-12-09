import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import '../../vault/crypto/vault_crypto.dart';

const int _maxAllowList = 16;
const int _credentialIdSize = 256;

final class _NativeFido2Request extends Struct {
  @Uint64()
  external int id;

  @Int32()
  external int requestType;

  @Array(256)
  external Array<Uint8> relyingPartyId;

  @Array(128)
  external Array<Uint8> relyingPartyName;

  @Array(64)
  external Array<Uint8> userId;

  @IntPtr()
  external int userIdLength;

  @Array(128)
  external Array<Uint8> userName;

  @Array(32)
  external Array<Uint8> clientDataHash;

  @Array(256)
  external Array<Uint8> allowedCredentialId;

  @IntPtr()
  external int allowedCredentialIdLength;

  @Array(_maxAllowList * _credentialIdSize)
  external Array<Uint8> allowedCredentialIds;

  @Array(_maxAllowList)
  external Array<IntPtr> allowedCredentialIdLengths;

  @IntPtr()
  external int allowedCredentialCount;
}

final class _NativeNewCredential extends Struct {
  @Array(256)
  external Array<Uint8> credentialId;

  @IntPtr()
  external int credentialIdLength;

  @Array(256)
  external Array<Uint8> publicKeyCose;

  @IntPtr()
  external int publicKeyCoseLength;

  external Pointer<Uint8> sealedPrivateKey;

  @IntPtr()
  external int sealedPrivateKeyLength;
}

typedef _RequestCallbackNative = Void Function(Uint64, Int32);
typedef _AttachNative = Int32 Function(
  Pointer<NativeFunction<_RequestCallbackNative>>,
);
typedef _AttachDart = int Function(
  Pointer<NativeFunction<_RequestCallbackNative>>,
);
typedef _DetachNative = Void Function();
typedef _DetachDart = void Function();
typedef _IsAttachedNative = Int32 Function();
typedef _IsAttachedDart = int Function();
typedef _CopyRequestNative = Int32 Function(
  Uint64,
  Pointer<_NativeFido2Request>,
);
typedef _CopyRequestDart = int Function(
  int,
  Pointer<_NativeFido2Request>,
);
typedef _PrepareMakeNative = Int32 Function(
  Uint64,
  Pointer<Void>,
  Pointer<_NativeNewCredential>,
);
typedef _PrepareMakeDart = int Function(
  int,
  Pointer<Void>,
  Pointer<_NativeNewCredential>,
);
typedef _ReleaseCredentialNative = Void Function(
  Pointer<_NativeNewCredential>,
);
typedef _ReleaseCredentialDart = void Function(
  Pointer<_NativeNewCredential>,
);
typedef _CompleteMakeNative = Int32 Function(Uint64, Int32);
typedef _CompleteMakeDart = int Function(int, int);
typedef _CompleteAssertionNative = Int32 Function(
  Uint64,
  Pointer<Void>,
  Pointer<Uint8>,
  IntPtr,
  Pointer<Uint8>,
  IntPtr,
  Pointer<Utf8>,
  Pointer<Uint8>,
  IntPtr,
  Pointer<Uint8>,
  IntPtr,
  Uint32,
  Int32,
);
typedef _CompleteAssertionDart = int Function(
  int,
  Pointer<Void>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Utf8>,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  int,
  int,
);
typedef _AllocNative = Int32 Function(IntPtr, Pointer<Pointer<Uint8>>);
typedef _AllocDart = int Function(int, Pointer<Pointer<Uint8>>);
typedef _FreeNative = Void Function(Pointer<Uint8>, IntPtr);
typedef _FreeDart = void Function(Pointer<Uint8>, int);

final class Fido2Request {
  const Fido2Request({
    required this.id,
    required this.type,
    required this.relyingPartyId,
    required this.relyingPartyName,
    required this.userId,
    required this.userName,
    required this.clientDataHash,
    required this.allowedCredentialIds,
  });

  static const makeCredential = 1;
  static const getAssertion = 2;

  final int id;
  final int type;
  final String relyingPartyId;
  final String relyingPartyName;
  final Uint8List userId;
  final String userName;
  final Uint8List clientDataHash;
  final List<Uint8List> allowedCredentialIds;
}

final class PreparedPasskey {
  const PreparedPasskey({
    required this.credentialId,
    required this.publicKeyCose,
    required this.sealedPrivateKey,
  });

  final Uint8List credentialId;
  final Uint8List publicKeyCose;
  final Uint8List sealedPrivateKey;
}

final class VirtualAuthenticatorException implements Exception {
  const VirtualAuthenticatorException(this.message);

  final String message;

  @override
  String toString() => 'VirtualAuthenticatorException: $message';
}

final class VirtualAuthenticator {
  VirtualAuthenticator({
    required this.onRequest,
  }) : _library = _loadLibrary() {
    _attach = _library.lookupFunction<_AttachNative, _AttachDart>(
      'kb_fido2_attach',
    );
    _detach = _library.lookupFunction<_DetachNative, _DetachDart>(
      'kb_fido2_detach',
    );
    _isAttached = _library.lookupFunction<_IsAttachedNative, _IsAttachedDart>(
      'kb_fido2_is_attached',
    );
    _copyRequest = _library.lookupFunction<_CopyRequestNative, _CopyRequestDart>(
      'kb_fido2_copy_request',
    );
    _prepareMake = _library.lookupFunction<_PrepareMakeNative, _PrepareMakeDart>(
      'kb_fido2_prepare_make_credential',
    );
    _releaseCredential =
        _library.lookupFunction<_ReleaseCredentialNative,
            _ReleaseCredentialDart>('kb_fido2_release_credential');
    _completeMake =
        _library.lookupFunction<_CompleteMakeNative, _CompleteMakeDart>(
      'kb_fido2_complete_make_credential',
    );
    _completeAssertion =
        _library.lookupFunction<_CompleteAssertionNative,
            _CompleteAssertionDart>('kb_fido2_complete_get_assertion');
    _alloc = _library.lookupFunction<_AllocNative, _AllocDart>(
      'kb_buffer_alloc',
    );
    _free = _library.lookupFunction<_FreeNative, _FreeDart>(
      'kb_buffer_free',
    );
  }

  final void Function(Fido2Request request) onRequest;
  final DynamicLibrary _library;
  late final _AttachDart _attach;
  late final _DetachDart _detach;
  late final _IsAttachedDart _isAttached;
  late final _CopyRequestDart _copyRequest;
  late final _PrepareMakeDart _prepareMake;
  late final _ReleaseCredentialDart _releaseCredential;
  late final _CompleteMakeDart _completeMake;
  late final _CompleteAssertionDart _completeAssertion;
  late final _AllocDart _alloc;
  late final _FreeDart _free;
  NativeCallable<_RequestCallbackNative>? _callback;
  bool _closed = false;

  bool get isAttached => !_closed && _isAttached() == 1;

  void attach() {
    _ensureLinux();
    if (_closed) {
      throw StateError('The virtual authenticator has been closed.');
    }
    if (isAttached) return;
    _callback = NativeCallable<_RequestCallbackNative>.listener(
      (int requestId, int requestType) {
        try {
          final request = readRequest(requestId);
          if (request.type != requestType) {
            throw const FormatException(
              'Native authenticator request type mismatch.',
            );
          }
          onRequest(request);
        } catch (error) {
          try {
            _declineRequest(requestId, requestType);
          } catch (declineError) {
            onRequestError?.call(
              '$error (request decline also failed: $declineError)',
            );
            return;
          }
          onRequestError?.call(error);
        }
      },
    );
    final status = _attach(_callback!.nativeFunction);
    if (status != 0) {
      _callback!.close();
      _callback = null;
      throw VirtualAuthenticatorException(
        'Could not attach /dev/uhid authenticator (errno $status).',
      );
    }
  }

  void Function(Object error)? onRequestError;

  void detach() {
    if (!_closed && isAttached) {
      _detach();
    }
    _callback?.close();
    _callback = null;
  }

  Fido2Request readRequest(int id) {
    final nativeRequest = calloc<_NativeFido2Request>();
    try {
      final result = _copyRequest(id, nativeRequest);
      if (result != 1) {
        throw StateError('The FIDO2 request is no longer pending.');
      }
      final request = nativeRequest.ref;
      if (request.allowedCredentialCount < 0 ||
          request.allowedCredentialCount > _maxAllowList) {
        throw const FormatException('Native allow-list count is invalid.');
      }
      final allowedCredentialIds = List<Uint8List>.generate(
        request.allowedCredentialCount,
        (index) {
          final length = request.allowedCredentialIdLengths[index];
          return _readArray(
            request.allowedCredentialIds,
            length,
            capacity: _credentialIdSize,
            offset: index * _credentialIdSize,
          );
        },
        growable: false,
      );
      return Fido2Request(
        id: request.id,
        type: request.requestType,
        relyingPartyId: _readFixed(request.relyingPartyId, 256),
        relyingPartyName: _readFixed(request.relyingPartyName, 128),
        userId: _readArray(
          request.userId,
          request.userIdLength,
          capacity: 64,
        ),
        userName: _readFixed(request.userName, 128),
        clientDataHash: _readArray(
          request.clientDataHash,
          32,
          capacity: 32,
        ),
        allowedCredentialIds: allowedCredentialIds,
      );
    } finally {
      calloc.free(nativeRequest);
    }
  }

  PreparedPasskey prepareMakeCredential(int requestId, VaultSession session) {
    final credential = calloc<_NativeNewCredential>();
    try {
      _check(_prepareMake(requestId, session.nativeHandle, credential));
      final value = credential.ref;
      if (value.sealedPrivateKey == nullptr ||
          value.sealedPrivateKeyLength <= 0 ||
          value.credentialIdLength <= 0 ||
          value.publicKeyCoseLength <= 0) {
        throw const VirtualAuthenticatorException(
          'Native passkey preparation returned incomplete credential data.',
        );
      }
      return PreparedPasskey(
        credentialId: _readArray(
          value.credentialId,
          value.credentialIdLength,
          capacity: 256,
        ),
        publicKeyCose: _readArray(
          value.publicKeyCose,
          value.publicKeyCoseLength,
          capacity: 256,
        ),
        sealedPrivateKey: Uint8List.fromList(
          value.sealedPrivateKey.asTypedList(value.sealedPrivateKeyLength),
        ),
      );
    } finally {
      _releaseCredential(credential);
      calloc.free(credential);
    }
  }

  void completeMakeCredential(int requestId, {required bool approved}) {
    _check(_completeMake(requestId, approved ? 1 : 0));
  }

  void completeGetAssertion({
    required int requestId,
    required VaultSession? session,
    required Uint8List credentialId,
    required Uint8List userId,
    required String userName,
    required Uint8List publicKeyCose,
    required Uint8List sealedPrivateKey,
    required int signCount,
    required bool approved,
  }) {
    if (signCount < 0 || signCount > 0xffffffff) {
      throw RangeError.range(signCount, 0, 0xffffffff, 'signCount');
    }
    if (!approved) {
      _check(_completeAssertion(
        requestId,
        nullptr,
        nullptr,
        0,
        nullptr,
        0,
        nullptr,
        nullptr,
        0,
        nullptr,
        0,
        0,
        0,
      ));
      return;
    }
    final activeSession = session;
    if (activeSession == null) {
      throw ArgumentError('An unlocked vault session is required for approval.');
    }
    Pointer<Uint8> credentialPointer = nullptr;
    Pointer<Uint8> userPointer = nullptr;
    Pointer<Uint8> cosePointer = nullptr;
    Pointer<Uint8> sealedPointer = nullptr;
    Pointer<Utf8> userNamePointer = nullptr;
    try {
      credentialPointer = _allocate(credentialId);
      userPointer = _allocate(userId);
      cosePointer = _allocate(publicKeyCose);
      sealedPointer = _allocate(sealedPrivateKey);
      userNamePointer = userName.toNativeUtf8();
      _check(_completeAssertion(
        requestId,
        activeSession.nativeHandle,
        credentialPointer,
        credentialId.length,
        userPointer,
        userId.length,
        userNamePointer,
        cosePointer,
        publicKeyCose.length,
        sealedPointer,
        sealedPrivateKey.length,
        signCount,
        1,
      ));
    } finally {
      if (credentialPointer != nullptr) {
        _free(credentialPointer, credentialId.length);
      }
      if (userPointer != nullptr) _free(userPointer, userId.length);
      if (cosePointer != nullptr) _free(cosePointer, publicKeyCose.length);
      if (sealedPointer != nullptr) {
        _free(sealedPointer, sealedPrivateKey.length);
      }
      if (userNamePointer != nullptr) calloc.free(userNamePointer);
    }
  }

  Pointer<Uint8> _allocate(Uint8List bytes) {
    if (bytes.isEmpty) {
      throw ArgumentError('Native FIDO2 input cannot be empty.');
    }
    final result = calloc<Pointer<Uint8>>();
    try {
      _check(_alloc(bytes.length, result));
      result.value.asTypedList(bytes.length).setAll(0, bytes);
      return result.value;
    } finally {
      calloc.free(result);
    }
  }

  void _check(int status) {
    if (status != 0) {
      throw VirtualAuthenticatorException(
        'Native authenticator operation failed (errno $status).',
      );
    }
  }

  void _declineRequest(int requestId, int requestType) {
    if (requestType == Fido2Request.makeCredential) {
      _check(_completeMake(requestId, 0));
      return;
    }
    if (requestType == Fido2Request.getAssertion) {
      _check(_completeAssertion(
        requestId,
        nullptr,
        nullptr,
        0,
        nullptr,
        0,
        nullptr,
        nullptr,
        0,
        nullptr,
        0,
        0,
        0,
      ));
      return;
    }
    throw FormatException('Unknown FIDO2 request type: $requestType');
  }

  void _ensureLinux() {
    if (!Platform.isLinux) {
      throw UnsupportedError(
        'The virtual FIDO2 HID backend is available only on Linux.',
      );
    }
  }

  Future<void> close() async {
    if (_closed) return;
    detach();
    _closed = true;
  }

  static DynamicLibrary _loadLibrary() {
    return switch (Platform.operatingSystem) {
      'linux' => DynamicLibrary.open('libkeybox_vault_crypto.so'),
      'windows' => DynamicLibrary.open('keybox_vault_crypto.dll'),
      _ => throw UnsupportedError('Keybox currently supports Linux/Windows.'),
    };
  }
}

String _readFixed(Array<Uint8> array, int maxLength) {
  final bytes = _readArray(array, maxLength, capacity: maxLength);
  final terminator = bytes.indexOf(0);
  return utf8.decode(terminator < 0 ? bytes : bytes.sublist(0, terminator));
}

Uint8List _readArray(
  Array<Uint8> array,
  int length, {
  required int capacity,
  int offset = 0,
}) {
  if (offset < 0 || length < 0 || length > capacity) {
    throw const FormatException('Native FIDO2 buffer length is invalid.');
  }
  return Uint8List.fromList(
    List<int>.generate(length, (index) => array[offset + index]),
  );
}
