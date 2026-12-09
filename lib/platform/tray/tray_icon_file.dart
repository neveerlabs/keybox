import 'dart:io';
import 'dart:typed_data';

import 'package:path_provider/path_provider.dart';

Future<String> createKeyboxTrayIcon() async {
  final support = await getApplicationSupportDirectory();
  final directory = Directory('${support.path}${Platform.pathSeparator}keybox');
  await directory.create(recursive: true);
  final file = File('${directory.path}${Platform.pathSeparator}tray.png');
  await file.writeAsBytes(_makeIconPng(), flush: true);
  return file.path;
}

Uint8List _makeIconPng() {
  const width = 32;
  const height = 32;
  const gold = [242, 190, 75, 255];
  final raw = Uint8List(height * (1 + width * 4));
  for (var y = 0; y < height; y++) {
    final rowStart = y * (1 + width * 4);
    raw[rowStart] = 0;
    for (var x = 0; x < width; x++) {
      final dx = x - 10;
      final dy = y - 14;
      final ring = dx * dx + dy * dy <= 49 && dx * dx + dy * dy >= 25;
      final shaft = x >= 16 && x <= 29 && y >= 12 && y <= 16;
      final teeth = (x >= 22 && x <= 25 && y >= 16 && y <= 21) ||
          (x >= 27 && x <= 29 && y >= 16 && y <= 19);
      if (ring || shaft || teeth) {
        final offset = rowStart + 1 + x * 4;
        raw.setRange(offset, offset + 4, gold);
      }
    }
  }

  final header = ByteData(13)
    ..setUint32(0, width, Endian.big)
    ..setUint32(4, height, Endian.big)
    ..setUint8(8, 8)
    ..setUint8(9, 6);
  final png = BytesBuilder()
    ..add([137, 80, 78, 71, 13, 10, 26, 10])
    ..add(_pngChunk('IHDR', header.buffer.asUint8List()))
    ..add(_pngChunk('IDAT', Uint8List.fromList(ZLibEncoder().convert(raw))))
    ..add(_pngChunk('IEND', Uint8List(0)));
  return png.takeBytes();
}

Uint8List _pngChunk(String type, Uint8List data) {
  final typeBytes = type.codeUnits;
  final result = Uint8List(12 + data.length);
  final view = ByteData.sublistView(result);
  view.setUint32(0, data.length, Endian.big);
  result.setRange(4, 8, typeBytes);
  result.setRange(8, 8 + data.length, data);
  view.setUint32(8 + data.length, _crc32(result.sublist(4, 8 + data.length)),
      Endian.big);
  return result;
}

int _crc32(Uint8List bytes) {
  var crc = 0xffffffff;
  for (final byte in bytes) {
    crc ^= byte;
    for (var bit = 0; bit < 8; bit++) {
      crc = (crc & 1) == 1 ? (crc >> 1) ^ 0xedb88320 : crc >> 1;
    }
  }
  return (crc ^ 0xffffffff) & 0xffffffff;
}
