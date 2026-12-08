import io
import os
import struct
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile
import zlib
from unittest import mock

import apkInspector.extract as extract
import apkInspector.indicators as indicators
from apkInspector.axml import get_manifest
from apkInspector.headers import ZipEntry
from apkInspector.helpers import sanitize_xml_name, escape_xml_entities
from apkInspector.indicators import zip_tampering_indicators

TEST_DIR = os.path.dirname(os.path.abspath(__file__))


def deflated_zip(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return buf.getvalue()


def set_declared_size(raw, size):
    """Overwrites the uncompressed size in every local header and central directory record."""
    raw = bytearray(raw)
    i = raw.find(b'PK\x03\x04')
    while i != -1:
        struct.pack_into('<I', raw, i + 22, size)
        i = raw.find(b'PK\x03\x04', i + 4)
    i = raw.find(b'PK\x01\x02')
    while i != -1:
        struct.pack_into('<I', raw, i + 24, size)
        i = raw.find(b'PK\x01\x02', i + 4)
    return bytes(raw)


class DecompressionLimitTestCase(unittest.TestCase):
    def test_normal_entries_unchanged(self):
        data = os.urandom(200000) + b'\0' * 300000
        ze = ZipEntry.parse(io.BytesIO(deflated_zip([('a.bin', data), ('empty', b'')])))
        self.assertEqual(ze.read('a.bin'), data)
        self.assertEqual(ze.read('empty'), b'')

    def test_exact_size_is_not_truncated(self):
        data = b'\0' * (1 << 20)
        ze = ZipEntry.parse(io.BytesIO(deflated_zip([('a.bin', data)])))
        with mock.patch.object(extract, 'MAX_DECOMPRESSED_SIZE', 1 << 20), self.assertNoLogs(level='WARNING'):
            self.assertEqual(ze.read('a.bin'), data)

    def test_bomb_is_capped(self):
        ze = ZipEntry.parse(io.BytesIO(deflated_zip([('bomb.bin', b'\0' * (4 << 20))])))
        with mock.patch.object(extract, 'MAX_DECOMPRESSED_SIZE', 1 << 20), self.assertLogs(level='WARNING') as logs:
            self.assertEqual(len(ze.read('bomb.bin')), 1 << 20)
        self.assertIn('inflates beyond', logs.output[0])

    def test_output_stops_at_declared_size(self):
        raw = set_declared_size(deflated_zip([('a.bin', b'A' * 5000)]), 100)
        ze = ZipEntry.parse(io.BytesIO(raw))
        with self.assertLogs(level='WARNING'):
            self.assertEqual(ze.read('a.bin'), b'A' * 100)

    def test_truncated_stream_still_raises(self):
        stream = zlib.compressobj(9, zlib.DEFLATED, -15)
        data = stream.compress(os.urandom(5000)) + stream.flush()
        with self.assertRaises(zlib.error):
            extract._inflate_bounded(data[:len(data) // 2], 5000, 'x')

    def test_tampered_method_over_the_cap_is_still_deflate(self):
        raw = set_compression_method(deflated_zip([('big.bin', b'\0' * 5000)]), 99)
        ze = ZipEntry.parse(io.BytesIO(raw))
        with mock.patch.object(extract, 'MAX_DECOMPRESSED_SIZE', 1000), self.assertLogs(level='WARNING'):
            data, indicator = extract.extract_file_based_on_header_info(
                ze.zip, ze.get_local_header_dict('big.bin'), ze.get_central_directory_entry_dict('big.bin'))
        self.assertEqual((len(data), indicator), (1000, 'DEFLATED_TAMPERED'))
        data, indicator = extract.extract_file_based_on_header_info(
            ze.zip, ze.get_local_header_dict('big.bin'), ze.get_central_directory_entry_dict('big.bin'), max_size=5000)
        self.assertEqual((data, indicator), (b'\0' * 5000, 'DEFLATED_TAMPERED'))

    def test_corrupt_stream_still_raises(self):
        with self.assertRaises(zlib.error):
            extract._inflate_bounded(b'\xff\xff\xff\xff' * 10, 100, 'x')


def stored_zip(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_STORED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return buf.getvalue()


def set_compression_method(raw, method):
    raw = bytearray(raw)
    for sig, off in ((b'PK\x03\x04', 8), (b'PK\x01\x02', 10)):
        i = raw.find(sig)
        while i != -1:
            struct.pack_into('<H', raw, i + off, method)
            i = raw.find(sig, i + 4)
    return bytes(raw)


class TotalLimitTestCase(unittest.TestCase):
    def count_decompressed(self, module):
        """Patches extract_file_based_on_header_info in module to add up how many bytes it returns."""
        counted = []
        real = extract.extract_file_based_on_header_info

        def counting(*args, **kwargs):
            result = real(*args, **kwargs)
            counted.append(len(result[0]))
            return result
        patcher = mock.patch.object(module, 'extract_file_based_on_header_info', counting)
        patcher.start()
        self.addCleanup(patcher.stop)
        return counted

    def extract(self, raw):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        out = os.path.join(tmp.name, 'out')
        apk = io.BytesIO(raw)
        d = ZipEntry.parse(apk).to_dict()
        rc = extract.extract_all_files_from_central_directory(apk, d['central_directory'], d['local_headers'], out)
        written = sum(os.path.getsize(os.path.join(dp, f)) for dp, _, fs in os.walk(out) for f in fs)
        return rc, written

    def inflated_stored_apk(self):
        # eight one-byte STORED entries that each claim 100000 bytes, so each read runs on into the rest of the file
        return set_declared_size(stored_zip([(f'f{i}.bin', b'x') for i in range(8)]), 100000)

    def test_declared_size_inflation_is_bounded_in_total(self):
        raw = self.inflated_stored_apk()
        with mock.patch.object(extract, 'MAX_TOTAL_EXTRACTED_SIZE', 1000), self.assertLogs(level='WARNING'):
            rc, written = self.extract(raw)
        self.assertEqual(rc, 3)
        self.assertLessEqual(written, 1000)

    def test_stored_read_is_capped(self):
        ze = ZipEntry.parse(io.BytesIO(self.inflated_stored_apk()))
        with mock.patch.object(extract, 'MAX_DECOMPRESSED_SIZE', 10):
            self.assertLessEqual(len(ze.read('f0.bin')), 10)

    def test_normal_extraction_within_limit(self):
        rc, written = self.extract(stored_zip([('a.bin', b'a' * 100), ('b.bin', b'b' * 100)]))
        self.assertEqual((rc, written), (0, 200))

    def test_collisions_are_not_decompressed(self):
        counted = self.count_decompressed(extract)
        raw = deflated_zip([('a/b', b'x' * 50), ('a//b', b'y' * 50), ('a///b', b'z' * 50), ('a/./b', b'w' * 50)])
        with self.assertLogs(level='WARNING'):
            rc, written = self.extract(raw)
        self.assertEqual((rc, written), (0, 50))
        self.assertEqual(sum(counted), 50)

    def test_total_limit_bounds_decompression_not_only_output(self):
        counted = self.count_decompressed(extract)
        raw = deflated_zip([('a', b'a' * 60), ('b', b'b' * 50), ('c', b'c' * 50), ('d', b'd' * 50)])
        with mock.patch.object(extract, 'MAX_TOTAL_EXTRACTED_SIZE', 100), self.assertLogs(level='WARNING'):
            rc, written = self.extract(raw)
        self.assertEqual((rc, written), (3, 60))
        self.assertLessEqual(sum(counted), 101)

    def test_analysis_decompression_is_bounded(self):
        counted = self.count_decompressed(indicators)
        raw = set_compression_method(deflated_zip([(f'f{i}.bin', b'\0' * 5000) for i in range(5)]), 99)
        with mock.patch.object(extract, 'MAX_TOTAL_EXTRACTED_SIZE', 12000):
            result = zip_tampering_indicators(io.BytesIO(raw), False)
        methods = [v['actual compression method'] for k, v in result.items() if isinstance(v, dict)]
        self.assertEqual(len(methods), 5)
        self.assertEqual(methods.count('DEFLATED_TAMPERED'), 2)
        self.assertEqual(methods.count('NOT_CHECKED'), 3)
        self.assertLessEqual(sum(counted), 12001)


def utf16(text):
    return text.encode('utf-16le')


class ManifestInjectionTestCase(unittest.TestCase):
    def setUp(self):
        with zipfile.ZipFile(os.path.join(TEST_DIR, 'res', 'minimal_orig.apk')) as z:
            self.manifest = z.read('AndroidManifest.xml')
        with open(os.path.join(TEST_DIR, 'res', 'manifest', 'AndroidManifest_CDATA.xml'), 'rb') as f:
            self.cdata_manifest = f.read()

    def test_sanitize_xml_name(self):
        for name in ('manifest', 'uses-sdk', 'intent-filter', 'android', 'versionCode', 'a.b_c'):
            self.assertEqual(sanitize_xml_name(name), name)
        self.assertEqual(sanitize_xml_name('a><b/><c'), 'a__b___c')
        self.assertEqual(sanitize_xml_name(''), '_')
        self.assertEqual(sanitize_xml_name('1abc'), '_1abc')
        self.assertEqual(sanitize_xml_name('x"y=z'), 'x_y_z')

    def test_tag_name_cannot_inject(self):
        evil = self.manifest.replace(utf16('uses-sdk'), utf16('a><b/><c'))
        root = ET.fromstring(get_manifest(io.BytesIO(evil)))
        self.assertIsNone(root.find('.//b'))
        self.assertIsNotNone(root.find('a__b___c'))

    def test_text_cannot_inject(self):
        evil = self.cdata_manifest.replace(utf16('com.erev0s.minimal'), utf16('<evil/><!--abcdefg'))
        out = get_manifest(io.BytesIO(evil))
        root = ET.fromstring(out)
        self.assertIsNone(root.find('.//evil'))
        self.assertIn('&lt;evil/&gt;', out)

    def test_sanitized_names_always_parse(self):
        # Python's expat follows the stricter XML 4th edition name rules, so e.g. '\u2460' or '\u0132' must not pass
        for raw in ('\u2460tag', 'a\u0132b', '\u00e9', '\u540d\u524d', '\u0661\u0662', 'a\u00b7b', 'a:b', '\x00',
                    '-x', '.x', '\U0001f600', '\ud800'):
            name = sanitize_xml_name(raw)
            ET.fromstring(f'<{name} {name}="1"/>')
        self.assertEqual(sanitize_xml_name('\u2460tag'), '_tag')

    def test_escaped_text_always_parses(self):
        value = escape_xml_entities('a\x00b\x1fc\ufffe\ud800<&>"\'\t\n')
        root = ET.fromstring(f'<a b="{value}">{value}</a>')
        self.assertEqual(root.text, 'a\ufffdb\ufffdc\ufffd\ufffd<&>"\'\t\n')

    def test_invalid_characters_in_manifest_still_give_valid_xml(self):
        evil = self.cdata_manifest.replace(utf16('com.erev0s.minimal'), utf16('com.erev0s\x00minimal'))
        root = ET.fromstring(get_manifest(io.BytesIO(evil)))
        self.assertIn('com.erev0s\ufffdminimal', ET.tostring(root, encoding='unicode'))
        evil = self.manifest.replace(utf16('uses-sdk'), utf16('\u2460ses-sdk'))
        root = ET.fromstring(get_manifest(io.BytesIO(evil)))
        self.assertIsNotNone(root.find('_ses-sdk'))


if __name__ == '__main__':
    unittest.main()
