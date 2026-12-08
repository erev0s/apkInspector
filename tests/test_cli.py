import contextlib
import io
import os
import shutil
import tempfile
import unittest
import warnings
import zipfile
from unittest import mock

import apkInspectorCLI.main as cli

TEST_DIR = os.path.dirname(os.path.abspath(__file__))
VALID_APK = os.path.join(TEST_DIR, 'res', 'minimal_orig.apk')


def write_zip(path, entries):
    with zipfile.ZipFile(path, 'w') as z:
        for name, data in entries:
            z.writestr(name, data)


class CliTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._cwd = os.getcwd()
        # decoded_AndroidManifest.xml is written to the current directory
        os.chdir(self._tmp.name)

    def tearDown(self):
        os.chdir(self._cwd)
        self._tmp.cleanup()

    def run_cli(self, *args):
        out = io.StringIO()
        with mock.patch('sys.argv', ['apkInspector'] + list(args)), contextlib.redirect_stdout(out):
            code = cli.main()
        return code, out.getvalue()

    def test_banner_has_no_invalid_escapes(self):
        with open(cli.__file__, encoding='utf-8') as f:
            source = f.read()
        with warnings.catch_warnings():
            warnings.simplefilter('error')
            compile(source, cli.__file__, 'exec')

    def test_manifest_valid(self):
        code, out = self.run_cli('-apk', VALID_APK, '-m')
        self.assertFalse(code)
        self.assertTrue(os.path.isfile('decoded_AndroidManifest.xml'))

    def test_manifest_unparsable(self):
        write_zip('bad.apk', [('AndroidManifest.xml', b'not a binary manifest')])
        code, out = self.run_cli('-apk', 'bad.apk', '-m')
        self.assertEqual(code, 1)
        self.assertIn('Could not decode the AndroidManifest.xml of bad.apk', out)
        self.assertFalse(os.path.exists('decoded_AndroidManifest.xml'))

    def test_manifest_missing(self):
        write_zip('none.apk', [('classes.dex', b'x')])
        code, out = self.run_cli('-apk', 'none.apk', '-m')
        self.assertEqual(code, 1)
        self.assertIn('No AndroidManifest.xml found in: none.apk', out)

    def test_manifest_corrupt_deflate(self):
        with zipfile.ZipFile('corrupt.apk', 'w', zipfile.ZIP_DEFLATED) as z:
            z.writestr('AndroidManifest.xml', b'M' * 500)
        raw = bytearray(open('corrupt.apk', 'rb').read())
        start = raw.index(b'AndroidManifest.xml') + len('AndroidManifest.xml')
        raw[start:start + 4] = b'\xff\xff\xff\xff'
        with open('corrupt.apk', 'wb') as f:
            f.write(raw)
        code, out = self.run_cli('-apk', 'corrupt.apk', '-m')
        self.assertEqual(code, 1)
        self.assertIn('Could not extract the AndroidManifest.xml of corrupt.apk: zlib.error', out)
        self.assertFalse(os.path.exists('decoded_AndroidManifest.xml'))

    def test_manifest_folder_continues_after_bad_apk(self):
        os.mkdir('apks')
        write_zip(os.path.join('apks', 'bad.apk'), [('AndroidManifest.xml', b'garbage')])
        write_zip(os.path.join('apks', 'none.apk'), [('classes.dex', b'x')])
        shutil.copy(VALID_APK, os.path.join('apks', 'good.apk'))
        code, out = self.run_cli('-apk', 'apks', '-m')
        self.assertEqual(code, 1)
        self.assertEqual(out.count('AndroidManifest was saved as'), 1)
        self.assertIn('Could not decode', out)
        self.assertIn('No AndroidManifest.xml found', out)

    def test_extract_all_exit_codes(self):
        shutil.copy(VALID_APK, 'good.apk')
        code, out = self.run_cli('-apk', 'good.apk', '-xa')
        self.assertFalse(code)
        self.assertIn('Extraction successful for: good', out)
        # the output directory exists now
        code, out = self.run_cli('-apk', 'good.apk', '-xa')
        self.assertEqual(code, 1)
        self.assertIn('Output directory already exists', out)

    def test_extract_all_partial_failure(self):
        write_zip('long.apk', [('ok.txt', b'ok'), ('x' * 300 + '.txt', b'x')])
        code, out = self.run_cli('-apk', 'long.apk', '-xa')
        self.assertEqual(code, 1)
        self.assertIn('Extraction finished with errors for: long', out)
        self.assertTrue(os.path.isfile(os.path.join('long', 'ok.txt')))

    def test_extract_all_skips_are_not_errors(self):
        write_zip('slip.apk', [('ok.txt', b'ok'), ('../evil.txt', b'x')])
        code, out = self.run_cli('-apk', 'slip.apk', '-xa')
        self.assertFalse(code)
        self.assertFalse(os.path.exists('evil.txt'))

    def test_specify_manifest_unparsable(self):
        with open('bad.bin', 'wb') as f:
            f.write(b'garbage')
        code, out = self.run_cli('-sm', 'bad.bin')
        self.assertEqual(code, 1)
        self.assertIn('Could not decode the AndroidManifest.xml of bad.bin', out)
        self.assertFalse(os.path.exists('decoded_AndroidManifest.xml'))


if __name__ == '__main__':
    unittest.main()
