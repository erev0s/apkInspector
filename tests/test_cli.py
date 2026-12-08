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
from apkInspector.headers import ZipEntry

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

    def test_single_file_missing_name(self):
        write_zip('a.apk', [('ok.txt', b'ok')])
        code, out = self.run_cli('-apk', 'a.apk', '-f', 'nope.txt', '-x')
        self.assertEqual(code, 1)
        self.assertIn('nope.txt is not among the entries of the central directory', out)
        code, out = self.run_cli('-apk', 'a.apk', '-f', 'nope.txt')
        self.assertEqual(code, 1)

    def test_single_file_missing_name_continues_in_folder(self):
        os.mkdir('apks')
        write_zip(os.path.join('apks', 'a.apk'), [('other.txt', b'x')])
        write_zip(os.path.join('apks', 'b.apk'), [('ok.txt', b'ok')])
        code, out = self.run_cli('-apk', 'apks', '-f', 'ok.txt')
        self.assertEqual(code, 1)
        self.assertIn('ok.txt is not among the entries', out)
        self.assertIn('CENTRAL DIRECTORY', out)

    def test_single_file_nested_name(self):
        write_zip('a.apk', [('res/raw/ok.txt', b'nested')])
        code, out = self.run_cli('-apk', 'a.apk', '-f', 'res/raw/ok.txt', '-x')
        self.assertFalse(code)
        with open('EXTRACTED_res_raw_ok.txt', 'rb') as f:
            self.assertEqual(f.read(), b'nested')

    def test_single_file_unsafe_name_stays_here(self):
        os.mkdir('here')
        os.chdir('here')
        write_zip('a.apk', [('../../evil.txt', b'evil')])
        code, out = self.run_cli('-apk', 'a.apk', '-f', '../../evil.txt', '-x')
        self.assertFalse(code)
        self.assertEqual(sorted(os.listdir('.')), ['EXTRACTED_evil.txt', 'a.apk'])
        self.assertEqual(sorted(os.listdir('..')), ['here'])

    def test_single_file_corrupt(self):
        with zipfile.ZipFile('corrupt.apk', 'w', zipfile.ZIP_DEFLATED) as z:
            z.writestr('bad.txt', b'B' * 500)
        raw = bytearray(open('corrupt.apk', 'rb').read())
        start = raw.index(b'bad.txt') + len('bad.txt')
        raw[start:start + 4] = b'\xff\xff\xff\xff'
        with open('corrupt.apk', 'wb') as f:
            f.write(raw)
        code, out = self.run_cli('-apk', 'corrupt.apk', '-f', 'bad.txt', '-x')
        self.assertEqual(code, 1)
        self.assertIn('Could not extract bad.txt from corrupt.apk: zlib.error', out)
        self.assertFalse(os.path.exists('EXTRACTED_bad.txt'))

    def make_trap(self, name, kind='symlink'):
        """Puts a link named name in the current directory, pointing at a victim file outside it."""
        victim = self._tmp.name + '_victim'
        with open(victim, 'w') as f:
            f.write('original')
        self.addCleanup(os.remove, victim)
        try:
            (os.symlink if kind == 'symlink' else os.link)(victim, name)
        except (OSError, NotImplementedError) as e:
            self.skipTest(f'cannot create a {kind} here: {e}')
        return victim

    def assert_untouched(self, victim, name):
        with open(victim) as f:
            self.assertEqual(f.read(), 'original')
        self.assertFalse(os.path.islink(name))

    def test_single_file_does_not_write_through_symlink(self):
        write_zip('a.apk', [('safe.txt', b'data')])
        victim = self.make_trap('EXTRACTED_safe.txt')
        code, out = self.run_cli('-apk', 'a.apk', '-f', 'safe.txt', '-x')
        self.assertFalse(code)
        self.assert_untouched(victim, 'EXTRACTED_safe.txt')
        with open('EXTRACTED_safe.txt', 'rb') as f:
            self.assertEqual(f.read(), b'data')

    def test_single_file_does_not_write_through_hardlink(self):
        write_zip('a.apk', [('safe.txt', b'data')])
        victim = self.make_trap('EXTRACTED_safe.txt', 'hardlink')
        self.run_cli('-apk', 'a.apk', '-f', 'safe.txt', '-x')
        self.assert_untouched(victim, 'EXTRACTED_safe.txt')

    def test_read_save_does_not_write_through_symlink(self):
        write_zip('a.apk', [('safe.txt', b'data')])
        victim = self.make_trap('EXTRACTED_safe.txt')
        with open('a.apk', 'rb') as f:
            ZipEntry.parse(f).read('safe.txt', save=True)
        self.assert_untouched(victim, 'EXTRACTED_safe.txt')

    def test_decoded_manifest_does_not_write_through_symlink(self):
        victim = self.make_trap('decoded_AndroidManifest.xml')
        code, out = self.run_cli('-apk', VALID_APK, '-m')
        self.assertFalse(code)
        self.assert_untouched(victim, 'decoded_AndroidManifest.xml')

    def test_json_export_does_not_write_through_symlink(self):
        shutil.copy(VALID_APK, 'good.apk')
        victim = self.make_trap('good_central_header.json')
        self.run_cli('-apk', 'good.apk', '-lc', '-e')
        self.assert_untouched(victim, 'good_central_header.json')
        with open('good_central_header.json') as f:
            self.assertIn('AndroidManifest.xml', f.read())

    def test_unreadable_apk_is_reported(self):
        with open('junk.apk', 'wb') as f:
            f.write(b'PK\x05\x06' + b'\xff' * 40)
        for flags in (['-a'], ['-m'], ['-ll'], ['-xa'], ['-f', 'x', '-x']):
            code, out = self.run_cli('-apk', 'junk.apk', *flags)
            self.assertEqual(code, 1, flags)
            self.assertIn('Could not process junk.apk', out)

    def test_unreadable_apk_does_not_stop_folder(self):
        os.mkdir('apks')
        with open(os.path.join('apks', 'a_junk.apk'), 'wb') as f:
            f.write(b'PK\x05\x06' + b'\xff' * 40)
        shutil.copy(VALID_APK, os.path.join('apks', 'b_good.apk'))
        code, out = self.run_cli('-apk', 'apks', '-a')
        self.assertEqual(code, 1)
        self.assertIn('Could not process', out)
        self.assertIn('does not seem to be tampered', out)

    def test_terminal_escapes_in_names_are_neutralised(self):
        evil = 'res/\x1b[2J\x1b[31mfake\u202etxt.exe'
        write_zip('evil.apk', [('AndroidManifest.xml', b'x'), (evil, b'x'), ('../' + evil, b'x'),
                               ('dup', b'1'), ('dup/x', b'2')])
        outputs = []
        for flags in (['-lc'], ['-ll'], ['-la'], ['-f', evil], ['-a']):
            code, out = self.run_cli('-apk', 'evil.apk', *flags)
            outputs.append(out)
        with self.assertLogs(level='WARNING') as logs:
            self.run_cli('-apk', 'evil.apk', '-xa')
        for out in outputs + logs.output:
            self.assertNotIn('\x1b', out)
            self.assertNotIn('\u202e', out)
        self.assertIn('\\x1b[2J', ''.join(outputs))

    def test_single_file_save_message_is_printable(self):
        name = 'safe\x1b[31m.txt'
        write_zip('a.apk', [(name, b'data')])
        code, out = self.run_cli('-apk', 'a.apk', '-f', name, '-x')
        self.assertFalse(code)
        self.assertNotIn('\x1b', out)
        from apkInspector.helpers import save_data_to_file
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            save_data_to_file('direct\x1b[2J.bin', b'x')
        self.assertNotIn('\x1b', buf.getvalue())

    def test_printable_keeps_normal_text(self):
        from apkInspector.helpers import printable
        for text in ('res/raw/a.txt', 'Results for app.apk:', 'ελληνικά/文件.xml', 'a b'):
            self.assertEqual(printable(text), text)
        self.assertEqual(printable('a\x1bb\nc'), 'a\\x1bb\\nc')

    def test_specify_manifest_unparsable(self):
        with open('bad.bin', 'wb') as f:
            f.write(b'garbage')
        code, out = self.run_cli('-sm', 'bad.bin')
        self.assertEqual(code, 1)
        self.assertIn('Could not decode the AndroidManifest.xml of bad.bin', out)
        self.assertFalse(os.path.exists('decoded_AndroidManifest.xml'))


if __name__ == '__main__':
    unittest.main()
