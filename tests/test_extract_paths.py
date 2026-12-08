import io
import os
import shutil
import tempfile
import unittest
import zipfile
from unittest import mock

from apkInspector.extract import extract_all_files_from_central_directory, is_unsafe_entry_name, \
    sanitize_entry_name, flat_entry_name, is_unsafe_on_windows, UNSAFE_PATHS_DIR
from apkInspector.headers import ZipEntry
from apkInspector.indicators import zip_tampering_indicators, apk_tampering_check

UNSAFE_NAMES = ['../outside/rel.txt', '../../outside/rel2.txt', 'a/../../dotdot.txt', '..\\backslash.txt',
                'C:/drive.txt', 'C:drive_relative.txt', '/absolute_root.txt']


def build_zip(entries):
    """
    Builds an in-memory ZIP. entries: list of (name, data). zipfile truncates names at a NUL byte, so a NUL is
    written as a placeholder byte and patched into the raw name fields afterwards.
    """
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_STORED) as z:
        for name, data in entries:
            z.writestr(zipfile.ZipInfo(name.replace('\x00', '\x01')), data)
    raw = buf.getvalue()
    for name, _ in entries:
        if '\x00' in name:
            raw = raw.replace(name.replace('\x00', '\x01').encode(), name.encode())
    return io.BytesIO(raw)


def build_zip_with_corrupt_entry(entries, corrupt_name):
    """Builds an in-memory deflated ZIP and overwrites the start of corrupt_name's compressed data."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    raw = bytearray(buf.getvalue())
    start = raw.index(corrupt_name.encode()) + len(corrupt_name)  # first occurrence: the local header
    raw[start:start + 4] = b'\xff\xff\xff\xff'
    return io.BytesIO(bytes(raw))


def list_dirs(root):
    found = set()
    for dirpath, dirnames, _ in os.walk(root):
        for d in dirnames:
            found.add(os.path.relpath(os.path.join(dirpath, d), root).replace(os.sep, '/'))
    return found


def list_files(root):
    found = set()
    for dirpath, _, files in os.walk(root):
        for f in files:
            found.add(os.path.relpath(os.path.join(dirpath, f), root).replace(os.sep, '/'))
    return found


class ExtractPathTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        # Nest the output directory so that '../' and '../../' stay inside the temporary directory
        self.root = self._tmp.name
        self.work = os.path.join(self.root, 'w1', 'w2')
        os.makedirs(self.work)
        self.out = os.path.join(self.work, 'out')
        self.victim = os.path.join(self.work, 'victim.txt')
        with open(self.victim, 'w') as f:
            f.write('original')

    def tearDown(self):
        self._tmp.cleanup()

    def extract(self, entries, **kwargs):
        apk = build_zip(entries)
        zipentry = ZipEntry.parse(apk)
        d = zipentry.to_dict()
        return extract_all_files_from_central_directory(apk, d['central_directory'], d['local_headers'],
                                                        self.out, **kwargs)

    def assert_nothing_outside(self):
        outside = {f for f in list_files(self.root) if not f.startswith('w1/w2/out/')}
        self.assertEqual(outside - {'w1/w2/CaseProbe'}, {'w1/w2/victim.txt'})
        # no directory either, not even an empty one
        outside_dirs = {d for d in list_dirs(self.root) if d != 'w1/w2/out' and not d.startswith('w1/w2/out/')}
        self.assertEqual(outside_dirs - {'elsewhere'}, {'w1', 'w1/w2'})
        with open(self.victim) as f:
            self.assertEqual(f.read(), 'original')

    def hostile_entries(self):
        absolute = os.path.join(self.root, 'abs_target', 'abs.txt').replace(os.sep, '/')
        names = UNSAFE_NAMES + ['../victim.txt', absolute]
        return [('AndroidManifest.xml', b'm'), ('res/raw/ok.txt', b'ok')] + [(n, b'MARKER') for n in names]

    def test_is_unsafe_entry_name(self):
        for name in UNSAFE_NAMES + ['\\\\server\\share\\x', 'c:\\x']:
            self.assertTrue(is_unsafe_entry_name(name), name)
        for name in ['', 'a/b.txt', 'a..b/c', '..foo', 'foo..', './a', 'a//b', 'res/raw/x.y']:
            self.assertFalse(is_unsafe_entry_name(name), name)

    def test_sanitize_entry_name(self):
        self.assertEqual(sanitize_entry_name('../../a/b.txt'), 'a/b.txt')
        self.assertEqual(sanitize_entry_name('a/../../x'), 'a/x')
        self.assertEqual(sanitize_entry_name('/etc/x'), 'etc/x')
        self.assertEqual(sanitize_entry_name('C:\\Users\\x'), 'Users/x')
        self.assertEqual(sanitize_entry_name('..\\..'), '')

    def test_flat_entry_name(self):
        self.assertEqual(flat_entry_name('classes.dex'), 'classes.dex')
        self.assertEqual(flat_entry_name('res/raw/a.txt'), 'res_raw_a.txt')
        self.assertEqual(flat_entry_name('../../a.txt'), 'a.txt')
        self.assertEqual(flat_entry_name('..\\..\\a.txt'), 'a.txt')
        self.assertEqual(flat_entry_name('C:/Users/a.txt'), 'Users_a.txt')
        self.assertEqual(flat_entry_name('../..'), 'unnamed_entry')

    def test_read_save_stays_in_current_directory(self):
        apk = build_zip([('res/raw/ok.txt', b'ok'), ('../evil.txt', b'evil')])
        cwd = os.getcwd()
        os.chdir(self.work)
        try:
            zipentry = ZipEntry.parse(apk)
            self.assertEqual(zipentry.read('res/raw/ok.txt', save=True), b'ok')
            self.assertEqual(zipentry.read('../evil.txt', save=True), b'evil')
        finally:
            os.chdir(cwd)
        self.assertEqual(set(os.listdir(self.work)), {'victim.txt', 'EXTRACTED_res_raw_ok.txt', 'EXTRACTED_evil.txt'})

    def test_unsafe_paths_skipped_by_default(self):
        self.assertEqual(self.extract(self.hostile_entries()), 0)
        self.assertEqual(list_files(self.out), {'AndroidManifest.xml', 'res/raw/ok.txt'})
        self.assert_nothing_outside()

    def test_unsafe_paths_retained(self):
        self.assertEqual(self.extract(self.hostile_entries(), retain_unsafe_paths=True), 0)
        files = list_files(self.out)
        self.assertIn('AndroidManifest.xml', files)
        self.assertIn('res/raw/ok.txt', files)
        unsafe = sorted(f for f in files if f.startswith(UNSAFE_PATHS_DIR + '/'))
        # every unsafe entry is kept, none is lost to an overwrite
        self.assertEqual(len(unsafe), len(UNSAFE_NAMES) + 2)
        self.assertIn(UNSAFE_PATHS_DIR + '/outside/rel.txt', unsafe)
        self.assertIn(UNSAFE_PATHS_DIR + '/victim.txt', unsafe)
        self.assertIn(UNSAFE_PATHS_DIR + '/a/dotdot.txt', unsafe)
        self.assert_nothing_outside()

    def test_retained_unsafe_does_not_overwrite(self):
        entries = [(UNSAFE_PATHS_DIR + '/x.txt', b'legit'), ('../x.txt', b'one'), ('../../x.txt', b'two')]
        self.assertEqual(self.extract(entries, retain_unsafe_paths=True), 0)
        files = list_files(self.out)
        self.assertEqual(len(files), 3)
        contents = set()
        for f in files:
            with open(os.path.join(self.out, f), 'rb') as fh:
                contents.add(fh.read())
        self.assertEqual(contents, {b'legit', b'one', b'two'})
        self.assert_nothing_outside()

    def test_unsafe_name_with_nothing_left_is_skipped(self):
        self.assertEqual(self.extract([('ok.txt', b'ok'), ('../..', b'x')], retain_unsafe_paths=True), 0)
        self.assertEqual(list_files(self.out), {'ok.txt'})

    def test_nul_byte_is_unsafe(self):
        self.assertTrue(is_unsafe_entry_name('a\x00b.txt'))
        self.assertEqual(sanitize_entry_name('a\x00b.txt'), 'a_b.txt')

    def test_nul_byte_does_not_abort_extraction(self):
        entries = [('first.txt', b'1'), ('bad\x00name.txt', b'x'), ('last.txt', b'2')]
        self.assertEqual(self.extract(entries), 0)
        self.assertEqual(list_files(self.out), {'first.txt', 'last.txt'})

    def test_nul_byte_retained(self):
        entries = [('first.txt', b'1'), ('bad\x00name.txt', b'x'), ('last.txt', b'2')]
        self.assertEqual(self.extract(entries, retain_unsafe_paths=True), 0)
        self.assertEqual(list_files(self.out), {'first.txt', 'last.txt', UNSAFE_PATHS_DIR + '/bad_name.txt'})

    def test_unwritable_name_does_not_abort_extraction(self):
        entries = [('first.txt', b'1'), ('x' * 300 + '.txt', b'x'), ('last.txt', b'2')]
        self.assertEqual(self.extract(entries), 3)
        self.assertEqual(list_files(self.out), {'first.txt', 'last.txt'})

    def test_corrupt_entry_does_not_abort_extraction(self):
        apk = build_zip_with_corrupt_entry([('first.txt', b'first' * 50), ('bad.txt', b'bad' * 50),
                                            ('last.txt', b'last' * 50)], 'bad.txt')
        d = ZipEntry.parse(apk).to_dict()
        rc = extract_all_files_from_central_directory(apk, d['central_directory'], d['local_headers'], self.out)
        self.assertEqual(rc, 3)
        self.assertEqual(list_files(self.out), {'first.txt', 'last.txt'})

    def test_collisions_still_handled(self):
        entries = [('a', b'file'), ('a/b.txt', b'nested')]
        self.assertEqual(self.extract(entries), 0)
        self.assertEqual(list_files(self.out), {'a'})

    def test_collisions_retained(self):
        entries = [('a', b'file'), ('a/b.txt', b'nested')]
        self.assertEqual(self.extract(entries, retain_collisions=True), 0)
        files = list_files(self.out)
        self.assertEqual(len(files), 2)
        self.assertIn('a', files)
        self.assertTrue(any(f.startswith('a__collision__') and f.endswith('/b.txt') for f in files))

    def test_final_guard_without_name_check(self):
        # Even if the name check missed an entry, the resolved-path guard must still stop the write.
        with mock.patch('apkInspector.extract.is_unsafe_entry_name', return_value=False):
            self.assertEqual(self.extract(self.hostile_entries()), 0)
        self.assert_nothing_outside()

    def test_same_target_not_overwritten(self):
        entries = [('a/b.txt', b'first'), ('a//b.txt', b'second'), ('a/./b.txt', b'third')]
        self.assertEqual(self.extract(entries), 0)
        self.assertEqual(list_files(self.out), {'a/b.txt'})
        with open(os.path.join(self.out, 'a', 'b.txt'), 'rb') as f:
            self.assertEqual(f.read(), b'first')

    def test_same_target_retained(self):
        entries = [('a/b.txt', b'first'), ('a//b.txt', b'second'), ('a/./b.txt', b'third')]
        self.assertEqual(self.extract(entries, retain_collisions=True), 0)
        files = list_files(self.out)
        self.assertEqual(len(files), 3)
        contents = set()
        for f in files:
            with open(os.path.join(self.out, f), 'rb') as fh:
                contents.add(fh.read())
        self.assertEqual(contents, {b'first', b'second', b'third'})

    def test_file_after_directory_does_not_abort(self):
        entries = [('a/b.txt', b'nested'), ('a', b'file'), ('last.txt', b'last')]
        self.assertEqual(self.extract(entries), 0)
        self.assertEqual(list_files(self.out), {'a/b.txt', 'last.txt'})
        self.assertEqual(self.extract_again(entries, retain_collisions=True), 0)
        files = list_files(self.out)
        self.assertEqual(len(files), 3)
        self.assertTrue(any(f.startswith('a__collision__') for f in files))

    def extract_again(self, entries, **kwargs):
        shutil.rmtree(self.out)
        return self.extract(entries, **kwargs)

    def test_case_insensitive_filesystem(self):
        probe = os.path.join(self.work, 'CaseProbe')
        open(probe, 'w').close()
        if not os.path.exists(probe.lower()):
            self.skipTest('filesystem is case-sensitive')
        entries = [('A.txt', b'upper'), ('a.txt', b'lower')]
        self.assertEqual(self.extract(entries), 0)
        self.assertEqual(list_files(self.out), {'A.txt'})
        with open(os.path.join(self.out, 'A.txt'), 'rb') as f:
            self.assertEqual(f.read(), b'upper')

    def test_directory_swapped_for_symlink_during_extraction(self):
        # A concurrent process replaces a checked directory with a symlink between the path check and the write.
        import apkInspector.extract as extract
        if not extract._CAN_WRITE_BENEATH:
            self.skipTest('no dir_fd support on this platform')
        elsewhere = os.path.join(self.root, 'elsewhere')
        os.mkdir(elsewhere)
        real_check = extract._is_within_directory

        def check_then_swap(base_dir, path):
            result = real_check(base_dir, path)
            if path.endswith('second.txt'):
                shutil.rmtree(os.path.join(self.out, 'd'))
                os.symlink(elsewhere, os.path.join(self.out, 'd'))
            return result

        with mock.patch.object(extract, '_is_within_directory', check_then_swap):
            rc = self.extract([('d/first.txt', b'1'), ('d/second.txt', b'2')])
        self.assertEqual(rc, 3)
        self.assertEqual(os.listdir(elsewhere), [])

    def test_directory_entries_create_directories(self):
        import apkInspector.extract as extract
        for beneath in (True, False):
            for kwargs in ({}, {'retain_collisions': True}, {'retain_collisions': True, 'retain_unsafe_paths': True}):
                if os.path.exists(self.out):
                    shutil.rmtree(self.out)
                with mock.patch.object(extract, '_CAN_WRITE_BENEATH', beneath and extract._CAN_WRITE_BENEATH):
                    rc = self.extract([('d/', b''), ('d/a.txt', b'a'), ('e/f/a.txt', b'b'), ('e/', b''),
                                       ('empty/', b'')], **kwargs)
                self.assertEqual(rc, 0, (beneath, kwargs))
                self.assertEqual(list_files(self.out), {'d/a.txt', 'e/f/a.txt'}, (beneath, kwargs))
                self.assertTrue(os.path.isdir(os.path.join(self.out, 'empty')))

    def test_unsafe_directory_entry_retained_as_directory(self):
        rc = self.extract([('../x/', b''), ('../x/a.txt', b'a')], retain_unsafe_paths=True)
        self.assertEqual(rc, 0)
        self.assertEqual(list_files(self.out), {UNSAFE_PATHS_DIR + '/x/a.txt'})

    def test_output_directory_swapped_for_symlink_before_creation(self):
        # Another process plants a symlink at the output directory between the existence check and its creation.
        elsewhere = os.path.join(self.root, 'elsewhere')
        os.mkdir(elsewhere)
        real_makedirs = os.makedirs

        def makedirs_then_plant(path, *args, **kwargs):
            real_makedirs(path, *args, **kwargs)
            if not os.path.lexists(self.out):
                os.symlink(elsewhere, self.out)

        try:
            os.symlink(elsewhere, os.path.join(self.root, 'probe'))
        except (OSError, NotImplementedError) as e:
            self.skipTest(f'cannot create symlinks here: {e}')
        with mock.patch('os.makedirs', makedirs_then_plant):
            rc = self.extract([('safe.txt', b'x')])
        self.assertEqual(rc, 2)
        self.assertEqual(os.listdir(elsewhere), [])

    def test_parent_symlink_switched_while_creating_output_directory(self):
        # The output path goes through a symlinked parent, which another process points elsewhere right after the
        # output directory is created there. The extraction must not continue in a directory it did not create.
        import apkInspector.extract as extract
        if not extract._CAN_WRITE_BENEATH:
            self.skipTest('no dir_fd support on this platform')
        first, second = os.path.join(self.root, 'first'), os.path.join(self.root, 'second')
        os.makedirs(os.path.join(second, 'out'))  # prepared by the other process
        os.mkdir(first)
        link = os.path.join(self.root, 'link')
        os.symlink(first, link)
        real_mkdir, switched = os.mkdir, []

        def mkdir_then_switch(path, *args, **kwargs):
            real_mkdir(path, *args, **kwargs)
            if not switched and os.path.basename(path) == 'out':
                switched.append(True)
                os.remove(link)
                os.symlink(second, link)

        apk = build_zip([('safe.txt', b'x')])
        d = ZipEntry.parse(apk).to_dict()
        with mock.patch('os.mkdir', mkdir_then_switch):
            rc = extract_all_files_from_central_directory(apk, d['central_directory'], d['local_headers'],
                                                          os.path.join(link, 'out'))
        self.assertTrue(switched)
        self.assertEqual(rc, 1)
        self.assertEqual(os.listdir(os.path.join(second, 'out')), [])
        self.assertEqual(os.listdir(os.path.join(first, 'out')), [])

    def test_backslash_directory_entry_on_windows(self):
        import apkInspector.extract as extract
        # built from raw bytes: zipfile itself turns '\\' into '/' when it runs on Windows
        names = ['folder\x02', 'folder\x02a.txt', 'b\x02c\x02']
        raw = build_zip([(n, b'a' if n.endswith('.txt') else b'') for n in names]).getvalue()
        for n in names:
            raw = raw.replace(n.encode(), n.replace('\x02', '\\').encode())
        apk = io.BytesIO(raw)
        d = ZipEntry.parse(apk).to_dict()
        self.assertIn('folder\\', d['central_directory'])
        with mock.patch.object(extract, '_ON_WINDOWS', True):
            rc = extract_all_files_from_central_directory(apk, d['central_directory'], d['local_headers'], self.out)
        self.assertEqual(rc, 0)
        self.assertEqual(list_files(self.out), {'folder/a.txt'})
        self.assertEqual(list_dirs(self.out), {'folder', 'b', 'b/c'})

    def test_existing_dangling_symlink_counts_as_existing(self):
        try:
            os.symlink(os.path.join(self.root, 'missing'), self.out)
        except (OSError, NotImplementedError) as e:
            self.skipTest(f'cannot create symlinks here: {e}')
        self.assertEqual(self.extract([('safe.txt', b'x')]), 2)
        self.assertFalse(os.path.exists(os.path.join(self.root, 'missing')))

    def test_is_unsafe_on_windows(self):
        for name in ('d/base.bin:hidden', 'a::$DATA', 'CON', 'con.txt', 'd/NUL', 'COM1.log', 'LPT9', 'x.', 'x ',
                     'CONOUT$', 'conin$.txt', 'd/CONOUT$', 'COM0', 'lpt0.log', 'COM\u00b9',
                     'd/x./y', 'a<b', 'a|b', 'a?b', 'a*b', 'a"b', 'a\x01b'):
            self.assertTrue(is_unsafe_on_windows(name), name)
        for name in ('res/raw/a.txt', 'classes.dex', 'CONFIG.txt', 'console', 'COM10', 'a.b.c', '.hidden', 'dir/'):
            self.assertFalse(is_unsafe_on_windows(name), name)

    def test_windows_names_on_windows(self):
        import apkInspector.extract as extract
        entries = [('d/base.bin', b'base'), ('d/base.bin:hidden', b'stream'), ('CON.txt', b'c'), ('trail. ', b't')]
        with mock.patch.object(extract, '_ON_WINDOWS', True):
            self.assertEqual(self.extract(entries), 0)
            self.assertEqual(list_files(self.out), {'d/base.bin'})
            shutil.rmtree(self.out)
            self.assertEqual(self.extract(entries, retain_unsafe_paths=True), 0)
        self.assertEqual(list_files(self.out), {'d/base.bin', UNSAFE_PATHS_DIR + '/d/base.bin_hidden',
                                                UNSAFE_PATHS_DIR + '/_CON.txt', UNSAFE_PATHS_DIR + '/trail'})

    def test_windows_names_untouched_elsewhere(self):
        import apkInspector.extract as extract
        if os.name == 'nt':
            self.skipTest('Windows')
        with mock.patch.object(extract, '_ON_WINDOWS', False):
            self.assertEqual(self.extract([('ab:c.txt', b'x')]), 0)
        self.assertEqual(list_files(self.out), {'ab:c.txt'})

    def test_flat_entry_name_is_safe_everywhere(self):
        self.assertEqual(flat_entry_name('d/base.bin:hidden'), 'd_base.bin_hidden')
        self.assertEqual(flat_entry_name('CON'), '_CON')
        self.assertEqual(flat_entry_name('safe\x1b[31m.txt'), 'safe_[31m.txt')
        self.assertEqual(flat_entry_name('x\u202etxt.exe'), 'x_txt.exe')

    def test_zipentry_extract_all(self):
        apk = build_zip(self.hostile_entries())
        self.assertEqual(ZipEntry.parse(apk).extract_all(self.work, 'out'), 0)
        self.assertEqual(list_files(self.out), {'AndroidManifest.xml', 'res/raw/ok.txt'})
        self.assert_nothing_outside()

    def test_zipentry_extract_all_retain(self):
        apk = build_zip(self.hostile_entries())
        ZipEntry.parse(apk).extract_all(self.work, 'out', retain_unsafe_paths=True)
        self.assertIn(UNSAFE_PATHS_DIR + '/outside/rel.txt', list_files(self.out))
        self.assert_nothing_outside()

    def test_unsafe_paths_indicator(self):
        apk = build_zip([('AndroidManifest.xml', b'm'), ('../evil.txt', b'x'), ('ok.txt', b'ok')])
        indicators = zip_tampering_indicators(apk, False)
        self.assertEqual(indicators.get('unsafe_paths'), ['../evil.txt'])

    def test_no_unsafe_paths_indicator_for_clean_zip(self):
        apk = build_zip([('AndroidManifest.xml', b'm'), ('ok.txt', b'ok')])
        self.assertNotIn('unsafe_paths', zip_tampering_indicators(apk, False))

    def test_analysis_with_unparsable_manifest(self):
        apk = build_zip([('AndroidManifest.xml', b'not a binary manifest'), ('../evil.txt', b'x')])
        result = apk_tampering_check(apk, False)
        self.assertEqual(result['zip tampering'].get('unsafe_paths'), ['../evil.txt'])
        self.assertEqual(result['manifest tampering'], {'unparsable_androidmanifest': True})

    def test_analysis_with_missing_manifest(self):
        apk = build_zip([('classes.dex', b'x'), ('../evil.txt', b'x')])
        result = apk_tampering_check(apk, False)
        self.assertEqual(result['zip tampering'].get('unsafe_paths'), ['../evil.txt'])
        self.assertEqual(result['manifest tampering'], {'missing_androidmanifest': True})


if __name__ == '__main__':
    unittest.main()
