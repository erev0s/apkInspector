import logging
import zlib
import os
import random
import re

# Folder, inside the output directory, that receives entries with unsafe paths when they are retained.
UNSAFE_PATHS_DIR = "__unsafe_paths__"

_DRIVE_PREFIX = re.compile(r'^[A-Za-z]:')


def _entry_name_components(filename):
    """Split an entry name on both '/' and '\\', since either acts as a separator on Windows."""
    return re.split(r'[\\/]', filename)


_ON_WINDOWS = os.name == 'nt'
_WINDOWS_RESERVED_NAMES = ({'CON', 'PRN', 'AUX', 'NUL', 'CONIN$', 'CONOUT$'}
                           | {f'{d}{n}' for d in ('COM', 'LPT') for n in '0123456789\u00b9\u00b2\u00b3'})
_WINDOWS_BAD_CHARS = set('<>:"|?*') | {chr(i) for i in range(32)}


def _is_windows_reserved(part):
    return part.split('.')[0].rstrip(' ').upper() in _WINDOWS_RESERVED_NAMES


def is_unsafe_on_windows(filename):
    """
    Checks whether a ZIP entry name has a component that Windows would not store as an ordinary file of that name: a
    ':' (which names an alternate data stream, hidden from normal listings), one of <>"|?* or a control character, a
    reserved device name such as CON, NUL, COM1 or CONOUT$ (with or without an extension), or a trailing dot or space (which
    Windows strips). extract_all_files_from_central_directory treats such names as unsafe when it runs on Windows.

    :param filename: The entry name as found in the central directory
    :type filename: str
    :rtype: bool
    """
    for part in _entry_name_components(filename):
        if part in ('', '.', '..'):
            continue
        if any(c in _WINDOWS_BAD_CHARS for c in part) or part[-1] in ' .' or _is_windows_reserved(part):
            return True
    return False


def _windows_safe_component(part):
    """Makes one path component safe to create on Windows, e.g. 'a:b' -> 'a_b', 'CON.txt' -> '_CON.txt'."""
    part = ''.join('_' if (c in _WINDOWS_BAD_CHARS or not c.isprintable()) else c for c in part).rstrip(' .') or '_'
    return '_' + part if _is_windows_reserved(part) else part


def is_unsafe_entry_name(filename):
    """
    Checks whether a ZIP entry name could place a file outside the extraction directory. The check does not depend
    on the platform it runs on: a name is unsafe if it is absolute ('/x', '\\x'), starts with a drive prefix
    ('C:/x', 'C:x'), contains a '..' component under either separator or contains a NUL byte, which no filesystem
    accepts and which would otherwise abort the whole extraction.

    :param filename: The entry name as found in the central directory
    :type filename: str
    :return: True if the name is unsafe to join to an output directory
    :rtype: bool
    """
    if not filename:
        return False
    if '\x00' in filename or filename[0] in '/\\' or _DRIVE_PREFIX.match(filename):
        return True
    return '..' in _entry_name_components(filename)


def sanitize_entry_name(filename):
    """
    Turns an entry name into a relative path that stays inside the directory it is joined to, by dropping any drive
    prefix, leading separators and '.', '..' and empty components, and replacing NUL bytes with '_'. For example
    '../../a/b.txt' becomes 'a/b.txt'.

    :param filename: The entry name as found in the central directory
    :type filename: str
    :return: The sanitized relative path using '/' as separator. Empty if nothing usable is left.
    :rtype: str
    """
    name = _DRIVE_PREFIX.sub('', filename.replace('\x00', '_'), count=1)
    return '/'.join(c for c in _entry_name_components(name) if c not in ('', '.', '..'))


def flat_entry_name(filename):
    """
    Turns an entry name into a single file name with no directory part, for saving one entry on its own. The name is
    sanitized first (see sanitize_entry_name), so it can never point outside the directory it is saved in. For
    example 'res/raw/a.txt' becomes 'res_raw_a.txt' and '../../a.txt' becomes 'a.txt'.

    :param filename: The entry name as found in the central directory
    :type filename: str
    :return: A file name without separators, also safe on Windows and free of non-printable characters. 'unnamed_entry' if nothing usable is left.
    :rtype: str
    """
    flat = sanitize_entry_name(filename).replace('/', '_')
    return _windows_safe_component(flat) if flat else 'unnamed_entry'


def _is_within_directory(base_dir, path):
    """
    Checks that path, once symlinks and '..' are resolved, lies strictly inside base_dir.

    :param base_dir: The already resolved and case-normalised output directory
    :type base_dir: str
    :param path: The path that is about to be written
    :type path: str
    :rtype: bool
    """
    resolved_path = os.path.normcase(os.path.realpath(path))
    try:
        inside = os.path.commonpath([base_dir, resolved_path]) == base_dir
    except ValueError:
        # e.g. a different drive on Windows
        return False
    return inside and resolved_path != base_dir


# Upper bound for the decompressed size of a single entry, whatever its headers declare. A crafted entry can inflate
# to many gigabytes from a few megabytes (a zip bomb). Callers that need larger entries can raise it.
MAX_DECOMPRESSED_SIZE = 1 << 30
# Upper bound for everything one extraction (or one tampering analysis) may produce. Entries can overlap or declare
# sizes larger than their data, so many small entries can otherwise add up to far more than the APK holds.
MAX_TOTAL_EXTRACTED_SIZE = 4 << 30


def _size_cap(max_size):
    """The most bytes one entry may produce: MAX_DECOMPRESSED_SIZE, or max_size if that is smaller."""
    return MAX_DECOMPRESSED_SIZE if max_size is None else max(0, min(max_size, MAX_DECOMPRESSED_SIZE))


def _inflate_bounded(compressed_data, declared_size, name, cap=None):
    """
    Inflates a raw deflate stream, stopping at the declared uncompressed size (or cap, whichever is smaller). Android
    rejects an entry that inflates beyond its declared size, so anything past it is not data the app can use. Raises
    zlib.error for corrupt or truncated streams, like zlib.decompress.
    """
    cap = _size_cap(cap)
    limit = cap if declared_size <= 0 else min(declared_size, cap)
    d = zlib.decompressobj(-15)
    data = d.decompress(compressed_data, limit)
    if d.unconsumed_tail:
        # The limit was reached. The rest of the input may only hold the end of the stream, which yields no output.
        if d.decompress(d.unconsumed_tail, 1):
            logging.warning(f"Entry {name!r} inflates beyond {limit} bytes, the output is truncated")
            return data
    if not d.eof:
        raise zlib.error("Error -5 while decompressing data: incomplete or truncated stream")
    return data


# Writing relative to open directory handles (POSIX) keeps every write inside the output directory even if someone
# changes the directory tree while the extraction runs. Python offers no equivalent on Windows, where the path-based
# fallback is used instead: it checks each target with realpath before writing, but another local user who can write
# inside the output directory could still swap a folder for a junction between that check and the write. Extract into
# a directory that only you can write to.
_CAN_WRITE_BENEATH = (os.open in os.supports_dir_fd and os.mkdir in os.supports_dir_fd
                      and hasattr(os, 'O_NOFOLLOW') and hasattr(os, 'O_DIRECTORY'))


def _write_beneath(base_fd, relative_path, data):
    """
    Writes data to relative_path below the directory open as base_fd. Each directory is created and opened relative to
    its parent without following symbolic links, and the file is created new (never through a link, never over an
    existing file), so the file cannot land outside base_fd even if the tree changes concurrently.
    """
    parts = _path_parts(relative_path)
    fd = _open_dirs_beneath(base_fd, parts[:-1])
    try:
        file_fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o666, dir_fd=fd)
    finally:
        os.close(fd)
    with os.fdopen(file_fd, 'wb') as output_file:
        output_file.write(data)


def _make_dirs_beneath(base_fd, relative_path):
    """Creates the directory relative_path below base_fd, the same way _write_beneath creates parent directories."""
    os.close(_open_dirs_beneath(base_fd, _path_parts(relative_path)))


def _path_parts(relative_path):
    parts = [p for p in relative_path.split('/') if p not in ('', '.')]
    if not parts or '..' in parts:
        raise ValueError(f"Refusing to write {relative_path!r}")
    return parts


def _open_dirs_beneath(base_fd, parts):
    """Creates (if needed) and opens each directory in parts below base_fd without following symbolic links."""
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.dup(base_fd)
    try:
        for part in parts:
            try:
                os.mkdir(part, 0o777, dir_fd=fd)
            except FileExistsError:
                pass
            next_fd = os.open(part, dir_flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
    except BaseException:
        os.close(fd)
        raise
    return fd


def extract_file_based_on_header_info(apk_file, local_header_info, central_directory_info, max_size=None):
    """
    Extracts a single file from the apk_file based on the information provided from the offset and the header_info.
    It takes into account that the compression method provided might not be STORED or DEFLATED! The returned
    'indicator', shows what compression method was used. Besides the standard STORED/DEFLATE it may return
    'DEFLATED_TAMPERED', which means that the compression method found was not DEFLATED(8) but it should have been,
    and 'STORED_TAMPERED' which means that the compression method found was not STORED(0) but should have been.

    :param apk_file: The APK file e.g. with open('test.apk', 'rb') as apk_file
    :type apk_file: bytesIO
    :param local_header_info: The local header dictionary info for that specific filename
    :type local_header_info: dict
    :param central_directory_info: The central directory entry for that specific filename
    :type central_directory_info: dict
    :param max_size: Optional lower limit than MAX_DECOMPRESSED_SIZE on how many bytes to produce, e.g. what is left of a total budget. Longer data is cut at this size.
    :type max_size: int
    :return: Returns the actual extracted data for that file along with an indication of whether a static analysis evasion technique was used or not. Deflated data is cut at the largest declared uncompressed size, and never exceeds MAX_DECOMPRESSED_SIZE (or max_size).
    :rtype: set(bytes, str)
    """
    filename_length = local_header_info["file_name_length"]
    if local_header_info["compressed_size"] == 0 or local_header_info["uncompressed_size"] == 0:
        compressed_size = central_directory_info["compressed_size"]
        uncompressed_size = central_directory_info["uncompressed_size"]
    else:
        compressed_size = local_header_info["compressed_size"]
        uncompressed_size = local_header_info["uncompressed_size"]

    extra_field_length = local_header_info["extra_field_length"]
    compression_method = local_header_info["compression_method"]
    # Skip the offset + local header to reach the compressed data
    local_header_size = 30  # Size of the local header in bytes
    offset = central_directory_info["relative_offset_of_local_file_header"]
    apk_file.seek(offset + local_header_size + filename_length + extra_field_length)
    declared_size = max(local_header_info["uncompressed_size"], central_directory_info["uncompressed_size"])
    cap = _size_cap(max_size)
    if compression_method == 0:  # Stored (no compression)
        uncompressed_data = apk_file.read(min(uncompressed_size, cap))
        extracted_data = uncompressed_data
        indicator = 'STORED'
    elif compression_method == 8:
        compressed_data = apk_file.read(compressed_size)
        extracted_data = _inflate_bounded(compressed_data, declared_size, central_directory_info.get("filename"), cap)
        indicator = 'DEFLATED'
    elif compressed_size == uncompressed_size:
        compressed_data = apk_file.read(min(uncompressed_size, cap))
        extracted_data = compressed_data
        indicator = 'STORED_TAMPERED'
    else:
        cur_loc = apk_file.tell()
        try:
            compressed_data = apk_file.read(compressed_size)
            c_obj = zlib.decompressobj(-15)
            limit = cap if declared_size <= 0 else min(declared_size, cap)
            extracted_data = c_obj.decompress(compressed_data, limit)
            # Output stopped by the size cap (not by the declared size) is valid deflate data that was cut short
            capped = (limit == cap and len(extracted_data) >= cap and bool(c_obj.unconsumed_tail)
                      and bool(c_obj.decompress(c_obj.unconsumed_tail, 1)))
            if capped:
                logging.warning(f"Entry {central_directory_info.get('filename')!r} inflates beyond {cap} bytes, "
                                f"the output is truncated")
            elif not c_obj.eof or c_obj.unused_data or c_obj.unconsumed_tail:
                raise ValueError("Invalid or non-pure deflate")
            indicator = 'DEFLATED_TAMPERED'
        except Exception as e:
            logging.debug(e)
            apk_file.seek(cur_loc)
            compressed_data = apk_file.read(min(uncompressed_size, cap))
            extracted_data = compressed_data
            indicator = 'STORED_TAMPERED'
    return extracted_data, indicator


def extract_all_files_from_central_directory(apk_file, central_directory_entries, local_header_entries, output_dir,
                                             retain_collisions=False, retain_unsafe_paths=False):
    """
    Extracts all files from an APK based on the entries detected in the central_directory_entries.

    Entry names come from the archive and are untrusted. An entry whose name is absolute, carries a drive prefix or
    contains '..' (see is_unsafe_entry_name) is skipped with a warning, unless retain_unsafe_paths is set. Whatever the
    flags, no file is ever written outside output_dir.

    :param apk_file: The APK file e.g. with open('test.apk', 'rb') as apk_file
    :type apk_file: bytesIO
    :param central_directory_entries: The dictionary with all the entries for the central directory
    :type central_directory_entries: dict
    :param local_header_entries: The dictionary with all the local header entries
    :type local_header_entries: dict
    :param output_dir: The output directory where to save the files.
    :type output_dir: str
    :param retain_collisions: If True, rename and retain entries that cause collisions: a file where a directory is needed, or a target that an earlier entry already wrote (e.g. 'A.txt' and 'a.txt' on a case-insensitive filesystem). If False, skip them.
    :type retain_collisions: bool
    :param retain_unsafe_paths: If True, retain entries with unsafe paths by writing them under the __unsafe_paths__ folder of output_dir with a sanitized name (see sanitize_entry_name), adding a random suffix if that name is taken. If False, skip them.
    :type retain_unsafe_paths: bool
    :return: Returns 0 if no errors, 1 if an exception, 2 if the output directory already exists and 3 if the extraction finished but some entries could not be extracted or written (corrupt data, a name the filesystem refuses, or the MAX_TOTAL_EXTRACTED_SIZE limit reached). An output directory that is replaced while it is being created also gives 1. Entries skipped on purpose (unsafe paths, collisions) do not count as errors.
    :rtype: int
    """
    failed_entries = 0
    total_extracted = 0
    try:
        # Check if the output directory already exists (a dangling symbolic link counts too)
        if os.path.lexists(output_dir):
            print("Extraction aborted. Output directory already exists.")
            return 2
        # Create the parent directories, then the output directory itself with mkdir, which fails if anything
        # (such as a symbolic link planted by another process) appeared at that name since the check above.
        output_dir = os.path.abspath(output_dir)
        parent_dir, dir_name = os.path.split(output_dir)
        os.makedirs(parent_dir, exist_ok=True)
        try:
            if _CAN_WRITE_BENEATH:
                # Create and open the output directory relative to its opened parent, so that both steps reach the
                # same, newly created directory even if a symbolic link in the parent path is switched meanwhile.
                parent_fd = os.open(parent_dir, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.mkdir(dir_name, 0o777, dir_fd=parent_fd)
                    base_fd = os.open(dir_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
                finally:
                    os.close(parent_fd)
            else:
                os.mkdir(output_dir)
                base_fd = None
        except FileExistsError:
            print("Extraction aborted. Output directory already exists.")
            return 2
        base_dir = os.path.normcase(os.path.realpath(output_dir))
        if base_fd is not None:
            # The path checks below use base_dir, so it must name the directory that was just created
            created, named = os.fstat(base_fd), os.stat(base_dir)
            if (created.st_dev, created.st_ino) != (named.st_dev, named.st_ino):
                os.close(base_fd)
                print("Extraction aborted. Output directory was replaced while it was being created.")
                return 1
    except Exception as e:
        print(f"Error extracting files: {e}")
        return 1
    try:
        # Iterate over central directory entries
        for filename, cd_header_info in central_directory_entries.items():
            if not filename:
                # to account for the cases where an empty filename entry is added
                continue

            modified_filename = filename
            unsafe_path = is_unsafe_entry_name(filename) or (_ON_WINDOWS and is_unsafe_on_windows(filename))
            if unsafe_path:
                sanitized = sanitize_entry_name(filename)
                if _ON_WINDOWS and sanitized:
                    sanitized = '/'.join(_windows_safe_component(part) for part in sanitized.split('/'))
                if not retain_unsafe_paths or not sanitized:
                    logging.warning(f"Unsafe path detected for {filename!r}, skipping entry")
                    continue
                modified_filename = f"{UNSAFE_PATHS_DIR}/{sanitized}"
                if filename.endswith(('/', '\\')):
                    modified_filename += '/'
                logging.warning(f"Unsafe path detected for {filename!r}, retaining it as {modified_filename!r}")
            elif _ON_WINDOWS:
                # '\\' is a separator on Windows: 'folder\\' is a directory entry and 'a\\b' goes into folder 'a'
                modified_filename = modified_filename.replace('\\', '/')

            if modified_filename.endswith('/'):
                # A directory entry: create the directory, there is no data to write
                dir_path = os.path.join(output_dir, modified_filename)
                if os.path.lexists(dir_path.rstrip('/')) and not os.path.isdir(dir_path.rstrip('/')):
                    logging.warning(f"Collision detected for {filename!r}, a file exists where the directory goes, "
                                    f"skipping entry")
                    continue
                try:
                    if not _is_within_directory(base_dir, dir_path):
                        logging.warning(f"Entry {filename!r} resolves outside the output directory, skipping entry")
                        continue
                    if base_fd is not None:
                        _make_dirs_beneath(base_fd, modified_filename)
                    else:
                        os.makedirs(dir_path, exist_ok=True)
                except (OSError, ValueError) as e:
                    logging.warning(f"Could not create directory {filename!r}, skipping entry: {e}")
                    failed_entries += 1
                continue

            if total_extracted >= MAX_TOTAL_EXTRACTED_SIZE:
                logging.warning(f"Extraction size limit of {MAX_TOTAL_EXTRACTED_SIZE} bytes reached, "
                                f"skipping entry {filename!r}")
                failed_entries += 1
                continue

            # Check for file/directory collisions and rename if necessary
            path_components = modified_filename.split('/')
            collision_detected = False
            for i in range(1, len(path_components)):
                partial_path = os.path.join(output_dir, '/'.join(path_components[:i]))
                if os.path.exists(partial_path) and not os.path.isdir(partial_path):
                    # Collision detected: a file exists where we need a directory
                    collision_detected = True
                    if retain_collisions:
                        collision_suffix = f"__collision__{random.randint(10000, 99999)}"
                        path_components[i-1] += collision_suffix
                        modified_filename = '/'.join(path_components)
                        logging.warning(f"Collision detected for {filename!r}, renaming to {modified_filename!r}")
                    else:
                        logging.warning(f"Collision detected for {filename!r}, skipping entry")
                    break
            
            # Skip this entry if collision detected and not retaining
            if collision_detected and not retain_collisions:
                continue

            # Never overwrite what an earlier entry wrote. The target can already exist when two names map to the
            # same path: 'A.txt' and 'a.txt' on a case-insensitive filesystem (Windows, macOS), 'a/b' and 'a//b' or
            # 'a/./b', a file 'a' after an entry 'a/b', or a retained unsafe entry whose sanitized name is taken.
            if os.path.lexists(os.path.join(output_dir, modified_filename)):
                if not (retain_collisions or unsafe_path):
                    logging.warning(f"Collision detected for {filename!r}, the target already exists, skipping entry")
                    continue
                while os.path.lexists(os.path.join(output_dir, modified_filename)):
                    modified_filename = f"{modified_filename}__collision__{random.randint(10000, 99999)}"
                logging.warning(f"Collision detected for {filename!r}, the target already exists, "
                                f"renaming to {modified_filename!r}")
            
            # Extract the file using the local header information. Collisions are checked first, so that no work is
            # spent on entries that are skipped, and the entry may produce at most one byte more than what is left of
            # the total budget: that byte shows the entry does not fit, without decompressing the rest of it.
            remaining = MAX_TOTAL_EXTRACTED_SIZE - total_extracted
            try:
                extracted_data = extract_file_based_on_header_info(apk_file, local_header_entries[filename],
                                                                   cd_header_info, max_size=remaining + 1)[0]
            except Exception as e:
                # A corrupt entry (e.g. invalid deflate data, no local header) must not abort the extraction
                logging.warning(f"Could not extract entry {filename!r}, skipping entry: {e}")
                failed_entries += 1
                continue
            # Count everything decompressed, written or not, so the limit bounds the work as well as the output
            total_extracted += len(extracted_data)
            if len(extracted_data) > remaining:
                logging.warning(f"Entry {filename!r} would exceed the extraction size limit of "
                                f"{MAX_TOTAL_EXTRACTED_SIZE} bytes, skipping entry")
                failed_entries += 1
                continue

            # Construct the output file path
            output_path = os.path.join(output_dir, modified_filename)
            try:
                # Final guard, whatever the renaming above did: never write outside the output directory.
                if not _is_within_directory(base_dir, output_path):
                    logging.warning(f"Entry {filename!r} resolves outside the output directory, skipping entry")
                    continue
                if base_fd is not None:
                    _write_beneath(base_fd, modified_filename, extracted_data)
                else:
                    # Create directories if necessary
                    os.makedirs(os.path.dirname(output_path), exist_ok=True)
                    # Write the extracted data to the output file
                    with open(output_path, 'wb') as output_file:
                        output_file.write(extracted_data)
            except (OSError, ValueError) as e:
                # A name this filesystem refuses (too long, reserved characters, ...) must not abort the extraction
                logging.warning(f"Could not write entry {filename!r}, skipping entry: {e}")
                failed_entries += 1
        if failed_entries:
            logging.warning(f"{failed_entries} entries could not be extracted")
            return 3
        return 0
    except Exception as e:
        print(f"Error extracting files: {e}")
        return 1
    finally:
        if base_fd is not None:
            os.close(base_fd)
