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
    :return: A file name without separators. 'unnamed_entry' if nothing usable is left.
    :rtype: str
    """
    return sanitize_entry_name(filename).replace('/', '_') or 'unnamed_entry'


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


def extract_file_based_on_header_info(apk_file, local_header_info, central_directory_info):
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
    :return: Returns the actual extracted data for that file along with an indication of whether a static analysis evasion technique was used or not.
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
    if compression_method == 0:  # Stored (no compression)
        uncompressed_data = apk_file.read(uncompressed_size)
        extracted_data = uncompressed_data
        indicator = 'STORED'
    elif compression_method == 8:
        compressed_data = apk_file.read(compressed_size)
        # -15 for windows size due to raw stream with no header or trailer
        extracted_data = zlib.decompress(compressed_data, -15)
        indicator = 'DEFLATED'
    elif compressed_size == uncompressed_size:
        compressed_data = apk_file.read(uncompressed_size)
        extracted_data = compressed_data
        indicator = 'STORED_TAMPERED'
    else:
        cur_loc = apk_file.tell()
        try:
            compressed_data = apk_file.read(compressed_size)
            c_obj = zlib.decompressobj(-15)
            extracted_data = c_obj.decompress(compressed_data)
            if not c_obj.eof or c_obj.unused_data or c_obj.unconsumed_tail:
                raise ValueError("Invalid or non-pure deflate")
            indicator = 'DEFLATED_TAMPERED'
        except Exception as e:
            logging.debug(e)
            apk_file.seek(cur_loc)
            compressed_data = apk_file.read(uncompressed_size)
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
    :return: Returns 0 if no errors, 1 if an exception, 2 if the output directory already exists and 3 if the extraction finished but some entries could not be extracted or written (corrupt data, a name the filesystem refuses). Entries skipped on purpose (unsafe paths, collisions) do not count as errors.
    :rtype: int
    """
    failed_entries = 0
    try:
        # Check if the output directory already exists
        if os.path.exists(output_dir):
            print("Extraction aborted. Output directory already exists.")
            return 2
        # Create the output directory or overwrite if it already exists
        os.makedirs(output_dir, exist_ok=True)
        base_dir = os.path.normcase(os.path.realpath(output_dir))
        # Iterate over central directory entries
        for filename, cd_header_info in central_directory_entries.items():
            if not filename:
                # to account for the cases where an empty filename entry is added
                continue

            modified_filename = filename
            unsafe_path = is_unsafe_entry_name(filename)
            if unsafe_path:
                sanitized = sanitize_entry_name(filename)
                if not retain_unsafe_paths or not sanitized:
                    logging.warning(f"Unsafe path detected for {filename!r}, skipping entry")
                    continue
                modified_filename = f"{UNSAFE_PATHS_DIR}/{sanitized}"
                logging.warning(f"Unsafe path detected for {filename!r}, retaining it as {modified_filename!r}")

            # Extract the file using the local header information
            try:
                extracted_data = \
                    extract_file_based_on_header_info(apk_file, local_header_entries[filename], cd_header_info)[0]
            except Exception as e:
                # A corrupt entry (e.g. invalid deflate data, no local header) must not abort the extraction
                logging.warning(f"Could not extract entry {filename!r}, skipping entry: {e}")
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
                        logging.warning(f"Collision detected for {filename}, renaming to {modified_filename}")
                    else:
                        logging.warning(f"Collision detected for {filename}, skipping entry")
                    break
            
            # Skip this entry if collision detected and not retaining
            if collision_detected and not retain_collisions:
                continue

            # Never overwrite what an earlier entry wrote. The target can already exist when two names map to the
            # same path: 'A.txt' and 'a.txt' on a case-insensitive filesystem (Windows, macOS), 'a/b' and 'a//b' or
            # 'a/./b', a file 'a' after an entry 'a/b', or a retained unsafe entry whose sanitized name is taken.
            if os.path.lexists(os.path.join(output_dir, modified_filename)):
                if not (retain_collisions or unsafe_path):
                    logging.warning(f"Collision detected for {filename}, the target already exists, skipping entry")
                    continue
                while os.path.lexists(os.path.join(output_dir, modified_filename)):
                    modified_filename = f"{modified_filename}__collision__{random.randint(10000, 99999)}"
                logging.warning(f"Collision detected for {filename}, the target already exists, "
                                f"renaming to {modified_filename}")
            
            # Construct the output file path
            output_path = os.path.join(output_dir, modified_filename)
            try:
                # Final guard, whatever the renaming above did: never write outside the output directory.
                if not _is_within_directory(base_dir, output_path):
                    logging.warning(f"Entry {filename!r} resolves outside the output directory, skipping entry")
                    continue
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
