import json
import os


def printable(text):
    """
    Makes text safe to print on a terminal: characters that are not printable (control characters such as the escape
    that starts terminal codes, and invisible format characters such as right-to-left overrides) are shown as escape
    sequences like \\x1b. Entry names come from the APK, so they are printed through this. Ordinary text is unchanged.

    :param text: the text to print
    :type text: str
    :return: the printable text
    :rtype: str
    """
    return ''.join(c if c.isprintable() else c.encode('unicode_escape').decode('ascii') for c in str(text))


def pretty_print_header(header_text, width=50, char='-'):
    """
    Formatting output used for the CLI

    :param header_text: The text to be displayed
    :type header_text: str
    :param width: total width of the display
    :type width: int
    :param char: which char to be used as a filler
    :type char: str
    """
    header_text = printable(header_text)
    padding = max(0, width - len(header_text)) // 2
    formatted_header = f"\n{char * padding} {header_text} {char * padding}"
    print(formatted_header)


def open_new_file(filename, mode='wb', encoding=None):
    """
    Opens filename for writing as a brand new file. Whatever was at that name before is removed first, so a symbolic
    or hard link that someone placed there is replaced, never written through. If something appears at the name again
    before the file is created, opening fails instead of following it.

    :param filename: the file to write
    :type filename: str
    :param mode: 'wb' or 'w'
    :type mode: str
    :param encoding: the text encoding, for mode 'w'
    :type encoding: str
    :return: the open file object
    """
    try:
        os.unlink(filename)
    except FileNotFoundError:
        pass
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0)
    return os.fdopen(os.open(filename, flags, 0o666), mode, encoding=encoding)


def save_data_to_file(filename, data):
    """
    Write data to file

    :param data: the actual data
    :type data: bytes
    :param filename: file to be saved in
    :type filename: str
    :return: True if the data was saved
    :rtype: bool
    """
    try:
        with open_new_file(filename, 'wb') as output_file:
            output_file.write(data)
        print(f"Data saved to {printable(filename)}")
        return True
    except Exception as e:
        print(f"Error while saving data to {printable(filename)}: {printable(e)}")
        return False


def save_to_json(filename, dictionary):
    """
    Simple method to save a dictionary as JSON into the filename.

    :param filename: the name of the file to be saved as
    :type filename: str
    :param dictionary: the dictionary to be saved as JSON
    :type dictionary: dict
    """
    with open_new_file(filename, "w") as h_file:
        json.dump(dictionary, h_file, indent=4)


_XML_NAME_START_CHARS = frozenset('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_')
_XML_NAME_CHARS = _XML_NAME_START_CHARS | frozenset('0123456789-.')


def _is_xml_char(c):
    o = ord(c)
    return o in (0x9, 0xA, 0xD) or 0x20 <= o <= 0xD7FF or 0xE000 <= o <= 0xFFFD or 0x10000 <= o <= 0x10FFFF


def sanitize_xml_name(name):
    """
    Turns a string taken from a binary manifest into a valid XML name, so that it cannot inject markup into the decoded
    XML. Only ASCII letters, digits, '_', '-' and '.' are kept, everything else becomes '_' (':' included, since
    namespace prefixes are added separately), and a name that does not start with a letter or '_' gets a '_' prefix.
    Non-ASCII letters are replaced too, because XML parsers disagree on which of them a name may hold (Python's expat
    follows the stricter 4th edition rules). Names found in real manifests are left unchanged.

    :param name: the tag, attribute or namespace prefix name
    :type name: str
    :return: the sanitized name
    :rtype: str
    """
    cleaned = ''.join(c if c in _XML_NAME_CHARS else '_' for c in str(name))
    if not cleaned or cleaned[0] not in _XML_NAME_START_CHARS:
        cleaned = '_' + cleaned
    return cleaned


def escape_xml_entities(data):
    """
    Escaping characters that cant be included within an XML file. Characters that XML does not allow at all (such as
    NUL and other control characters) are replaced with U+FFFD, so the output stays well-formed.

    :param data: The string to escape
    :type data: str
    :return: The escaped output
    :rtype: str
    """
    replacements = {
        '<': '&lt;',
        '>': '&gt;',
        '&': '&amp;',
        '"': '&quot;',
        "'": '&apos;'
    }
    return ''.join(replacements.get(c, c) if _is_xml_char(c) else '\ufffd' for c in data)