# Shared upload validation constants, custom exceptions, and text checks.

from pathlib import Path
import unicodedata


ROOT = Path(__file__).resolve().parents[1]
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_FILES = 5
MAX_ARCHIVE_BYTES = MAX_FILES * MAX_FILE_BYTES + 256 * 1024

LANGUAGES = {'.py': 'python', '.js': 'javascript', '.java': 'java'}
ALLOWED_CONTROLS = {'\t', '\n', '\r', '\f'}


class InputError(ValueError):
    pass


class StageError(InputError):
    def __init__(self, message: str, stage: int):
        super().__init__(message)
        self.stage = stage


def _has_control_chars(text: str) -> bool:
    for ch in text:
        if unicodedata.category(ch).startswith('C'):
            return True
    return False


def _has_binary_chars(text: str) -> bool:
    for ch in text:
        if ord(ch) < 32 and ch not in ALLOWED_CONTROLS:
            return True
    return False


def display_filename(filename: str) -> str:
    name = filename.replace('\\', '/').rsplit('/', 1)[-1]
    if not name or len(name) > 255 or _has_control_chars(name):
        raise InputError('Choose a printable filename of at most 255 characters.')
    return name


def _decode_source(content: bytes) -> str:
    try:
        source = content.decode('utf-8-sig')
    except UnicodeDecodeError as exc:
        raise InputError('Save the source file using UTF-8 encoding.') from exc

    if not source.strip() or _has_binary_chars(source):
        raise InputError('Upload nonempty source text, without binary control characters.')

    return source.replace('\r\n', '\n').replace('\r', '\n')


def validate_upload(filename: str, content: bytes, max_bytes: int = MAX_FILE_BYTES) -> tuple[str, str]:
    suffix = Path(display_filename(filename)).suffix.lower()
    if suffix not in LANGUAGES:
        raise InputError('Choose one .py, .js or .java source file.')
    if len(content) > max_bytes:
        raise InputError(f'The file must be at most {max_bytes:,} bytes.')

    source = _decode_source(content)
    return LANGUAGES[suffix], source
