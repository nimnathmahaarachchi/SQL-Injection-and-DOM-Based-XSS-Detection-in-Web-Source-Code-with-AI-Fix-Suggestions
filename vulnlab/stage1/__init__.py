"""Validate source files and ZIP uploads."""

import stat
import struct
import zipfile
import zlib
from dataclasses import dataclass
from io import BytesIO

from ..common import MAX_ARCHIVE_BYTES, MAX_FILES, InputError, display_filename, validate_upload

MAX_ZIP_DIRECTORY_BYTES = 64 * 1024


@dataclass 
class ValidatedSource:
    filename: str
    language: str
    source: str
    size_bytes: int


def _require_file_upload(files): #Accept only one upload from the files.
    uploads = list(files.items(multi=True))
    if len(uploads) == 1:
        field, upload = uploads[0]
        if field == 'file' and upload.filename:
            return upload
    raise InputError('Choose one ZIP or one source file in the file field.')

# Read and validate a source file uploaded on its own
def _read_source_upload(upload, limit):
    # Reading one extra byte lets the validator detect an oversized file.
    Upload_bytes = upload.stream.read(limit + 1)
    language, source = validate_upload(upload.filename, Upload_bytes, limit)
    return ValidatedSource(display_filename(upload.filename), language, source, len(Upload_bytes))


def validate_request(files, limit): # single source validateion request
    return _read_source_upload(_require_file_upload(files), limit)


# Zip entry validation and reading making sure the it rejects unknown ones
def _validate_zip_entry(entry):
    path = entry.orig_filename.rstrip('/')

    if len(path) > 512:
        raise InputError('ZIP contains an invalid member path.')

    if '\\' in path or ':' in path:
        raise InputError('ZIP contains an invalid member path.')

    path_parts = path.split('/')
    for part in path_parts:
        if part == '' or part == '.' or part == '..':
            raise InputError('ZIP contains an invalid member path.')

    is_encrypted = (entry.flag_bits & 1) == 1
    if is_encrypted:
        raise InputError('ZIP links, special files and encrypted entries are unsupported.')

    return path


# reading one vulnerable or normal  file form the ZIP
def _read_zip_member(archive, entry, path, limit):
    if entry.file_size > limit:
        raise InputError(f'{path}: exceeds {limit:,} bytes uncompressed.')
    with archive.open(entry) as member:
        member_bytes = member.read(limit + 1)

    try:
        language, source = validate_upload(path, member_bytes, limit)
    except InputError as exc:
        raise InputError(f'{path}: {exc}') from exc
    return ValidatedSource(path, language, source, len(member_bytes))

# allowing to collect 5 normal files and reject duplicate paths
def _read_zip_sources(archive, limit):
    sources = []
    member_paths = set()
    for entry in archive.infolist():
        path = _validate_zip_entry(entry)
        if entry.is_dir():
            continue
        if entry.compress_type not in (zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED):
            raise InputError('Use a stored or deflated ZIP.')

        path_key = path.casefold()
        if path_key in member_paths or len(sources) >= MAX_FILES:
            raise InputError('Choose up to five files with unique paths.')
        member_paths.add(path_key)
        sources.append(_read_zip_member(archive, entry, path, limit))

    if not sources:
        raise InputError('ZIP must contain one to five source files.')
    return sources


def _read_zip_upload(upload, limit):
    zip_bytes = upload.stream.read(MAX_ARCHIVE_BYTES + 1)
    # basic checks for the ZIP file
    if len(zip_bytes) > MAX_ARCHIVE_BYTES:
        raise InputError('ZIP exceeds the upload size limit.')

    stream = BytesIO(zip_bytes)

    try:
        Zip_directory = zipfile._EndRecData(stream)
        if not Zip_directory:
            raise InputError('Invalid ZIP or too many Zip_directory entries.')

        dir_size = Zip_directory[zipfile._ECD_SIZE]
        if dir_size > MAX_ZIP_DIRECTORY_BYTES:
            raise InputError('Invalid ZIP or too many Zip_directory entries.')
        with zipfile.ZipFile(stream) as archive:
            result = _read_zip_sources(archive, limit)
            return result

    except (zipfile.BadZipFile, EOFError, OSError, zlib.error, RuntimeError, struct.error, UnicodeDecodeError, NotImplementedError) as exc:
        raise InputError('ZIP could not be read. Use an intact, unencrypted ZIP.') from exc



def read_submission(files, limit):
    upload = _require_file_upload(files)
    filename = display_filename(upload.filename)
    if filename.lower().endswith('.zip'):
        return filename, _read_zip_upload(upload, limit)
    return None, [_read_source_upload(upload, limit)]
