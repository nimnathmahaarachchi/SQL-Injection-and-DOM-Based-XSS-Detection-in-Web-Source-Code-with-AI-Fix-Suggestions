

import re

CREDENTIAL_NAME = re.compile(r'password|passwd|api_?key|secret|access_?token', re.I)
CAMEL_BOUNDARY = re.compile(r'(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])')
DISPLAY_SUFFIXES = ('_help', '_hint', '_label', '_message', '_placeholder')
PROMPT_START = re.compile(r'^\s*(?:enter|type|provide|confirm|choose|paste)\s+', re.I)
CREDENTIAL_WORD = re.compile(r'\b(?:passwords?|passwds?|secrets?|api keys?|access tokens?)\b', re.I)


def _is_display_prompt(name: str, value: str) -> bool:
    normalized = CAMEL_BOUNDARY.sub('_', name).lower()
    if not normalized.endswith(DISPLAY_SUFFIXES):
        return False
    return bool(PROMPT_START.match(value) and CREDENTIAL_WORD.search(value))


def looks_like_credential(name: str, value: str) -> bool:
    if not value or not CREDENTIAL_NAME.search(name):
        return False
    return not _is_display_prompt(name, value)
