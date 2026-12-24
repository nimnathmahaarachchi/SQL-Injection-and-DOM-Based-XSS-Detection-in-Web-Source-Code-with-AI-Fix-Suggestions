"""Upload to the scanner: expected Stage 4 S4-PY-SSRF / CWE-918."""
from flask import request
import requests


def fetch_remote_page():
    url = request.args.get('url')
    return requests.get(url, timeout=5)


# This is scanner input. Test it by uploading it or running tools/check_new_rules.py.
# Do not start a web server or call this function to test the static rule.
