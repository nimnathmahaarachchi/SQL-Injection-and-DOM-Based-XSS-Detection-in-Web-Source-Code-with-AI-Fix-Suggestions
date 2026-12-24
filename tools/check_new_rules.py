r"""Run the real scanner on the three new samples and nonmatching comparisons.

From the project folder:
    .\.venv\Scripts\python.exe tools\check_new_rules.py

This calls the upload route internally, without starting a web server, executing
the sample programs, or requesting AI review. It uses the ACTIVE Stage 4 YAML.
"""
import io
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vulnlab.reporting import to_xml
from vulnlab.web import create_app

CASES = [
    ('Unsafe6.py', 'S4-PY-SSRF', 'CWE-918',
     'requests.get(url, timeout=5)',
     "requests.get('https://example.test/data', timeout=5)"),
    ('Unsafe7.java', 'S4-JAVA-XXE', 'CWE-611',
     '"http://xml.org/sax/features/external-general-entities", true',
     '"http://xml.org/sax/features/external-general-entities", false'),
    ('Unsafe8.js', 'S4-JS-REDIRECT', 'CWE-601',
     'res.redirect(target)', "res.redirect('/dashboard')"),
]


def main():
    # CSRF is disabled only for this in-process test client; no server is started.
    client = create_app({'TESTING': True, 'WTF_CSRF_ENABLED': False}).test_client()
    destination = ROOT / 'output' / 'new_rule_reports'
    destination.mkdir(parents=True, exist_ok=True)
    failures = 0
    for filename, rule, cwe, original, replacement in CASES:
        source = (ROOT / 'samples' / filename).read_text(encoding='utf-8')
        if source.count(original) != 1:
            print(f'FAIL {filename}: expected comparison statement has changed.')
            failures += 1
            continue
        for label, text, expected in [
            ('sample', source, [(rule, cwe)]),
            ('comparison', source.replace(original, replacement), []),
        ]:
            response = client.post('/stage4?format=json', data={
                'file': (io.BytesIO(text.encode('utf-8')), filename)})
            report = response.get_json()
            if response.status_code != 200 or report.get('status') != 'completed':
                print(f'FAIL {filename} ({label}): scanner did not complete.')
                print(json.dumps(report, indent=2))
                failures += 1
                continue
            actual = [(f['rule_id'], f['cwe']) for f in report['stage4']['findings']]
            if actual != expected or report['stage3']['findings']:
                print(f'FAIL {filename} ({label}): expected Stage 3 = 0 and Stage 4 = {expected}; '
                      f'got Stage 3 = {len(report["stage3"]["findings"])} and Stage 4 = {actual}.')
                failures += 1
            else:
                print(f'PASS {filename} ({label}): Stage 3 = 0; Stage 4 = {len(actual)}'
                      + (f'; {rule}; {cwe}' if actual else ''))
            if label == 'sample':
                stem = Path(filename).stem
                (destination / f'{stem}.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
                (destination / f'{stem}.xml').write_bytes(to_xml(report))
    if failures:
        print(f'{failures} check(s) failed. Read the messages above.')
        return 1
    print('All 6 checks passed. Samples were inspected without executing them.')
    print(f'Saved sample reports: {destination}')
    print('A passing comparison means this rule did not match; it is not a complete security assessment.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
