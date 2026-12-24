"""Real Semgrep tests: these require the installed tool and never replace it with a mock."""
import io
import unittest
from xml.etree import ElementTree as ET
from vulnlab.common import ROOT
from vulnlab.stage4 import scan_with_semgrep
from vulnlab.web import create_app


class RealScannerTests(unittest.TestCase):
    def test_unsafe_and_safer_pairs(self):
        """Exercise all twelve starter rules and their safer alternatives in three languages."""
        cases = [
            ('unsafe.py', 'safer.py', 'python', {'S4-PY-TLS','S4-PY-PICKLE','S4-PY-SHELL','S4-PY-EVAL'}),
            ('unsafe.js', 'safer.js', 'javascript', {'S4-JS-EVAL','S4-JS-HTML','S4-JS-TLS','S4-JS-FUNCTION'}),
            ('Unsafe.java', 'Safer.java', 'java', {'S4-JAVA-HASH','S4-JAVA-DESERIALIZE','S4-JAVA-COMMAND','S4-JAVA-CIPHER'}),
        ]
        for unsafe, safer, language, expected in cases:
            with self.subTest(language=language):
                report = scan_with_semgrep((ROOT/'samples'/unsafe).read_text(), language)
                self.assertEqual(report['status'], 'completed', report.get('message'))
                self.assertEqual({f['rule_id'] for f in report['findings']}, expected)
                safe = scan_with_semgrep((ROOT/'samples'/safer).read_text(), language)
                self.assertEqual(safe['status'], 'completed', safe.get('message'))
                self.assertEqual(safe['findings'], [])

    def test_nosemgrep_cannot_hide_uploaded_issue(self):
        report = scan_with_semgrep('eval(input()) # nosemgrep', 'python')
        self.assertEqual(report['status'], 'completed')
        self.assertIn('S4-PY-EVAL', [f['rule_id'] for f in report['findings']])

    def test_scanner_does_not_execute_source(self):
        marker = ROOT/'scanner_must_not_execute.txt'
        self.assertFalse(marker.exists())
        source = f"from pathlib import Path\nPath({str(marker)!r}).write_text('executed')\neval(input())"
        self.assertEqual(scan_with_semgrep(source, 'python')['status'], 'completed')
        self.assertFalse(marker.exists())

    def test_web_stage4_all_languages(self):
        client = create_app({'TESTING': True, 'WTF_CSRF_ENABLED': False}).test_client()
        for filename in ('unsafe.py', 'unsafe.js', 'Unsafe.java'):
            with self.subTest(filename=filename):
                data = (ROOT/'samples'/filename).read_bytes()
                response = client.post('/stage4?format=json', data={'file':(io.BytesIO(data),filename)})
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json['stages_completed'], [1,2,3,4])
                self.assertEqual({f['stage'] for f in response.json['findings']}, {3,4})

    def test_real_stage4_xml(self):
        client = create_app({'TESTING': True, 'WTF_CSRF_ENABLED': False}).test_client()
        response = client.post('/stage4?format=xml', data={'file':(io.BytesIO(b'eval(input())'), 'x.py')})
        root = ET.fromstring(response.data)
        self.assertEqual(root.find("stages/stage[@number='4']").get('status'), 'completed')
        self.assertEqual({issue.get('stage') for issue in root.findall('issues/issue')}, {'3','4'})


if __name__ == '__main__':
    unittest.main()
