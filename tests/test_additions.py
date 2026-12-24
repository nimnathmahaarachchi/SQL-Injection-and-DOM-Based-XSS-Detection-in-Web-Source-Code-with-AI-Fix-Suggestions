import base64
import io
import json
import os
import re
import unittest
from unittest.mock import Mock, patch
from xml.etree import ElementTree as ET

from vulnlab.common import ROOT
from vulnlab.stage2 import prepare_structure
from vulnlab.stage3 import analyze_rules
from vulnlab.stage4 import scan_with_semgrep
from vulnlab.stage5 import review_findings
from vulnlab.web import create_app


def stage3(source, language):
    tree, _ = prepare_structure(source, language)
    return analyze_rules(source, language, tree)['findings']


def signatures(findings):
    return {(row['rule_id'], row['cwe'], row['line']) for row in findings}


class AdditionalRulesTests(unittest.TestCase):
    def test_examples_and_comparisons(self):
        for filename, language, project, scanner in [
            ('review_auth_upload.py', 'python', {('S3-LOGIN-EXEMPT', 'CWE-307', 14)}, {
                ('S4-PY-PASSWORD-HASH', 'CWE-916', 21), ('S4-PY-UPLOAD-NAME', 'CWE-22', 26),
                ('S4-PY-UPLOAD-TYPE', 'CWE-434', 29)}),
            ('review_dom.js', 'javascript', {('S3-XSS', 'CWE-79', 5)}, {
                ('S4-JS-OUTERHTML', 'CWE-79', 5), ('S4-JS-OUTERHTML', 'CWE-79', 6)})]:
            path = ROOT / 'samples' / filename
            for fixture, expected3, expected4 in [(path, project, scanner),
                    (path.with_stem(path.stem + '_fixed'), set(), set())]:
                with self.subTest(fixture=fixture.name):
                    source = fixture.read_text()
                    self.assertEqual(signatures(stage3(source, language)), expected3)
                    result = scan_with_semgrep(source, language)
                    self.assertEqual(result['status'], 'completed', result.get('message'))
                    self.assertEqual(signatures(result['findings']), expected4)

    def test_login_decorator_context(self):
        prelude = 'from flask_limiter import Limiter as L\nlim = L(key)\n'
        for decorators, expected in [
            ("@lim.exempt\n@app.route('/signin/', methods=['GET','POST'])", True),
            ("@app.route('/login')\n@lim.exempt", False),
            ("@app.post('/health')\n@lim.exempt", False),
            ("@app.post('/login')\n@other.exempt", False),
            ("@app.post('/login')", False)]:
            with self.subTest(decorators=decorators):
                rows = stage3(prelude + decorators + '\ndef view(): pass', 'python')
                self.assertEqual(bool(rows), expected)

    def test_ai_cwe_and_secret_overlap(self):
        source = 'password = "private-example"; box = eval(input())'
        rows = stage3(source, 'python')
        self.assertEqual(len(rows), 2)
        reply = Mock(status_code=200)
        reply.json.return_value = {'status': 'incomplete'}
        with patch.dict(os.environ, {'OPENAI_API_KEY': 'fixture'}), patch('vulnlab.stage5.requests.post', return_value=reply) as send:
            self.assertEqual(review_findings(rows, 'python', True)['status'], 'incomplete')
            payload = send.call_args.kwargs['json']
            self.assertNotIn('private-example', payload['input'])
            cases = json.loads(payload['input'])['findings']
            self.assertEqual({c['cwe'] for c in cases}, {'CWE-798', 'CWE-95'})
            self.assertTrue(all(c['rule_id'] and c['local_recommendation'] for c in cases))

    def test_displayed_xml_contains_this_scan(self):
        client = create_app({'TESTING': True, 'WTF_CSRF_ENABLED': False}).test_client()
        response = client.post('/stage5', data={'file': (
            io.BytesIO((ROOT/'samples/review_dom.js').read_bytes()), 'review_dom.js')})
        self.assertEqual(response.status_code, 200)
        encoded = re.search(r'href="data:application/xml;base64,([^"]+)"', response.text).group(1)
        root = ET.fromstring(base64.b64decode(encoded))
        self.assertEqual(root.findtext('filename'), 'review_dom.js')
        self.assertEqual(root.find("stages/stage[@number='5']").attrib,
                         dict(number='5', status='declined', reviewed='0', total_findings='3'))
        self.assertEqual({i.findtext('cwe') for i in root.findall('issues/issue')}, {'CWE-79'})


if __name__ == '__main__':
    unittest.main()
