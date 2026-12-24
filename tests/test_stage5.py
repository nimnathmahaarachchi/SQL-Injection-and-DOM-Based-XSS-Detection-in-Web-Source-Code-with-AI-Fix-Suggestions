"""Exercise the Stage 5 review boundary without spending API credits."""
import io
import json
import os
import unittest
from zipfile import ZipFile
from unittest.mock import Mock, patch
from xml.etree import ElementTree
from vulnlab.stage5 import review_findings
from vulnlab.web import create_app


class ReviewTests(unittest.TestCase):
    def test_no_external_request(self):
        with patch('vulnlab.stage5.requests.post') as send, patch.dict(os.environ, {'OPENAI_API_KEY': ''}):
            self.assertEqual(review_findings([{}], 'python', False)['status'], 'declined')
            self.assertEqual(review_findings([], 'python', True)['status'], 'no_findings')
            self.assertEqual(review_findings([{}], 'python', True)['status'], 'unavailable')
            send.assert_not_called()

    def test_invalid_reply(self):
        finding = dict(id='known', category='SQL', rule_id='S3-SQL', cwe='CWE-89',
                       recommendation='Bind parameters', message='Check query', line=1, end_line=1, evidence='example')
        response_data = {'status':'completed', 'output':[{'type':'message','content':[
            {'type':'output_text','text':'{"reviews":[{"finding_id":"invented"}]}'}
        ]}]}
        reply = Mock(status_code=200)
        reply.json.return_value = response_data
        with patch.dict(os.environ, {'OPENAI_API_KEY':'fixture'}), patch('vulnlab.stage5.requests.post', return_value=reply):
            result = review_findings([finding], 'python', True)
        self.assertEqual(result['status'], 'incomplete')
        self.assertEqual(result['reviews'], [])

    def test_explain_rate_and_quota_errors_without_showing_raw_response(self):
        finding = dict(id='known', category='SQL', rule_id='S3-SQL', cwe='CWE-89',
                       recommendation='Bind parameters', message='Check query', line=1, end_line=1, evidence='example')
        for code, expected in (
            ('credit_balance_exhausted', 'no credits left'),
            ('project_spend_limit_exceeded', 'project reached its spending limit'),
            ('insufficient_quota', 'quota is unavailable'),
            ('rate_limit_exceeded', 'Wait briefly'),
            (None, 'Check the API project’s credit balance and limits'),
        ):
            with self.subTest(code=code):
                reply = Mock(status_code=429)
                if code is None:
                    reply.json.side_effect = ValueError('raw response')
                else:
                    reply.json.return_value = {'error': {'code': code, 'message': 'raw response'}}
                with patch.dict(os.environ, {'OPENAI_API_KEY': 'fixture'}), patch('vulnlab.stage5.requests.post', return_value=reply):
                    result = review_findings([finding], 'python', True)
                self.assertEqual(result['status'], 'unavailable')
                self.assertIn(expected, result['message'])
                self.assertNotIn('raw response', result['message'])
                self.assertEqual(result['reviews'], [])

    def test_upload_review_and_exports(self):
        replacement = 'if count < 10:\n    result = int(input())'

        def simulate(url, **kwargs):
            payload = kwargs['json']
            cases = json.loads(payload['input'])['findings']
            schema = payload['text']['format']['schema']['properties']['reviews']['items']
            self.assertIn('replacement_code', schema['required'])
            self.assertTrue(all(case['end_line'] >= case['line'] for case in cases))
            rows = [dict(finding_id=c['finding_id'], explanation='Fixture explanation',
                         suggested_fix='Fixture correction',
                         replacement_code=replacement if c['rule_id'].startswith('S3-') else None)
                    for c in cases]
            data = dict(status='completed', output=[dict(type='message',content=[
                dict(type='output_text',text=json.dumps({'reviews':rows}))])])
            reply = Mock(status_code=200)
            reply.json.return_value = data
            return reply
        client = create_app({'TESTING':True,'WTF_CSRF_ENABLED':False}).test_client()
        with patch.dict(os.environ, {'OPENAI_API_KEY':'fixture'}), patch('vulnlab.stage5.requests.post', side_effect=simulate):
            for route, fmt in (('/stage1', 'html'), ('/stage5', 'json'), ('/stage5', 'xml')):
                with self.subTest(route=route, format=fmt):
                    response = client.post(route+'?format='+fmt, data={
                        'file': (io.BytesIO(b'eval(input())'), 'example.py'), 'ai_consent': 'yes', 'run_all': 'yes'})
                    self.assertEqual(response.status_code, 200)
                    self.assertIn('Fixture correction', response.text)
                    if fmt == 'html':
                        for number in range(1, 6):
                            self.assertIn(f'id="result-{number}"', response.text)
                        self.assertIn('No replacement code suggested for this finding.', response.text)
                        self.assertIn('<code>if count &lt; 10:\n    result = int(input())</code>', response.text)
                    if fmt == 'json':
                        self.assertEqual(response.json['stages_completed'], [1,2,3,4,5])
                        reviews = response.json['stage5']['reviews']
                        self.assertEqual({row['replacement_code'] for row in reviews}, {replacement, None})
                        self.assertTrue(all(row['line'] == row['end_line'] == 1 for row in reviews))
                    if fmt == 'xml':
                        root = ElementTree.fromstring(response.data)
                        issues = root.findall('issues/issue')
                        for issue in issues:
                            self.assertEqual(issue.find('ai_review').get('finding_id'), issue.get('id'))
                        self.assertEqual({issue.findtext('ai_review/replacement_code') for issue in issues},
                                         {replacement, None})

            upload = io.BytesIO()
            with ZipFile(upload, 'w') as bundle:
                bundle.writestr('first/example.py', 'eval(input())\n')
                bundle.writestr('second/example.py', '\n\neval(\n    input()\n)\n')
            upload.seek(0)
            response = client.post('/stage5', data={'file': (upload, 'project.zip'), 'ai_consent': 'yes'})
            self.assertEqual(response.status_code, 200)
            for file_no, folder, line_text in ((1, 'first', 'Line 1'), (2, 'second', 'Lines 3–5')):
                for stage in (3, 4, 5):
                    with self.subTest(folder=folder, stage=stage):
                        section = response.text.split(f'id="file-{file_no}-result-{stage}"', 1)[1].split('</section>', 1)[0]
                        location = section.split(f'<bdi>{folder}/example.py</bdi>', 1)[1]
                        self.assertIn(line_text, location.split('</span>' if stage < 5 else '</h3>', 1)[0])
                        if stage == 5:
                            self.assertIn('Suggested replacement code', section)
