import io
import unittest
import zipfile
from xml.etree import ElementTree as ET
from vulnlab.common import MAX_FILE_BYTES, ROOT
from vulnlab.web import create_app


def archive(files, compression=zipfile.ZIP_DEFLATED):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', compression) as z:
        for name, content in files:
            z.writestr(name, content)
    return buf.getvalue()


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.client = create_app({'TESTING': True, 'WTF_CSRF_ENABLED': False}).test_client()

    def submit(self, raw, path='/stage1?format=json'):
        return self.client.post(path, data={'file': (io.BytesIO(raw), 'project.zip')})

    def test_five_full_size_sources(self):
        content = b'#' + b'x' * (MAX_FILE_BYTES - 1)
        result = self.submit(archive([(f'src/demo{i}.py', content) for i in range(5)], zipfile.ZIP_STORED))
        self.assertEqual(result.status_code, 200)
        self.assertEqual([r['size_bytes'] for r in result.json['reports']], [MAX_FILE_BYTES]*5)

    def test_archive_validation(self):
        for raw in (archive([]), b'invalid', archive([('x.py', b'x'*(MAX_FILE_BYTES+1))]),
                    archive([(f'{i}.py', 'pass') for i in range(6)]),
                    archive([('src/../bad.py','pass')]), archive([('not-source.txt','pass')]),
                    archive([('x.py','pass'),('X.py','pass')])):
            with self.subTest(size=len(raw)):
                self.assertEqual(self.submit(raw).status_code, 400)

    def test_failed_member_does_not_hide_sibling(self):
        raw = archive([('first/a.py', 'def broken('), ('second/a.py', 'value = 1')])
        root = ET.fromstring(self.submit(raw, '/stage2?format=xml').data)
        self.assertEqual(root.get('status'), 'partial')
        self.assertEqual(root.find('file_error').get('filename'), 'first/a.py')
        self.assertEqual(root.findtext('vulnerability_report/filename'), 'second/a.py')

    def test_benchmark_html(self):
        raw = (ROOT/'static/validation-examples-cp2.zip').read_bytes()
        page = self.submit(raw, '/stage4').get_data(as_text=True)
        self.assertEqual(page.count('class="stage-columns"'), 5)
        self.assertLess(page.index('id="file-1-result-3"'), page.index('id="file-1-result-4"'))
        self.assertEqual(page.count('<h2>Check against expected results</h2>'), 5)
        self.assertIn('B608 (CWE-89)', page)
        self.assertIn('The report name is rendered as plain text', page)
