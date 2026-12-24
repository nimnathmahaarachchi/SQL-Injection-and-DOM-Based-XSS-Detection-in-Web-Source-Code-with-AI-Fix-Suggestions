"""

These checks test behavior, not real-world detection accuracy. No uploaded sample runs.

"""
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import unittest
from unittest.mock import patch
from xml.etree import ElementTree as ET
from werkzeug.datastructures import FileStorage, MultiDict
from vulnlab.common import InputError, ROOT, StageError, validate_upload
from vulnlab.findings import unique_findings
from vulnlab.pipeline import analyze, run_stage3_worker
from vulnlab.reporting import to_xml
from vulnlab.stage1 import ValidatedSource, validate_request
from vulnlab.stage2 import prepare_structure 
from vulnlab.stage3 import analyze_rules
from vulnlab.stage4 import scan_with_semgrep
from vulnlab.web import create_app


def item(source, language='python', filename=None):
    """Make an accepted-file container for tests that start after Stage 1."""
    return ValidatedSource(filename or {'python':'test.py','javascript':'test.js','java':'Test.java'}[language],
                           language, source, len(source.encode()))


def rules(source, language='python'):
    """Run real Stage 2 and Stage 3 in this test process to inspect individual rule behavior."""
    tree, summary = prepare_structure(source, language)
    return analyze_rules(source, language, tree)['findings']


class UploadAndRuleTests(unittest.TestCase):
    """ the first 3 functions only rule is to check the validation and verification of the files  """
    #Unsupported filename, empty text, whitespace, binary/control bytes, and invalid encoding
    #Stage 1 is called validate_upload
    def test_reject_invalid_uploads(self):
        for name, data in [('file.exe', b'x'), ('file.py', b''), ('file.py', b' \n'),
                           ('file.py', b'\xef\xbb\xbf'), ('file.py', b'\x00'), ('file.py', b'\xff')]:
            with self.subTest(name=name, data=data), self.assertRaises(InputError):
                validate_upload(name, data)

    #Four bytes with a three-byte limit; then a simulated upload named
    # stage 1 validate_upload and validate_request called
    def test_file_size_and_display_name(self):
        with self.assertRaises(InputError):
            validate_upload('a.py', b'abcd', 3)
        accepted = validate_request(MultiDict([('file', FileStorage(io.BytesIO(b'x=1'), filename='../x.py'))]), 100)
        self.assertEqual(accepted.filename, 'x.py')

    # Testing two uploads and cancelling it Stage 1 validate reuqest called
    
    def test_multiple_uploads_rejected(self):
        files = MultiDict([('file', FileStorage(io.BytesIO(b'x=1'), filename='x.py')),
                           ('file', FileStorage(io.BytesIO(b'y=1'), filename='y.py'))])
        with self.assertRaises(InputError):
            validate_request(files, 100)


    #Broken Python, JavaScript, and Java strings, 	Syntax errors are reported.
    def test_syntax_failures(self):
        for language, source in [('python', 'def broken(:'), ('javascript', 'const = ;'),
                                 ('java', 'class Broken { void x( }')]:
            with self.subTest(language=language), self.assertRaises(InputError):
                prepare_structure(source, language)

#----------------------------------------------------------------------------------------------------------    
    """ From this part onwards the checks are for Code structure and Language-Rule """
#-------------------------------------------------------------------------------------------------------------------
  
    #Three language examples; directly calls
    #Stage 3 produces findings without parsing the source again.
    def test_tree_reused(self):
        for language, source in [('python', 'eval(input())'), ('javascript', 'eval(location.hash)'),
                                 ('java', 'class A {void x(){ Runtime.getRuntime().exec(System.getenv("X")); }}')]:
            tree, summary = prepare_structure(source, language)
            with patch('vulnlab.stage2.ast.parse', side_effect=AssertionError('reparsed')), \
                 patch('vulnlab.stage2.structure.parse', side_effect=AssertionError('reparsed')):
                self.assertTrue(analyze_rules(source, language, tree)['findings'])
   
    #SQL injection check
    #Python SQL strings through rules
    #Input joined into query text returns S3-SQL; a separately bound value produces an empty findings list.
    def test_python_input_to_sql_and_bound_alternative(self):
            self.assertEqual(
            rules("x=input()\n"
                  "c.execute('select '+x)")[0]['rule_id'],
            'S3-SQL'
            )
            self.assertEqual(
                rules("x=input()\n"
                    "c.execute('select ?', (x,))"),
                []
            )

    #Smart Detection check
    # An aliased os.system call and a locally defined function named eval, through rules
    # test checks that your scanner sees through the nickname and still flags
    def test_python_import_alias_and_shadowed_api(self):
        self.assertEqual(
            rules('from os import system as run\n'
                  'run(input())')[0]['rule_id'],
            'S3-COMMAND'
        )
        self.assertEqual(
            rules('def eval(value):\n'
                  '    return value\n'
                  'eval(input())'),
            []
        )

    #checks if scanner checks through if/else paths, thinking x might be risky
    #Used SQl through rules
    def test_python_branch_merge(self):
        self.assertTrue(
            rules("if flag:\n"
                  "    x=input()\n"
                  "else:\n"
                  "    x='fixed'\n"
                  "c.execute(x)")
        )

    #outer x bad , def a(x) new so safe
    #Does not automatically treat the parameter as the outside input.
    def test_python_scope_does_not_leak(self):
        self.assertEqual(
            rules("x=input()\n"
                  "def example(x):\n"
                  "    c.execute(x)"),
            []
        )

    # password looking and eval lookup text
    #produce not return finidngss
    def test_python_comment_is_not_a_finding(self):
        self.assertEqual(
            rules("# password='fake'\n"
                  "text='eval(input())'"),
            []
        )

    # checks for XSS in js
    # difference between an unsafe way and a safe way of displaying URL data
    # x in inner.html causes to run scripts within, x in content just plain text
    def test_javascript_input_to_html_and_safe_alternative(self):
        self.assertTrue(
            rules('let x=location.hash; box.innerHTML=x;', 'javascript')
        )
        self.assertEqual(
            rules('let x=location.hash; box.textContent=x;', 'javascript'),
            []
        )

    # XSS
    # written in mordern javacript arrow functions
    # flags ones still inside the arrow funcitons

    def test_javascript_arrow_function_checked(self):
        self.assertTrue(
            rules(
                'const render = () => { box.innerHTML = location.hash; };',
                'javascript'
            )
        )

    
    # outer x from the URL is risky, function x is a new parameter so safe
    # does not treat the function parameter as the outside input
    def test_javascript_parameter_shadow(self):
        self.assertEqual(
            rules(
                'let x=location.hash; function show(x){box.innerHTML=x;}',
                'javascript'
            ),
            []
        )

    # SQL injection in Java
    # input from getParameter joined into SQL through rules
    # flags the joined query and returns S3-SQL
    def test_java_input_to_sql(self):
        source = (
            'class A {void run(){ '
            'String x=r.getParameter("n"); '
            's.executeQuery("select "+x); }}'
        )
        self.assertEqual(rules(source, 'java')[0]['rule_id'], 'S3-SQL')

    # SQL injection inside a prepared statement
    # input still joined into the query text so not safe
    # checks that rules still flags it inside prepareStatement
    def test_java_prepared_query_text(self):
        self.assertTrue(
            rules(
                'class A {void x(){ '
                'c.prepareStatement("select "+r.getParameter("n")); }}',
                'java'
            )
        )

    # safe SQL query in Java
    # input passed separately using setString instead of joining the query
    # returns an empty findings list
    def test_java_bound_query(self):
        source = (
            'class A {void x(){ '
            'String x=r.getParameter("n"); '
            'PreparedStatement q=c.prepareStatement("select ?"); '
            'q.setString(1,x); q.executeQuery(); }}'
        )
        self.assertEqual(rules(source, 'java'), [])

    # checks the real worker with Python, JavaScript and Java sample files
    # Stage 2 and Stage 3 through run_stage3_worker
    # returns code structure and findings for each language
    def test_real_worker_all_languages(self):
        for filename, language in [('unsafe.py', 'python'), ('unsafe.js', 'javascript'), ('Unsafe.java', 'java')]:
            with self.subTest(language=language):
                report = run_stage3_worker(item((ROOT/'samples'/filename).read_text(), language))
                self.assertTrue(report['stage3']['findings'])
                self.assertGreater(report['structure']['node_count'], 0)

    # checks when the worker takes too long or crashes
    # run_stage3_worker called with a simulated timeout or failed process
    # StageError is raised instead of returning a normal result
    def test_worker_timeout_and_crash(self):
        for behavior in [subprocess.TimeoutExpired('worker', 10), subprocess.CompletedProcess([], 1, '', '')]:
            with self.subTest(behavior=behavior):
                options = {'side_effect': behavior} if isinstance(behavior, Exception) else {'return_value': behavior}
                with patch('vulnlab.pipeline.run_process', **options), self.assertRaises(StageError):
                    run_stage3_worker(item('x=1'))

    # broken Python code passed through analyze
    # Stage 2 reports the syntax error
    # checks that the Stage 4 scanner is not called
    def test_bad_syntax_does_not_run_scanner(self):
        with patch('vulnlab.pipeline.scan_with_semgrep') as scanner, self.assertRaises(StageError) as error:
            analyze(item('def broken(:'))
        self.assertEqual(error.exception.stage, 2)
        scanner.assert_not_called()

    # checks that analysis stops at Stage 3 when requested
    # analyze called with through_stage=3
    # only stages 1, 2 and 3 completed, Stage 4 scanner not called
    def test_stage3_does_not_run_scanner(self):
        with patch('vulnlab.pipeline.scan_with_semgrep') as scanner:
            report = analyze(item('x=1'), through_stage=3)
        scanner.assert_not_called()
        self.assertEqual(report['stages_completed'], [1, 2, 3])

    # checks when the Stage 4 scanner fails
    # Stage 3 findings are still kept and status becomes partial
    # Stage 4 is not included in the completed stages
    def test_stage4_failure_keeps_stage3(self):
        with patch('vulnlab.pipeline.scan_with_semgrep', return_value={'status':'failed','findings':[]}):
            report = analyze(item('eval(input())'))
        self.assertEqual(report['status'], 'partial')
        self.assertNotIn(4, report['stages_completed'])
        self.assertTrue(report['findings'])


class ScannerAdapterTests(unittest.TestCase):
    # checks scanner timeout, wrong JSON and a failed scanner process
    # Stage 4 scan_with_semgrep called
    # returns timeout or failed depending on the problem
    def test_timeout_and_unreadable_report(self):
        for behavior, expected in [(subprocess.TimeoutExpired('semgrep', 45), 'timeout'),
                                   (subprocess.CompletedProcess([], 0, 'not json', ''), 'failed'),
                                   (subprocess.CompletedProcess([], 2, '{}', ''), 'failed')]:
            with self.subTest(expected=expected):
                options = {'side_effect': behavior} if isinstance(behavior, Exception) else {'return_value': behavior}
                with patch('vulnlab.stage4.run_process', **options):
                    self.assertEqual(scan_with_semgrep('x=1', 'python')['status'], expected)

    # scanner report returned but no file was scanned
    # Stage 4 scan_with_semgrep called
    # returns partial because the file was skipped
    def test_skipped_target_is_partial(self):
        result = subprocess.CompletedProcess([], 0, json.dumps({'results': [], 'errors': [], 'paths': {'scanned': []}}), '')
        with patch('vulnlab.stage4.run_process', return_value=result):
            self.assertEqual(scan_with_semgrep('x=1', 'python')['status'], 'partial')

    # checks when Semgrep is not installed
    # Stage 4 scan_with_semgrep called
    # returns unavailable instead of a normal scan result
    def test_missing_scanner(self):
        from importlib.metadata import PackageNotFoundError
        with patch('vulnlab.stage4.metadata.version', side_effect=PackageNotFoundError):
            self.assertEqual(scan_with_semgrep('x=1', 'python')['status'], 'unavailable')

    # checks the temporary file and local scanner command
    # metrics off, nosem disabled and no autofix in the command
    # temporary file exists during the scan and is removed after
    def test_temp_file_removed_and_local_command(self):
        seen = []
        def fake(args, *, cwd, timeout, env):
            target = Path(args[-1]); seen.append(target)
            self.assertTrue(target.is_file())
            self.assertEqual(env['SEMGREP_SEND_METRICS'], 'off')
            self.assertIn('--disable-nosem', args)
            self.assertNotIn('--autofix', args)
            return subprocess.CompletedProcess(args, 0, json.dumps({'results':[], 'errors':[], 'paths':{'scanned':[str(target)]}}), '')
        with patch('vulnlab.stage4.run_process', side_effect=fake):
            self.assertEqual(scan_with_semgrep('x=1', 'python')['status'], 'completed')
        self.assertFalse(seen[0].exists())


class WebAndExportTests(unittest.TestCase):
    # creates the test app and client before each check below
    # create_app called with CSRF disabled for these upload checks
    def setUp(self):
        self.app = create_app({'TESTING': True, 'WTF_CSRF_ENABLED': False})
        self.client = self.app.test_client()

    # checks the home page and all five stage pages
    # each page opens successfully and returns 200
    def test_pages(self):
        for url in ('/', '/stage1', '/stage2', '/stage3', '/stage4', '/stage5'):
            self.assertEqual(self.client.get(url).status_code, 200)

    # broken Python string uploaded to the Stage 1 page
    # Stage 1 only checks the file, not the code syntax
    # file accepted with no findings and worker not called
    def test_stage1_only_accepts_source_without_parsing(self):
        with patch('vulnlab.pipeline.run_stage3_worker') as worker:
            response = self.client.post('/stage1?format=json', data={
                'file': (io.BytesIO(b'def broken(:'), 'example.py')})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['stages_completed'], [1])
        self.assertEqual(response.json['findings'], [])
        worker.assert_not_called()

    # eval(input()) uploaded to the Stage 2 page
    # Stage 2 returns code structure only
    # Stage 3 not requested so findings list stays empty
    def test_stage2_returns_structure_without_project_findings(self):
        response = self.client.post('/stage2?format=json', data={
            'file': (io.BytesIO(b'eval(input())'), 'example.py')})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['stages_completed'], [1, 2])
        self.assertGreater(response.json['structure']['node_count'], 0)
        self.assertEqual(response.json['stage3']['status'], 'not_requested')
        self.assertEqual(response.json['findings'], [])

    # checks an upload without a CSRF token
    # Stage 3 page called with CSRF enabled
    # upload rejected with 400 because the token is missing
    def test_csrf_required(self):
        client = create_app({'TESTING': True}).test_client()
        response = client.post('/stage3', data={'file':(io.BytesIO(b'x=1'), 'x.py')})
        self.assertEqual(response.status_code, 400)

    # checks an upload with the real CSRF token from the form
    # Stage 3 called with eval(input())
    # upload accepted with 200 and a Stage 3 finding returned in JSON
    def test_real_form_token_and_json(self):
        client = create_app({'TESTING': True}).test_client()
        token = re.search(r'name="csrf_token" value="([^"]+)"', client.get('/stage3').text).group(1)
        response = client.post('/stage3?format=json', data={'csrf_token':token,'file':(io.BytesIO(b'eval(input())'), 'x.py')})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['findings'][0]['stage'], 3)

    # unsupported .exe file uploaded to the Stage 4 page
    # Stage 1 validation rejects the file
    # returns 400 and shows failed_stage as 1
    def test_upload_error(self):
        response = self.client.post('/stage4?format=json', data={'file':(io.BytesIO(b'x'), 'x.exe')})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json['failed_stage'], 1)

    # checks an upload request larger than the allowed size
    # sent to the Stage 4 page
    # request rejected with 413
    def test_large_request(self):
        response = self.client.post('/stage4', data=b'x'*(self.app.config['MAX_CONTENT_LENGTH'] + 1), content_type='application/octet-stream')
        self.assertEqual(response.status_code, 413)

    # script tags inside a password string uploaded to Stage 3
    # checks that tags are shown as text in the HTML report
    # Cache-Control is no-store so the browser is told not to save the response
    def test_html_evidence_escaped(self):
        response = self.client.post('/stage3', data={'file':(io.BytesIO(b'password="<script>alert(1)</script>"'), 'x.py')})
        self.assertIn('&lt;script&gt;', response.text)
        self.assertNotIn('<script>', response.text)
        self.assertEqual(response.headers['Cache-Control'], 'no-store')

    # checks special characters and an invalid XML character in the report
    # Stage 3 called with XML output
    # XML opens with a recommendation and Stage 5 stays not requested
    def test_xml_is_well_formed_and_has_fixes(self):
        response = self.client.post('/stage3?format=xml', data={'file':(io.BytesIO('password="<&\ufffe"'.encode()), 'x.py')})
        self.assertEqual(response.status_code, 200)
        root = ET.fromstring(response.data)
        self.assertTrue(root.find('issues/issue/recommendation').text)
        self.assertEqual(root.find("stages/stage[@number='5']").get('status'), 'not_requested')

    # Python code that would create a file if it runs
    # uploaded to Stage 3 for checking only
    # file is not created, showing the uploaded code was not executed
    def test_source_never_executed(self):
        marker = ROOT / 'must_not_exist.txt'
        source = f"from pathlib import Path\nPath({str(marker)!r}).write_text('executed')"
        self.assertFalse(marker.exists())
        self.client.post('/stage3', data={'file':(io.BytesIO(source.encode()), 'x.py')})
        self.assertFalse(marker.exists())


# runs all checks when this file is started directly
if __name__ == '__main__':
    unittest.main()
