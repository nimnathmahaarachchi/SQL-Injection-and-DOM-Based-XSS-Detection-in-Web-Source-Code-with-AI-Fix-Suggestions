from base64 import b64encode
import secrets
from time import perf_counter

from flask import Flask, Response, jsonify, render_template, request
from flask_wtf.csrf import CSRFError, CSRFProtect

from .common import InputError, MAX_ARCHIVE_BYTES, MAX_FILE_BYTES, ROOT, StageError
from .comparison import compare, summarize_benchmark, summarize_local_results
from .coverage import file_coverage
from .pipeline import analyze
from .reporting import to_xml
from .stage1 import read_submission

STAGE_NAMES = {
    1: 'Upload validation',
    2: 'Source structure',
    3: 'Project rules',
    4: 'Semgrep scan',
    5: 'AI review',
}

CSP_POLICY = (
    "default-src 'self'; script-src 'none'; style-src 'self'; "
    "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
)


def analyze_item(item, archive, through_stage: int, consent: bool) -> dict:
    started = perf_counter()

    try:
        report = analyze(item, through_stage=through_stage, consent=consent)
        if through_stage >= 3:
            comparison = compare(item.source, report)
            if comparison:
                report['comparison'] = comparison
    except StageError as exc:
        if archive is None:
            raise

        report = {
            'filename': item.filename,
            'language': item.language,
            'status': 'failed',
            'failed_stage': exc.stage,
            'error': str(exc),
        }

    report['elapsed_ms'] = round((perf_counter() - started) * 1000, 2)
    return report


def build_report(archive, items, through_stage: int, consent: bool) -> tuple[dict, list[dict]]:
    reports = []
    for item in items:
        reports.append(analyze_item(item, archive, through_stage, consent))

    if archive is None:
        return reports[0], reports

    complete = all(report['status'] == 'completed' for report in reports)
    archive_report = {
        'schema_version': 'cp2-archive-1.0',
        'filename': archive,
        'reports': reports,
        'status': 'completed' if complete else 'partial',
    }
    return archive_report, reports


def html_context(through_stage: int, report: dict, reports: list[dict], archive) -> dict:
    xml_download = b64encode(to_xml(report)).decode('ascii')
    file_summaries = []
    if through_stage >= 3:
        for file_report in reports:
            if 'error' in file_report:
                file_summaries.append(None)
            else:
                file_summaries.append(file_coverage(file_report, through_stage))

    benchmark_summary = None
    archive_summary = None
    if archive and through_stage >= 3:
        benchmark_summary = summarize_benchmark(reports, through_stage)
        if benchmark_summary is None:
            archive_summary = summarize_local_results(reports, through_stage)

    return {
        'through_stage': through_stage,
        'report': report,
        'reports': reports,
        'archive': archive,
        'xml_download': xml_download,
        'file_summaries': file_summaries,
        'archive_summary': archive_summary,
        'benchmark_summary': benchmark_summary,
    }


def create_app(config=None) -> Flask:
    app = Flask(
        __name__,
        template_folder=str(ROOT / 'templates'),
        static_folder=str(ROOT / 'static'),
    )
    app.config.update(
        SECRET_KEY=secrets.token_hex(32),
        DEFAULT_STAGE=4,
        MAX_FILE_BYTES=MAX_FILE_BYTES,
        MAX_CONTENT_LENGTH=MAX_ARCHIVE_BYTES + 65_536,
        MAX_FORM_PARTS=10,
        MAX_FORM_MEMORY_SIZE=131_072,
        TEMPLATES_AUTO_RELOAD=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE='Lax',
        TRUSTED_HOSTS=['127.0.0.1', 'localhost'],
    )
    app.config.update(config or {})
    CSRFProtect(app)

    def render_page(selected: int, **context):
        return render_template(
            'index.html', selected=selected, stage_names=STAGE_NAMES, **context
        )

    def error(message: str, stage: int = 1, status: int = 400, *, selected=None):
        if request.args.get('format') == 'json':
            return jsonify(error=message, failed_stage=stage), status

        route_args = request.view_args or {}
        selected_stage = selected or route_args.get('selected') or app.config['DEFAULT_STAGE']
        return render_page(selected_stage, error=message, failed_stage=stage), status

    @app.after_request
    def headers(response):
        response.headers['Cache-Control'] = 'no-store'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['Content-Security-Policy'] = CSP_POLICY
        return response

    @app.errorhandler(413)
    def too_large(_exc):
        return error(
            'The upload is too large. Choose up to five source files of at most 5 MiB each inside one ZIP.',
            status=413,
        )

    @app.errorhandler(CSRFError)
    def csrf_error(_exc):
        return error('Reload the page and choose the file again; the form token is missing or expired.')

    @app.route('/', methods=['GET', 'POST'])
    @app.route('/stage<int(min=1,max=5):selected>', methods=['GET', 'POST'])
    def index(selected=None):
        selected = selected or app.config['DEFAULT_STAGE']
        if request.method == 'GET':
            return render_page(selected)

        started = perf_counter()
        try:
            archive, items = read_submission(request.files, app.config['MAX_FILE_BYTES'])
            through_stage = selected
            if selected == 1 and request.form.get('run_all') == 'yes':
                through_stage = 5

            consent = request.form.get('ai_consent') == 'yes'
            report, reports = build_report(archive, items, through_stage, consent)
        except StageError as exc:
            return error(str(exc), stage=exc.stage, selected=selected)
        except InputError as exc:
            return error(str(exc), selected=selected)

        report['elapsed_ms'] = round((perf_counter() - started) * 1000, 2)
        output = request.args.get('format', 'html')

        if output == 'xml':
            return Response(
                to_xml(report),
                mimetype='application/xml',
                headers={'Content-Disposition': 'attachment; filename="vulnerability-report.xml"'},
            )
        if output == 'json':
            response = jsonify(report)
            response.headers['Content-Disposition'] = 'attachment; filename="vulnerability-report.json"'
            return response

        context = html_context(through_stage, report, reports, archive)
        return render_page(selected, **context)

    return app