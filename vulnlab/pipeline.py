from datetime import datetime, timezone
import json
import subprocess
import sys

from .common import ROOT, StageError
from .findings import unique_findings
from .processes import run_process
from .stage4 import scan_with_semgrep
from .stage5 import review_findings


def _parse_worker_reply(stdout: str, worker_stage, run_rules: bool) -> dict:
    unreadable_report = 'The analysis worker returned an unreadable report.'

    try:
        data = json.loads(stdout)
    except ValueError as exc:
        raise StageError(unreadable_report, worker_stage) from exc

    if not isinstance(data, dict):
        raise StageError(unreadable_report, worker_stage)

    if 'error' in data:
        raise StageError(data['error'], data.get('failed_stage', worker_stage))

    if not isinstance(data.get('structure'), dict):
        raise StageError(unreadable_report, worker_stage)

    if run_rules:
        stage3 = data.get('stage3')
        if not isinstance(stage3, dict):
            raise StageError(unreadable_report, worker_stage)
        if not isinstance(stage3.get('findings'), list):
            raise StageError(unreadable_report, worker_stage)
        if not isinstance(stage3.get('limitations'), list):
            raise StageError(unreadable_report, worker_stage)

    return data


def run_stage3_worker(item, timeout: int = 10, *, run_rules: bool = True) -> dict:
    worker_stage = '2 or 3' if run_rules else 2
    payload = {
        'source': item.source,
        'language': item.language,
        'run_rules': run_rules,
    }

    try:
        result = run_process(
            [sys.executable, '-m', 'vulnlab.analysis_worker'],
            cwd=ROOT,
            timeout=timeout,
            input_text=json.dumps(payload),
        )
    except subprocess.TimeoutExpired as exc:
        raise StageError(
            f'The analysis worker exceeded the {timeout}-second limit.',
            worker_stage,
        ) from exc
    except OSError as exc:
        raise StageError('The analysis worker could not start.', worker_stage) from exc

    if result.returncode:
        raise StageError('The analysis worker stopped unexpectedly.', worker_stage)

    return _parse_worker_reply(result.stdout, worker_stage, run_rules)


def _run_stage4(item, through_stage: int) -> dict:
    if through_stage >= 4:
        return scan_with_semgrep(item.source, item.language)

    return {
        'status': 'not_requested',
        'engine': 'Semgrep CE',
        'findings': [],
        'message': 'Semgrep was not selected.',
    }


def _run_stage5(report: dict, language: str, through_stage: int, consent: bool) -> None:
    if through_stage != 5:
        report['stage5'] = {
            'status': 'not_requested',
            'message': 'Use the Stage 5 page for AI review.',
            'reviews': [],
        }
        return

    review = review_findings(report['findings'], language, consent)
    report['stage5'] = review

    if review['status'] == 'completed':
        report['stages_completed'].append(5)
    elif review['status'] not in ('no_findings', 'declined'):
        report['status'] = 'partial'


def _collect_limitations(base_limitations: list[str], through_stage: int) -> list[str]:
    limitations = base_limitations.copy()

    if through_stage >= 4:
        limitations.append('Findings from different stages may describe the same underlying issue.')
    if through_stage >= 3:
        limitations.append('Analysis is single-file and static, with limited authentication coverage.')

    return limitations


def analyze(item, through_stage: int = 4, consent: bool = False) -> dict:
    if through_stage >= 2:
        report = run_stage3_worker(item, run_rules=through_stage >= 3)
    else:
        report = {}

    report.update(
        schema_version='cp2-security-1.0',
        filename=item.filename,
        language=item.language,
        size_bytes=item.size_bytes,
        created_utc=datetime.now(timezone.utc).isoformat(),
        stages_completed=list(range(1, min(through_stage, 3) + 1)),
    )

    stage3 = report.setdefault('stage3', {
        'status': 'not_requested',
        'findings': [],
        'limitations': [],
    })

    stage4 = _run_stage4(item, through_stage)
    report['stage4'] = stage4

    if stage4['status'] == 'completed':
        report['stages_completed'].append(4)

    if stage4['status'] in ('completed', 'not_requested'):
        report['status'] = 'completed'
    else:
        report['status'] = 'partial'

    report['findings'] = unique_findings(stage3['findings'] + stage4['findings'])
    _run_stage5(report, item.language, through_stage, consent)

    report['summary'] = {
        'stage3_findings': len(stage3['findings']),
        'stage4_findings': len(stage4['findings']),
        'total_findings': len(report['findings']),
    }
    report['limitations'] = _collect_limitations(stage3['limitations'], through_stage)

    return report