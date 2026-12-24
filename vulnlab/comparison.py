# Benchmark comparison against labelled fixtures and saved Bandit baseline results.

from collections import Counter
from functools import lru_cache
import hashlib
import json
from pathlib import PurePosixPath

from .common import ROOT

CWE_LABELS = {'CWE-89': 'SQL injection', 'CWE-79': 'DOM-based XSS'}


@lru_cache(maxsize=1)
def references():
    folder = ROOT / 'benchmark'
    labels = json.loads((folder / 'labels.json').read_text(encoding='utf-8'))
    bandit = json.loads((folder / 'bandit.json').read_text(encoding='utf-8'))
    sql_labels = json.loads((folder / 'sql_injection_labels.json').read_text(encoding='utf-8'))
    return labels, bandit, sql_labels


def _stage_outcome(stage: dict, case: dict) -> str:
    if stage['status'] != 'completed':
        return 'Unavailable'

    end_line = case.get('end_line', case['line'])
    hit = any(
        f['cwe'] == case['cwe'] and f['line'] <= end_line and case['line'] <= f['end_line']
        for f in stage['findings']
    )
    if case['expected']:
        return 'Detected' if hit else 'Missed'
    return 'Unexpected warning' if hit else 'Correctly clear'


def _bandit_outcome(baseline: dict, filename: str, line: int) -> str:
    in_scope = any(
        PurePosixPath(path.replace('\\', '/')).name == filename
        for path in baseline['metrics']
    )
    if not in_scope:
        return 'Outside Python scope'

    hits = []
    for hit in baseline['results']:
        hit_file = PurePosixPath(hit['filename'].replace('\\', '/')).name
        if hit_file == filename and hit['line_number'] == line:
            hits.append(f"{hit['test_id']} (CWE-{hit['issue_cwe']['id']})")

    return ', '.join(hits) or 'No warning'


def compare(source: str, report: dict):
    labels, baseline, sql_labels = references()
    digest = hashlib.sha256(source.encode('utf-8')).hexdigest()

    standard_fixture = labels.get(digest)
    fixture = standard_fixture or sql_labels.get(digest)
    if fixture is None:
        return None

    stages = (3, 4) if standard_fixture else (3,)
    rows = []

    for case in fixture['cases']:
        row = dict(case)
        for number in stages:
            row[f'stage{number}'] = _stage_outcome(report[f'stage{number}'], case)
        if standard_fixture:
            row['bandit'] = _bandit_outcome(baseline, fixture['file'], case['line'])
        rows.append(row)

    return rows


def summarize_benchmark(reports: list[dict], through_stage: int):
    comparisons = [report.get('comparison') for report in reports]
    if not all(rows and 'stage4' in rows[0] for rows in comparisons):
        return None

    cases = [case for rows in comparisons for case in rows]
    positives = sum(case['expected'] for case in cases)
    rows = []

    for stage in range(3, min(through_stage, 4) + 1):
        outcomes = Counter(case[f'stage{stage}'] for case in cases)
        rows.append({
            'stage': stage,
            'available': not outcomes['Unavailable'],
            'caught': outcomes['Detected'],
            'missed': outcomes['Missed'],
            'false_warnings': outcomes['Unexpected warning'],
        })

    return {'rows': rows, 'positives': positives, 'negatives': len(cases) - positives}


def summarize_local_results(reports: list[dict], through_stage: int) -> dict:
    stages = range(3, min(through_stage, 4) + 1)
    findings = Counter(
        (row['cwe'], row['stage'])
        for report in reports
        for row in report.get('findings', [])
    )
    incomplete = any(
        report.get(f'stage{number}', {}).get('status') != 'completed'
        for report in reports
        for number in stages
    )

    rows = []
    for (cwe, number), count in sorted(findings.items()):
        label = f'{CWE_LABELS[cwe]} ({cwe})' if cwe in CWE_LABELS else (cwe or 'Unspecified CWE')
        rows.append({
            'check': label,
            'scanner': 'Project rules' if number == 3 else 'Semgrep',
            'findings': count,
        })

    return {'rows': rows, 'incomplete': incomplete}
