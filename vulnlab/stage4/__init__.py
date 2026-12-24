# Stage 4 Semgrep CE scanner using local YAML rules (operates on raw source, not Stage 2 AST).

import hashlib
from importlib import metadata
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from ..common import LANGUAGES, MAX_FILE_BYTES
from ..findings import unique_findings
from ..processes import run_process

RULE_FILE = Path(__file__).with_name('stage4.yml')
SCANNER_TIMEOUT = 45
SEVERITY_LEVELS = {'ERROR': 'High', 'WARNING': 'Medium', 'INFO': 'Low'}


def unavailable(message: str, status: str = 'unavailable') -> dict:
    return {
        'status': status,
        'engine': 'Semgrep CE',
        'message': message,
        'findings': [],
    }


def normalize_result(raw: dict, source: str) -> dict:
    extra = raw['extra']
    meta = extra.get('metadata', {})
    line = int(raw['start']['line'])
    end_line = int(raw['end']['line'])
    raw_severity = extra['severity']
    severity = SEVERITY_LEVELS.get(raw_severity, raw_severity.title())
    snippet = '\n'.join(source.splitlines()[max(0, line - 1):min(end_line, line + 2)])[:600]

    return {
        'stage': 4,
        'origin': 'Semgrep CE',
        'rule_id': raw['check_id'],
        'category': meta.get('issue_category', 'Security indicator'),
        'severity': severity,
        'cwe': meta.get('cwe', ''),
        'line': line,
        'end_line': end_line,
        'scope': '',
        'message': extra['message'],
        'recommendation': meta.get('recommendation', 'Review the indicated code and rule.'),
        'evidence': snippet,
        'needs_review': True,
    }


def _build_semgrep_env(folder: Path) -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if not key.startswith('SEMGREP_')}
    env.update(
        SEMGREP_SEND_METRICS='off',
        SEMGREP_ENABLE_VERSION_CHECK='0',
        SEMGREP_SETTINGS_FILE=str(folder / 'settings.yml'),
        SEMGREP_LOG_FILE=str(folder / 'semgrep.log'),
        PYTHONUTF8='1',
        PYTHONIOENCODING='utf-8',
    )
    return env


def scan_with_semgrep(source: str, language: str, timeout: int = SCANNER_TIMEOUT) -> dict:
    try:
        version = metadata.version('semgrep')
    except metadata.PackageNotFoundError:
        return unavailable('Semgrep is not installed in this Python environment. Run setup.bat.')

    if not RULE_FILE.is_file():
        return unavailable('The Stage 4 rule file is missing. Restore vulnlab/stage4/stage4.yml.')

    suffix = next(ext for ext, lang in LANGUAGES.items() if lang == language)

    try:
        with TemporaryDirectory(prefix='cp2-scan-') as directory:
            folder = Path(directory)
            target = folder / ('source' + suffix)
            target.write_text(source, encoding='utf-8', newline='')

            # Isolate environment and cwd so external .semgrepignore or global settings do not interfere.
            env = _build_semgrep_env(folder)
            executable = Path(sys.executable).with_name('semgrep.exe' if os.name == 'nt' else 'semgrep')
            memory_mb = 768 if target.stat().st_size > 1024 * 1024 else 256

            args = [
                str(executable),
                'scan',
                '--config',
                str(RULE_FILE),
                '--json',
                '--metrics=off',
                '--disable-version-check',
                '--disable-nosem',
                '--no-git-ignore',
                '--no-rewrite-rule-ids',
                '--jobs=1',
                '--timeout=5',
                f'--max-memory={memory_mb}',
                f'--max-target-bytes={MAX_FILE_BYTES}',
                '--quiet',
                str(target),
            ]

            result = run_process(args, cwd=folder, env=env, timeout=timeout)
            if result.returncode not in (0, 1):
                return unavailable(f'Semgrep failed with exit code {result.returncode}; scan is incomplete.', 'failed')

            data = json.loads(result.stdout)
            errors = data.get('errors', [])
            scanned_paths = data.get('paths', {}).get('scanned', [])
            scanned_target = any((folder / path).resolve() == target.resolve() for path in scanned_paths)

            normalized = [normalize_result(raw, source) for raw in data['results']]
            findings = unique_findings(normalized)

            if not errors and scanned_target:
                status = 'completed'
                message = 'Selected local rules completed.'
            else:
                status = 'partial'
                message = 'Semgrep reported errors or did not scan the target; results are incomplete.'

            return {
                'status': status,
                'engine': 'Semgrep CE',
                'version': version,
                'rules_version': '1.2',
                'rules_sha256': hashlib.sha256(RULE_FILE.read_bytes()).hexdigest(),
                'rule_source': 'Project-authored local YAML configuration',
                'findings': findings,
                'message': message,
                'error_count': len(errors),
                'scanned_files': 1 if scanned_target else 0,
            }
    except subprocess.TimeoutExpired:
        return unavailable(f'Semgrep exceeded the {timeout}-second time limit.', 'timeout')
    except (OSError, ValueError, KeyError, TypeError):
        return unavailable('Semgrep could not start or returned an unreadable report.', 'failed')
