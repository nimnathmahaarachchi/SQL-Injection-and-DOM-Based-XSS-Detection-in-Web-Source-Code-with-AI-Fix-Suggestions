"""Group scanner findings into the checks shown on each file's results page."""
from collections import defaultdict


CHECKS = (
    ('SQL injection', (
        (3, ('python', 'java'), 'external input reaching SQL query text', ('S3-SQL',)),
        (4, ('python',), 'request input reaching SQL query text', ('S4-PY-SQL',)),
        (4, ('java',), 'request input reaching SQL query text', ('S4-JAVA-SQL',)),
    )),
    ('DOM-based XSS', (
        (3, ('javascript',), 'external input reaching browser HTML', ('S3-XSS',)),
        (4, ('javascript',), 'browser HTML assignments and writes', ('S4-JS-HTML', 'S4-JS-OUTERHTML', 'S4-JS-DOCWRITE')),
    )),
    ('Weak authentication', (
        (3, ('python', 'java', 'javascript'), 'hardcoded credentials', ('S3-SECRET',)),
        (3, ('python',), 'login rate-limit exemptions', ('S3-LOGIN-EXEMPT',)),
        (4, ('python',), 'fast password hashing', ('S4-PY-PASSWORD-HASH',)),
    )),
    ('Insecure file handling', (
        (3, ('python', 'java'), 'untrusted file paths', ('S3-PATH',)),
        (4, ('python',), 'upload filenames and extensions', ('S4-PY-UPLOAD-NAME', 'S4-PY-UPLOAD-TYPE')),
    )),
    ('Dynamic code execution', (
        (3, ('python', 'javascript'), 'external input reaching code evaluation', ('S3-EVAL',)),
        (4, ('python',), 'code evaluation', ('S4-PY-EVAL',)),
        (4, ('javascript',), 'code evaluation and dynamic function construction', ('S4-JS-EVAL', 'S4-JS-FUNCTION')),
    )),
    ('Command injection and execution', (
        (3, ('python', 'java'), 'external input reaching command execution', ('S3-COMMAND',)),
        (4, ('python',), 'shell execution', ('S4-PY-SHELL',)),
        (4, ('java',), 'runtime command execution', ('S4-JAVA-COMMAND',)),
    )),
    ('Disabled TLS certificate verification', (
        (4, ('python',), 'disabled TLS certificate verification', ('S4-PY-TLS',)),
        (4, ('javascript',), 'disabled TLS certificate verification', ('S4-JS-TLS',)),
    )),
    ('Unsafe deserialization', (
        (4, ('python',), 'pickle deserialization', ('S4-PY-PICKLE',)),
        (4, ('java',), 'object deserialization', ('S4-JAVA-DESERIALIZE',)),
    )),
    ('Weak cryptographic hashes', (
        (4, ('java',), 'MD5 or SHA-1 selection', ('S4-JAVA-HASH',)),
    )),
    ('Weak ciphers', (
        (4, ('java',), 'DES selection', ('S4-JAVA-CIPHER',)),
    )),
    ('Server-side request forgery (SSRF)', (
        (4, ('python',), 'request input reaching an outbound HTTP URL', ('S4-PY-SSRF',)),
    )),
    ('XML external entities (XXE)', (
        (3, ('java',), 'XML parser settings enabling external entities', ('S3-XXE',)),
        (4, ('java',), 'XML parser settings enabling external entities', ('S4-JAVA-XXE',)),
    )),
    ('Open redirects', (
        (4, ('javascript',), 'query input reaching a redirect destination', ('S4-JS-REDIRECT',)),
    )),
)
PRIMARY_CHECKS = ('SQL injection', 'DOM-based XSS', 'Weak authentication', 'Insecure file handling')
CHECK_GROUPS = (
    ('Code and command execution', ('Dynamic code execution', 'Command injection and execution')),
    ('Data and XML processing', ('Unsafe deserialization', 'XML external entities (XXE)')),
    ('Cryptography and TLS', ('Disabled TLS certificate verification', 'Weak cryptographic hashes', 'Weak ciphers')),
    ('Requests and redirects', ('Server-side request forgery (SSRF)', 'Open redirects')),
)
SCANNERS = {3: 'Project rules', 4: 'Semgrep'}
LANGUAGE_NAMES = {'python': 'Python', 'java': 'Java', 'javascript': 'JavaScript'}


def _finding_count(status, cards):
    if status == 'Completed':
        return len(cards)
    if status == 'Incomplete':
        return f'{len(cards)} so far'
    return status


def file_coverage(report, through_stage):
    """Link findings to supported checks and distinguish incomplete or unrequested scans."""
    language = report['language']
    findings = sorted(report['findings'], key=lambda finding: finding['stage'])
    card_numbers = {finding['id']: number for number, finding in enumerate(findings, 1)}
    statuses = {stage: report[f'stage{stage}']['status'] for stage in SCANNERS}
    rows = []
    for check, rules in CHECKS:
        applicable = [(stage, ids) for stage, languages, _, ids in rules
                      if language in languages]
        requested = [(stage, ids) for stage, ids in applicable if stage <= through_stage]
        requested_rules = {(stage, rule) for stage, ids in requested for rule in ids}
        cards = [{'id': finding['id'], 'number': card_numbers[finding['id']]}
                 for finding in findings if (finding['stage'], finding['rule_id']) in requested_rules]
        scopes = defaultdict(dict)
        for stage, languages, scope, _ in rules:
            scopes[stage].setdefault(scope, []).extend(LANGUAGE_NAMES[name] for name in languages)
        scanners = []
        for stage, languages_by_scope in scopes.items():
            descriptions = [f'{scope} in {", ".join(languages)}'
                            for scope, languages in languages_by_scope.items()]
            scanners.append(f'{SCANNERS[stage]} ({" and ".join(descriptions)})')
        if not applicable:
            status = 'Not supported'
        elif not requested:
            status = 'Not run'
        elif any(statuses[stage] != 'completed' for stage, _ in requested):
            status = 'Incomplete'
        else:
            status = 'Completed'
        rows.append({'check': check, 'scanners': scanners, 'status': status,
                     'findings': _finding_count(status, cards), 'cards': cards})

    rows_by_check = {row['check']: row for row in rows}
    primary_rows = [rows_by_check[name] for name in PRIMARY_CHECKS]
    groups = []
    for group, checks in CHECK_GROUPS:
        group_rows = [rows_by_check[name] for name in checks]
        cards = sorted((card for row in group_rows for card in row['cards']), key=lambda card: card['number'])
        group_statuses = {row['status'] for row in group_rows}
        status = next(state for state in ('Incomplete', 'Completed', 'Not run', 'Not supported')
                      if state in group_statuses)
        groups.append({'check': group, 'rows': group_rows,
                       'findings': _finding_count(status, cards), 'cards': cards})

    incomplete = any(status != 'completed' for stage, status in statuses.items()
                     if stage <= through_stage)
    return {'rows': rows, 'primary_rows': primary_rows, 'groups': groups,
            'incomplete': incomplete, 'card_numbers': card_numbers}
