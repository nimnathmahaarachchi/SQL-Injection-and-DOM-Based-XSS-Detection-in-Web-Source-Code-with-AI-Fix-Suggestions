

import hashlib

# Severity reflects potential 
RULES = {
    'S3-LOGIN-EXEMPT': (
        'Login rate-limit exemption',
        'Medium',
        'CWE-307',
        'A POST login route explicitly opts out of a Flask-Limiter instance.',
        'Remove the exemption and apply an appropriate login limit, or verify equivalent enforcement in the gateway or identity provider.',
    ),
    'S3-SQL': (
        'SQL injection',
        'High',
        'CWE-89',
        'Recognized external input reaches SQL query text.',
        'Use a fixed query with driver placeholders and bind values separately.',
    ),
    'S3-XSS': (
        'DOM XSS',
        'High',
        'CWE-79',
        'Recognized external input reaches an HTML-writing operation.',
        'Use textContent for plain text. If HTML is required, use a suitable HTML sanitizer.',
    ),
    'S3-SECRET': (
        'Hardcoded credential indicator',
        'Medium',
        'CWE-798',
        'A credential-like variable is assigned a nonempty literal string.',
        'Load real secrets from protected configuration and rotate any exposed credentials.',
    ),
    'S3-PATH': (
        'Untrusted file path',
        'Medium',
        'CWE-22',
        'Recognized external input reaches a file path; containment has not been established.',
        'Resolve the path and verify it stays inside the permitted directory before accessing it.',
    ),
    'S3-EVAL': (
        'Dynamic code execution',
        'High',
        'CWE-95',
        'Recognized external input reaches eval.',
        'Avoid evaluating user text as code. Parse expected data and validate its structure.',
    ),
    'S3-COMMAND': (
        'Command injection indicator',
        'High',
        'CWE-78',
        'Recognized external input reaches a command execution operation.',
        'Use an allowlist and a fixed program with separate arguments; avoid shell command strings.',
    ),
    
    'S3-XXE': (
        'XML external entity configuration indicator',
        'Medium',
        'CWE-611',
        'An XML parser setting explicitly enables external general entities.',
        'Disable unnecessary DTDs and external entities and restrict external DTD and schema access.',
    ),
}


def make_finding(rule_id: str, source: str, line: int, end_line: int, scope: str = '<module>') -> dict:
    category, severity, cwe, message, recommendation = RULES[rule_id]
    lines = source.splitlines()
    evidence = '\n'.join(lines[max(0, line - 1):min(end_line, line + 2)])[:600]

    return {
        'stage': 3,
        'origin': 'Project rules',
        'rule_id': rule_id,
        'category': category,
        'severity': severity,
        'cwe': cwe,
        'line': line,
        'end_line': end_line,
        'scope': scope,
        'message': message,
        'recommendation': recommendation,
        'evidence': evidence,
        'needs_review': True,
    }


def unique_findings(findings: list[dict]) -> list[dict]:
    result = []
    seen = set()

    for finding in sorted(findings, key=lambda f: (f['line'], f['stage'], f['rule_id'])):
        # Include stage in the deduplication key so Stage 3 and Stage 4 matches on the same line are both kept.
        key = (finding['stage'], finding['rule_id'], finding['line'], finding['end_line'])
        if key in seen:
            continue
        seen.add(key)

        item = dict(finding)
        item['id'] = hashlib.sha256(repr(key).encode()).hexdigest()[:12]
        result.append(item)

    return result
