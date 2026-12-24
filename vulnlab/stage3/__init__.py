

from ..findings import unique_findings
from .python_analyzer import analyze_python
from .java_analyzer import analyze_java
from .javascript_analyzer import analyze_javascript

ANALYZERS = {
    'python': analyze_python,
    'java': analyze_java,
    'javascript': analyze_javascript,
}

LIMITATIONS = [
    'Only selected input APIs and sensitive operations are recognized.',
    'Local flow approximation; loops, aliases, sanitizers and calls across functions can be missed or misread.',
    'A finding is a candidate for review. Zero findings do not prove that the file is secure.',
]


def analyze_rules(source: str, language: str, tree) -> dict:
    findings = ANALYZERS[language](source, tree)
    return {
        'status': 'completed',
        'engine': 'Project rules',
        'rules_version': '1.2',
        'findings': unique_findings(findings),
        'limitations': LIMITATIONS,
    }
