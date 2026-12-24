# XML report serializer for single-file and archive analysis results.

from xml.etree import ElementTree as ET

STAGE_FIELDS = (
    'engine',
     'version', 
     'rules_version',
      'rules_sha256',
    'rule_source', 
    'model', 
    'prompt_version', 
    'message',
)
ISSUE_FIELDS = (
    'origin', 
    'rule_id', 
    'category', 
    'severity', 
    'cwe',
    'line', 
    'end_line', 
    'scope', 
    'message', 
    'evidence', 
    'recommendation',
)

def is_valid_xml_char(ch: str) -> bool:
    code = ord(ch)
    if ch in '\t\n\r':
        return True
    return (0x20 <= code <= 0xD7FF) or (0xE000 <= code <= 0xFFFD) or (0x10000 <= code <= 0x10FFFF)

def xml_text(value) -> str:
    cleaned = []
    for ch in str(value):
        cleaned.append(ch if is_valid_xml_char(ch) else '\uFFFD')
    return ''.join(cleaned)

def serialize_xml(root: ET.Element) -> bytes:
    ET.indent(root, space='  ')
    return ET.tostring(root, encoding='utf-8', xml_declaration=True)

def append_stages(root: ET.Element, report: dict) -> None:
    stages = ET.SubElement(root, 'stages')
    for number in (1, 2, 3, 4, 5):
        details = report.get(f'stage{number}', {})
        default_status = 'completed' if number in report['stages_completed'] else 'not_requested'
        status = details.get('status', default_status)
        stage = ET.SubElement(stages, 'stage', number=str(number), status=status)

        if number == 5:
            stage.set('reviewed', str(len(details.get('reviews', []))))
            stage.set('total_findings', str(len(report['findings'])))

        for key in STAGE_FIELDS:
            if key in details:
                ET.SubElement(stage, key).text = xml_text(details[key])

def append_ai_review(issue: ET.Element, finding_id: str, review: dict) -> None:
    note = ET.SubElement(issue, 'ai_review', stage='5', finding_id=finding_id)
    for key in ('explanation', 'suggested_fix'):
        ET.SubElement(note, key).text = xml_text(review[key])
    if review.get('replacement_code'):
        ET.SubElement(note, 'replacement_code').text = xml_text(review['replacement_code'])

def append_issues(root: ET.Element, report: dict) -> None:
    reviews_by_id = {
        review['finding_id']: review
        for review in report['stage5'].get('reviews', [])
    }
    issues = ET.SubElement(root, 'issues', count=str(len(report['findings'])))

    for finding in report['findings']:
        issue = ET.SubElement(issues, 'issue', id=finding['id'], stage=str(finding['stage']), needs_review='true')
        review = reviews_by_id.get(finding['id'])
        if review:
            append_ai_review(issue, finding['id'], review)
        for key in ISSUE_FIELDS:
            ET.SubElement(issue, key).text = xml_text(finding[key])

def build_single_report(report: dict) -> ET.Element:
    root = ET.Element('vulnerability_report', schema_version=report['schema_version'], status=report['status'])
    for key in ('filename', 'language', 'size_bytes', 'created_utc'):
        ET.SubElement(root, key).text = xml_text(report[key])

    append_stages(root, report)
    append_issues(root, report)

    if report.get('comparison'):
        comparison = ET.SubElement(root, 'benchmark')
        for row in report['comparison']:
            attrs = {k: xml_text(v) for k, v in row.items()}
            ET.SubElement(comparison, 'case', **attrs)

    limits = ET.SubElement(root, 'limitations')
    for limitation in report['limitations']:
        ET.SubElement(limits, 'limitation').text = xml_text(limitation)

    return root

def to_xml(report: dict) -> bytes:
    if 'reports' not in report:
        return serialize_xml(build_single_report(report))

    batch = ET.Element('archive_report', filename=xml_text(report['filename']), status=report['status'])
    for member in report['reports']:
        if 'error' in member:
            failed = ET.SubElement(
                batch,
                'file_error',
                filename=xml_text(member['filename']),
                stage=str(member['failed_stage']),
            )
            failed.text = xml_text(member['error'])
        else:
            batch.append(build_single_report(member))

    return serialize_xml(batch)
