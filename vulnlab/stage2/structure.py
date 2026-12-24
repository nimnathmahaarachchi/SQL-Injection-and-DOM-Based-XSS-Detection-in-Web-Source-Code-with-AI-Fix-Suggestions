# Stage 2 syntax tree walker and structure report builder for Python, Java, and JavaScript.

import ast
from collections import Counter
import sys

from ..common import InputError
from .parsers import field, parse, text


MAX_NODES = 20_000
MAX_DEPTH = 200

PY_KINDS = {
    'Module': 'module',
    'FunctionDef': 'function',
    'AsyncFunctionDef': 'function',
    'Lambda': 'function',
    'ClassDef': 'class',
    'Call': 'call',
    'Import': 'import',
    'ImportFrom': 'import',
    'Assign': 'assignment',
    'AnnAssign': 'assignment',
    'AugAssign': 'assignment',
    'NamedExpr': 'assignment',
    'BinOp': 'operator',
    'BoolOp': 'operator',
    'UnaryOp': 'operator',
    'Compare': 'operator',
    'Name': 'identifier',
    'Constant': 'literal',
    'Attribute': 'member',
    'If': 'conditional',
    'IfExp': 'conditional',
    'For': 'loop',
    'AsyncFor': 'loop',
    'While': 'loop',
    'Return': 'return',
}

TS_KINDS = {
    'program': 'module',
    'class_declaration': 'class',
    'interface_declaration': 'class',
    'enum_declaration': 'class',
    'record_declaration': 'class',
    'function_declaration': 'function',
    'function_expression': 'function',
    'generator_function_declaration': 'function',
    'generator_function': 'function',
    'arrow_function': 'function',
    'method_definition': 'function',
    'method_declaration': 'function',
    'constructor_declaration': 'function',
    'compact_constructor_declaration': 'function',
    'lambda_expression': 'function',
    'call_expression': 'call',
    'method_invocation': 'call',
    'new_expression': 'call',
    'object_creation_expression': 'call',
    'import_statement': 'import',
    'import_declaration': 'import',
    'variable_declarator': 'assignment',
    'assignment_expression': 'assignment',
    'augmented_assignment_expression': 'assignment',
    'binary_expression': 'operator',
    'unary_expression': 'operator',
    'update_expression': 'operator',
    'ternary_expression': 'conditional',
    'identifier': 'identifier',
    'member_expression': 'member',
    'field_access': 'member',
    'if_statement': 'conditional',
    'for_statement': 'loop',
    'while_statement': 'loop',
    'do_statement': 'loop',
    'enhanced_for_statement': 'loop',
    'for_in_statement': 'loop',
    'return_statement': 'return',
    'string': 'literal',
    'number': 'literal',
    'string_literal': 'literal',
    'decimal_integer_literal': 'literal',
    'true': 'literal',
    'false': 'literal',
    'null_literal': 'literal',
}


def _check_budget(count: int, depth: int):
    if count >= MAX_NODES or depth > MAX_DEPTH:
        raise InputError(
            f'Source structure exceeds the prototype limit ({MAX_NODES:,} nodes or {MAX_DEPTH} levels).'
        )


def _record(identifier, parent, scope, role, depth, native, kind, label, location, inherited) -> dict:
    line, column, end_line, end_column = location
    return {
        'id': identifier,
        'parent_id': parent,
        'scope_id': scope,
        'role': role,
        'depth': depth,
        'native_type': native,
        'kind': kind,
        'label': label,
        'line': line,
        'column': column,
        'end_line': end_line,
        'end_column': end_column,
        'location_inherited': inherited,
    }


def _python_call_label(node: ast.Call, lines: list[str]) -> str:
    callee = node.func
    row = lines[callee.lineno - 1].encode('utf-8')
    end = callee.end_col_offset if callee.end_lineno == callee.lineno else len(row)
    return row[callee.col_offset:end].decode('utf-8')[:120]


def _python_label(node: ast.AST, lines: list[str]) -> str:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return node.name
    if isinstance(node, ast.Lambda):
        return '<lambda>'
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Call):
        return _python_call_label(node, lines)

    if isinstance(node, ast.Import):
        parts = [n.name + (f' as {n.asname}' if n.asname else '') for n in node.names]
        return ', '.join(parts)[:120]
    if isinstance(node, ast.ImportFrom):
        prefix = '.' * node.level + (node.module or '')
        names = ', '.join(n.name for n in node.names)
        return f'{prefix}: {names}'[:120]

    if isinstance(node, ast.Constant):
        return type(node.value).__name__
    if hasattr(node, 'op'):
        return type(node.op).__name__
    if isinstance(node, ast.Compare):
        return ', '.join(type(op).__name__ for op in node.ops)
    return type(node).__name__


def _python_children(node: ast.AST) -> list[tuple[ast.AST, str]]:
    children = []
    for name, value in ast.iter_fields(node):
        if isinstance(value, ast.AST):
            children.append((value, name))
        elif isinstance(value, list):
            for idx, child in enumerate(value):
                if isinstance(child, ast.AST):
                    children.append((child, f'{name}[{idx}]'))
    return children


def _parse_python_ast(source: str) -> ast.AST:
    try:
        return ast.parse(source, filename='<uploaded-source>', mode='exec')
    except SyntaxError as exc:
        raise InputError(f'Python syntax error at line {exc.lineno}, column {exc.offset}: {exc.msg}.') from exc


def _python_nodes(source: str, tree=None) -> list[dict]:
    if tree is None:
        tree = _parse_python_ast(source)

    lines = source.split('\n')
    root_location = (1, 0, len(lines), len(lines[-1].encode('utf-8')))

    pending = [(tree, None, None, 'root', 0, root_location)]
    nodes = []

    while pending:
        node, parent, scope, role, depth, inherited = pending.pop()
        _check_budget(len(nodes), depth)

        located = hasattr(node, 'lineno')
        if located:
            location = (node.lineno, node.col_offset, node.end_lineno, node.end_col_offset)
        else:
            location = inherited

        native = type(node).__name__
        kind = PY_KINDS.get(native, 'syntax')
        record = _record(
            len(nodes),
            parent,
            scope,
            role,
            depth,
            native,
            kind,
            _python_label(node, lines),
            location,
            not located and parent is not None,
        )
        nodes.append(record)

        child_scope = record['id'] if kind in ('function', 'class') else scope
        for child, name in reversed(_python_children(node)):
            pending.append((child, record['id'], child_scope, name, depth + 1, location))

    return nodes


def _ts_label(node, kind: str) -> str:
    if kind in ('function', 'class'):
        return text(field(node, 'name')) or f'<{node.type}>'

    if kind == 'call':
        if node.type == 'method_invocation':
            owner = text(field(node, 'object'))
            prefix = f'{owner}.' if owner else ''
            return (prefix + text(field(node, 'name')))[:120]
        target = field(node, 'function') or field(node, 'constructor') or field(node, 'type')
        return text(target)[:120]

    if kind == 'operator':
        op = field(node, 'operator')
        if op is not None:
            return text(op)
        tokens = [text(c) for c in node.children if not c.is_named]
        return ' '.join(tokens)[:120]

    if kind == 'assignment':
        return text(field(node, 'name') or field(node, 'left'))[:120]
    if kind == 'literal':
        return node.type
    if kind in ('import', 'identifier', 'member'):
        return node.text[:480].decode('utf-8', errors='ignore').replace('\n', ' ')[:120]
    return node.type


def _tree_sitter_nodes(source: str, language: str, tree=None) -> list[dict]:
    if tree is None:
        tree = parse(source, language)

    pending = [(tree.root_node, None, None, 'root', 0)]
    nodes = []

    while pending:
        node, parent, scope, role, depth = pending.pop()
        _check_budget(len(nodes), depth)

        kind = TS_KINDS.get(node.type, 'syntax')
        location = (
            node.start_point[0] + 1,
            node.start_point[1],
            node.end_point[0] + 1,
            node.end_point[1],
        )
        record = _record(
            len(nodes),
            parent,
            scope,
            role,
            depth,
            node.type,
            kind,
            _ts_label(node, kind),
            location,
            False,
        )
        nodes.append(record)

        child_scope = record['id'] if kind in ('function', 'class') else scope
        children = []
        for idx, child in enumerate(node.named_children):
            child_role = node.field_name_for_named_child(idx) or 'child'
            children.append((child, child_role))

        for child, name in reversed(children):
            pending.append((child, record['id'], child_scope, name, depth + 1))

    return nodes


def parse_structure(source: str, language: str, tree=None) -> dict:
    if language not in ('python', 'java', 'javascript'):
        raise InputError('Unsupported source language.')

    try:
        if language == 'python':
            nodes = _python_nodes(source, tree)
        else:
            nodes = _tree_sitter_nodes(source, language, tree)
    except (RecursionError, MemoryError) as exc:
        raise InputError('Source structure is too complex for this prototype.') from exc

    counts = Counter(node['kind'] for node in nodes)
    if language == 'python':
        parser_name = f'Python ast ({sys.version_info.major}.{sys.version_info.minor})'
        tree_kind = 'AST'
    else:
        parser_name = f'tree-sitter {language}'
        tree_kind = 'named concrete syntax tree'

    return {
        'schema_version': 'cp2 structure ',
        'language': language,
        'parser': parser_name,
        'tree_kind': tree_kind,
        'node_count': len(nodes),
        'max_depth': max(n['depth'] for n in nodes),
'counts': dict(counts),
'nodes': nodes,
}