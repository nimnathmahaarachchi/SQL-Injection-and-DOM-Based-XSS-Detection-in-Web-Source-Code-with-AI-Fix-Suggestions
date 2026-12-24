# Stage 2 Tree-sitter parser and node helpers for Java and JavaScript.

from tree_sitter import Language, Parser

from ..common import InputError


def _find_error_node(root_node):
    stack = [root_node]
    while stack:
        node = stack.pop()
        if node.is_error or node.is_missing:
            return node
        stack.extend(reversed(node.children))
    return root_node


def parse(source: str, language: str):
    if language == 'java':
        import tree_sitter_java as grammar
    elif language == 'javascript':
        import tree_sitter_javascript as grammar
    else:
        raise InputError('Tree-sitter supports Java and JavaScript in this project.')

    parser = Parser(Language(grammar.language()))
    tree = parser.parse(source.encode('utf-8'))

    if tree.root_node.has_error:
        error_node = _find_error_node(tree.root_node)
        line_idx, col_idx = error_node.start_point
        raise InputError(
            f'{language.title()} syntax error near line {line_idx + 1}, byte column {col_idx + 1}.'
        )

    return tree


def text(node) -> str:
    if node is None:
        return ''
    return node.text.decode('utf-8')


def field(node, name: str):
    if node is None:
        return None
    return node.child_by_field_name(name)
