#Stage 2 builds the tree that Stage 3 can read
import ast
from ..common import InputError
from .parsers import parse
from .structure import parse_structure


def prepare_structure(source, language):
    """Parse once. Return both the real tree and a serializable summary of that tree."""
    try:
        tree = ast.parse(source) if language == 'python' else parse(source, language)
        report = parse_structure(source, language, tree=tree)
        
    except SyntaxError as exc:
        raise InputError(f'Python syntax error at line {exc.lineno}: {exc.msg}.') from exc
    except (RecursionError, MemoryError) as exc:
        raise InputError('The source structure is too complex for this prototype.') from exc
    return tree, report
