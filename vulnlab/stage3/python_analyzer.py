# Stage 3 Python rule analyzer; tracks local input flow and checks sensitive calls.

import ast
from ..findings import make_finding
from .credentials import looks_like_credential

REQUEST_FIELDS = ('request.args', 'request.form', 'flask.request.args', 'flask.request.form')
REQUEST_PREFIXES = tuple(f'{field}.' for field in REQUEST_FIELDS)
INPUT_FUNCS = ('input', 'os.getenv')
LOGIN_PATHS = ('/login', '/signin', '/login/', '/signin/')


def _has_post_method(keywords: list[ast.keyword]) -> bool:
    for option in keywords:
        if option.arg == 'methods' and isinstance(option.value, (ast.List, ast.Tuple)):
            for method in option.value.elts:
                if isinstance(method, ast.Constant) and method.value == 'POST':
                    return True
    return False


def is_login_post(decorator: ast.expr) -> bool:
    if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
        return False

    route_path = decorator.args[0] if decorator.args else None
    if not isinstance(route_path, ast.Constant) or route_path.value not in LOGIN_PATHS:
        return False

    if decorator.func.attr == 'post':
        return True
    return decorator.func.attr == 'route' and _has_post_method(decorator.keywords)


class PythonAnalyzer(ast.NodeVisitor):
    def __init__(self, source):
        self.source = source
        self.env = {}
        self.aliases = {}
        self.scope = '<module>'
        self.findings = []

    def name(self, node):
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            return self.name(node.value) + '.' + node.attr
        return ''

    def tainted(self, node):
        if node is None or isinstance(node, ast.Constant):
            return False
        if isinstance(node, ast.Name):
            return self.env.get(node.id, False)
        if isinstance(node, ast.Call):
            func_name = self.name(node.func)
            if func_name in INPUT_FUNCS or func_name.startswith(REQUEST_PREFIXES):
                return True
            if func_name in ('int', 'float'):
                return False
        if isinstance(node, ast.Subscript) and self.name(node.value) in (*REQUEST_FIELDS, 'os.environ'):
            return True
        return any(self.tainted(child) for child in ast.iter_child_nodes(node))

    def add(self, node, rule):
        end_line = node.end_lineno or node.lineno
        self.findings.append(make_finding(rule, self.source, node.lineno, end_line, self.scope))

    def visit_Import(self, node):
        for alias in node.names:
            root = alias.name.split('.')[0]
            local_name = alias.asname or root
            self.aliases[local_name] = alias.name if alias.asname else root

    def visit_ImportFrom(self, node):
        prefix = '.' * node.level
        if node.module:
            prefix += node.module + '.'
        for alias in node.names:
            self.aliases[alias.asname or alias.name] = prefix + alias.name

    def visit_FunctionDef(self, node):
        self.aliases[node.name] = '<local>.' + node.name
        outer_env = self.env
        outer_aliases = self.aliases.copy()
        outer_scope = self.scope

        self.env = self.env.copy()
        self.aliases = self.aliases.copy()
        self.scope = node.name

        if any(is_login_post(dec) for dec in node.decorator_list):
            for dec in node.decorator_list:
                if self.name(dec) == '<limiter>.exempt':
                    self.add(dec, 'S3-LOGIN-EXEMPT')

        params = node.args.posonlyargs + node.args.args + node.args.kwonlyargs
        if node.args.vararg:
            params.append(node.args.vararg)
        if node.args.kwarg:
            params.append(node.args.kwarg)

        for param in params:
            self.env[param.arg] = False
            self.aliases[param.arg] = '<parameter>.' + param.arg

        for stmt in node.body:
            self.visit(stmt)

        self.env = outer_env
        self.aliases = outer_aliases
        self.scope = outer_scope

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Assign(self, node):
        value_tainted = self.tainted(node.value)
        is_limiter = isinstance(node.value, ast.Call) and self.name(node.value.func) == 'flask_limiter.Limiter'
        self.visit(node.value)

        for target in node.targets:
            if isinstance(target, ast.Name):
                self.env[target.id] = value_tainted
                self.aliases[target.id] = '<limiter>' if is_limiter else '<local>.' + target.id
                if (
                    isinstance(node.value, ast.Constant)
                    and isinstance(node.value.value, str)
                    and looks_like_credential(target.id, node.value.value)
                ):
                    self.add(node, 'S3-SECRET')

    def visit_AnnAssign(self, node):
        if node.value is not None:
            assignment = ast.copy_location(ast.Assign(targets=[node.target], value=node.value), node)
            self.visit_Assign(assignment)

    def visit_AugAssign(self, node):
        self.visit(node.value)
        if isinstance(node.target, ast.Name):
            self.env[node.target.id] = self.env.get(node.target.id, False) or self.tainted(node.value)

    def visit_If(self, node):
        self.visit(node.test)
        before_env = self.env.copy()
        before_aliases = self.aliases.copy()
        branch_envs = []
        branch_aliases = []

        for body in (node.body, node.orelse):
            self.env = before_env.copy()
            self.aliases = before_aliases.copy()
            for stmt in body:
                self.visit(stmt)
            branch_envs.append(self.env.copy())
            branch_aliases.append(self.aliases.copy())

        merged_env = {}
        for branch in branch_envs:
            for key, tainted in branch.items():
                merged_env[key] = merged_env.get(key, False) or tainted
        self.env = merged_env

        merged_aliases = {}
        all_keys = set(branch_aliases[0]).union(*branch_aliases[1:])
        for key in all_keys:
            first_val = branch_aliases[0].get(key, key)
            second_val = branch_aliases[1].get(key, key)
            merged_aliases[key] = first_val if first_val == second_val else '<uncertain>.' + key
        self.aliases = merged_aliases

    def visit_Call(self, node):
        func_name = self.name(node.func)
        first_tainted = bool(node.args and self.tainted(node.args[0]))
        if first_tainted:
            if func_name.endswith(('.execute', '.executemany')):
                self.add(node, 'S3-SQL')
            elif func_name in ('open', 'io.open'):
                self.add(node, 'S3-PATH')
            elif func_name == 'eval':
                self.add(node, 'S3-EVAL')
            elif func_name == 'os.system':
                self.add(node, 'S3-COMMAND')
        self.generic_visit(node)


def analyze_python(source, tree) -> list[dict]:
    visitor = PythonAnalyzer(source)
    visitor.visit(tree)
    return visitor.findings
