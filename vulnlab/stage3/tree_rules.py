from ..findings import make_finding
from ..stage2.parsers import field, text
from .credentials import looks_like_credential


class TreeFlow:
    def __init__(self, source, language):
        self.source = source
        self.language = language
        self.env = {}
        self.findings = []
        self.scope = '<module>'

    def add(self, node, rule):
        start_row, _ = node.start_point
        end_row, _ = node.end_point
        finding = make_finding(rule, self.source, start_row + 1, end_row + 1, self.scope)
        self.findings.append(finding)

    def expr(self, node):
        if node is None:
            return False

        node_type = node.type
        if node_type == 'identifier':
            return self.env.get(text(node), False)
        if node_type in (
            
            'string', 
            'string_literal',  
            'number',  
            'decimal_integer_literal',
            'true',  
            'false',   
            'null_literal',
        ):
            return False
        if node_type in ('member_expression', 'subscript_expression', 'field_access'):
            member =  text(node)
            if self.language == 'javascript'  and  (
                member in (

                    'location.search', 
                    'location.hash', 
                    'window.location.search', 
                    'window.location.hash',

                )
                or  member.endswith('.value')
            ):
                return True

            receiver = field(node, 'object')
            return self.env.get(member, False) or self.expr(receiver)
        if node_type in (

            'call_expression', 
            'method_invocation', 
            'object_creation_expression', 
            'new_expression',

        ):
            return self._visit_call(node)
        if node_type in ('assignment_expression', 'augmented_assignment_expression'):
            return self._visit_assignment(node)

        has_input = False
        for child in node.named_children:
            if self.expr(child):
                has_input = True
        return has_input

    def _visit_call(self, node):
        args_node = field(node, 'arguments')
        arguments = []
        arg_inputs = []
        if args_node is not None:
            for arg in args_node.named_children:
                if arg.is_extra:
                    continue
                arguments.append(arg)
                arg_inputs.append(self.expr(arg))

        receiver = field(node, 'object')
        receiver_tainted = self.expr(receiver)
        first_tainted = arg_inputs[0] if arg_inputs else False
        any_tainted = any(arg_inputs)

        if self.language == 'java':
            method_name = text(field(node, 'name'))
            if method_name in (

                'getParameter', 
                'getHeader', 
                'getQueryString', 
                'readLine', 
                'getenv'
                
                ):
                return True
            if first_tainted and method_name in (
                'execute', 'executeQuery', 'executeUpdate', 'prepareStatement',
            ):
                self.add(node, 'S3-SQL')
            if node.type == 'object_creation_expression':
                type_name = text(field(node, 'type'))
                if type_name in ('File', 'FileInputStream', 'FileOutputStream') and any_tainted:
                    self.add(node, 'S3-PATH')
            if method_name == 'exec' and first_tainted and 'Runtime' in text(node):
                self.add(node, 'S3-COMMAND')
            if method_name == 'setFeature' and len(arguments) == 2:
                if (
                    text(arguments[0]) == '"http://xml.org/sax/features/external-general-entities"'
                    and arguments[1].type == 'true'
                ):
                    self.add(node, 'S3-XXE')
            if method_name in ('parseInt', 'parseLong') and text(receiver) in ('Integer', 'Long'):
                return False
        else:
            func_node = field(node, 'function')
            func_name = text(func_node)
            func_receiver = field(func_node, 'object')
            receiver_tainted = receiver_tainted or self.expr(func_receiver)

            if func_name == 'document.write' and any_tainted:
                self.add(node, 'S3-XSS')
            if text(field(func_node, 'property')) == 'insertAdjacentHTML' and len(arg_inputs) > 1 and arg_inputs[1]:
                self.add(node, 'S3-XSS')
            if func_name == 'eval' and first_tainted:
                self.add(node, 'S3-EVAL')
        return receiver_tainted or any_tainted

    def _visit_assignment(self, node):
        target = field(node, 'left')
        value_node = field(node, 'right')
        tainted = self.expr(value_node)
        target_name = text(target)

        if text(field(node, 'operator')) != '=':
            tainted = tainted or self.env.get(target_name, False)

        if self.language == 'javascript' and target.type == 'member_expression':
            prop = text(field(target, 'property'))
            if prop in ('innerHTML', 'outerHTML') and tainted:
                self.add(node, 'S3-XSS')

        self.env[target_name] = tainted
        self.check_secret(node, target, value_node)
        return tainted

    def check_secret(self, node, name, value):
        if value is None or value.type not in ('string', 'string_literal'):
            return

        literal = text(value).strip('"\'')
        if looks_like_credential(text(name), literal):
            self.add(node, 'S3-SECRET')

    def statement(self, node):
        node_type = node.type
        if node_type in (
            'method_declaration',
            'constructor_declaration',
            'function_declaration',
            'function_expression',
            'arrow_function',
            'method_definition',
        ):
            self._visit_function(node)
        elif node_type == 'variable_declarator':
            target = field(node, 'name')
            value_node = field(node, 'value')
            target_name = text(target)

            if value_node is not None and value_node.type in ('function_expression', 'arrow_function'):
                self.statement(value_node)
                self.env[target_name] = False
            else:
                self.env[target_name] = self.expr(value_node)
            self.check_secret(node, target, value_node)
        elif node_type in ('expression_statement', 'return_statement'):
            for child in node.named_children:
                self.expr(child)
        elif node_type == 'if_statement':
            self._visit_if(node)
        else:
            for child in node.named_children:
                self.statement(child)

    def _visit_function(self, node):
        outer_env = self.env
        outer_scope = self.scope
        self.env = outer_env.copy()

        func_name = text(field(node, 'name'))
        if func_name:
            self.scope = func_name
        else:
            start_row, _ = node.start_point
            self.scope = f'function@{start_row + 1}'

        params = field(node, 'parameters') or field(node, 'parameter')
        if params is None:
            param_list = []
        elif params.type == 'identifier':
            param_list = [params]
        else:
            param_list = params.named_children

        for param in param_list:
            param_name = field(param, 'name') or param
            self.env[text(param_name)] = False

        body = field(node, 'body')
        if body is not None:
            if body.type in ('statement_block', 'block'):
                self.statement(body)
            else:
                self.expr(body)

        self.env = outer_env
        self.scope = outer_scope

    def _visit_if(self, node):
        self.expr(field(node, 'condition'))
        incoming_env = self.env.copy()
        branch_envs = []

        for branch_field in ('consequence', 'alternative'):
            self.env = incoming_env.copy()
            branch = field(node, branch_field)
            if branch is not None:
                self.statement(branch)
            branch_envs.append(self.env)

        merged_env = {}
        for branch_env in branch_envs:
            for var_name, tainted in branch_env.items():
                merged_env[var_name] = merged_env.get(var_name, False) or tainted
        self.env = merged_env
