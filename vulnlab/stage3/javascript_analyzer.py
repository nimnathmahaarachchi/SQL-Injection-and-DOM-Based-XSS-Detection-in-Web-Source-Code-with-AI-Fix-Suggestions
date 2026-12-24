
from .tree_rules import TreeFlow


def analyze_javascript(source: str, tree) -> list[dict]:
    flow = TreeFlow(source, 'javascript')
    flow.statement(tree.root_node)
    return flow.findings
