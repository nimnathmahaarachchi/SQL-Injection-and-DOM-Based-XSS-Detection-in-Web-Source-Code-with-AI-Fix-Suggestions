# Stage 3 Java rule entry point; checks live in the shared TreeFlow walker.

from .tree_rules import TreeFlow


def analyze_java(source: str, tree) -> list[dict]:
    flow = TreeFlow(source, 'java')
    flow.statement(tree.root_node)
    return flow.findings
