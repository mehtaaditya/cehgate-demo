"""Compute structural IDs for Python statements without publishing source text."""

import ast
import copy
from .adapters import digest


def occurrence(source, line, column, group, secret):
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return None
    matches = []

    def walk(node, scope):
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            scope = (*scope, node.name)
        if isinstance(node, ast.stmt) and (node.lineno, node.col_offset) <= (
            line,
            column - 1,
        ) < (node.end_lineno, node.end_col_offset):
            matches.append((node, scope))
        for child in ast.iter_child_nodes(node):
            walk(child, scope)

    walk(tree, ())
    if not matches:
        return None
    statement, scope = matches[-1]
    statement = copy.deepcopy(statement)
    if secret:
        for child in ast.walk(statement):
            if isinstance(child, ast.Constant) and isinstance(
                child.value, (str, bytes)
            ):
                child.value = "<redacted>"
    return digest([3, group, scope, ast.dump(statement, include_attributes=False)])
