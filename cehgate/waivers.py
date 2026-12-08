"""Structural JS identities and file-backed, repository-scoped approvals."""
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import re

from tree_sitter import Language, Parser
import tree_sitter_javascript

JS = Language(tree_sitter_javascript.language())
SCOPE = {"function_declaration", "function_expression", "generator_function_declaration",
         "arrow_function", "method_definition", "class_declaration"}
STATEMENT = {"variable_declarator", "assignment_expression", "expression_statement",
             "return_statement", "throw_statement", "pair"}


def tokens(node, masked=None):
    if masked and node.start_byte <= masked.start_byte and node.end_byte >= masked.end_byte:
        if node == masked:
            return ["<secret>"]
    if node.type == "comment":
        return []
    if node.child_count == 0:
        return [node.text.decode("utf8")]
    return [token for child in node.children for token in tokens(child, masked)]


def occurrence_id(tree, start, group_id, secret):
    if tree is None or tree.root_node.has_error:
        return None
    leaf = tree.root_node.descendant_for_byte_range(start, start + 1)
    chain = []
    node = leaf
    while node is not None:
        chain.append(node)
        node = node.parent
    statement = next((n for n in chain if n.type in STATEMENT), None)
    if statement is None:
        return None
    scope = []
    for node in reversed(chain):
        if node.type in SCOPE:
            name = node.child_by_field_name("name")
            if name is None and node.parent:
                name = node.parent.child_by_field_name("name") or node.parent.child_by_field_name("key")
            scope.append([node.type, tokens(name) if name else ["anonymous"]])
    if secret:
        masked = next((n for n in chain if n.type in {"string", "template_string"}), None)
        if masked is None:
            return None
    else:
        masked = None
    key = [2, group_id, scope, tokens(statement, masked)]
    return hashlib.sha256(json.dumps(key, separators=(",", ":")).encode()).hexdigest()


def utc(value):
    date = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if date.utcoffset() is None:
        raise ValueError("waiver timestamp requires a timezone")
    return date.astimezone(timezone.utc)


def load(path, repo, approvers):
    if path is None:
        return []
    if not repo:
        raise ValueError("--repository is required for waivers")
    data = json.loads(path.read_text())
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("waivers"), list):
        raise ValueError("invalid waiver ledger")
    records, seen = [], set()
    fields = {"repository", "occurrence_id", "reason", "requester", "approver", "approved_at", "expires_at"}
    for row in data["waivers"]:
        if not isinstance(row, dict) or set(row) != fields or not all(isinstance(v,str) and v.strip() for v in row.values()):
            raise ValueError("incomplete waiver record")
        if row["repository"] != repo:
            continue
        key = row["occurrence_id"]
        if not re.fullmatch("[a-f0-9]{64}", key) or key in seen:
            raise ValueError("invalid or duplicated occurrence ID in waiver ledger")
        seen.add(key)
        if row["approver"] not in approvers or row["approver"].casefold() == row["requester"].casefold():
            raise ValueError("unauthorized waiver approver")
        if utc(row["approved_at"]) >= utc(row["expires_at"]):
            raise ValueError("expiry must follow approval")
        records.append(dict(row))
    return records


def apply(rows, records, now):
    counts = Counter(r["occurrence_id"] for r in rows)
    active = {}
    for waiver in records:
        key = waiver["occurrence_id"]
        if now >= utc(waiver["expires_at"]):
            status = "expired"
        elif now < utc(waiver["approved_at"]):
            status = "pending"
        elif counts[key] > 1:
            status = "ambiguous"
        elif counts[key] == 0:
            status = "unmatched"
        else:
            status = "active"
            active[key] = waiver
        waiver["status"] = status
    for row in rows:
        row["waived"] = row["occurrence_id"] in active
