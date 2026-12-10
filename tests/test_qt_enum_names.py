"""Every PyQt6 name the Qt browser uses must exist in the installed PyQt6 (#58).

PyQt6 only exposes enum members under their enum type
(``QNetworkProxy.ProxyType.HttpProxy``), and the Qt browser runs in a
subprocess that no other test starts, so a wrong name only shows up as a
crash at login time. This resolves every dotted PyQt6 name in the source
against the real classes.
"""

import ast
import importlib
from pathlib import Path

import pytest

pytest.importorskip("PyQt6.QtWebEngineWidgets", exc_type=ImportError)

SOURCE = Path(__file__).parent.parent / "openconnect_saml" / "browser" / "webengine_process.py"


def _dotted(node):
    """Return ``["QNetworkProxy", "ProxyType", "HttpProxy"]`` for such a chain."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        return [node.id, *reversed(parts)]
    return None


def _unresolvable_names():
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    qt = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("PyQt6"):
            module = importlib.import_module(node.module)
            for alias in node.names:
                if hasattr(module, alias.name):  # optional imports are guarded in the source
                    qt[alias.asname or alias.name] = getattr(module, alias.name)
    # ``states = QWebEngineWebAuthUxRequest.WebAuthUxState`` style aliases
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            chain = _dotted(node.value)
            target = node.targets[0]
            if chain and chain[0] in qt and isinstance(target, ast.Name):
                obj = qt[chain[0]]
                for attr in chain[1:]:
                    obj = getattr(obj, attr, None)
                if obj is not None:
                    qt.setdefault(target.id, obj)
    bad = []
    for node in ast.walk(tree):
        chain = _dotted(node) if isinstance(node, ast.Attribute) else None
        if not chain or chain[0] not in qt:
            continue
        obj = qt[chain[0]]
        for attr in chain[1:]:
            if not hasattr(obj, attr):
                bad.append(f"{'.'.join(chain)} (line {node.lineno})")
                break
            obj = getattr(obj, attr)
            if not isinstance(obj, type) and not hasattr(obj, "__members__"):
                break  # reached a method, signal or enum member
    return sorted(set(bad))


def test_all_pyqt6_names_resolve():
    assert _unresolvable_names() == []
