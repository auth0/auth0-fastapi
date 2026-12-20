import ast
import os
import sys

from sphinx.ext import intersphinx

sys.path.insert(0, os.path.abspath("../src"))

# -- Project info -------------------------------------------------------

project = "auth0-fastapi"
author = "Auth0"
copyright = "2024, Auth0"  # noqa: A001 - Sphinx requires this name
with open(os.path.join(os.path.abspath(".."), ".version")) as _version_file:
    release = _version_file.read().strip()

# -- Extensions ---------------------------------------------------------

extensions = [
    "autoapi.extension",
    "sphinx.ext.napoleon",
    "sphinx.ext.linkcode",
    "sphinx.ext.intersphinx",
]

# -- AutoAPI ------------------------------------------------------------

autoapi_dirs = ["../src/auth0_fastapi"]
autoapi_type = "python"
# src/auth0_fastapi has no __init__.py, so keep the package root in module names.
autoapi_python_use_implicit_namespaces = True
autoapi_root = "."
autoapi_ignore = ["**/test/**", "**/test_*.py"]

autoapi_options = [
    "members",
    "undoc-members",
    "show-inheritance",
]
autoapi_member_order = "groupwise"
autoapi_keep_files = True
autoapi_add_toctree_entry = False
autoapi_python_class_content = "class"

# Top-level import package.
IMPORT_ROOT = "auth0_fastapi"


def _field_defaults():
    """Map ``module.Class.field`` to the default written in its ``Field(...)`` call.

    AutoAPI cannot evaluate ``Field(...)``, so it would show every default as ``None``.
    A required field maps to ``None`` so no default is shown.
    """
    defaults = {}
    src_root = os.path.abspath("../src")
    for dirpath, _, files in os.walk(src_root):
        for fname in files:
            if not fname.endswith(".py"):
                continue
            path = os.path.join(dirpath, fname)
            rel = os.path.relpath(path, src_root)[: -len(".py")].split(os.sep)
            if rel[-1] == "__init__":
                rel = rel[:-1]
            with open(path) as f:
                tree = ast.parse(f.read())
            for cls in (n for n in tree.body if isinstance(n, ast.ClassDef)):
                for stmt in cls.body:
                    call = getattr(stmt, "value", None)
                    if not (
                        isinstance(stmt, ast.AnnAssign)
                        and isinstance(call, ast.Call)
                        and getattr(call.func, "id", None) == "Field"
                    ):
                        continue
                    default = call.args[0] if call.args else next(
                        (k.value for k in call.keywords if k.arg == "default"), None
                    )
                    required = default is None or (
                        isinstance(default, ast.Constant) and default.value is Ellipsis
                    )
                    key = ".".join(rel + [cls.name, stmt.target.id])
                    defaults[key] = None if required else ast.unparse(default)
    return defaults


FIELD_DEFAULTS = _field_defaults()


def autoapi_skip_member(app, what, name, obj, skip, options):
    if what == "attribute" and name in FIELD_DEFAULTS:
        obj.value = FIELD_DEFAULTS[name]
    if what == "class" and name.endswith(".Config"):
        return True
    return skip


# -- Links to other projects ---------------------------------------------

intersphinx_mapping = {
    "python": ("https://docs.python.org/3", None),
}

# -- Signatures ---------------------------------------------------------

# Show `Name(...)` not `module.Name(...)`.
add_module_names = False

# -- Source links -------------------------------------------------------

REPO_ROOT = os.path.abspath("..")
GITHUB_BLOB_URL = "https://github.com/auth0/auth0-fastapi/blob/main"


def _definition_line(path, fullname):
    """Line where ``fullname`` (``Class.method``) is defined as a class or function, or None."""
    with open(path) as f:
        nodes = ast.parse(f.read()).body
    node = None
    for name in fullname.split("."):
        node = next(
            (
                n
                for n in nodes
                if isinstance(n, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
                and n.name == name
            ),
            None,
        )
        if node is None:
            return None
        nodes = node.body
    return node.lineno if node else None


def linkcode_resolve(domain, info):
    if domain != "py" or not info.get("module"):
        return None
    parts = info["module"].split(".")
    if parts[0] == IMPORT_ROOT:
        parts = parts[1:]
    base = os.path.join(REPO_ROOT, "src", IMPORT_ROOT, *parts)
    path = base + ".py" if os.path.isfile(base + ".py") else os.path.join(base, "__init__.py")
    if not os.path.isfile(path):
        return None
    # Attributes and fields have no definition of their own, so they get no link.
    line = _definition_line(path, info.get("fullname", ""))
    if line is None:
        return None
    return f"{GITHUB_BLOB_URL}/{os.path.relpath(path, REPO_ROOT)}#L{line}"


# -- Napoleon (docstring style) -----------------------------------------

napoleon_google_docstring = True
napoleon_use_param = True
napoleon_use_rtype = True
napoleon_preprocess_types = True

# -- General ------------------------------------------------------------

exclude_patterns = [
    "_build",
    "Thumbs.db",
    ".DS_Store",
    # Package pages only list their submodules.
    "auth0_fastapi/auth/index.rst",
    "auth0_fastapi/server/index.rst",
]

def _resolve_root_prefixed(app, env, node, contnode):
    """Resolve annotations that the default lookup misses.

    `auth0_fastapi.x.Y` maps to AutoAPI's root-less `x.Y`, and a bare name such
    as `Any` is looked up as `typing.Any`.
    """
    target = node.get("reftarget", "")
    if node.get("refdomain") != "py":
        return None
    prefix = IMPORT_ROOT + "."
    if target.startswith(prefix):
        return env.get_domain("py").resolve_xref(
            env, node.get("refdoc"), app.builder, node["reftype"], target[len(prefix) :], node, contnode
        )
    if "." not in target:
        retargeted = node.copy()
        retargeted["reftarget"] = "typing." + target
        retargeted["reftype"] = "obj"
        return intersphinx.missing_reference(app, env, retargeted, contnode)
    return None


def setup(app):
    app.connect("autoapi-skip-member", autoapi_skip_member)
    app.connect("missing-reference", _resolve_root_prefixed)
