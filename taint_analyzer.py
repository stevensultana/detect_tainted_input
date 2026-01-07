import ast
import sys
from typing import Set, Dict, List, Tuple


class TaintAnalyzer(ast.NodeVisitor):
    def __init__(self, filename: str, source_lines: List[str]) -> None:
        self.filename = filename
        self.source_lines = source_lines

        # Taint state
        self.tainted_vars: Set[str] = set()
        self.tainted_functions: Set[str] = set()

        # Collected annotations: (lineno, comment)
        self.annotations: Dict[int, List[str]] = {}
        # Also track function definitions so we can annotate them instead of call sites
        self.function_defs: Dict[str, int] = {}

    # ---------- helpers ----------

    def _add_annotation(self, lineno: int, comment: str) -> None:
        if lineno not in self.annotations:
            self.annotations[lineno] = []
        self.annotations[lineno].append(comment)

    def _expr_is_tainted(self, node: ast.AST) -> bool:
        """
        Returns True if the expression node uses any tainted variable.
        """
        tainted = False

        class ExprVisitor(ast.NodeVisitor):
            def visit_Name(self, name_node: ast.Name):
                nonlocal tainted
                if name_node.id in self_outer.tainted_vars:
                    tainted = True

        self_outer = self
        ExprVisitor().visit(node)
        return tainted

    def _is_input_call(self, node: ast.Call) -> bool:
        # input()
        if isinstance(node.func, ast.Name) and node.func.id == "input":
            return True
        return False

    def _is_sys_argv_subscript(self, node: ast.Subscript) -> bool:
        # sys.argv[...]
        # value should be an Attribute (sys.argv) or Name 'argv' (if imported directly)
        value = node.value
        if isinstance(value, ast.Attribute):
            if isinstance(value.value, ast.Name) and value.value.id == "sys" and value.attr == "argv":
                return True
        return False

    def _is_os_environ_subscript(self, node: ast.Subscript) -> bool:
        # os.environ[...]
        value = node.value
        if isinstance(value, ast.Attribute):
            if isinstance(value.value, ast.Name) and value.value.id == "os" and value.attr == "environ":
                return True
        return False

    def _rhs_is_taint_source(self, node: ast.AST) -> bool:
        # Direct input()
        if isinstance(node, ast.Call) and self._is_input_call(node):
            return True

        # sys.argv[...] or os.environ[...]
        if isinstance(node, ast.Subscript):
            if self._is_sys_argv_subscript(node) or self._is_os_environ_subscript(node):
                return True

        return False

    # ---------- visitors ----------

    def visit_Assign(self, node: ast.Assign) -> None:
        # Handle simple assignments: x = ...
        rhs = node.value

        # Case 1: direct taint source
        if self._rhs_is_taint_source(rhs):
            for target in node.targets:
                for name in self._extract_assigned_names(target):
                    self.tainted_vars.add(name)
            return

        # Case 2: RHS expression uses tainted vars → LHS becomes tainted
        if self._expr_is_tainted(rhs):
            for target in node.targets:
                for name in self._extract_assigned_names(target):
                    self.tainted_vars.add(name)
                    self._add_annotation(
                        node.lineno,
                        f"TAINTED: '{name}' derived from tainted data"
                    )

        self.generic_visit(node)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        # x += tainted
        if self._expr_is_tainted(node.value):
            for name in self._extract_assigned_names(node.target):
                self.tainted_vars.add(name)
                self._add_annotation(
                    node.lineno,
                    f"TAINTED: '{name}' updated using tainted data"
                )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        # Detect function calls with tainted arguments
        SAFE_FUNCTIONS = {
            "print",
            "len",
            "str",
            "repr",
            "type",
            "range",
            "enumerate",
        }

        tainted_arg = any(self._expr_is_tainted(arg) for arg in node.args)

        if tainted_arg:
            func_name = self._get_func_name(node.func)
            if func_name:

                if func_name in SAFE_FUNCTIONS:
                    self.generic_visit(node)
                    return

                self.tainted_functions.add(func_name)

                # If the function is defined locally, annotate the definition
                if func_name in self.function_defs:
                    def_line = self.function_defs[func_name]

                    # Avoid duplicate annotations on the same function definition
                    already = any(
                        "receives tainted input" in c
                        for c in self.annotations.get(def_line, [])
                    )
                    if not already:
                        self._add_annotation(
                            def_line,
                            f"TAINTED: function '{func_name}' receives tainted input"
                        )

                else:
                    # External function → annotate call site
                    self._add_annotation(
                        node.lineno,
                        f"TAINTED FLOW: tainted argument passed to '{func_name}()'"
                    )

            else:
                self._add_annotation(
                    node.lineno,
                    "TAINTED FLOW: tainted argument passed to function call"
                )

        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        # Record function definition line numbers
        self.function_defs[node.name] = node.lineno
        self.generic_visit(node)

    def visit_Return(self, node: ast.Return) -> None:
        # Annotate returns of tainted data (but do not propagate to callers yet)
        if node.value is not None and self._expr_is_tainted(node.value):
            self._add_annotation(
                node.lineno,
                "TAINTED: function returns tainted data"
            )
        self.generic_visit(node)

    # ---------- utilities ----------

    def _extract_assigned_names(self, target: ast.AST) -> List[str]:
        """
        Extract variable names from assignment targets.
        Handles simple names, tuples, lists, etc.
        """
        names: List[str] = []

        def _walk(t: ast.AST):
            if isinstance(t, ast.Name):
                names.append(t.id)
            elif isinstance(t, (ast.Tuple, ast.List)):
                for elt in t.elts:
                    _walk(elt)

        _walk(target)
        return names

    def _get_func_name(self, func: ast.AST) -> str:
        # func() or obj.method()
        if isinstance(func, ast.Name):
            return func.id
        if isinstance(func, ast.Attribute):
            return func.attr
        return ""

    # ---------- public API ----------

    def report(self) -> List[Tuple[int, str]]:
        """
        Returns a list of (lineno, comment) sorted by line number.
        """
        items: List[Tuple[int, str]] = []
        for lineno, comments in self.annotations.items():
            for c in comments:
                items.append((lineno, c))
        return sorted(items, key=lambda x: x[0])


def analyze_file(filename: str) -> None:
    with open(filename, "r", encoding="utf-8") as f:
        source = f.read()

    source_lines = source.splitlines()
    tree = ast.parse(source, filename=filename)

    analyzer = TaintAnalyzer(filename, source_lines)
    analyzer.visit(tree)

    new_lines = []
    for lineno, line in enumerate(source_lines, start=1):
        if lineno in analyzer.annotations and not "# TAINTED" in line:
            joined = " | ".join(analyzer.annotations[lineno])
            annotated_line = f"{line.rstrip()}  # {joined}"
        else:
            annotated_line = line
        new_lines.append(annotated_line)

    # Write back to the same file
    with open(filename, "w", encoding="utf-8") as f:
        f.write("\n".join(new_lines) + "\n")


def main(argv: List[str]) -> None:
    if len(argv) < 2:
        print(f"Usage: {argv[0]} <python_file.py>")
        sys.exit(1)

    filename = argv[1]
    analyze_file(filename)


if __name__ == "__main__":
    main(sys.argv)
