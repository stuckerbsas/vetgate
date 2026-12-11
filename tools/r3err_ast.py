"""Dump a tree-sitter tree: python tools/r3err_ast.py LANG FILE"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
lang, f = sys.argv[1], Path(sys.argv[2])
src = f.read_bytes()
if lang == "nodejs":
    from vetgate.languages.nodejs.common import parser_for
    root = parser_for(f).parse(src).root_node
elif lang == "csharp":
    from vetgate.languages.csharp.common import cs_parser
    root = cs_parser.parse(src).root_node
else:
    from vetgate.languages.php.common import parser
    root = parser.parse(src).root_node
def dump(n, d=0, field=""):
    t = src[n.start_byte:n.end_byte].decode(errors="ignore").replace("\n", " ")[:50] if n.child_count == 0 or len(n.children) < 2 else ""
    print("  " * d + (field + ": " if field else "") + n.type + f" L{n.start_point[0]+1} " + t)
    for i, c in enumerate(n.children):
        if c.is_named:
            dump(c, d + 1, n.field_name_for_child(i) or "")
dump(root)
