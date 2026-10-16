"""Generate navigation documentation from the current source without importing the app."""
from __future__ import annotations
import argparse
import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def generate() -> dict[str, str]:
    files = sorted((ROOT / 'app').rglob('*.py')) + sorted((ROOT / 'scripts').glob('*.py')) + sorted((ROOT / 'tests').glob('*.py'))
    index = ['# فهرس الدوال — مولّد آليًا', '', 'للتحديث: `python scripts/update_docs.py`. للتحقق: أضف `--check`.', '', 'يشمل الدوال والـmethods والدوال الداخلية والـroutes؛ أرقام السطور من النسخة الحالية.', '']
    modules = ['# توزيع الكود وأماكن التعديل', '', 'هذا الملف مولّد من الكود. لا تعدّل الأقسام المولّدة يدويًا.', '', '| المهمة | نقطة البداية |', '|---|---|', '| Scope والـredirects | app/scope.py |', '| تشغيل متوازٍ وخطة الفحص | app/scan.py، app/runtime.py |', '| دمج النتائج وإزالة التكرار | app/normalize.py، app/db.py، app/collectors/crawler.py |', '| الواجهة والـAPI | app/web.py، templates/ |', '| تأكيد الاختبارات | app/checks.py |', '| Playbooks | app/playbook_engine.py، playbooks/ |', '| Fuzzer | app/fuzzer/runner.py، app/fuzzer/words.py |', '| مقارنة الفحوصات | app/diff.py |', '| CVEs والتنبيهات | app/watchlist/ |', '| AI وMCP | app/chat.py، app/llm.py، app/tools.py، app/mcp_server.py |', '| Encoder اليدوي والفك أثناء الفحص | app/encoder.py، templates/encoder.html |', '| التوثيق والاختبارات | scripts/update_docs.py، tests/ |', '', '## ملفات Python', '']
    routes = []
    environment = set()
    for path in files:
        rel = path.relative_to(ROOT).as_posix()
        tree = ast.parse(path.read_text(encoding='utf-8-sig'))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                function = ast.unparse(node.func)
                if function.endswith('os.environ.get') or function == 'os.getenv':
                    environment.add((node.args[0].value, rel))
        doc = (ast.get_docstring(tree) or 'بدون وصف على مستوى الملف').split('\n')[0]
        modules += [f'- `{rel}` — {doc}']
        index += [f'## {rel}', '', '| الدالة / method | السطر | الوصف |', '|---|---:|---|']
        def walk(node, prefix=''):
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    name = prefix + child.name
                    if not isinstance(child, ast.ClassDef):
                        desc = (ast.get_docstring(child) or 'راجع التنفيذ والـcallers في الملف.').split('\n')[0].replace('|', '\\|')
                        index.append(f'| `{name}({ast.unparse(child.args)})` | {child.lineno} | {desc} |')
                        for dec in child.decorator_list:
                            if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and dec.func.attr in ('get','post','websocket') and dec.args:
                                routes.append(f'- `{dec.func.attr.upper()} {ast.literal_eval(dec.args[0])}` → `{rel}:{child.lineno}` / `{name}`')
                    walk(child, name + '.')
                else:
                    walk(child, prefix)
        walk(tree)
        index.append('')
    modules += ['', '## Routes', ''] + routes
    scan_tree = ast.parse((ROOT/'app/scan.py').read_text(encoding='utf-8-sig'))
    constants = {}
    for node in scan_tree.body:
        name = node.target.id if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) else ''
        if name in ('COLLECTOR_DEPS', 'COLLECTOR_BINS'):
            constants[name] = ast.literal_eval(node.value)
    modules += ['', '## Collectors: dependencies and binaries', '', '| Collector | Dependencies | Binaries / Python modules |', '|---|---|---|']
    for name, deps in constants.get('COLLECTOR_DEPS', {}).items():
        modules.append(f'| `{name}` | {", ".join(sorted(deps)) or "—"} | {", ".join(constants.get("COLLECTOR_BINS", {}).get(name, [])) or "Python / API"} |')
    modules += ['', '## Environment variables', ''] + [f'- `{name}` → `{rel}`' for name, rel in sorted(environment)]
    db_tree = ast.parse((ROOT/'app/db.py').read_text(encoding='utf-8-sig'))
    modules += ['', '## Database schema (base tables; later ALTER migrations are in app/db.py)', '']
    for node in db_tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'SCHEMA' for t in node.targets):
            modules += ['```sql', ast.literal_eval(node.value).strip(), '```']
    for folder in ('templates', 'playbooks', 'wordlists'):
        modules += ['', f'## {folder}', ''] + [f'- `{p.relative_to(ROOT).as_posix()}`' for p in sorted((ROOT/folder).rglob('*')) if p.is_file()]
    return {'FUNCTION_INDEX.md':'\n'.join(index)+'\n', 'CODE_MAP.md':'\n'.join(modules)+'\n'}

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    stale = []
    for name, content in generate().items():
        path = ROOT/'docs'/name
        if args.check:
            if not path.exists() or path.read_text(encoding='utf-8') != content:
                stale.append(name)
        else:
            path.parent.mkdir(exist_ok=True)
            path.write_text(content, encoding='utf-8')
    if stale:
        print('Documentation is stale: ' + ', '.join(stale))
        return 1
    print('Documentation is current.' if args.check else 'Documentation updated.')
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
