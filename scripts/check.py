"""One local verification command: documentation freshness, tests and template syntax."""
from pathlib import Path
import subprocess
import sys


def main():
    root = Path(__file__).resolve().parents[1]
    for args in ([sys.executable, 'scripts/update_docs.py', '--check'],
                 [sys.executable, '-m', 'unittest', 'discover', '-s', 'tests', '-v']):
        result = subprocess.run(args, cwd=root)
        if result.returncode:
            return result.returncode
    from jinja2 import Environment, FileSystemLoader
    environment = Environment(loader=FileSystemLoader(root/'templates'))
    names = environment.list_templates()
    for name in names:
        environment.get_template(name)
    print(f'{len(names)} templates compiled successfully.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
