"""Deterministic help/probe outputs for adapter contract tests (17.6).

Texts mirror the real tools' help headers closely enough for the identity
regexes and required-flag checks in app/adapters.py to behave like
production. Drift variants change exactly the interesting part: a help that
lost a required flag, or a same-name binary that is a different program.
"""

PD_HTTPX_HELP = """\
httpx is a fast and multi-purpose HTTP toolkit built for penetration testers.

Usage:
  httpx [flags]

Flags:
INPUT:
  -l, -list string        input file containing list of hosts
  -u, -target string      input target host(s) to probe

PROBES:
  -silent                 display silent output
  -td, -tech-detect       display technology in use based on wappalyzer dataset
  -json                   store output in JSONL(ines) format

RATE-LIMIT:
  -rl, -rate-limit int    maximum requests to send per second (default 150)
"""

PYTHON_HTTPX_HELP = """\
Usage: httpx [OPTIONS] COMMAND [ARGS]...

  A next generation HTTP client for Python.

Options:
  --version  Show the version and exit.
  --help     Show this message and exit.

Commands:
  get   Send a GET request.
  post  Send a POST request.
"""

HAKRAWLER_HELP = """\
Usage of hakrawler:
  -d int
        Depth to crawl. (default 2)
  -dr
        Disable following redirects. (default false)
  -s
        Show the source of URL based on where it was found.
  -t int
        Number of threads to utilise. (default 8)
  -u string
        URL to crawl.
"""

HAKRAWLER_DRIFT = """\
Usage of hakrawler:
  -d int
        Depth to crawl. (default 3)
  -s
        Show the source of URL based on where it was found.
  -t int
        Number of threads to utilise. (default 8)
  -u string
        URL to crawl.
"""

KATANA_HELP = """\
Katana is a next-generation crawling and spidering framework.

Usage:
  katana [flags]

Flags:
  -u, -list string         target url to crawl
  -d, -depth int           maximum depth to crawl (default 3)
  -dr, -disable-redirects  disable following redirects
  -cs, -crawl-scope string in scope url regex to be followed by crawler
  -rl, -rate-limit int     maximum requests to send per second (default 150)
"""

FFUF_HELP = """\
        /'___\\  /'___\\           /'___\\
       /\\ \\__/ /\\ \\__/  __  __/\\ \\__/
      /\\ \\ ,__\\\\ \\ ,__\\/\\ \\/\\ \\\\ \\ ,__\\
      \\ \\ \\ \\_/ \\ \\ \\_/\\ \\ \\_\\ \\\\ \\ \\_/
       \\ \\_\\     \\ \\_\\  \\ \\____/ \\ \\_\\
        \\/_/      \\/_/   \\/___/   \\/_/

       v2.1.0
________________________________________________

 :: Method           : GET
 :: URL              : https://127.0.0.1/FUZZ
________________________________________________

Usage:
  ffuf [options]

Options:
  -u  URL              Target URL
  -rate                Rate of requests per second (default: 0)
  -of                  Output format: json, ejson, html, md, csv, ecsv (default: json)
  -recursion           Scan recursively
"""

FFUF_NEWER = FFUF_HELP.replace('v2.1.0', 'v2.1.1').replace(
    '  -recursion           Scan recursively',
    '  -recursion           Scan recursively\n  -maxtime-job int     Maximum running time in seconds per job')

SQLMAP_HELP = """\
        ___
       __H__
 ___ ___[(]_____ ___ ___  {1.8.2#stable}
|_ -| . [(]     | .'| . |
|___|_  [.]_|_|_|__,|  _|
      |_|V...       |_|   https://sqlmap.org

Usage: python sqlmap.py [options]

Options:
  -h, --help            Show basic help message and exit
  -u URL, --url=URL     Target URL (e.g. "http://www.site.com/vuln.php?id=1")
  -p TESTPARAMETER      Testable parameter(s)
  --batch               Never ask for user input, use the default behavior
  --level=LEVEL         Level of tests to perform (1-5, default 1)
  --risk=RISK           Risk of tests to perform (1-3, default 1)
  --technique=TECH      SQL injection techniques to use (default "BEUSTQ")
  --threads=THREADS     Max number of threads (default 1)
"""

SQLMAP_FLAG_GONE = """\
        ___
       __H__
 ___ ___[(]_____ ___ ___  {1.8.3#stable}
|_ -| . [(]     | .'| . |
|___|_  [.]_|_|_|__,|  _|
      |_|V...       |_|   https://sqlmap.org

Usage: python sqlmap.py [options]

Options:
  -h, --help            Show basic help message and exit
  -u URL, --url=URL     Target URL (e.g. "http://www.site.com/vuln.php?id=1")
  -p TESTPARAMETER      Testable parameter(s)
  --batch               Never ask for user input, use the default behavior
  --level=LEVEL         Level of tests to perform (1-5, default 1)
  --technique=TECH      SQL injection techniques to use (default "BEUSTQ")
"""

_VERSION_ONLY = {'exiftool': lambda v: f'{v}\n'}
_IDENTITY_HINTS = {
    'httpx': ' - fast and multi-purpose HTTP toolkit',
    'git': ' version',
}


def synthetic_help(contract_name: str, version: str = '1.2.3') -> str:
    """Minimal probe output that satisfies a contract's identity + required tokens."""
    from app import adapters
    contract = adapters.CONTRACTS[contract_name]
    if contract_name in _VERSION_ONLY:
        return _VERSION_ONLY[contract_name](version)
    hint = _IDENTITY_HINTS.get(contract_name, '')
    lines = [f'{contract_name}{hint} v{version}', 'Usage:', f'  {contract_name} [flags]']
    lines += [f'  {token}  fixture flag' for token in contract.required]
    return '\n'.join(lines) + '\n'
