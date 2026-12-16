"""One file of behaviour for the headless-browser verifier.

Everything the browser layer does is decided here: which hosts may be
contacted, which methods may be issued, how fast, how many confirmations a
finding needs, which sinks are instrumented and which detectors run.  Nothing
below this module hard-codes a target, a hostname or a detector default.

Design rules (operator directive 2026-10-29):
  * the allowlist is mandatory and has no open default — an empty allowlist is
    a hard error, never "allow everything";
  * GET/HEAD are the only methods a config file can enable on its own.
    Anything else needs an explicit ``--allow-method`` flag on the run, so a
    copied config can never silently become a POST scanner;
  * unknown keys are rejected, so a typo cannot quietly disable a detector.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

import yaml

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG_PATH = ROOT / "config" / "browser-verify.yaml"

DEFAULT_SINKS: tuple[str, ...] = (
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "document_write",
    "eval",
    "function_ctor",
    "timer_string",
    "object_prototype",
    "location",
    "set_attribute",
    "text_content",
    "input_value",
    "anchor_href",
)

DEFAULT_DETECTORS: dict[str, bool] = {
    "dom_xss": True,
    "reflected_xss": True,
    "csti": True,
    "prototype_pollution": True,
    "postmessage": True,
    "dom_clobbering": True,
    "dom_redirect": True,
    "dom_manipulation": True,
    "dom_data_manipulation": True,
    "link_manipulation": True,
    "js_versions": True,
}

SAFE_METHODS = ("GET", "HEAD")


class ConfigError(ValueError):
    """A configuration that must never be silently repaired."""


@dataclass(frozen=True)
class Pacing:
    delay_ms: int = 750
    max_rps: float = 2.0
    max_pages: int = 40

    def __post_init__(self) -> None:
        if self.delay_ms < 0:
            raise ConfigError("pacing.delay_ms must be >= 0")
        if not (0 < self.max_rps <= 20):
            raise ConfigError("pacing.max_rps must be in (0, 20]")
        if self.max_pages < 1:
            raise ConfigError("pacing.max_pages must be >= 1")


@dataclass(frozen=True)
class Timeouts:
    navigation_ms: int = 20_000
    settle_ms: int = 2_500

    def __post_init__(self) -> None:
        if not (1_000 <= self.navigation_ms <= 120_000):
            raise ConfigError("timeouts.navigation_ms must be in [1000, 120000]")
        if not (0 <= self.settle_ms <= 60_000):
            raise ConfigError("timeouts.settle_ms must be in [0, 60000]")


@dataclass(frozen=True)
class Runs:
    confirmations: int = 3
    parallel_pages: int = 1

    def __post_init__(self) -> None:
        if not (1 <= self.confirmations <= 10):
            raise ConfigError("runs.confirmations must be in [1, 10]")
        if self.parallel_pages != 1:
            # Deliberately refused rather than ignored: concurrent pages change
            # timing and make a flaky sink look confirmed.
            raise ConfigError("runs.parallel_pages must be 1 (sequenced measurement)")


@dataclass(frozen=True)
class BrowserOptions:
    headless: bool = True
    downloads: bool = False
    user_agent: str = "UdjatBrowserVerify/1.0 (read-only verifier)"
    headers: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.downloads:
            raise ConfigError("browser.downloads must stay false: the verifier never writes files")


@dataclass(frozen=True)
class LoggingOptions:
    level: str = "INFO"
    dir: str = "data/browser-verify"

    def __post_init__(self) -> None:
        if self.level.upper() not in ("DEBUG", "INFO", "WARNING", "ERROR"):
            raise ConfigError("logging.level must be DEBUG/INFO/WARNING/ERROR")


@dataclass(frozen=True)
class ReportOptions:
    dir: str = "data/browser"
    json_name: str = ""
    markdown_name: str = ""


@dataclass(frozen=True)
class Instrumentation:
    sinks: dict[str, bool] = field(default_factory=lambda: dict.fromkeys(DEFAULT_SINKS, True))

    def enabled(self) -> tuple[str, ...]:
        return tuple(name for name, on in self.sinks.items() if on)

    def __post_init__(self) -> None:
        unknown = sorted(set(self.sinks) - set(DEFAULT_SINKS))
        if unknown:
            raise ConfigError(f"instrumentation.sinks has unknown hooks: {unknown}")
        if not self.enabled():
            raise ConfigError("instrumentation.sinks disables every hook — nothing could be verified")


@dataclass(frozen=True)
class Config:
    path: Path
    allowlist: tuple[str, ...]
    methods: tuple[str, ...]
    pacing: Pacing = field(default_factory=Pacing)
    timeouts: Timeouts = field(default_factory=Timeouts)
    runs: Runs = field(default_factory=Runs)
    detectors: dict[str, bool] = field(default_factory=lambda: dict(DEFAULT_DETECTORS))
    instrumentation: Instrumentation = field(default_factory=Instrumentation)
    browser: BrowserOptions = field(default_factory=BrowserOptions)
    logging: LoggingOptions = field(default_factory=LoggingOptions)
    report: ReportOptions = field(default_factory=ReportOptions)
    cve_db: str = "app/browser/cve-db.yaml"
    raw: dict[str, Any] = field(default_factory=dict)

    # -- derived helpers -------------------------------------------------
    def enabled_detectors(self) -> tuple[str, ...]:
        return tuple(name for name, on in self.detectors.items() if on)

    def report_dir(self) -> Path:
        p = Path(self.report.dir)
        return p if p.is_absolute() else ROOT / p

    def log_dir(self) -> Path:
        p = Path(self.logging.dir)
        return p if p.is_absolute() else ROOT / p

    def cve_path(self) -> Path:
        p = Path(self.cve_db)
        return p if p.is_absolute() else ROOT / p


_ALLOWED_TOP = {
    "version", "allowlist", "methods", "pacing", "timeouts", "runs",
    "detectors", "instrumentation", "browser", "logging", "report", "cve_db",
}


def _as_dict(raw: Any, where: str) -> dict[str, Any]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ConfigError(f"{where} must be a mapping")
    unknown = sorted(set(raw) - _ALLOWED_TOP) if where == "config" else []
    if unknown:
        raise ConfigError(f"{where} has unknown keys: {unknown}")
    return raw


def _section(raw: dict[str, Any], name: str, allowed: Iterable[str]) -> dict[str, Any]:
    value = raw.get(name)
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{name} must be a mapping")
    unknown = sorted(set(value) - set(allowed))
    if unknown:
        raise ConfigError(f"{name} has unknown keys: {unknown}")
    return value


def _parse_override(value: str) -> Any:
    """Parse a CLI value as YAML, so ``runs.confirmations=3`` is an int."""
    try:
        parsed = yaml.safe_load(value)
    except yaml.YAMLError:
        return value
    return value if parsed is None and value.strip().lower() not in ("null", "~") else parsed


def _apply_override(raw: dict[str, Any], dotted: str, value: str) -> None:
    parts = [p for p in dotted.split(".") if p]
    if not parts:
        raise ConfigError("empty override key")
    if parts[0] not in _ALLOWED_TOP:
        raise ConfigError(f"override {dotted!r}: unknown top-level key {parts[0]!r}")
    node = raw
    for part in parts[:-1]:
        nxt = node.get(part)
        if nxt is None:
            nxt = {}
            node[part] = nxt
        if not isinstance(nxt, dict):
            raise ConfigError(f"override {dotted!r}: {part!r} is not a mapping")
        node = nxt
    node[parts[-1]] = _parse_override(value)


def load_config(
    path: str | Path | None = None,
    *,
    overrides: Iterable[str] = (),
    allow_hosts: Iterable[str] = (),
    allow_methods: Iterable[str] = (),
) -> Config:
    """Load, merge and validate one run configuration.

    ``allow_hosts`` and ``allow_methods`` are the per-run operator decision.
    They are merged *after* the file so a run can widen its scope without
    editing the committed config — and a widened scope is visible in the
    report's ``effective_config``.
    """
    p = Path(path) if path else DEFAULT_CONFIG_PATH
    if not p.exists():
        raise ConfigError(f"config not found: {p}")
    raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise ConfigError("config root must be a mapping")
    _as_dict(raw, "config")
    raw = copy.deepcopy(raw)

    for dotted in overrides:
        if "=" not in dotted:
            raise ConfigError(f"override {dotted!r} is not key=value")
        key, value = dotted.split("=", 1)
        _apply_override(raw, key, value)

    allowlist = raw.get("allowlist") or []
    if isinstance(allowlist, str):
        allowlist = [allowlist]
    if not isinstance(allowlist, list):
        raise ConfigError("allowlist must be a list of hosts")
    allowlist = [str(h).strip().lower() for h in allowlist if str(h).strip()]
    allowlist.extend(str(h).strip().lower() for h in allow_hosts if str(h).strip())
    if not allowlist:
        raise ConfigError(
            "allowlist is empty: the browser verifier has no open default. "
            "Add hosts to config/browser-verify.yaml or pass --allow-host."
        )

    methods = raw.get("methods") or list(SAFE_METHODS)
    if isinstance(methods, str):
        methods = [methods]
    methods = [str(m).strip().upper() for m in methods if str(m).strip()]
    if not methods:
        raise ConfigError("methods must list at least one method")
    extra = [m for m in methods if m not in SAFE_METHODS]
    permitted = {str(m).strip().upper() for m in allow_methods}
    unapproved = [m for m in extra if m not in permitted]
    if unapproved:
        raise ConfigError(
            f"methods {unapproved} are not GET/HEAD: enabling them needs "
            f"--allow-method {' --allow-method '.join(unapproved)} on this run"
        )

    pacing_raw = _section(raw, "pacing", {"delay_ms", "max_rps", "max_pages"})
    timeouts_raw = _section(raw, "timeouts", {"navigation_ms", "settle_ms"})
    runs_raw = _section(raw, "runs", {"confirmations", "parallel_pages"})
    browser_raw = _section(raw, "browser", {"headless", "downloads", "user_agent", "headers"})
    logging_raw = _section(raw, "logging", {"level", "dir"})
    report_raw = _section(raw, "report", {"dir", "json_name", "markdown_name"})
    inst_raw = _section(raw, "instrumentation", {"sinks"})
    det_raw = raw.get("detectors") or {}
    if not isinstance(det_raw, dict):
        raise ConfigError("detectors must be a mapping")
    unknown_det = sorted(set(det_raw) - set(DEFAULT_DETECTORS))
    if unknown_det:
        raise ConfigError(f"detectors has unknown names: {unknown_det}")
    if not all(isinstance(v, bool) for v in det_raw.values()):
        raise ConfigError("every detectors.<name> value must be true/false")

    sinks_raw = inst_raw.get("sinks")
    sinks = dict.fromkeys(DEFAULT_SINKS, True)
    if sinks_raw is not None:
        if not isinstance(sinks_raw, dict):
            raise ConfigError("instrumentation.sinks must be a mapping")
        for name, on in sinks_raw.items():
            if name not in DEFAULT_SINKS:
                raise ConfigError(f"instrumentation.sinks has unknown hook {name!r}")
            if not isinstance(on, bool):
                raise ConfigError(f"instrumentation.sinks.{name} must be true/false")
            sinks[name] = on

    detectors = dict(DEFAULT_DETECTORS)
    detectors.update({k: bool(v) for k, v in det_raw.items()})

    return Config(
        path=p,
        allowlist=tuple(dict.fromkeys(allowlist)),
        methods=tuple(dict.fromkeys(methods)),
        pacing=Pacing(**{k: int(v) if k != "max_rps" else float(v) for k, v in pacing_raw.items()}),
        timeouts=Timeouts(**{k: int(v) for k, v in timeouts_raw.items()}),
        runs=Runs(**{k: int(v) for k, v in runs_raw.items()}),
        detectors=detectors,
        instrumentation=Instrumentation(sinks=sinks),
        browser=BrowserOptions(**browser_raw),
        logging=LoggingOptions(**logging_raw),
        report=ReportOptions(**report_raw),
        cve_db=str(raw.get("cve_db") or "app/browser/cve-db.yaml"),
        raw=raw,
    )


def dump_effective(config: Config) -> dict[str, Any]:
    """The config as the report records it (no secrets: there are none)."""
    return {
        "path": str(config.path),
        "allowlist": list(config.allowlist),
        "methods": list(config.methods),
        "pacing": vars(config.pacing),
        "timeouts": vars(config.timeouts),
        "runs": vars(config.runs),
        "detectors": dict(config.detectors),
        "instrumentation": {"sinks": config.instrumentation.enabled()},
        "browser": {
            "headless": config.browser.headless,
            "downloads": config.browser.downloads,
            "user_agent": config.browser.user_agent,
            "headers": sorted(config.browser.headers),
        },
        "logging": vars(config.logging),
        "report": vars(config.report),
        "cve_db": config.cve_db,
    }
