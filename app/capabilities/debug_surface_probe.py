"""Operational surfaces that should never answer on the public listener.

Each path below is a management endpoint with a response that is specific to
its product: an actuator env document lists property sources, pprof lists
profile types, ``/debug/vars`` carries the Go runtime, ``/_profiler/`` is the
framework profiler, and ``/server-status`` is the web server's own page.  The
signature is checked against the body, not the status code, because a catch-all
404 page also returns 200 on many deployments.

GET only, at most twenty requests.
"""
from __future__ import annotations

from app.capabilities.base import Context, Result, text

NAME = "debug_surface_probe"
CATEGORY = "CONFIG"
MODE = "probe"

SURFACES = (
    ("/actuator/env", ("propertysources", "activeprofiles"),
     "Spring actuator environment"),
    ("/actuator/configprops", ("contexts", "configprops"),
     "Spring actuator configuration properties"),
    ("/debug/pprof/", ("types of profiles", "profile?seconds"),
     "Go pprof index"),
    ("/debug/vars", ("memstats", "cmdline"),
     "Go expvar document"),
    ("/_profiler/", ("symfony", "profiler"),
     "framework profiler UI"),
    ("/server-status", ("apache server status", "server uptime"),
     "web server status page"),
    ("/jmx-console/", ("jboss", "jmx"), "JBoss JMX console"),
    ("/web-console/", ("jboss", "web console"), "JBoss web console"),
    ("/manager/html", ("tomcat", "manager"), "Tomcat manager"),
    ("/host-manager/html", ("tomcat", "host manager"),
     "Tomcat host manager"),
    # Product status/manifest endpoints that answer without a session.  Each
    # signature is the product's own token, not a generic word: PersonaBar
    # returns ``dnnVersion``, and a Moodle checkout's composer manifest names
    # ``moodle/moodle``.  A page that merely mentions the product does not
    # carry either token.
    ("/API/PersonaBar/GetStatus", ("dnnversion", "personabar"),
     "DotNetNuke PersonaBar status"),
    ("/composer.lock", ("moodle/moodle",), "Moodle composer manifest"),
    ("/phpmyadmin/", ("phpmyadmin", "pma_"), "phpMyAdmin console"),
    ("/CFIDE/administrator/", ("coldfusion administrator",),
     "ColdFusion administrator console"),
    ("/sitecore/admin/login.aspx", ("sitecore",),
     "Sitecore admin login"),
    ("/Telerik.Web.UI.WebResource.axd", ("telerik",),
     "Telerik WebResource handler"),
    ("/s/sfsites/aura", ("aura",), "Salesforce Aura endpoint"),
    ("/bolt", ("bolt", "sign in"), "Bolt CMS back end"),
)


def run(ctx: Context) -> list[Result]:
    base = ctx.base_url.rstrip("/")
    seen: list[str] = []
    open_without_signature: list[str] = []
    for path, needles, label in SURFACES:
        response = ctx.get(base + path)
        status = int(response.get("status") or 0)
        body = text(response).lower()
        seen.append(f"{path}={status}")
        if not (200 <= status < 300):
            continue
        hit = [needle for needle in needles if needle in body]
        if hit:
            return [Result(
                NAME, CATEGORY, "confirmed",
                f"Management surface reachable: {label}",
                f"{path}: status={status}, matched={hit[0]!r}, "
                f"{len(body)} bytes; this endpoint exposes configuration, "
                f"runtime state or profiling data that is not part of the app",
                url=base + path, status=status,
                raw={"path": path, "matched": hit})]
        open_without_signature.append(path)

    evidence = "; ".join(seen)
    if open_without_signature:
        return [Result(
            NAME, CATEGORY, "inconclusive",
            "A management path answers, but without its product signature",
            evidence + "; answered 2xx without a known signature: "
            + ", ".join(open_without_signature)
            + " — could be a catch-all route",
            url=base + open_without_signature[0])]
    return [Result(
        NAME, CATEGORY, "negative",
        "No management surface answered",
        evidence + "; every candidate returned a non-2xx status",
        url=base)]
