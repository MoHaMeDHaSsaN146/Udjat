"""Detector registry.  Adding a detector means adding one module and one entry."""

from __future__ import annotations

from app.browser.config import Config
from app.browser.detectors import (
    csti,
    dom_clobbering,
    dom_data_manipulation,
    dom_manipulation,
    dom_redirect,
    dom_xss,
    js_versions,
    link_manipulation,
    postmessage,
    prototype_pollution,
    reflected_xss,
)
from app.browser.detectors.base import Candidate, Detector, Finding, Probe

_FACTORIES = {
    "dom_xss": lambda config: dom_xss.DETECTOR,
    "reflected_xss": lambda config: reflected_xss.DETECTOR,
    "csti": lambda config: csti.DETECTOR,
    "prototype_pollution": lambda config: prototype_pollution.DETECTOR,
    "postmessage": lambda config: postmessage.DETECTOR,
    "dom_clobbering": lambda config: dom_clobbering.DETECTOR,
    "dom_redirect": lambda config: dom_redirect.DETECTOR,
    "dom_manipulation": lambda config: dom_manipulation.DETECTOR,
    "dom_data_manipulation": lambda config: dom_data_manipulation.DETECTOR,
    "link_manipulation": lambda config: link_manipulation.DETECTOR,
    "js_versions": lambda config: js_versions.build_detector(config.cve_path()),
}

DETECTOR_NAMES = tuple(_FACTORIES)


def build_detectors(config: Config) -> list[Detector]:
    return [_FACTORIES[name](config) for name in config.enabled_detectors()]


__all__ = [
    "Candidate", "Detector", "Finding", "Probe", "DETECTOR_NAMES",
    "build_detectors",
]
