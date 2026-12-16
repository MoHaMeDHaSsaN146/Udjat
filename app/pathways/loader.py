"""Load the promoted trees and expose the only production entry points.

The trees are code here rather than YAML at this stage: they were generated and
verified from the article corpus, and keeping the closed vocabularies in
``model.py`` means an invalid tree cannot be imported at all.  The loader is
pure — no network, no project state, no finding.
"""
from __future__ import annotations

from app.pathways.engine import Chain, discover
from app.pathways.registry import EXTERNAL_NODES, OUTSIDE
from app.pathways.trees_a1 import TREES as A1_TREES
from app.pathways.trees_a2 import TREES as A2_TREES

TREES = tuple(A1_TREES) + tuple(A2_TREES)
EXTERNALS = tuple(EXTERNAL_NODES)


def all_trees():
    """The 90 class-A trees, in stable A1/A2 order."""
    return TREES


def all_externals():
    """The 10 class-B nodes; they expose ports but are not tree-runnable."""
    return EXTERNALS


def outside_detectors():
    """Class C: no tree and no ports (PD-10 type 3)."""
    return OUTSIDE


def discover_chains() -> list[Chain]:
    """Discover every bounded chain over the promoted tree set."""
    return discover(TREES, EXTERNALS)
