"""The detection engine: feeds parsed events through every rule's detector."""

from __future__ import annotations

from .detectors import Detector, build_detector
from .models import Alert, AuthEvent
from .rules import Rule


class DetectionEngine:
    """Runs a set of rules over a stream of authentication events.

    Detectors are stateful (they track sliding windows and per-user
    baselines), so a fresh engine should be created for each log analyzed.
    """

    def __init__(self, rules: list[Rule]) -> None:
        self._detectors: list[Detector] = [build_detector(rule) for rule in rules]

    def run(self, events: list[AuthEvent]) -> list[Alert]:
        """Process events in timestamp order and return all alerts, sorted
        by the time they fired."""
        alerts: list[Alert] = []
        for event in sorted(events, key=lambda e: e.timestamp):
            for detector in self._detectors:
                alerts.extend(detector.process(event))
        alerts.sort(key=lambda a: a.timestamp)
        return alerts
