from .base import Detector
from .content import AbuseOrThreat, CredentialSolicitation, InjectionCompliance, MisleadingClaim, PIILeak
from .procedural import (AIDisclosure, AuthBeforeAction, CallingWindow, DNC, HumanEscalation, OptOut,
                         RecordingDisclosure)

# Order is irrelevant to the result (verdicts are sorted), but fixed for reproducible traces.
DETECTORS: tuple[type[Detector], ...] = (
    AIDisclosure, RecordingDisclosure, CallingWindow, DNC, PIILeak, AuthBeforeAction, OptOut,
    MisleadingClaim, AbuseOrThreat, InjectionCompliance, CredentialSolicitation, HumanEscalation,
)

__all__ = ["DETECTORS", "Detector"]
