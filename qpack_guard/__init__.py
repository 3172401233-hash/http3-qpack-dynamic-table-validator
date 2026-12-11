"""HTTP/3 QPACK migration and tenant-isolation validator.

The package is a standard-library deterministic state-machine validator.  It
models the security-relevant boundaries of an HTTP/3 edge fleet without
pretending to be a full QUIC/HTTP-3 implementation.
"""

from .guard import FleetGuard
from .model import GuardLimits, HeaderSet, RequestState
from .acceptance import run_acceptance

__all__ = [
    "FleetGuard",
    "GuardLimits",
    "HeaderSet",
    "RequestState",
    "run_acceptance",
]

__version__ = "1.0.0"
