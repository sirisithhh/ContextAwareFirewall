"""
Passive device / OS fingerprinting (p0f-style) from packet headers.

Real signal, no agent on the endpoint: the initial TTL, TCP window size and
MSS observed in a host's packets reveal a coarse device/OS class. Different
operating systems ship different defaults:

    initial TTL 64  -> Linux / Unix / macOS / Android
    initial TTL 128 -> Windows
    initial TTL 255 -> network device / router / some BSD
    initial TTL 32  -> legacy Windows

The exact (TTL, window, MSS) triple is kept as a stable signature so the
context layer can tell when the device behind a source address changes
(possible spoofing, NAT, or a compromised host presenting a new stack).
"""

_INITIAL_TTLS = (64, 128, 255, 32)
_OS_BY_TTL = {64: "Linux/Unix", 128: "Windows", 255: "Network device",
              32: "Legacy Windows"}


def initial_ttl(observed):
    """Round an observed TTL up to the nearest common initial value."""
    for init in sorted(_INITIAL_TTLS):
        if observed <= init:
            return init
    return 255


def classify(ttl, window=None, mss=None):
    if ttl is None:
        return {"os": "unknown", "initial_ttl": None, "window": window,
                "mss": mss, "sig": "?"}
    ittl = initial_ttl(ttl)
    return {
        "os": _OS_BY_TTL.get(ittl, "unknown"),
        "initial_ttl": ittl,
        "window": window,
        "mss": mss,
        "sig": f"{ittl}:{window}:{mss}",
    }
