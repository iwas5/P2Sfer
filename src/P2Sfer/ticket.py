"""Step 1: Multi-candidate WAN1 ticket encoder/decoder and LAN IP collector."""

from __future__ import annotations

from .wan import (
    LABEL,
    MAX_TICKET_DECOMPRESSED,
    PRIORITY,
    Candidate,
    collect_local_candidates,
    local_lan_ips,
    make_ticket,
    parse_ticket,
)

__all__ = [
    "Candidate",
    "LABEL",
    "MAX_TICKET_DECOMPRESSED",
    "PRIORITY",
    "collect_local_candidates",
    "local_lan_ips",
    "make_ticket",
    "parse_ticket",
]