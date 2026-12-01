"""Tiny example module so the SBOM has real third-party components."""
from dateutil import parser


def to_iso(text: str) -> str:
    """Parse a human-readable date and return it in ISO 8601 format."""
    return parser.parse(text).date().isoformat()
