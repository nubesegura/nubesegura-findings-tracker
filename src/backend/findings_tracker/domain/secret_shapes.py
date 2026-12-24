"""The check of reception for secret values: known shapes and, in free texts, long random runs.

It cannot detect a short or common password, a value cut in pieces or encoded, a value inside a file, resource or rule
name that looks normal, a random run without the three classes of characters (a hexadecimal key), or what a tool
changed on purpose sends in an unknown form. The real protection is the closed list of fields; this is a second net.
"""

import re

from findings_tracker.domain.report import Kind

_START = r"(?<![A-Za-z0-9])"
_KNOWN_SHAPES = re.compile(
    "|".join(
        (
            # Cloud access keys and storage account keys.
            _START + r"(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}(?![A-Z0-9])",
            r"AccountKey=[A-Za-z0-9+/=]{40}",
            _START + r"AIza[A-Za-z0-9_-]{35}",
            # Tokens with a fixed prefix.
            _START + r"gh[pousr]_[A-Za-z0-9]{36}",
            _START + r"github_pat_[A-Za-z0-9_]{22}",
            _START + r"glpat-[A-Za-z0-9_-]{20}",
            _START + r"xox[abeoprs]-[A-Za-z0-9-]{10}",
            r"hooks\.slack\.com/services/[A-Za-z0-9/]{20}",
            _START + r"[rs]k_live_[A-Za-z0-9]{16}",
            _START + r"sk-(?:[a-z]{2,10}-)?[A-Za-z0-9_]{32}",
            _START + r"npm_[A-Za-z0-9]{36}",
            _START + r"pypi-AgE[A-Za-z0-9_-]{16}",
            _START + r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}",
            # Private key headers, JWT and passwords inside an address.
            r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY",
            r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}",
            r"://[^/\s:@]{0,128}:[^/\s@]{1,256}@",
        )
    )
)
_LONG_RUN = re.compile(r"[A-Za-z0-9+/=_-]{20,}")
_CLASSES = (re.compile("[a-z]"), re.compile("[A-Z]"), re.compile("[0-9]"))
# Names are made of words; a random value has few of them. A run is random when it mixes the three classes of
# characters and most of it is neither a word nor a separator.
_WORD_OR_SEPARATOR = re.compile(r"[A-Z]?[a-z]{3,}|[-_/=+]")
_MIN_SHARE_WITHOUT_WORDS = 0.5


def _is_random(run: str) -> bool:
    if not all(found.search(run) for found in _CLASSES):
        return False
    return len(_WORD_OR_SEPARATOR.sub("", run)) > len(run) * _MIN_SHARE_WITHOUT_WORDS


def looks_secret(text: str, kind: Kind) -> bool:
    """Whether `text` may hold a secret. The randomness limit applies only to free texts."""
    if _KNOWN_SHAPES.search(text):
        return True
    return kind is Kind.TEXT and any(_is_random(run) for run in _LONG_RUN.findall(text))
