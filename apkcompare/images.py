"""Optional local matching of static APK artwork. No source image is returned."""

from __future__ import annotations

import io
import warnings
from collections import defaultdict, deque
from typing import NamedTuple, Optional

try:
    from PIL import Image
except ImportError:
    Image = None

AVAILABLE = Image is not None
_MAX_BYTES = 4 * 1024 * 1024
_MAX_PIXELS = 4_194_304
_SIDE = 16
_PIXELS = _SIDE * _SIDE
_bit_count = getattr(int, "bit_count", lambda n: bin(n).count("1"))


class _Fingerprint(NamedTuple):
    aspect: float
    shape: int
    contrast: float
    colors: bytes


def fingerprint(data: bytes) -> Optional[_Fingerprint]:
    """Return None for unsupported, corrupt, animated, oversized or flat artwork."""
    if not AVAILABLE or not data or len(data) > _MAX_BYTES:
        return None
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(data), formats=("PNG", "JPEG", "WEBP")) as im:
                w, h = im.size
                if (min(w, h) < 8 or w * h > _MAX_PIXELS or max(w, h) > 8192
                        or getattr(im, "is_animated", False)):
                    return None
                # Premultiplication ignores RGB noise hidden by transparency.
                filt = getattr(Image, "Resampling", Image).BILINEAR
                thumb = im.convert("RGBA").convert("RGBa").resize((_SIDE, _SIDE), filt)
                colors = thumb.tobytes()
    except (OSError, ValueError, SyntaxError, OverflowError, EOFError, LookupError,
            Image.DecompressionBombWarning, Image.DecompressionBombError):
        return None

    # Average hashes per channel provide a cheap filter before pixel comparison.
    # Alpha carries the shape of monochrome icons on a transparent background.
    shape = 0
    contrast = 0.0
    for channel in range(4):
        values = colors[channel::4]
        mean = sum(values) / _PIXELS
        deviation = sum(abs(v - mean) for v in values) / _PIXELS
        contrast += deviation
        shape <<= _PIXELS
        if deviation >= 4:
            shape |= sum(1 << i for i, v in enumerate(values) if v > mean)
    if contrast < 12 or not shape:
        return None
    return _Fingerprint(w / h, shape, contrast, colors)


def _similarity(a: _Fingerprint, b: _Fingerprint) -> float:
    if max(a.aspect, b.aspect) > 1.03 * min(a.aspect, b.aspect):
        return 0.0
    if _bit_count(a.shape ^ b.shape) > _PIXELS // 4:
        return 0.0
    # Bound error relative to contrast as well as the full color range. Reject
    # localized edits even when identical backgrounds dominate the average.
    total = 0
    limit = min(15, 0.18 * min(a.contrast, b.contrast)) * _PIXELS
    for x, y in zip(a.colors, b.colors):
        change = abs(x - y)
        total += change
        if change > 64 or total > limit:
            return 0.0
    return 1 - total / (4 * 255 * _PIXELS)


def match_images(
    a: dict[str, Optional[_Fingerprint]], b: dict[str, Optional[_Fingerprint]]
) -> list[tuple[str, str, float]]:
    """Greedy one-to-one matches, descending similarity in [0, 1], then paths.

    Similarity is one minus normalized thumbnail color error, not a probability.
    Reserve identical fingerprints first and group duplicates to bound pair work.
    """
    def groups(images):
        result = defaultdict(deque)
        for path, fp in sorted(images.items()):
            if fp is not None:
                result[fp].append(path)
        return result

    left, right = groups(a), groups(b)
    matches = []
    for fp, names in left.items():
        other = right.get(fp)
        while names and other:
            matches.append((names.popleft(), other.popleft(), 1.0))
    remaining = {fp: names for fp, names in right.items() if names}
    for fp, names in left.items():
        if not names or not remaining:
            continue
        candidates = []
        for other, paths in remaining.items():
            similarity = _similarity(fp, other)
            if similarity:
                candidates.append((-similarity, paths[0], other))
        for neg_score, _, other in sorted(candidates):
            paths = remaining[other]
            while names and paths:
                matches.append((names.popleft(), paths.popleft(), -neg_score))
            if not paths:
                del remaining[other]
            if not names:
                break
    return sorted(matches, key=lambda m: (-m[2], m[0], m[1]))
