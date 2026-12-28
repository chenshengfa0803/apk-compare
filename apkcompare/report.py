"""Render a portable report without embedding untrusted markup or using the network."""
import json
from pathlib import Path


def render(result):
    data = json.dumps(result, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    # Escape script terminators even in filenames, labels and component names.
    data = (data.replace("&", r"\u0026").replace("<", r"\u003c").replace(">", r"\u003e")
            .replace("\u2028", r"\u2028").replace("\u2029", r"\u2029"))
    template = Path(__file__).with_name("report.html").read_text(encoding="utf-8")
    return template.replace("<!--REPORT_DATA-->", data)
