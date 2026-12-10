"""Utility functions for QuickNotes demo app."""

from __future__ import annotations

import subprocess


def convert_note_to_pdf(title: str) -> str:
    out_file = f"/tmp/{title}.pdf"
    subprocess.run(f"wkhtmltopdf /tmp/{title}.html {out_file}", shell=True, check=False)
    return out_file
