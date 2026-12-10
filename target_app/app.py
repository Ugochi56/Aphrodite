"""Deliberately vulnerable demo app (QuickNotes) for security auditor benchmarking.

DO NOT DEPLOY. Seeded with known security bugs for reproducible evaluation.
"""

from __future__ import annotations

import os
from flask import Flask, jsonify, request, send_file

from auth import get_current_user
from db import get_note_by_id, init_db, search_notes
from utils import convert_note_to_pdf

app = Flask(__name__)
EXPORT_DIR = os.path.join(os.path.dirname(__file__), "exports")


@app.route("/notes/search")
def notes_search():
    query = request.args.get("q", "")
    user = get_current_user(request.headers.get("Authorization", ""))
    if not user:
        return jsonify({"error": "unauthorized"}), 401
    rows = search_notes(user["sub"], query)
    return jsonify({"results": rows})


@app.route("/notes/<int:note_id>")
def get_note(note_id: int):
    user = get_current_user(request.headers.get("Authorization", ""))
    if not user:
        return jsonify({"error": "unauthorized"}), 401
    note = get_note_by_id(note_id)
    if not note:
        return jsonify({"error": "not found"}), 404
    return jsonify(note)


@app.route("/export")
def export_note():
    filename = request.args.get("file", "")
    target_path = os.path.join(EXPORT_DIR, filename)
    return send_file(target_path)


@app.route("/notes/pdf", methods=["POST"])
def render_pdf():
    payload = request.get_json(silent=True) or {}
    title = payload.get("title", "untitled")
    output_path = convert_note_to_pdf(title)
    return jsonify({"pdf": output_path})


if __name__ == "__main__":
    init_db()
    app.run(debug=True)
