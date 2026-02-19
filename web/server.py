#!/usr/bin/env python3
"""
ChainLens Web Visualizer Server
Flask-based web server that serves the transaction visualizer UI.
"""
from __future__ import annotations
import json
import os
import sys
import tempfile
import traceback
from pathlib import Path

try:
    from flask import Flask, request, jsonify, send_from_directory
except ImportError:
    print("Flask not installed. Installing...", file=sys.stderr)
    os.system(f"{sys.executable} -m pip install flask --quiet")
    from flask import Flask, request, jsonify, send_from_directory

# Add parent dir to path so we can import chainlens
sys.path.insert(0, str(Path(__file__).parent.parent))
from chainlens.analyzer import analyze_transaction, analyze_block
from chainlens.block_parser import _load_xor_key

app = Flask(__name__, static_folder="static", static_url_path="")
ROOT = Path(__file__).parent


# ── Health endpoint ────────────────────────────────────────────────────────────

@app.route("/api/health")
def health():
    return jsonify({"ok": True})


# ── Analyze transaction endpoint ───────────────────────────────────────────────

@app.route("/api/analyze", methods=["POST"])
def analyze():
    try:
        body = request.get_json(force=True, silent=True)
        if not body:
            return jsonify({"ok": False, "error": {"code": "INVALID_JSON", "message": "Request body must be JSON"}}), 400

        # Fixture mode: full fixture object
        if "raw_tx" in body:
            raw_tx = body.get("raw_tx", "")
            prevouts = body.get("prevouts", [])
            network = body.get("network", "mainnet")
            result = analyze_transaction(raw_tx, prevouts, network)
            status = 200 if result.get("ok") else 400
            return jsonify(result), status

        return jsonify({"ok": False, "error": {"code": "INVALID_REQUEST", "message": "Request must contain 'raw_tx' field"}}), 400

    except Exception as e:
        tb = traceback.format_exc()
        return jsonify({"ok": False, "error": {"code": "INTERNAL_ERROR", "message": str(e)}}), 500


# ── Analyze block endpoint (file upload) ───────────────────────────────────────

@app.route("/api/analyze-block", methods=["POST"])
def analyze_block_endpoint():
    try:
        blk_file = request.files.get("blk")
        rev_file = request.files.get("rev")
        xor_file = request.files.get("xor")

        if not blk_file:
            return jsonify({"ok": False, "error": {"code": "MISSING_FILE", "message": "blk file is required"}}), 400

        with tempfile.TemporaryDirectory() as tmpdir:
            blk_path = os.path.join(tmpdir, "blk.dat")
            blk_file.save(blk_path)

            rev_path = ""
            if rev_file:
                rev_path = os.path.join(tmpdir, "rev.dat")
                rev_file.save(rev_path)

            xor_path = ""
            if xor_file:
                xor_path = os.path.join(tmpdir, "xor.dat")
                xor_file.save(xor_path)

            results = analyze_block(blk_path, rev_path, xor_path)
            return jsonify({"ok": True, "blocks": results})

    except Exception as e:
        return jsonify({"ok": False, "error": {"code": "INTERNAL_ERROR", "message": str(e)}}), 500


# ── Serve frontend ────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return send_from_directory(ROOT / "static", "index.html")

@app.route("/<path:path>")
def static_files(path):
    static_dir = ROOT / "static"
    if (static_dir / path).exists():
        return send_from_directory(static_dir, path)
    return send_from_directory(static_dir, "index.html")


# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 3000))
    print(f"http://127.0.0.1:{port}", flush=True)
    app.run(host="0.0.0.0", port=port, debug=False, use_reloader=False)
