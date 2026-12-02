"""
app.py - Flask backend serving the local password generator and vault.

Run:  python app.py   then open  http://127.0.0.1:5000
"""
import json
import os
import secrets
import threading
import time
from flask import Flask, request, jsonify, send_from_directory, session
import generator
import vault
from webauthn import (
    base64url_to_bytes,
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorAttachment,
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    UserVerificationRequirement,
)
from webauthn.helpers import bytes_to_base64url

BASE = os.path.dirname(__file__)
app = Flask(__name__, static_folder="static", static_url_path="")
app.secret_key = os.urandom(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict")

with open(os.path.join(BASE, "words.txt")) as f:
    WORDLIST = [w.strip() for w in f if w.strip()]

VAULT = vault.Vault(os.path.join(BASE, "vault.json"))
BIOMETRIC_PATH = os.path.join(BASE, "biometric.json")
PENDING_CEREMONIES = {}
VERIFIED_SESSIONS = {}
MASTER_VERIFIED_SESSIONS = {}
CEREMONY_LOCK = threading.Lock()


def _session_id():
    if "biometric_session" not in session:
        session["biometric_session"] = secrets.token_urlsafe(32)
    return session["biometric_session"]


def _local_origin():
    host = request.host.lower()
    if host != "localhost:5000":
        raise ValueError("Open http://localhost:5000 to use biometric login.")
    if request.scheme != "http":
        raise ValueError("Biometric login must use the local HTTP address.")
    return host.split(":")[0], "http://" + host


def _biometric_data():
    if not os.path.exists(BIOMETRIC_PATH):
        return None
    with open(BIOMETRIC_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def _save_biometric_data(data):
    temp_path = BIOMETRIC_PATH + ".tmp"
    with open(temp_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(temp_path, BIOMETRIC_PATH)


def _issue_ceremony(kind, challenge, rp_id, origin):
    sid = _session_id()
    with CEREMONY_LOCK:
        PENDING_CEREMONIES[sid] = {
            "kind": kind,
            "challenge": challenge,
            "rp_id": rp_id,
            "origin": origin,
            "expires": time.time() + 300,
        }


def _take_ceremony(kind):
    sid = _session_id()
    with CEREMONY_LOCK:
        ceremony = PENDING_CEREMONIES.pop(sid, None)
    if not ceremony or ceremony["kind"] != kind or ceremony["expires"] < time.time():
        raise ValueError("The biometric request expired. Please try again.")
    return ceremony


def _require_same_local_origin(record):
    rp_id, origin = _local_origin()
    if record["rp_id"] != rp_id or record["origin"] != origin:
        raise ValueError("Use the same local address you used to enable biometric login.")


@app.before_request
def check_biometric_origin():
    if request.path.startswith("/api/vault/biometric/"):
        origin = request.headers.get("Origin")
        if origin and origin not in (
            "http://localhost:5000",
            "http://127.0.0.1:5000",
        ):
            return jsonify({"error": "Biometric requests must come from this local app."}), 403


@app.route("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


@app.route("/api/generate", methods=["POST"])
def api_generate():
    d = request.get_json(force=True)
    try:
        pw, entropy, pool = generator.generate_password(
            d.get("length", 16),
            bool(d.get("upper", True)),
            bool(d.get("lower", True)),
            bool(d.get("digits", True)),
            bool(d.get("symbols", True)),
            bool(d.get("avoidAmbiguous", False)),
        )
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({
        "password": pw,
        "entropy": round(entropy, 1),
        "poolSize": pool,
        "strength": generator.strength_label(entropy),
    })


@app.route("/api/passphrase", methods=["POST"])
def api_passphrase():
    d = request.get_json(force=True)
    phrase, entropy = generator.generate_passphrase(
        d.get("words", 4),
        d.get("separator", "-"),
        bool(d.get("capitalize", True)),
        bool(d.get("addNumber", False)),
        WORDLIST,
    )
    return jsonify({
        "password": phrase,
        "entropy": round(entropy, 1),
        "strength": generator.strength_label(entropy),
        "wordlistSize": len(WORDLIST),
    })


@app.route("/api/vault/save", methods=["POST"])
def api_vault_save():
    d = request.get_json(force=True)
    master = d.get("master", "")
    label = (d.get("label", "") or "").strip()
    password = d.get("password", "")
    if not master or not label or not password:
        return jsonify({"error": "Master password, a label, and a password are all required."}), 400
    try:
        count = VAULT.add(master, label, password)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"ok": True, "count": count})


@app.route("/api/vault/unlock", methods=["POST"])
def api_vault_unlock():
    d = request.get_json(force=True)
    master = d.get("master", "")
    if not master:
        return jsonify({"error": "Enter your master password."}), 400
    if not VAULT.exists():
        return jsonify({"entries": [], "empty": True})
    try:
        entries = VAULT.unlock_and_list(master)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"entries": entries})


@app.route("/api/vault/biometric/status")
def api_biometric_status():
    data = _biometric_data()
    return jsonify({
        "registered": bool(data),
        "enabled": bool(data and data.get("wrapped_master")),
    })


@app.route("/api/vault/biometric/register/options", methods=["POST"])
def api_biometric_register_options():
    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict):
        return jsonify({"error": "Invalid request."}), 400
    sid = _session_id()
    with CEREMONY_LOCK:
        VERIFIED_SESSIONS.pop(sid, None)
        MASTER_VERIFIED_SESSIONS.pop(sid, None)
    master = body.get("master", "")
    if master and not isinstance(master, str):
        return jsonify({"error": "Invalid master password."}), 400
    try:
        rp_id, origin = _local_origin()
        existing = _biometric_data()
        excluded = []
        if existing:
            if not master:
                return jsonify({"error": "Enter your master password to replace the enrolled device."}), 400
            VAULT.check_master(master)
            excluded = [PublicKeyCredentialDescriptor(
                id=base64url_to_bytes(existing["credential_id"])
            )]
        options = generate_registration_options(
            rp_id=rp_id,
            rp_name="Local Password Vault",
            user_name="local-user",
            user_display_name="Local Vault User",
            authenticator_selection=AuthenticatorSelectionCriteria(
                authenticator_attachment=AuthenticatorAttachment.PLATFORM,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
            exclude_credentials=excluded,
        )
        _issue_ceremony("registration", options.challenge, rp_id, origin)
    except (ValueError, WebAuthnException) as e:
        return jsonify({"error": str(e)}), 400
    return jsonify(json.loads(options_to_json(options)))


@app.route("/api/vault/biometric/register/verify", methods=["POST"])
def api_biometric_register_verify():
    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict) or not isinstance(body.get("credential"), dict):
        return jsonify({"error": "Invalid biometric registration response."}), 400
    try:
        ceremony = _take_ceremony("registration")
        result = verify_registration_response(
            credential=body.get("credential", {}),
            expected_challenge=ceremony["challenge"],
            expected_rp_id=ceremony["rp_id"],
            expected_origin=ceremony["origin"],
            require_user_verification=True,
        )
        data = {
            "credential_id": bytes_to_base64url(result.credential_id),
            "public_key": bytes_to_base64url(result.credential_public_key),
            "sign_count": result.sign_count,
            "rp_id": ceremony["rp_id"],
            "origin": ceremony["origin"],
            "prf_salt": bytes_to_base64url(os.urandom(32)),
            "wrapped_master": None,
        }
        _save_biometric_data(data)
    except (ValueError, KeyError, TypeError, WebAuthnException) as e:
        return jsonify({"error": str(e) or "Biometric registration failed."}), 400
    return jsonify({"ok": True, "salt": data["prf_salt"]})


@app.route("/api/vault/biometric/auth/options", methods=["POST"])
def api_biometric_auth_options():
    data = _biometric_data()
    if not data:
        return jsonify({"error": "Set up biometric login first."}), 400
    try:
        _require_same_local_origin(data)
        options = generate_authentication_options(
            rp_id=data["rp_id"],
            allow_credentials=[
                PublicKeyCredentialDescriptor(id=base64url_to_bytes(data["credential_id"]))
            ],
            user_verification=UserVerificationRequirement.REQUIRED,
        )
        _issue_ceremony("authentication", options.challenge, data["rp_id"], data["origin"])
    except (ValueError, KeyError, TypeError, WebAuthnException) as e:
        return jsonify({"error": str(e)}), 400
    response = json.loads(options_to_json(options))
    response["prfSalt"] = data["prf_salt"]
    return jsonify(response)


@app.route("/api/vault/biometric/auth/verify", methods=["POST"])
def api_biometric_auth_verify():
    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict) or not isinstance(body.get("credential"), dict):
        return jsonify({"error": "Invalid biometric authentication response."}), 400
    data = _biometric_data()
    if not data:
        return jsonify({"error": "Set up biometric login first."}), 400
    try:
        ceremony = _take_ceremony("authentication")
        _require_same_local_origin(data)
        credential = body.get("credential", {})
        if credential.get("id") != data["credential_id"]:
            raise ValueError("This device is not enrolled for this vault.")
        result = verify_authentication_response(
            credential=credential,
            expected_challenge=ceremony["challenge"],
            expected_rp_id=data["rp_id"],
            expected_origin=data["origin"],
            credential_public_key=base64url_to_bytes(data["public_key"]),
            credential_current_sign_count=data["sign_count"],
            require_user_verification=True,
        )
        data["sign_count"] = result.new_sign_count
        _save_biometric_data(data)
        sid = _session_id()
        with CEREMONY_LOCK:
            VERIFIED_SESSIONS[sid] = time.time() + 120
    except (ValueError, KeyError, TypeError, WebAuthnException) as e:
        return jsonify({"error": str(e) or "Biometric verification failed."}), 400
    return jsonify({"wrappedMaster": data["wrapped_master"]})


@app.route("/api/vault/biometric/pair/verify-master", methods=["POST"])
def api_biometric_pair_verify_master():
    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict) or not isinstance(body.get("master"), str) or not body["master"]:
        return jsonify({"error": "Enter your master password to link biometric login."}), 400
    try:
        VAULT.check_master(body["master"])
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    sid = _session_id()
    with CEREMONY_LOCK:
        MASTER_VERIFIED_SESSIONS[sid] = time.time() + 120
    return jsonify({"ok": True})


@app.route("/api/vault/biometric/store", methods=["POST"])
def api_biometric_store():
    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict):
        return jsonify({"error": "Invalid encrypted master password."}), 400
    data = _biometric_data()
    sid = _session_id()
    with CEREMONY_LOCK:
        expires = VERIFIED_SESSIONS.pop(sid, None)
        master_expires = MASTER_VERIFIED_SESSIONS.pop(sid, None)
    if not expires or expires < time.time() or not master_expires or master_expires < time.time():
        return jsonify({"error": "Verify your device and master password before linking biometric login."}), 403
    if not data:
        return jsonify({"error": "Set up biometric login first."}), 400
    if data.get("wrapped_master"):
        return jsonify({"error": "Biometric login is already enabled. Re-enable it with your master password first."}), 409
    wrapped = body.get("wrappedMaster")
    if not isinstance(wrapped, dict):
        return jsonify({"error": "Invalid encrypted master password."}), 400
    try:
        iv = base64url_to_bytes(wrapped.get("iv", ""))
        ciphertext = base64url_to_bytes(wrapped.get("ciphertext", ""))
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid encrypted master password."}), 400
    if len(iv) != 12 or len(ciphertext) < 16 or len(ciphertext) > 16384:
        return jsonify({"error": "Invalid encrypted master password."}), 400
    data["wrapped_master"] = {"iv": wrapped["iv"], "ciphertext": wrapped["ciphertext"]}
    _save_biometric_data(data)
    return jsonify({"ok": True})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
