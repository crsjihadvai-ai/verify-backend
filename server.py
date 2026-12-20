import hashlib
import hmac
import json
import os
import time
from urllib.parse import parse_qsl
from flask import Flask, jsonify, request
import requests

app = Flask(__name__)

BOT_TOKEN = os.environ.get("BOT_TOKEN", "")
ALLOWED_ORIGIN = os.environ.get("ALLOWED_ORIGIN", "https://crsjihadvai-ai.github.io")

SEEN_DEVICES = {}
SEEN_IPS = {}


@app.after_request
def add_cors_headers(response):
    response.headers["Access-Control-Allow-Origin"] = ALLOWED_ORIGIN
    response.headers["Access-Control-Allow-Headers"] = "Content-Type"
    response.headers["Access-Control-Allow-Methods"] = "POST, OPTIONS"
    return response


def verify_telegram_init_data(init_data: str, bot_token: str):
    if not init_data or not bot_token:
        return False, None

    pairs = dict(parse_qsl(init_data, keep_blank_values=True))
    received_hash = pairs.pop("hash", None)
    if not received_hash:
        return False, None

    data_check_string = "\n".join(f"{k}={v}" for k, v in sorted(pairs.items()))
    secret_key = hmac.new(b"WebAppData", bot_token.encode(), hashlib.sha256).digest()
    calculated_hash = hmac.new(secret_key, data_check_string.encode(), hashlib.sha256).hexdigest()

    if not hmac.compare_digest(calculated_hash, received_hash):
        return False, None

    user_raw = pairs.get("user")
    user = json.loads(user_raw) if user_raw else None
    return True, user


def get_client_ip():
    xff = request.headers.get("X-Forwarded-For", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.remote_addr or "0.0.0.0"


def check_ip_risk(ip: str):
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}?fields=status,country,isp,proxy,hosting", timeout=4)
        data = r.json()
        if data.get("status") == "success":
            is_risky = bool(data.get("proxy") or data.get("hosting"))
            return {
                "country": data.get("country", "unknown"),
                "isp": data.get("isp", "unknown"),
                "proxy_or_hosting": is_risky,
            }
    except Exception:
        pass
    return {"country": "unknown", "isp": "unknown", "proxy_or_hosting": False}


@app.route("/api/verify", methods=["POST", "OPTIONS"])
def api_verify():
    if request.method == "OPTIONS":
        return "", 204

    payload = request.get_json(silent=True) or {}
    init_data = payload.get("initData", "")
    device_id = (payload.get("device_id") or "").strip()

    is_valid, tg_user = verify_telegram_init_data(init_data, BOT_TOKEN)
    if not is_valid or not tg_user:
        return jsonify({"ok": False, "error": "Invalid Telegram initData"}), 401

    user_id = str(tg_user.get("id"))
    ip = get_client_ip()
    ip_info = check_ip_risk(ip)

    prev_device_users = SEEN_DEVICES.setdefault(device_id, set())
    prev_device_users.add(user_id)

    prev_ip_users = SEEN_IPS.setdefault(ip, set())
    prev_ip_users.add(user_id)

    risk_reasons = []
    if ip_info["proxy_or_hosting"]:
        risk_reasons.append("vpn_or_hosting_ip")
    if len(prev_device_users) > 1:
        risk_reasons.append("shared_device")
    if len(prev_ip_users) > 2:
        risk_reasons.append("shared_ip")

    risk_level = "high" if risk_reasons else "low"
    fee_percent = 10

    return jsonify({
        "ok": True,
        "user_id": user_id,
        "device_hash_short": device_id[:12],
        "ip": ip,
        "risk": risk_level,
        "reasons": risk_reasons,
        "withdrawal_fee_percent": fee_percent,
        "checked_at": int(time.time()),
    })


@app.route("/", methods=["GET"])
def health():
    return jsonify({"status": "ok"})
