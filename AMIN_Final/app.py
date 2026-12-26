import os
from fastapi import FastAPI, Request, Response
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel
from pathlib import Path
from datetime import datetime, timedelta
import secrets
import subprocess
import socket
import re
import json
from collections import defaultdict
from ai_security import predict_risk, get_model_status

app = FastAPI(
    title="AMIN",
    description="Smart Network Management Platform",
    version="1.1"
)

BASE_DIR = Path(__file__).resolve().parent
STATE_FILE = Path(os.getenv("AMIN_STATE_FILE", str(BASE_DIR / "amin_security_state.json")))

DEMO_USERNAME = "amin_demo"
DEMO_PASSWORD = "Amin@2026"

BLOCK_DURATION = timedelta(minutes=10)
MAX_FAILED_ATTEMPTS = 3

failed_attempts = 0
security_events = []
active_sessions = set()
blocked_ips = {}
attempt_history = defaultdict(list)


class LoginData(BaseModel):
    username: str
    password: str


class UnblockData(BaseModel):
    ip: str


def save_state():
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(
        json.dumps(blocked_ips, ensure_ascii=False, indent=2),
        encoding="utf-8"
    )


def load_state():
    global blocked_ips

    try:
        data = json.loads(
            STATE_FILE.read_text(encoding="utf-8")
        )
        blocked_ips = data if isinstance(data, dict) else {}

    except (FileNotFoundError, json.JSONDecodeError, OSError):
        blocked_ips = {}


def event(result, alert=False, username="", ip="", **extra):
    item = {
        "time": datetime.now().strftime("%H:%M:%S"),
        "result": result,
        "username": username,
        "ip": ip,
        "failed_attempts": failed_attempts,
        "alert": alert,
        **extra
    }

    security_events.append(item)
    return item


def active_restriction(ip, rec):

    if rec.get("permanent"):
        return {
            "ip": ip,
            "type": "دائم",
            "status": "مقيّد نهائيًا",
            "remaining_seconds": None,
            "reason": "تكرار محاولات الدخول المشبوهة",
            "restriction_count": rec.get("restriction_count", 0)
        }

    until = rec.get("blocked_until")

    if until:
        try:
            end = datetime.fromisoformat(until)

            if datetime.now() < end:
                return {
                    "ip": ip,
                    "type": "مؤقت",
                    "status": "مقيّد",
                    "remaining_seconds": max(
                        0,
                        int((end - datetime.now()).total_seconds())
                    ),
                    "reason": "3 محاولات دخول فاشلة",
                    "restriction_count": rec.get("restriction_count", 0)
                }

        except ValueError:
            pass

    return None


def restriction_list():

    result = []
    changed = False

    for ip, rec in blocked_ips.items():

        item = active_restriction(ip, rec)

        if item:
            result.append(item)

        elif rec.get("blocked_until"):
            rec["blocked_until"] = None
            changed = True

    if changed:
        save_state()

    return result


def restrict_ip(ip):

    rec = blocked_ips.setdefault(ip, {
        "failed_attempts": 0,
        "restriction_count": 0,
        "permanent": False,
        "blocked_until": None
    })

    rec["restriction_count"] = int(
        rec.get("restriction_count", 0)
    ) + 1

    rec["failed_attempts"] = 0

    if rec["restriction_count"] == 1:

        rec["permanent"] = False

        rec["blocked_until"] = (
            datetime.now() + BLOCK_DURATION
        ).isoformat(timespec="seconds")

        action = "Temporary IP Login Restriction"

    else:

        rec["permanent"] = True
        rec["blocked_until"] = None

        action = "Permanent IP Login Restriction"

    save_state()

    return action


load_state()


@app.get("/")
def home():
    return FileResponse(BASE_DIR / "index.html")


@app.get("/guest")
def guest_login():
    return FileResponse(BASE_DIR / "login.html")


@app.get("/login.html")
def login_page():
    return FileResponse(BASE_DIR / "login.html")


@app.get("/agents")
def agents():
    return {
        "SecurityAgent": "Active",
        "PerformanceAgent": "Active",
        "ExecutionAgent": "Active"
    }


@app.get("/performance-status")
def performance_status():
    targets = ["1.1.1.1", "8.8.8.8"]

    for target in targets:
        try:
            result = subprocess.run(
                ["ping", "-c", "4", "-W", "2", target],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=10,
            )
            output = result.stdout or ""
            rm = re.search(r"(\d+)\s+received", output)
            loss_m = re.search(r"(\d+(?:\.\d+)?)%\s+packet loss", output)
            rtt_m = re.search(r"=\s*[\d.]+/([\d.]+)/[\d.]+(?:/[\d.]+)?\s*ms", output)

            if rm:
                sent = 4
                received = int(rm.group(1))
                lost = max(0, sent - received)
                packet_loss = float(loss_m.group(1)) if loss_m else round(lost / sent * 100, 1)
                latency = round(float(rtt_m.group(1)), 1) if rtt_m else None

                if received > 0:
                    return {
                        "agent": "PerformanceAgent",
                        "status": "Connected",
                        "target": target,
                        "packets_sent": sent,
                        "packets_received": received,
                        "packet_loss": packet_loss,
                        "latency": latency,
                    }
        except Exception:
            pass

    for target in targets:
        sent = 4
        latencies = []
        for _ in range(sent):
            start = datetime.now()
            try:
                with socket.create_connection((target, 443), timeout=2):
                    elapsed_ms = (datetime.now() - start).total_seconds() * 1000
                    latencies.append(elapsed_ms)
            except OSError:
                pass

        received = len(latencies)
        lost = sent - received
        if received > 0:
            return {
                "agent": "PerformanceAgent",
                "status": "Connected",
                "target": f"{target}:443 (TCP)",
                "packets_sent": sent,
                "packets_received": received,
                "packet_loss": round(lost / sent * 100, 1),
                "latency": round(sum(latencies) / received, 1),
            }

    return {
        "agent": "PerformanceAgent",
        "status": "Disconnected",
        "target": "1.1.1.1",
        "packets_sent": 4,
        "packets_received": 0,
        "packet_loss": 100.0,
        "latency": None,
    }


@app.post("/login")
def login(
    data: LoginData,
    request: Request,
    response: Response
):

    global failed_attempts

    ip = (
        request.client.host
        if request.client else "Unknown"
    )

    rec = blocked_ips.get(ip)

    if rec:

        current = active_restriction(ip, rec)

        if current:

            return {
                "success": False,
                "blocked": True,
                "permanent": rec.get("permanent", False),
                "message": (
                    "Access permanently restricted. "
                    "Contact the administrator."
                    if rec.get("permanent")
                    else "Access temporarily restricted for 10 minutes."
                ),
                "remaining_seconds": current["remaining_seconds"]
            }

        if not rec.get("permanent") and rec.get("blocked_until"):
            rec["blocked_until"] = None
            save_state()

    if (
        data.username == DEMO_USERNAME
        and data.password == DEMO_PASSWORD
    ):

        token = secrets.token_urlsafe(32)
        active_sessions.add(token)

        event(
            "Successful Login",
            username=data.username,
            ip=ip
        )

        response.set_cookie(
            "amin_session",
            token,
            httponly=True,
            samesite="lax"
        )

        return {
            "success": True,
            "message": "Access Granted",
            "redirect": "/welcome"
        }

    failed_attempts += 1

    rec = blocked_ips.setdefault(ip, {
        "failed_attempts": 0,
        "restriction_count": 0,
        "permanent": False,
        "blocked_until": None
    })

    rec["failed_attempts"] = int(
        rec.get("failed_attempts", 0)
    ) + 1

    count = rec["failed_attempts"]

    # Keep a short in-memory window of failed login events for ML features.
    now = datetime.now()
    history = attempt_history[ip]
    history.append((now, data.username))
    cutoff = now - timedelta(seconds=60)
    attempt_history[ip] = [
        (stamp, username) for stamp, username in history
        if stamp >= cutoff
    ]
    recent_attempts = attempt_history[ip]
    attempts_last_minute = len(recent_attempts)
    unique_usernames = len({username for _, username in recent_attempts})

    ai_result = predict_risk(
        failed_attempts=count,
        attempts_last_minute=attempts_last_minute,
        unique_usernames=unique_usernames
    )

    alert = count >= MAX_FAILED_ATTEMPTS

    risk = (
        "HIGH" if alert
        else "MEDIUM" if count == 2
        else "LOW"
    )

    event(
        "Suspicious Login Detected"
        if alert else "Failed Login Attempt",
        alert,
        data.username,
        ip,
        ip_attempts=count,
        risk_level=risk,
        ai_prediction=ai_result["prediction"],
        ai_confidence=ai_result["confidence"],
        ai_model_status=ai_result["status"],
        attempts_last_minute=attempts_last_minute,
        unique_usernames=unique_usernames
    )

    if alert:

        action = restrict_ip(ip)
        permanent = blocked_ips[ip]["permanent"]

        security_events[-1]["execution_action"] = action

        return {
            "success": False,
            "blocked": True,
            "permanent": permanent,
            "message": (
                "Access permanently restricted. "
                "Contact the administrator."
                if permanent
                else "Access restricted for 10 minutes."
            ),
            "alert": True,
            "failed_attempts": count,
            "risk_level": risk,
            "ai_analysis": ai_result,
            "source_ip": ip,
            "execution_action": action,
            "remaining_seconds": (
                None if permanent else 600
            )
        }

    save_state()

    return {
        "success": False,
        "blocked": False,
        "message": "Invalid username or password",
        "alert": False,
        "failed_attempts": count,
        "risk_level": risk,
        "ai_analysis": ai_result,
        "source_ip": ip
    }


@app.get("/restricted-ips")
def restricted_ips():

    items = restriction_list()

    return {
        "agent": "ExecutionAgent",
        "restrictions": items,
        "total": len(items)
    }


@app.post("/admin/unblock")
def admin_unblock(data: UnblockData):

    ip = data.ip.strip()

    if ip not in blocked_ips:
        return {
            "success": False,
            "message": "لم يتم العثور على سجل لهذا العنوان."
        }

    del blocked_ips[ip]

    save_state()

    event(
        "IP Access Restored",
        username="Administrator",
        ip=ip,
        execution_action="Administrator restored access"
    )

    return {
        "success": True,
        "message": f"تمت إعادة السماح للعنوان {ip}."
    }


@app.get("/welcome")
def welcome(request: Request):

    token = request.cookies.get("amin_session")

    if not token or token not in active_sessions:
        return HTMLResponse("""
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>AMIN | Access Denied</title>
            <style>
                * { box-sizing: border-box; }
                body {
                    margin: 0;
                    min-height: 100vh;
                    display: flex;
                    align-items: center;
                    justify-content: center;
                    font-family: Arial, sans-serif;
                    color: #eafaff;
                    background: radial-gradient(circle at top, #174b78, #071426 65%, #030914);
                }
                .panel {
                    width: min(90%, 480px);
                    padding: 45px 30px;
                    text-align: center;
                    border: 1px solid #258fc1;
                    border-radius: 22px;
                    background: rgba(10, 35, 62, .88);
                    box-shadow: 0 0 35px rgba(0, 190, 255, .15);
                }
                a { color: #62e9ff; }
            </style>
        </head>
        <body>
            <div class="panel">
                <h1>ACCESS DENIED</h1>
                <p>Please log in first.</p>
                <a href="/guest">Return to Login</a>
            </div>
        </body>
        </html>
        """, status_code=401)

    return HTMLResponse("""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>AMIN | Access Granted</title>

        <style>
            * {
                box-sizing: border-box;
            }

            body {
                margin: 0;
                min-height: 100vh;
                display: flex;
                align-items: center;
                justify-content: center;
                padding: 20px;
                font-family: Arial, sans-serif;
                color: #eafaff;
                background:
                    radial-gradient(circle at 50% 0%, #174f80, transparent 55%),
                    linear-gradient(145deg, #071a30, #061126 60%, #030914);
            }

            .welcome-card {
                position: relative;
                width: min(100%, 540px);
                padding: 55px 35px;
                text-align: center;
                border: 1px solid rgba(65, 205, 255, .55);
                border-radius: 25px;
                background: linear-gradient(
                    155deg,
                    rgba(19, 65, 105, .95),
                    rgba(5, 23, 47, .97)
                );
                box-shadow:
                    0 0 45px rgba(0, 174, 255, .15),
                    inset 0 0 25px rgba(60, 190, 255, .06);
            }

            .logo {
                width: 78px;
                height: 78px;
                margin: 0 auto 22px;
                display: flex;
                align-items: center;
                justify-content: center;
                border-radius: 22px;
                background: linear-gradient(145deg, #1268a5, #182d72);
                border: 1px solid #51dfff;
                color: #72efff;
                font-size: 30px;
                font-weight: bold;
                box-shadow: 0 0 25px rgba(0, 200, 255, .25);
            }

            .status {
                display: inline-block;
                padding: 8px 17px;
                border-radius: 30px;
                color: #67ffd0;
                background: rgba(38, 220, 165, .10);
                border: 1px solid rgba(74, 255, 195, .35);
                font-size: 13px;
                letter-spacing: 1px;
            }

            h1 {
                margin: 22px 0 10px;
                font-size: 34px;
                letter-spacing: 2px;
                color: #ffffff;
            }

            .subtitle {
                color: #7edfff;
                font-size: 19px;
                margin-bottom: 15px;
            }

            .description {
                color: #bdd8eb;
                line-height: 1.8;
                font-size: 15px;
            }

            .dashboard-btn {
                display: block;
                margin-top: 30px;
                padding: 15px;
                border-radius: 12px;
                text-decoration: none;
                color: #031526;
                font-weight: bold;
                background: linear-gradient(90deg, #48d9ff, #73f4db);
                box-shadow: 0 0 22px rgba(50, 205, 255, .2);
                transition: .2s;
            }

            .dashboard-btn:hover {
                transform: translateY(-2px);
                box-shadow: 0 0 30px rgba(50, 205, 255, .4);
            }

            .logout {
                display: inline-block;
                margin-top: 22px;
                color: #8bbbd8;
                text-decoration: none;
                font-size: 14px;
            }

            .logout:hover {
                color: #ffffff;
            }

            .footer {
                margin-top: 35px;
                color: #6388a8;
                font-size: 11px;
                letter-spacing: 2px;
            }
        </style>
    </head>

    <body>
        <main class="welcome-card">

            <div class="logo">A</div>

            <div class="status">● ACCESS GRANTED</div>

            <h1>WELCOME TO AMIN</h1>

            <div class="subtitle">
                Smart Network Management Platform
            </div>

            <p class="description">
                Your demo login was successful.<br>
                Your access to the AMIN platform has been verified.
            </p>

            <a class="dashboard-btn" href="/">Open Dashboard</a>

            <a class="logout" href="/logout">
                Log out
            </a>

            <div class="footer">
                AMIN • INTELLIGENT NETWORK AGENTS
            </div>

        </main>
    </body>
    </html>
    """)


@app.get("/logout")
def logout(request: Request, response: Response):

    token = request.cookies.get("amin_session")

    if token:
        active_sessions.discard(token)

    response.delete_cookie("amin_session")

    return HTMLResponse("""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>AMIN | Logged Out</title>
        <style>
            body {
                margin: 0;
                min-height: 100vh;
                display: flex;
                align-items: center;
                justify-content: center;
                font-family: Arial, sans-serif;
                color: #eafaff;
                background: radial-gradient(circle at top, #174b78, #071426 65%, #030914);
            }
            .panel {
                width: min(90%, 450px);
                padding: 45px 30px;
                text-align: center;
                border: 1px solid #258fc1;
                border-radius: 22px;
                background: rgba(10, 35, 62, .92);
            }
            a {
                display: inline-block;
                margin-top: 20px;
                padding: 13px 25px;
                border-radius: 10px;
                background: #54dcf5;
                color: #06182b;
                font-weight: bold;
                text-decoration: none;
            }
        </style>
    </head>
    <body>
        <div class="panel">
            <h1>LOGGED OUT</h1>
            <p>Your AMIN session has ended.</p>
            <a href="/guest">Return to Login</a>
        </div>
    </body>
    </html>
    """)


@app.get("/ai-status")
def ai_status():
    return {
        "agent": "SecurityAgent",
        "machine_learning": get_model_status()
    }


@app.get("/security-status")
def security_status():

    return {
        "agent": "SecurityAgent",
        "failed_attempts": failed_attempts,
        "alert": any(
            e.get("alert")
            for e in security_events[-10:]
        ),
        "events": security_events[-10:],
        "restricted_ips": len(restriction_list())
    }


@app.post("/demo-login")
def demo_login(success: bool = False):

    global failed_attempts

    if success:

        failed_attempts = 0
        security_events.clear()

        return {
            "success": True,
            "message": (
                "Demo counters reset; "
                "IP restrictions preserved."
            )
        }

    failed_attempts += 1

    return event(
        "Failed test login",
        failed_attempts >= 3,
        "Demo Simulation",
        "Simulation"
    )
