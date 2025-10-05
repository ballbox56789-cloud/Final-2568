#!/usr/bin/env python3
from flask import Flask, render_template, request, jsonify, session, redirect, url_for, flash
import sqlite3
import os
import subprocess
import json
import re
import time
from functools import wraps
from datetime import datetime
from collections import defaultdict

# --- [ปรับปรุง] สร้าง Absolute Path สำหรับไฟล์ต่างๆ ---
# หาตำแหน่งของ Script ที่กำลังรันอยู่ เพื่อให้หาไฟล์เจอเสมอ
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

try:
    from alert_translator import translate_reason
except ImportError:
    print("[ERROR] ไม่พบไฟล์ 'alert_translator.py', จะใช้เหตุผลทางเทคนิคตามเดิม")
    def translate_reason(technical_reason):
        return technical_reason if isinstance(technical_reason, str) else "N/A"

# --- Config (ใช้ BASE_DIR เพื่อสร้าง Path ที่สมบูรณ์) ---
DB_FILE = os.path.join(BASE_DIR, "suspicious_ips.db")
RULES_FILE = os.path.join(BASE_DIR, "rules.json")
USER_FILE = os.path.join(BASE_DIR, "users.json")
ACTION_DIR = "/var/log/actions" # Path นี้เป็น Absolute อยู่แล้ว
DHCP_CONF_FILE = "/etc/dhcp/dhcpd.conf" # Path นี้เป็น Absolute อยู่แล้ว
SNORT_RULES_PATH = "/etc/snort/rules" # Path นี้เป็น Absolute อยู่แล้ว
ENABLED_SIDS_TMP_FILE = "/tmp/enabled_sids.json" # Path นี้เป็น Absolute อยู่แล้ว

app = Flask(__name__,
            template_folder=os.path.join(BASE_DIR, 'templates'),
            static_folder=os.path.join(BASE_DIR, 'static'))
app.secret_key = 'a-very-long-and-random-secret-key-that-you-should-generate'


# --- Dictionaries ---
FRIENDLY_CATEGORY_NAMES = {
    "web-application-attack": "การโจมตีเว็บไซต์และเว็บแอปพลิเคชัน",
    "trojan-activity": "การทำงานของมัลแวร์และไวรัส",
    "dos": "การโจมตีเพื่อทำให้ระบบล่ม (DoS)",
    "policy-violation": "การใช้งานผิดนโยบายความปลอดภัย",
    "attempted-user": "ความพยายามเข้าสู่ระบบที่ไม่สำเร็จ",
    "network-scan": "การสแกนหาช่องโหว่ในระบบเครือข่าย",
    "bad-unknown": "ทราฟฟิกน่าสงสัย (ไม่ระบุประเภท)",
    "misc-attack": "การโจมตีรูปแบบอื่นๆ",
    "scan": "การสแกนระบบ",
}

FILENAME_TO_CATEGORY = {
    "web": "การโจมตีเว็บไซต์ (ทั่วไป)", "trojan": "มัลแวร์และไวรัส (ทั่วไป)",
    "dos": "การโจมตีเพื่อทำให้ระบบล่ม (ทั่วไป)", "scan": "การสแกนระบบ (ทั่วไป)",
    "sql": "การโจมตีฐานข้อมูล (SQL Injection)", "botnet": "Botnet Command & Control",
}

# --- Helper Functions ---
def create_action_file(action, ip):
    if not os.path.exists(ACTION_DIR):
        try: os.makedirs(ACTION_DIR)
        except OSError as e: print(f"Error creating action directory: {e}"); return False
    if not re.match(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$", str(ip)): return False
    payload = {"action": action, "ip": ip}
    filename = os.path.join(ACTION_DIR, f"{action}_{ip}_{int(time.time())}.json")
    try:
        with open(filename, 'w') as f: json.dump(payload, f)
        return True
    except Exception as e:
        print(f"Error writing action file {filename}: {e}"); return False

# --- DB / File Initialization ---
def init_db():
    conn = sqlite3.connect(DB_FILE, timeout=10)
    c = conn.cursor()
    c.execute("""
    CREATE TABLE IF NOT EXISTS suspicious_ips (
        ip TEXT PRIMARY KEY, reason TEXT, risk TEXT, blocked INTEGER DEFAULT 0,
        first_seen TEXT, last_seen TEXT, source_host TEXT,
        occurrences INTEGER DEFAULT 1, archived INTEGER DEFAULT 0
    )""")
    conn.commit()
    conn.close()

def get_db_connection():
    conn = sqlite3.connect(DB_FILE, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn

def init_rules_file():
    default_rules = [{"id": 1, "name": "เข้าหน้า /admin", "regex": r"GET\s+/admin\b", "risk": "กลาง", "enabled": True}]
    if not os.path.exists(RULES_FILE):
        with open(RULES_FILE, "w", encoding="utf-8") as f: json.dump(default_rules, f, indent=4, ensure_ascii=False)

def init_user_file():
    default_user = {"username": "admin", "password": "1234"}
    if not os.path.exists(USER_FILE):
        with open(USER_FILE, "w") as f: json.dump(default_user, f)

def load_rules():
    try:
        with open(RULES_FILE, "r", encoding="utf-8") as f: return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        init_rules_file(); return []

def save_rules(rules):
    with open(RULES_FILE, "w", encoding="utf-8") as f: json.dump(rules, f, indent=4, ensure_ascii=False)

def load_user():
    try:
        with open(USER_FILE, "r") as f: return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        init_user_file(); return {"username": "admin", "password": "1234"}

def save_user(username, password):
    with open(USER_FILE, "w") as f: json.dump({"username": username, "password": password}, f)


# --- Authentication Decorators ---
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'logged_in' not in session: return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def api_login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'logged_in' not in session: return jsonify({"success": False, "message": "Authentication required."}), 401
        return f(*args, **kwargs)
    return decorated_function

# --- Authentication Routes ---
@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get('logged_in'): return redirect(url_for('index'))
    if request.method == "POST":
        user = load_user()
        if request.form.get("username") == user["username"] and request.form.get("password") == user["password"]:
            session['logged_in'] = True
            return redirect(url_for('index'))
        else:
            flash("Username หรือ Password ไม่ถูกต้อง", "error")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.pop('logged_in', None)
    return redirect(url_for('login'))

# --- Main Page Routes ---
@app.route("/")
@login_required
def index():
    return render_template("index.html")

@app.route("/history")
@login_required
def history():
    conn = get_db_connection()
    rows = conn.execute("SELECT * FROM suspicious_ips WHERE archived=1 ORDER BY last_seen DESC").fetchall()
    conn.close()
    
    history_logs = [dict(row) for row in rows]
    for log in history_logs:
        log['reason'] = translate_reason(log.get('reason'))
        
    return render_template("history.html", history_logs=history_logs)

# --- API Endpoints ---
@app.route("/api/ips")
@api_login_required
def api_ips():
    conn = get_db_connection()
    rows = conn.execute("SELECT * FROM suspicious_ips WHERE archived=0 ORDER BY last_seen DESC").fetchall()
    conn.close()
    
    translated_ips = [dict(row) for row in rows]
    for ip_entry in translated_ips:
        ip_entry['reason'] = translate_reason(ip_entry.get('reason'))
        
    return jsonify(translated_ips)

@app.route("/api/toggle_block", methods=["POST"])
@api_login_required
def api_toggle_block():
    if not request.is_json: return jsonify({"success": False, "message": "Invalid request: Missing JSON body."}), 400
    data = request.get_json()
    ip = data.get("ip")
    if not ip: return jsonify({"success": False, "message": "IP address is required."}), 400
    
    conn = get_db_connection()
    row = conn.execute("SELECT blocked FROM suspicious_ips WHERE ip=?", (ip,)).fetchone()
    conn.close()
    
    action_to_take = "unblock" if (row and row['blocked']) else "block"
    if create_action_file(action_to_take, ip):
        return jsonify({"success": True, "message": f"ส่งคำสั่ง {action_to_take} IP {ip} เรียบร้อยแล้ว"})
    else:
        return jsonify({"success": False, "message": "ล้มเหลวในการสร้างไฟล์คำสั่ง"}), 500

@app.route('/api/unblock_ip', methods=['POST'])
@api_login_required
def unblock_ip_from_history():
    if not request.is_json: return jsonify({"success": False, "message": "Invalid request: Missing JSON body."}), 400
    data = request.get_json()
    ip_to_unblock = data.get('ip')
    if not ip_to_unblock: return jsonify({"success": False, "message": "Invalid request: IP is missing."}), 400
    if create_action_file("unblock", ip_to_unblock):
        return jsonify({"success": True, "message": f"ส่งคำสั่ง Unblock สำหรับ IP {ip_to_unblock} เรียบร้อยแล้ว"})
    else:
        return jsonify({"success": False, "message": "ล้มเหลวในการสร้างไฟล์คำสั่ง"}), 500

@app.route("/api/rules", methods=["GET", "POST"])
@api_login_required
def api_rules():
    if request.method == "POST":
        if not request.is_json: return jsonify({"success": False, "message": "Invalid request: Missing JSON body."}), 400
        rules = request.json.get("rules")
        save_rules(rules)
        return jsonify({"success": True, "message": "Custom rules saved successfully."})
    return jsonify(load_rules())

@app.route("/api/snort_rules", methods=["GET", "POST"])
@api_login_required
def api_snort_rules():
    if not os.path.isdir(SNORT_RULES_PATH):
        return jsonify({"success": False, "message": f"ไม่พบไดเรกทอรีของ Snort ที่: {SNORT_RULES_PATH}"}), 404
    
    if request.method == "GET":
        try:
            rules_by_category = defaultdict(list)
            for filename in os.listdir(SNORT_RULES_PATH):
                if filename.endswith(".rules"):
                    filepath = os.path.join(SNORT_RULES_PATH, filename)
                    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                        for line in f:
                            line = line.strip()
                            if not line or not (line.lstrip().startswith("alert") or line.lstrip().startswith("log")): continue
                            enabled = not line.startswith("#")
                            rule_content = line.lstrip("#").strip()
                            msg_match = re.search(r'msg:"([^"]+)"', rule_content)
                            sid_match = re.search(r'sid:(\d+)', rule_content)
                            classtype_match = re.search(r'classtype:([^;]+)', rule_content)
                            
                            if msg_match and sid_match:
                                technical_category = classtype_match.group(1).strip() if classtype_match else "Uncategorized"
                                friendly_category = FRIENDLY_CATEGORY_NAMES.get(technical_category)
                                if not friendly_category:
                                    for key, value in FILENAME_TO_CATEGORY.items():
                                        if key in filename.lower(): friendly_category = value; break
                                if not friendly_category:
                                    friendly_category = technical_category.replace("-", " ").title()
                                
                                rule_data = {"sid": sid_match.group(1), "msg": msg_match.group(1), "enabled": enabled}
                                rules_by_category[friendly_category].append(rule_data)

            sorted_rules = {k: sorted(v, key=lambda x: int(x['sid'])) for k, v in sorted(rules_by_category.items())}
            return jsonify({"success": True, "rules": sorted_rules})
        except Exception as e: 
            return jsonify({"success": False, "message": str(e)}), 500

    if request.method == "POST":
        if not request.is_json: return jsonify({"success": False, "message": "Invalid request: Missing JSON body."}), 400
        data = request.get_json()
        enabled_sids = data.get("enabled_sids", [])
        if not isinstance(enabled_sids, list): return jsonify({"success": False, "message": "ข้อมูล SID ที่ส่งมาไม่ถูกต้อง"}), 400

        try:
            with open(ENABLED_SIDS_TMP_FILE, 'w') as f: json.dump(enabled_sids, f)
            # app.root_path คือ absolute path ไปยังโฟลเดอร์ของ app อยู่แล้ว
            helper_script_path = os.path.join(app.root_path, 'update_snort_rules.py')
            if not os.path.exists(helper_script_path): return jsonify({"success": False, "message": "ข้อผิดพลาด: ไม่พบไฟล์ 'update_snort_rules.py'"}), 500

            result = subprocess.run(["sudo", "python3", helper_script_path], check=True, capture_output=True, text=True, timeout=30)
            return jsonify({"success": True, "message": result.stdout.strip()})
        except subprocess.CalledProcessError as e:
            return jsonify({"success": False, "message": f"Helper script ทำงานผิดพลาด:\n{e.stderr}"}), 500
        except Exception as e:
            return jsonify({"success": False, "message": f"เกิดข้อผิดพลาด: {str(e)}"}), 500

# --- Network, DHCP, and User Management Functions ---
@app.route("/api/network/interfaces", methods=["GET"])
@api_login_required
def api_get_interfaces():
    try:
        interface_names = [name for name in os.listdir('/sys/class/net/') if name != 'lo']
        interfaces_with_details = []
        for iface in interface_names:
            ip = "N/A"
            try:
                result = subprocess.run(["ip", "-4", "addr", "show", iface], check=True, capture_output=True, text=True, timeout=2)
                ip_match = re.search(r'inet\s+([\d\.]+)', result.stdout)
                if ip_match: ip = ip_match.group(1)
            except Exception: pass
            interfaces_with_details.append({"name": iface, "ip": ip})
        return jsonify({"success": True, "interfaces": interfaces_with_details})
    except Exception as e: return jsonify({"success": False, "message": str(e)}), 500

@app.route("/api/network/config/<iface>", methods=["GET"])
@api_login_required
def api_get_interface_config(iface):
    if not re.match(r'^[a-zA-Z0-9\.\-_:]+$', iface): return jsonify({"success": False, "message": "Invalid interface name."}), 400
    config = {"ip": "", "subnet": "", "gateway": ""}
    try:
        addr_result = subprocess.run(["ip", "-4", "addr", "show", iface], check=True, capture_output=True, text=True)
        if ip_match := re.search(r'inet\s+([\d\.]+)/(\d+)', addr_result.stdout): config["ip"], config["subnet"] = ip_match.groups()
        route_result = subprocess.run(["ip", "route", "show", "dev", iface], check=False, capture_output=True, text=True)
        if gw_match := re.search(r'default via\s+([\d\.]+)', route_result.stdout): config["gateway"] = gw_match.group(1)
        return jsonify({"success": True, "config": config})
    except Exception: return jsonify({"success": True, "config": config})

@app.route("/api/network", methods=["POST"])
@api_login_required
def api_network_save():
    if not request.is_json: return jsonify({"success": False, "message": "Invalid request: Missing JSON body."}), 400
    data = request.json
    ip, subnet, gw, iface = data.get("ip"), data.get("subnet"), data.get("gateway"), data.get("interface")
    if not all([ip, subnet, gw, iface]): return jsonify({"success": False, "message": "All network fields are required."}), 400
    try:
        subprocess.run(["sudo", "ip", "addr", "flush", "dev", iface], check=True)
        subprocess.run(["sudo", "ip", "addr", "add", f"{ip}/{subnet}", "dev", iface], check=True)
        subprocess.run(["sudo", "ip", "route", "del", "default"], check=False)
        subprocess.run(["sudo", "ip", "route", "add", "default", "via", gw, "dev", iface], check=True)
        return jsonify({"success": True, "message": f"Interface {iface} updated. You may have been disconnected."})
    except subprocess.CalledProcessError as e: return jsonify({"success": False, "message": f"Command failed: {e.stderr.decode()}"}), 500
    except Exception as e: return jsonify({"success": False, "message": str(e)}), 500

@app.route("/api/dhcp/status", methods=["GET"])
@api_login_required
def api_get_dhcp_status():
    try:
        result = subprocess.run(["systemctl", "is-active", "isc-dhcp-server"], capture_output=True, text=True)
        return jsonify({"success": True, "status": result.stdout.strip()})
    except Exception as e: return jsonify({"success": False, "message": str(e), "status": "unknown"}), 500

@app.route("/api/dhcp/config", methods=["GET"])
@api_login_required
def api_get_dhcp_config():
    config = {"subnet": "", "netmask": "", "range_start": "", "range_end": "", "routers": "", "dns": ""}
    try:
        with open(DHCP_CONF_FILE, "r") as f:
            content = f.read()
            config["subnet"] = (re.search(r'subnet\s+([\d\.]+)', content) or [None, ''])[1]
            config["netmask"] = (re.search(r'netmask\s+([\d\.]+)', content) or [None, ''])[1]
            if range_match := re.search(r'range\s+([\d\.]+)\s+([\d\.]+);', content): config["range_start"], config["range_end"] = range_match.groups()
            config["routers"] = (re.search(r'option\s+routers\s+(.*?);', content) or [None, ''])[1]
            config["dns"] = (re.search(r'option\s+domain-name-servers\s+(.*?);', content) or [None, ''])[1]
        return jsonify({"success": True, "config": config})
    except FileNotFoundError: return jsonify({"success": True, "config": config})
    except Exception as e: return jsonify({"success": False, "message": str(e)}), 500

@app.route("/api/dhcp/save", methods=["POST"])
@api_login_required
def api_save_dhcp_config():
    if not request.is_json: return jsonify({"success": False, "message": "Invalid request: Missing JSON body."}), 400
    data = request.json
    is_enabled = data.get("enabled", False)
    try:
        if is_enabled:
            conf = f"""authoritative;\nsubnet {data.get("subnet", "")} netmask {data.get("netmask", "")} {{\n  range {data.get("range_start", "")} {data.get("range_end", "")};\n  option routers {data.get("routers", "")};\n  option domain-name-servers {data.get("dns", "")};\n}}"""
            tmp_file = "/tmp/dhcpd.conf.tmp"
            with open(tmp_file, "w") as f: f.write(conf)
            subprocess.run(["sudo", "mv", tmp_file, DHCP_CONF_FILE], check=True)
            subprocess.run(["sudo", "systemctl", "enable", "isc-dhcp-server"], check=True)
            subprocess.run(["sudo", "systemctl", "restart", "isc-dhcp-server"], check=True)
            return jsonify({"success": True, "message": "DHCP server has been enabled and started."})
        else:
            subprocess.run(["sudo", "systemctl", "stop", "isc-dhcp-server"], check=True)
            subprocess.run(["sudo", "systemctl", "disable", "isc-dhcp-server"], check=True)
            return jsonify({"success": True, "message": "DHCP server has been stopped and disabled."})
    except subprocess.CalledProcessError as e:
        error_output = e.stderr.decode() if e.stderr else str(e)
        return jsonify({"success": False, "message": f"A command failed: {error_output}"}), 500
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500

@app.route("/api/user/change_password", methods=["POST"])
@api_login_required
def api_user_change_password():
    if not request.is_json: return jsonify({"success": False, "message": "Invalid request: Missing JSON body."}), 400
    data = request.json
    user = load_user()
    if user["password"] != data.get("old_password"): return jsonify({"success": False, "message": "รหัสผ่านปัจจุบันไม่ถูกต้อง"}), 403
    if not all([data.get("new_password"), data.get("confirm_password")]): return jsonify({"success": False, "message": "กรุณากรอกรหัสผ่านใหม่ทั้งสองช่อง"}), 400
    if data.get("new_password") != data.get("confirm_password"): return jsonify({"success": False, "message": "รหัสผ่านใหม่ไม่ตรงกัน"}), 400
    save_user(user["username"], data.get("new_password"))
    return jsonify({"success": True, "message": "อัปเดตรหัสผ่านสำเร็จ"})

# --- MAIN ---
if __name__ == "__main__":
    init_db()
    init_rules_file()
    init_user_file()
    if not os.path.exists(ACTION_DIR): os.makedirs(ACTION_DIR)
    app.run(host="0.0.0.0", port=80, debug=False)

