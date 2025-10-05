#!/usr/bin/env python3
# unified_analyzer.py
# Description: A unified script for log analysis, now with persistent state tracking, 
# dedicated Snort alert parsing, and user-friendly reason translation.

import re
import sqlite3
import glob
from datetime import datetime, timedelta
import os
import subprocess
import time
import requests
import json
import gzip
from collections import defaultdict

# --- AI Imports ---
import pandas as pd
import joblib
from sklearn.ensemble import IsolationForest

# --- [ปรับปรุง] นำเข้า "ล่ามแปลภาษา" ของเรา ---
from alert_translator import translate_reason

# --- CONFIGURATION CONSTANTS ---

# File Paths
LOG_FILES_GLOB = "/var/log/remote/*.log"
SNORT_LOG_FILE = "/var/log/snort/snort.alert.fast"
DB_FILE = "suspicious_ips.db"
RULES_FILE = "rules.json"
ACTION_DIR = "/var/log/actions"
STATE_FILE = "analyzer_state.json" 

# AI Model Files
AI_MODEL_FILE = "ai_model.joblib"
AI_FEATURES_FILE = "model_features.json"

# AI Safety Net Configuration
NEW_IP_TRAFFIC_THRESHOLD = 100

# General Settings
MAIN_LOOP_SLEEP_INTERVAL = 2
AI_ANALYSIS_INTERVAL = 60
ARCHIVE_OLDER_THAN_MINUTES = 5

# LINE Notification Settings
LINE_NOTIFY_ENABLED = False
LINE_CHANNEL_ACCESS_TOKEN = "YOUR_LINE_CHANNEL_ACCESS_TOKEN"
LINE_USER_ID = "YOUR_LINE_USER_ID"

# Auto-blocking Settings
AUTO_BLOCK_HIGH_RISK = True

# --- GLOBAL VARIABLES ---
ai_model = None
model_features = []
last_file_positions = {}
log_buffer_for_ai = []
last_ai_analysis_time = time.time()
last_rules_mtime = 0
cached_rules = []

# --- Regex สำหรับแยกข้อมูลจาก Snort alert.fast ---
SNORT_ALERT_REGEX = re.compile(
    r'.*?\[\*\*\]\s+'          # Timestamp and start
    r'\[(\d+:\d+:\d+)\]\s+'    # [Gid:Sid:Rev] -> Group 1
    r'(.*?)\s+'               # Alert Message -> Group 2
    r'\[\*\*\]\s+'
    r'.*?\[Priority:\s*(\d+)\].*?' # [Priority: X] -> Group 3
    r'\{(\w+)\}\s+'            # {Protocol} -> Group 4
    r'([\d\.:\w]+)\s+->\s+([\d\.:\w]+)' # SRC_IP:Port -> DST_IP:Port -> Group 5 & 6
)

# --- STATE MANAGEMENT & DATABASE FUNCTIONS (ไม่มีการเปลี่ยนแปลง) ---
def save_state():
    try:
        with open(STATE_FILE, 'w') as f:
            json.dump({'last_file_positions': last_file_positions}, f)
    except Exception as e:
        print(f"[STATE-ERROR] ไม่สามารถบันทึกไฟล์สถานะได้: {e}")

def load_state():
    global last_file_positions
    try:
        if os.path.exists(STATE_FILE):
            with open(STATE_FILE, 'r') as f:
                state = json.load(f)
                last_file_positions = state.get('last_file_positions', {})
                print(f"[STATE] โหลดสถานะล่าสุดจาก '{STATE_FILE}' สำเร็จ")
    except Exception as e:
        print(f"[STATE-ERROR] ไม่สามารถโหลดไฟล์สถานะได้, จะเริ่มต้นใหม่: {e}")
        last_file_positions = {}

def initialize_database():
    try:
        conn = sqlite3.connect(DB_FILE, timeout=10)
        cursor = conn.cursor()
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS suspicious_ips (
            ip TEXT PRIMARY KEY, reason TEXT, risk TEXT, blocked INTEGER DEFAULT 0,
            first_seen TEXT, last_seen TEXT, source_host TEXT,
            occurrences INTEGER DEFAULT 1, archived INTEGER DEFAULT 0
        )
        """)
        conn.commit()
        conn.close()
        print("[DB] ฐานข้อมูลเริ่มต้นทำงานเรียบร้อยแล้ว")
    except sqlite3.Error as e:
        print(f"[DB-ERROR] ไม่สามารถเริ่มต้นฐานข้อมูลได้: {e}")

def upsert_suspicious_ip(ip, reason, risk, source_host):
    now_iso = datetime.now().isoformat()
    try:
        conn = sqlite3.connect(DB_FILE, timeout=10)
        cursor = conn.cursor()
        cursor.execute("SELECT ip, occurrences FROM suspicious_ips WHERE ip = ?", (ip,))
        row = cursor.fetchone()
        
        if row:
            new_occurrences = row[1] + 1
            cursor.execute("""
                UPDATE suspicious_ips 
                SET last_seen=?, occurrences=?, reason=?, risk=?, source_host=?, archived=0 
                WHERE ip=?
            """, (now_iso, new_occurrences, reason, risk, source_host, ip))
        else:
            cursor.execute("""
                INSERT INTO suspicious_ips 
                (ip, reason, risk, blocked, first_seen, last_seen, source_host, occurrences, archived)
                VALUES (?, ?, ?, 0, ?, ?, ?, 1, 0)
            """, (ip, reason, risk, now_iso, now_iso, source_host))
        
        conn.commit()
        conn.close()
    except sqlite3.Error as e:
        print(f"[DB-ERROR] ไม่สามารถบันทึกข้อมูล IP: {ip} ได้: {e}")

def is_ip_blocked_in_db(ip):
    try:
        conn = sqlite3.connect(DB_FILE, timeout=10)
        cursor = conn.cursor()
        cursor.execute("SELECT blocked FROM suspicious_ips WHERE ip = ?", (ip,))
        row = cursor.fetchone()
        conn.close()
        return bool(row and row[0] == 1)
    except sqlite3.Error as e:
        print(f"[DB-ERROR] ไม่สามารถตรวจสอบสถานะการบล็อกของ IP: {ip} ได้: {e}")
        return False

def mark_ip_blocked_in_db(ip, state=1):
    try:
        conn = sqlite3.connect(DB_FILE, timeout=10)
        cursor = conn.cursor()
        cursor.execute("UPDATE suspicious_ips SET blocked = ? WHERE ip = ?", (state, ip))
        conn.commit()
        conn.close()
    except sqlite3.Error as e:
        print(f"[DB-ERROR] ไม่สามารถอัปเดตสถานะการบล็อกของ IP: {ip} ได้: {e}")

# --- AI & RULES FUNCTIONS (ไม่มีการเปลี่ยนแปลง) ---
def load_ai_model_and_features():
    global ai_model, model_features
    try:
        if os.path.exists(AI_MODEL_FILE) and os.path.exists(AI_FEATURES_FILE):
            ai_model = joblib.load(AI_MODEL_FILE)
            with open(AI_FEATURES_FILE, 'r') as f:
                model_features = json.load(f)
            print(f"[AI] โหลดโมเดล '{AI_MODEL_FILE}' และ {len(model_features)} features สำเร็จ")
        else:
            print("[AI-WARN] ไม่พบไฟล์โมเดล AI หรือไฟล์ Features, ระบบจะทำงานในโหมด Rule-Based เท่านั้น")
            ai_model = None
    except Exception as e:
        print(f"[AI-ERROR] ไม่สามารถโหลดโมเดล AI ได้: {e}")
        ai_model = None

def load_rules_from_file():
    global last_rules_mtime, cached_rules
    try:
        if not os.path.exists(RULES_FILE):
            if cached_rules: 
                print(f"[WARN] ไฟล์ '{RULES_FILE}' ถูกลบ, จะใช้ Rules ที่โหลดไว้ล่าสุด")
            return cached_rules

        mtime = os.path.getmtime(RULES_FILE)
        if mtime > last_rules_mtime:
            print(f"[INFO] ตรวจพบการเปลี่ยนแปลงใน '{RULES_FILE}', กำลังโหลด Rules ใหม่...")
            with open(RULES_FILE, "r", encoding="utf-8") as f:
                all_rules = json.load(f)
                cached_rules = [r for r in all_rules if r.get("enabled", True)]
            last_rules_mtime = mtime
            print(f"[INFO] โหลด Rules ที่เปิดใช้งาน {len(cached_rules)} รายการสำเร็จ")
        return cached_rules
    except (json.JSONDecodeError, FileNotFoundError) as e:
        print(f"[ERROR] ไม่สามารถอ่านหรือแปลความหมายไฟล์ Rules ได้: {e}. จะใช้ Rules ที่โหลดไว้ล่าสุด")
        return cached_rules

# --- [ปรับปรุง] แก้ไขฟังก์ชันวิเคราะห์ AI ให้เรียกใช้ "ล่ามแปลภาษา" ---
def analyze_log_buffer_with_ai():
    global log_buffer_for_ai, ai_model, model_features

    if not ai_model or not log_buffer_for_ai:
        log_buffer_for_ai = []
        return

    print(f"[AI] กำลังวิเคราะห์ Log ที่สะสมไว้จำนวน {len(log_buffer_for_ai)} บรรทัด...")
    df = pd.DataFrame(log_buffer_for_ai)
    log_buffer_for_ai = [] 

    if 'timestamp' not in df.columns or 'ip' not in df.columns:
        print("[AI-ERROR] Log buffer ไม่มีข้อมูล 'timestamp' หรือ 'ip' ที่จำเป็น")
        return
        
    df['timestamp'] = pd.to_datetime(df['timestamp'])
    df.set_index('timestamp', inplace=True)

    features_df = df.groupby('ip').resample('1min').size().unstack(level=0, fill_value=0)
    
    known_ips = set(model_features)
    current_ips = set(features_df.columns)
    new_ips = list(current_ips - known_ips)

    # Safety Net for NEW IPs
    if new_ips:
        new_ip_traffic = features_df[new_ips].sum()
        for ip, traffic_count in new_ip_traffic.items():
            if traffic_count > NEW_IP_TRAFFIC_THRESHOLD:
                technical_reason = f"AI Anomaly (New IP High Traffic: {traffic_count} reqs)"
                user_friendly_reason = translate_reason(technical_reason) # <-- เรียกใช้ล่าม
                risk = "สูง"
                source_host = "AI_Safety_Net"
                if not is_ip_blocked_in_db(ip):
                    upsert_suspicious_ip(ip, user_friendly_reason, risk, source_host)
                    handle_detection(ip, user_friendly_reason, risk, source_host)

    # AI Analysis for KNOWN IPs
    ips_to_analyze_in_model = list(current_ips.intersection(known_ips))
    if not ips_to_analyze_in_model:
        return

    aligned_df, _ = features_df[ips_to_analyze_in_model].align(pd.DataFrame(columns=model_features), axis=1, fill_value=0)
    
    if aligned_df.empty:
        return

    predictions = ai_model.predict(aligned_df)
    anomaly_indices = aligned_df.index[predictions == -1]

    if not anomaly_indices.empty:
        anomalous_ips_series = aligned_df.loc[anomaly_indices].sum()
        anomalous_ips = anomalous_ips_series[anomalous_ips_series > 0].index.tolist()
        
        if anomalous_ips:
            for ip in anomalous_ips:
                if not is_ip_blocked_in_db(ip):
                    technical_reason = "AI Anomaly Detection (Irregular Traffic Pattern)"
                    user_friendly_reason = translate_reason(technical_reason) # <-- เรียกใช้ล่าม
                    risk = "สูง"
                    source_host = "AI_IsolationForest"
                    upsert_suspicious_ip(ip, user_friendly_reason, risk, source_host)
                    handle_detection(ip, user_friendly_reason, risk, source_host)

# --- SYSTEM & ACTION & NOTIFICATION FUNCTIONS (ไม่มีการเปลี่ยนแปลง) ---
def block_ip_with_iptables(ip):
    try:
        subprocess.run(["sudo", "iptables", "-I", "AUTOBAN", "1", "-s", ip, "-j", "DROP"], check=True, capture_output=True)
        mark_ip_blocked_in_db(ip, 1)
        print(f"[BLOCK] เพิ่มกฎ iptables DROP สำหรับ {ip} สำเร็จ")
        
        try:
            subprocess.run(["sudo", "conntrack", "-D", "-s", ip], check=True, capture_output=True, text=True)
            print(f"[CONNTRAK] ตัดการเชื่อมต่อปัจจุบันของ {ip} สำเร็จ")
        except (FileNotFoundError, subprocess.CalledProcessError) as e:
            print(f"[WARN] ไม่สามารถตัดการเชื่อมต่อของ {ip} ได้ (อาจไม่มี conntrack-tools): {e}")
        return True
    except subprocess.CalledProcessError as e:
        print(f"[BLOCK-ERROR] ไม่สามารถบล็อก IP {ip} ได้: {e.stderr.decode().strip()}")
        return False

def unblock_ip_with_iptables(ip):
    try:
        subprocess.run(["sudo", "iptables", "-D", "AUTOBAN", "-s", ip, "-j", "DROP"], check=True, capture_output=True)
        mark_ip_blocked_in_db(ip, 0)
        print(f"[UNBLOCK] ลบกฎ iptables DROP สำหรับ {ip} สำเร็จ")
        return True
    except subprocess.CalledProcessError as e:
        print(f"[UNBLOCK-ERROR] ไม่สามารถปลดบล็อก IP {ip} ได้ (อาจไม่มีกฎอยู่แล้ว): {e.stderr.decode().strip()}")
        return False

def process_external_actions():
    action_files = glob.glob(os.path.join(ACTION_DIR, "*.json"))
    for file_path in action_files:
        try:
            with open(file_path, 'r') as f:
                data = json.load(f)
            
            action = data.get("action")
            ip = data.get("ip")

            if action == "block":
                block_ip_with_iptables(ip)
            elif action == "unblock":
                unblock_ip_with_iptables(ip)
            
            os.remove(file_path)
            print(f"[ACTION] ดำเนินการ '{action}' สำหรับ IP {ip} จากไฟล์เรียบร้อยแล้ว")
        except Exception as e:
            print(f"[ACTION-ERROR] ไม่สามารถประมวลผลไฟล์ action '{file_path}': {e}")

def archive_old_database_entries():
    cutoff_time = datetime.now() - timedelta(minutes=ARCHIVE_OLDER_THAN_MINUTES)
    cutoff_iso = cutoff_time.isoformat()
    try:
        conn = sqlite3.connect(DB_FILE, timeout=10)
        cursor = conn.cursor()
        cursor.execute("UPDATE suspicious_ips SET archived = 1 WHERE archived=0 AND blocked=0 AND last_seen <= ?", (cutoff_iso,))
        conn.commit()
        conn.close()
    except sqlite3.Error as e:
        print(f"[ARCHIVE-ERROR] ไม่สามารถจัดเก็บข้อมูลเก่าได้: {e}")

def send_line_notification(message):
    if not LINE_NOTIFY_ENABLED:
        return
    
    api_url = "https://api.line.me/v2/bot/message/push"
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {LINE_CHANNEL_ACCESS_TOKEN}"}
    payload = {"to": LINE_USER_ID, "messages": [{"type": "text", "text": message}]}
    try:
        response = requests.post(api_url, headers=headers, json=payload, timeout=10)
        response.raise_for_status()
        print(f"[LINE] ส่งการแจ้งเตือนสำเร็จ")
    except requests.exceptions.RequestException as e:
        print(f"[LINE-ERROR] ล้มเหลวในการส่ง LINE notification: {e}")

def handle_detection(ip, reason, risk, source):
    print(f"[DETECT] {source} ตรวจพบภัยคุกคาม -> IP: {ip}, Reason: {reason}, Risk: {risk}")
    
    action_message = "บันทึกเข้าระบบเพื่อตรวจสอบ"
    if risk.lower() == "สูง" and AUTO_BLOCK_HIGH_RISK:
        if block_ip_with_iptables(ip):
            action_message = "✅ ทำการบล็อก IP อัตโนมัติแล้ว"
        else:
            action_message = "⚠️ พยายามบล็อก แต่ล้มเหลว"

    notification = (f"🚨 แจ้งเตือนความปลอดภัย 🚨\n"
                    f"IP: {ip}\n"
                    f"เหตุผล: {reason}\n"
                    f"ความเสี่ยง: {risk}\n"
                    f"ต้นทาง: {source}\n"
                    f"เวลา: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
                    f"สถานะ: {action_message}")
    send_line_notification(notification)

# --- [ปรับปรุง] ฟังก์ชันวิเคราะห์ Snort Alert ให้เรียกใช้ "ล่ามแปลภาษา" ---
def parse_snort_alert_line(line):
    match = SNORT_ALERT_REGEX.match(line)
    if not match:
        return

    sid_info, message, priority_str, _, src, _ = match.groups()
    priority = int(priority_str)

    if priority == 1: risk = "สูง"
    elif priority == 2: risk = "กลาง"
    else: risk = "ต่ำ"

    source_ip = src.split(':')[0]
    
    if not is_ip_blocked_in_db(source_ip):
        # สร้างเหตุผลทางเทคนิคก่อน
        technical_reason = f"Snort Alert: {message.strip()} (SID: {sid_info})"
        # เรียกใช้ "ล่าม" เพื่อแปลเป็นภาษาที่เข้าใจง่าย
        user_friendly_reason = translate_reason(technical_reason)
        
        source_host = "Snort_Engine"
        # บันทึกเหตุผลที่แปลแล้วลงฐานข้อมูล
        upsert_suspicious_ip(source_ip, user_friendly_reason, risk, source_host)
        handle_detection(source_ip, user_friendly_reason, risk, source_host)

# --- MAIN LOG PARSING LOOP (ไม่มีการเปลี่ยนแปลง) ---
def parse_log_files_once():
    global last_file_positions, log_buffer_for_ai
    
    generic_log_files = glob.glob(LOG_FILES_GLOB)
    rules = load_rules_from_file()

    for file_path in generic_log_files:
        try:
            with open(file_path, "rt", errors="ignore") as f:
                last_pos = last_file_positions.get(file_path, 0)
                current_size = os.path.getsize(file_path)
                if current_size < last_pos: last_pos = 0

                f.seek(last_pos)
                
                for line in f:
                    ip_match = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', line)
                    if not ip_match: continue
                    
                    ip = ip_match.group(1)
                    
                    log_buffer_for_ai.append({"ip": ip, "timestamp": datetime.now()})

                    for rule in rules:
                        if re.search(rule["regex"], line, re.IGNORECASE):
                            if not is_ip_blocked_in_db(ip):
                                source = os.path.basename(file_path).split('.')[0]
                                # หมายเหตุ: กฎที่สร้างเองจะยังไม่ผ่าน "ล่าม" ถ้าต้องการให้แปล
                                # ต้องปรับโครงสร้าง `rules.json` ให้มี SID หรือ key เฉพาะ
                                upsert_suspicious_ip(ip, rule["name"], rule["risk"], source)
                                handle_detection(ip, rule["name"], rule["risk"], source)
                            break 
                
                last_file_positions[file_path] = f.tell()
        except Exception as e:
            print(f"[ERROR] เกิดข้อผิดพลาดขณะอ่านไฟล์ '{file_path}': {e}")
    
    if os.path.exists(SNORT_LOG_FILE):
        try:
            with open(SNORT_LOG_FILE, "rt", errors="ignore") as f:
                last_pos = last_file_positions.get(SNORT_LOG_FILE, 0)
                current_size = os.path.getsize(SNORT_LOG_FILE)
                if current_size < last_pos: last_pos = 0

                f.seek(last_pos)
                for line in f:
                    parse_snort_alert_line(line)
                
                last_file_positions[SNORT_LOG_FILE] = f.tell()
        except Exception as e:
            print(f"[ERROR] เกิดข้อผิดพลาดขณะอ่านไฟล์ Snort '{SNORT_LOG_FILE}': {e}")

    save_state()

# --- MAIN EXECUTION (ไม่มีการเปลี่ยนแปลง) ---
def main():
    global last_ai_analysis_time
    
    initialize_database()
    load_state() 
    load_ai_model_and_features()
    
    if not os.path.exists(ACTION_DIR):
        os.makedirs(ACTION_DIR)

    print("\n--- เริ่มต้นระบบวิเคราะห์ Log อัตโนมัติ (กด CTRL+C เพื่อหยุด) ---\n")

    try:
        while True:
            process_external_actions()
            parse_log_files_once()
            
            current_time = time.time()
            if current_time - last_ai_analysis_time >= AI_ANALYSIS_INTERVAL:
                analyze_log_buffer_with_ai()
                last_ai_analysis_time = current_time
            
            archive_old_database_entries()
            time.sleep(MAIN_LOOP_SLEEP_INTERVAL)
            
    except KeyboardInterrupt:
        print("\n--- กำลังหยุดการทำงานของระบบ... ---")
    except Exception as e:
        print(f"\n[FATAL-ERROR] เกิดข้อผิดพลาดร้ายแรง: {e}")
    finally:
        save_state()
        print("--- ระบบหยุดทำงานแล้ว ---")

if __name__ == "__main__":
    main()

