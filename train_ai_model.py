#!/usr/bin/env python3
# train_model.py
# สคริปต์สำหรับสอน (Train) โมเดล AI เพื่อตรวจจับพฤติกรรมผิดปกติ

import pandas as pd
import glob
import re
import joblib
import json
from sklearn.ensemble import IsolationForest
from datetime import datetime
import gzip

# --- CONFIGURATION ---
# ***ชี้ไปยังไฟล์ Log ที่ต้องการใช้สอน*** (ใช้ wildcard * เพื่อเลือกทั้งหมด)
LOG_FILES_FOR_TRAINING_GLOB = "/var/log/remote/*.log" 
# ชื่อไฟล์ที่จะบันทึกโมเดลและ features
MODEL_OUTPUT_FILE = "ai_model.joblib"
FEATURES_OUTPUT_FILE = "model_features.json"

def parse_line_for_training(line):
    """
    ดึงข้อมูล IP และ Timestamp จาก Log แต่ละบรรทัด
    ฟังก์ชันนี้ควรจะคล้ายกับใน unified_analyzer.py
    """
    try:
        # พยายามดึง IP Address
        ip_match = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', line)
        if ip_match:
            # ในการ train เราสนใจแค่ ip กับ timestamp ก็เพียงพอ
            return {"ip": ip_match.group(1), "timestamp": datetime.now()}
        return None
    except Exception:
        return None

def main():
    """
    ฟังก์ชันหลักในการ Train โมเดล
    """
    print("--- เริ่มต้นกระบวนการ Train โมเดล AI ---")
    
    log_files = glob.glob(LOG_FILES_FOR_TRAINING_GLOB)
    if not log_files:
        print(f"[ERROR] ไม่พบไฟล์ Log ที่ตรงกับ pattern: {LOG_FILES_FOR_TRAINING_GLOB}")
        return

    print(f"พบไฟล์ Log จำนวน {len(log_files)} ไฟล์สำหรับใช้ในการ Train...")
    
    all_log_data = []
    for log_path in log_files:
        print(f"  - กำลังอ่านไฟล์: {log_path}")
        try:
            open_func = gzip.open if log_path.endswith(".gz") else open
            mode = "rt" if log_path.endswith(".gz") else "r"
            with open_func(log_path, mode, errors="ignore") as f:
                for line in f:
                    parsed_data = parse_line_for_training(line)
                    if parsed_data:
                        all_log_data.append(parsed_data)
        except Exception as e:
            print(f"    [WARN] ไม่สามารถอ่านไฟล์ {log_path} ได้: {e}")

    if not all_log_data:
        print("[ERROR] ไม่สามารถดึงข้อมูลจากไฟล์ Log ได้เลย, หยุดการทำงาน")
        return

    print(f"อ่านข้อมูล Log ทั้งหมด {len(all_log_data)} บรรทัดเรียบร้อยแล้ว")
    
    # 1. แปลงข้อมูลเป็น Pandas DataFrame
    df = pd.DataFrame(all_log_data)
    df['timestamp'] = pd.to_datetime(df['timestamp'])
    df.set_index('timestamp', inplace=True)
    
    print("กำลังสรุปพฤติกรรม (นับจำนวน request ต่อนาที)...")
    
    # 2. สร้าง Feature Set: นับจำนวน request ของแต่ละ IP ในแต่ละนาที
    # นี่คือการนิยาม "พฤติกรรม" ที่เราจะให้ AI เรียนรู้
    features_df = df.groupby('ip').resample('1min').size().unstack(level=0, fill_value=0)

    # กรองเอา IP ที่มี activity น้อยมากๆ ออกไป เพื่อให้โมเดลเรียนรู้จากข้อมูลที่มีนัยสำคัญ
    # เช่น IP ที่มี request รวมกันน้อยกว่า 10 ครั้ง จะไม่ถูกนำมาพิจารณา
    significant_ips = features_df.sum()[features_df.sum() > 10].index
    features_df_filtered = features_df[significant_ips]

    if features_df_filtered.empty:
        print("[ERROR] ไม่มีข้อมูลพฤติกรรมที่มากพอสำหรับการ Train, กรุณาใช้ไฟล์ Log ที่ใหญ่ขึ้น")
        return

    print(f"พบพฤติกรรมจาก {len(significant_ips)} IP ที่มีนัยสำคัญ")
    print("กำลังเริ่มสอนโมเดล Isolation Forest...")

    # 3. Train โมเดล IsolationForest
    # contamination='auto' จะให้โมเดลพยายามหา outlier โดยอัตโนมัติ
    # random_state=42 เพื่อให้ผลลัพธ์การ train เหมือนเดิมทุกครั้ง
    model = IsolationForest(contamination='auto', random_state=42, n_estimators=100)
    model.fit(features_df_filtered)
    
    print("โมเดล Train เสร็จเรียบร้อยแล้ว!")
    
    # 4. บันทึกโมเดลและรายชื่อ Features (IPs)
    joblib.dump(model, MODEL_OUTPUT_FILE)
    print(f"  - บันทึกโมเดล AI ไปที่: {MODEL_OUTPUT_FILE}")
    
    model_features = features_df_filtered.columns.tolist()
    with open(FEATURES_OUTPUT_FILE, 'w') as f:
        json.dump(model_features, f)
    print(f"  - บันทึก Features (รายชื่อ IP) ไปที่: {FEATURES_OUTPUT_FILE}")
    
    print("\n--- กระบวนการ Train เสร็จสมบูรณ์ ---")
    print(f"ตอนนี้คุณสามารถย้ายไฟล์ '{MODEL_OUTPUT_FILE}' และ '{FEATURES_OUTPUT_FILE}' ไปไว้ที่เดียวกับสคริปต์หลักได้เลย")

if __name__ == "__main__":
    main()
