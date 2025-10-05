#!/usr/bin/env python3
import os
import sys
import re
import json
import subprocess
import time

# --- Configuration ---
# ตำแหน่งของ Snort rules
SNORT_RULES_PATH = "/etc/snort/rules"
# ตำแหน่งไฟล์ชั่วคราวที่รับข้อมูล SID มาจากเว็บแอป
ENABLED_SIDS_TMP_FILE = "/tmp/enabled_sids.json"

def main():
    """
    Main function to update Snort rules based on the enabled SIDs file.
    This script MUST be run with root privileges.
    """
    # Safety Check 1: ตรวจสอบว่า script ถูกรันด้วยสิทธิ์ root หรือไม่
    if os.geteuid() != 0:
        print("Error: This script must be run as root.", file=sys.stderr)
        sys.exit(1)

    # Safety Check 2: ตรวจสอบว่าไฟล์ข้อมูล SID มีอยู่จริง
    if not os.path.exists(ENABLED_SIDS_TMP_FILE):
        print(f"Error: Enabled SIDs file not found at {ENABLED_SIDS_TMP_FILE}", file=sys.stderr)
        sys.exit(1)

    try:
        # 1. โหลดรายการ SID ที่ต้องการเปิดใช้งาน
        with open(ENABLED_SIDS_TMP_FILE, 'r') as f:
            enabled_sids = set(json.load(f))

        total_changes = 0
        
        # 2. วนลูปในทุกไฟล์ .rules ในไดเรกทอรีของ Snort
        for filename in os.listdir(SNORT_RULES_PATH):
            if not filename.endswith(".rules"):
                continue

            filepath = os.path.join(SNORT_RULES_PATH, filename)
            made_change_in_file = False
            updated_lines = []

            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                original_lines = f.readlines()

            for line in original_lines:
                stripped_line = line.strip()
                # ข้ามบรรทัดว่างหรือบรรทัดที่ไม่ใช่ rule
                if not stripped_line or not (stripped_line.lstrip("#").startswith("alert") or stripped_line.lstrip("#").startswith("log")):
                    updated_lines.append(line)
                    continue
                
                sid_match = re.search(r'sid:(\d+);', line)
                if not sid_match:
                    updated_lines.append(line)
                    continue

                sid = sid_match.group(1)
                is_currently_enabled = not stripped_line.startswith("#")
                should_be_enabled = sid in enabled_sids

                new_line = line
                if is_currently_enabled and not should_be_enabled:
                    # ปิด rule: ถ้าตอนนี้เปิดอยู่ แต่ไม่ควรเปิด ให้เติม #
                    new_line = "#" + line
                    made_change_in_file = True
                elif not is_currently_enabled and should_be_enabled:
                    # เปิด rule: ถ้าตอนนี้ปิดอยู่ แต่ควรเปิด ให้เอา # ออก
                    new_line = line.lstrip("#")
                    made_change_in_file = True
                
                updated_lines.append(new_line)
            
            # 3. ถ้ามีการเปลี่ยนแปลงในไฟล์ ให้เขียนไฟล์ทับ
            if made_change_in_file:
                total_changes += 1
                # เขียนไฟล์กลับไปที่เดิม
                with open(filepath, "w", encoding="utf-8") as f:
                    f.writelines(updated_lines)

        # 4. รีโหลด Snort service เพื่อให้การเปลี่ยนแปลงมีผล
        try:
            subprocess.run(["systemctl", "reload", "snort"], check=True, capture_output=True, text=True)
        except subprocess.CalledProcessError as e:
            print(f"Error: Failed to reload Snort service.\n{e.stderr}", file=sys.stderr)
            sys.exit(1)

        # 5. ลบไฟล์ชั่วคราวทิ้ง
        os.remove(ENABLED_SIDS_TMP_FILE)
        
        # ส่งข้อความกลับไปให้ Flask app แสดงผล
        print(f"Snort rules updated successfully. {total_changes} file(s) modified. Snort service has been reloaded.")

    except json.JSONDecodeError:
        print("Error: Could not decode JSON from the temporary SIDs file.", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"An unexpected error occurred: {str(e)}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
