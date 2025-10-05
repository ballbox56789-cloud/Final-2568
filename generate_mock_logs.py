# generate_mock_logs.py
import random
import time
from datetime import datetime, timedelta

# --- CONFIG ---
OUTPUT_LOG_FILE = "/var/log/remote/mock_system.log"
NUM_NORMAL_LOGS = 10000  # จำนวน Log พฤติกรรมปกติ
NUM_ATTACK_LOGS = 300      # จำนวน Log พฤติกรรมโจมตี (DDoS แบบง่าย)

# IP ที่มีพฤติกรรมปกติ (เหมือน user ทั่วไป)
NORMAL_IPS = [
    "192.168.1.10", "192.168.1.15", "10.0.0.5", "10.0.0.8",
    "172.16.0.20", "172.16.0.21", "192.168.1.22", "192.168.1.30"
]

# IP ที่จะใช้จำลองการโจมตี
ATTACKER_IP = "123.123.123.123"

def generate_log_line(ip, timestamp):
    """สร้าง Syslog 1 บรรทัดในรูปแบบมาตรฐาน"""
    # Ex: Sep 27 18:30:01 raspberrypi-server-ubuntu sshd[1234]: Accepted password for ser02 from 192.168.1.10 port 51322 ssh2
    process_id = random.randint(1000, 9999)
    port = random.randint(10000, 60000)
    formatted_time = timestamp.strftime("%b %d %H:%M:%S")
    return f"{formatted_time} raspberrypi-server-ubuntu sshd[{process_id}]: Accepted password for user from {ip} port {port} ssh2\n"

def main():
    print(f"--- Starting Mock Log Generation ---")
    print(f"Output file: {OUTPUT_LOG_FILE}")

    start_time = datetime.now()

    with open(OUTPUT_LOG_FILE, "w") as f:
        # 1. Generate normal traffic logs
        print(f"Generating {NUM_NORMAL_LOGS} normal log entries...")
        for i in range(NUM_NORMAL_LOGS):
            # สุ่มเวลาในช่วง 24 ชั่วโมงที่ผ่านมา
            delta_seconds = random.randint(0, 86400)
            log_time = start_time - timedelta(seconds=delta_seconds)
            # สุ่ม IP ปกติ
            ip = random.choice(NORMAL_IPS)
            f.write(generate_log_line(ip, log_time))

        # 2. Generate a burst of attack traffic logs
        print(f"Generating {NUM_ATTACK_LOGS} attack log entries...")
        # จำลองการโจมตีที่เกิดขึ้นในช่วง 1 นาทีล่าสุด
        attack_start_time = start_time - timedelta(minutes=1)
        for i in range(NUM_ATTACK_LOGS):
            # ทำให้ log เกิดขึ้นถี่ๆ ในช่วงเวลาสั้นๆ
            delta_attack_seconds = random.randint(0, 60)
            log_time = attack_start_time + timedelta(seconds=delta_attack_seconds)
            f.write(generate_log_line(ATTACKER_IP, log_time))

    print("--- Log Generation Complete! ---")

if __name__ == "__main__":
    main()

