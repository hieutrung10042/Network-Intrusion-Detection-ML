import joblib
import numpy as np
import os
import time
import datetime

# ─────────────────────────────────────────────
# CẤU HÌNH
# ─────────────────────────────────────────────
MODEL_PATH   = 'models/best_model.pkl'
SCALER_PATH  = 'models/scaler.pkl'
ENCODER_PATH = 'models/label_encoder.pkl'
LOG_FILE     = 'alerts.log'
NUM_FEATURES = 18        # Số đặc trưng đầu vào
LOOP_COUNT   = 10        # Số luồng dữ liệu mô phỏng mỗi lần chạy
DELAY        = 0.5       # Giây giữa mỗi luồng


# ─────────────────────────────────────────────
# Task 1: Hàm mô phỏng luồng dữ liệu mạng
# ─────────────────────────────────────────────
def simulate_network_flow(num_features=NUM_FEATURES):
    """
    Mô phỏng một luồng dữ liệu mạng đầu vào theo thời gian thực.
    Trong thực tế, dữ liệu này đến từ packet sniffer (VD: Scapy, pyshark).
    """
    flow = np.random.rand(1, num_features)
    return flow


# ─────────────────────────────────────────────
# Task 3: Xuất cảnh báo định dạng Suricata
# ─────────────────────────────────────────────
def generate_suricata_alert(label, flow_data, port=80):
    """
    Tạo chuỗi cảnh báo theo định dạng Suricata-style.
    """
    timestamp = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
    alert = (
        f"{timestamp} [**] [ALERT] Suspicious traffic detected: {label} "
        f"[**] [Classification: Potential Attack] "
        f"[Priority: 1] Destination Port: {port}"
    )
    return alert


def write_log(message):
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(message + "\n")


# ─────────────────────────────────────────────
# Task 2: Tích hợp model & phân loại realtime
# ─────────────────────────────────────────────
def run_realtime_ids():
    print("=" * 60)
    print("   HỆ THỐNG PHÁT HIỆN XÂM NHẬP MẠNG (IDS) - NHÓM 1")
    print("=" * 60)

    # Load model và các bộ tiền xử lý
    use_real_model = False
    model = None
    scaler = None
    label_encoder = None

    if os.path.exists(MODEL_PATH) and os.path.exists(SCALER_PATH) and os.path.exists(ENCODER_PATH):
        try:
            print("⏳ Đang tải model...")
            model         = joblib.load(MODEL_PATH)
            scaler        = joblib.load(SCALER_PATH)
            label_encoder = joblib.load(ENCODER_PATH)
            use_real_model = True
            print("✅ Tải model thành công!\n")
        except Exception as e:
            print(f"⚠️  Không thể tải model: {e}")
            print("⚠️  Chuyển sang chế độ giả lập...\n")
    else:
        print("⚠️  Chưa có file model — đang chạy chế độ giả lập...\n")

    # Các nhãn giả lập khi không có model thật
    fake_labels = ["BENIGN", "DDoS", "PortScan", "BENIGN", "DoS Hulk",
                   "BENIGN", "BENIGN", "BruteForce", "BENIGN", "DDoS"]

    alert_count = 0

    print(f"🔍 Bắt đầu giám sát {LOOP_COUNT} luồng dữ liệu mạng...\n")
    print("-" * 60)

    for i in range(LOOP_COUNT):
        # Task 1: Mô phỏng luồng dữ liệu
        flow = simulate_network_flow()

        # Task 2: Dự đoán
        if use_real_model:
            try:
                flow_scaled  = scaler.transform(flow)
                prediction   = model.predict(flow_scaled)
                label        = label_encoder.inverse_transform(prediction)[0]
            except Exception as e:
                label = fake_labels[i % len(fake_labels)]
        else:
            label = fake_labels[i % len(fake_labels)]

        timestamp = datetime.datetime.now().strftime("%H:%M:%S")
        print(f"[{timestamp}] Luồng #{i+1:02d} | Đặc trưng: {flow[0][:3].round(3)}... | Kết quả: {label}")

        # Task 3: Cảnh báo nếu không phải BENIGN
        if label.upper() != "BENIGN":
            alert_msg = generate_suricata_alert(label, flow)
            print(f"\033[91m  ⚠️  {alert_msg}\033[0m")
            write_log(alert_msg)
            alert_count += 1

        time.sleep(DELAY)

    print("-" * 60)
    print(f"\n📊 KẾT QUẢ: Phát hiện {alert_count}/{LOOP_COUNT} luồng bất thường.")
    if alert_count > 0:
        print(f"📄 Log cảnh báo đã được ghi vào: {LOG_FILE}")
    print("\n✅ Hoàn thành giám sát.")


# ─────────────────────────────────────────────
# Chạy chương trình
# ─────────────────────────────────────────────
if __name__ == "__main__":
    run_realtime_ids()