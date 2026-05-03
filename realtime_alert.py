import joblib
import numpy as np
import os

def run_realtime_ids():
    print("--- ĐANG KHỞI CHẠY HỆ THỐNG PHÁT HIỆN XÂM NHẬP (IDS) ---")
    
    # Đường dẫn tới các file của người số 3
    model_path = 'notebooks/best_model.pkl' # Đổi tên này đúng với tên file người 3 gửi
    scaler_path = 'notebooks/scaler.pkl'
    encoder_path = 'notebooks/label_encoder.pkl'

    try:
        # Kiểm tra file có tồn tại không
        if not os.path.exists(scaler_path):
            print("❌ Lỗi: Không tìm thấy file scaler.pkl trong thư mục notebooks!")
            return

        # 1. Load các bộ tiền xử lý
        scaler = joblib.load(scaler_path)
        label_encoder = joblib.load(encoder_path)
        
        # 2. Giả lập 1 dòng dữ liệu mạng (18 đặc trưng theo yêu cầu Lab)
        # Trong thực tế, đây là dữ liệu từ packet sniffer
        sample_data = np.random.rand(1, 18) 
        
        # 3. Chuẩn hóa và Dự đoán
        # Giả lập kết quả nếu chưa có file .pkl model thực sự
        if os.path.exists(model_path):
            model = joblib.load(model_path)
            prediction = model.predict(sample_data)
            result = label_encoder.inverse_transform(prediction)[0]
        else:
            print("⚠️ Cảnh báo: Chưa có file model, đang chạy chế độ giả lập...")
            result = "DDoS" # Demo kết quả

        # 4. In cảnh báo Suricata-style (Nhiệm vụ 2.6)
        print(f"\n[PHÂN TÍCH]: Dòng dữ liệu đầu vào: {sample_data[0][:5]}...")
        
        if result.upper() != "BENIGN":
            alert_msg = f"[ALERT] Suspicious traffic detected: {result}. Destination Port: 80"
            print(f"\033[91m{alert_msg}\033[0m") # In chữ màu đỏ
            
            # Ghi vào file log (Nhiệm vụ 3)
            with open("alerts.log", "a", encoding="utf-8") as f:
                f.write(alert_msg + "\n")
            print("✅ Đã ghi log vào file alerts.log")
        else:
            print("✅ Traffic bình thường (Benign).")

    except Exception as e:
        print(f"❌ Có lỗi xảy ra: {e}")

if __name__ == "__main__":
    run_realtime_ids()