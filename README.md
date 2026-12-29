# Hướng 3: Server siêu nhẹ chạy trên Điện thoại Android (Termux) — Kín 100% code

Bản này **không dùng Playwright/Chromium**, chỉ dùng thuần HTTP API (`httpx` + `FastAPI`), nên tốn rất ít RAM (~30–50MB) và chạy mượt trên điện thoại Android làm server.

## 1. Cài đặt trên điện thoại Android (chỉ làm 1 lần)
1. Tải **Termux** (bản mới nhất từ F-Droid hoặc GitHub, *không dùng* bản cũ trên CH Play).
2. Mở Termux, chạy lần lượt các lệnh sau:
   ```bash
   pkg update -y && pkg upgrade -y
   pkg install -y python cloudflared
   ```
3. Copy thư mục `termux_server/` vào điện thoại (ví dụ `/sdcard/Download/termux_server`), cấp quyền bộ nhớ cho Termux:
   ```bash
   termux-setup-storage
   cp -r /sdcard/Download/termux_server ~/termux_server
   cd ~/termux_server
   pip install -r requirements.txt
   ```

## 2. Bật Server & lấy Link cho người khác dùng
1. Chạy server Python:
   ```bash
   python -m uvicorn app:app --host 0.0.0.0 --port 7860
   ```
2. Vuốt từ cạnh trái màn hình Termux mở tab **New Session**, chạy lệnh tạo link công khai miễn phí:
   ```bash
   cloudflared tunnel --url http://localhost:7860
   ```
3. Lấy link `https://xxxx.trycloudflare.com` hiện ra gửi cho người dùng — họ mở trên iPhone/Android/PC đều chạy được mà **không thấy bất kỳ file code nào** của bạn!

> **Mẹo giữ Android không tắt app nền:** Trong Termux, kéo thanh thông báo xuống bấm **Acquire wakelock**, và vào *Cài đặt pin* của Android đặt Termux thành **Không hạn chế (Unrestricted)**.
