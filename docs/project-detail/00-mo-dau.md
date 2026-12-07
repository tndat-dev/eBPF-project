# Sentinel Pulse: tài liệu chi tiết của đồ án

Hệ thống cuối, kết quả cuối, cụm hiện tại và các lệnh để dựng lại toàn bộ. Nội dung gồm:

- **Phần I. Tổng quan:**
  - bài toán, mục đích và mọi khái niệm dùng trong đồ án;
  - ý tưởng lấy từ bài báo nào, và phần nào là của đồ án;
  - kiến trúc và mô hình, chi tiết tới công thức;
  - kết quả và giới hạn của hệ thống cuối.
- **Phần II. Cụm, lệnh và dữ liệu:**
  - dựng cụm và cài nền tảng, có bước kiểm tra;
  - cụm hiện tại và các công nghệ chạy AIMS;
  - chạy Pulse và lấy kết quả: build probe, thu normal, huấn luyện, lượt live, phân tích, Pulse trên cụm mới, dữ liệu và bản sao lưu.
- **Phần III. Trạng thái và các quyết định đang áp dụng.**

**Hệ thống cuối** gồm ba phần, gọi theo tên dùng trong suốt tài liệu:
- **workload model**: mô hình ngôn ngữ trên token syscall, một mô hình cho mỗi workload;
- **split scoring**: tách mỗi cửa sổ thành luồng native và luồng session (process vào qua `kubectl exec`); luồng session được chấm bằng **exec-session model**, một mô hình chung cho mọi workload;
- **noisy-workload threshold**: ngưỡng riêng cho workload ồn hơn mức chung.

**Ảnh cần chụp** được đánh dấu ngay tại phần liên quan ở Phần II, dạng **Ảnh 11.n**, **Ảnh 12.n**, **Ảnh 13.n (cần chụp)**: chụp gì, bằng lệnh nào, trên ảnh phải thấy gì.

**Nguồn.** Mọi con số lấy từ biên nhận trong `validation-evidence/`. Kết quả của hệ thống được đo trên cụm cũ, nay đã xoá (04/12/2026). Cụm hiện tại dựng ngày 05–06/12 và khôi phục nền tảng ngày 06/12 (Phần II).
