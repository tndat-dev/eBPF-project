## Phụ lục B. Trạng thái và các quyết định đang áp dụng (06/12/2026)

Tổng hợp từ `notes/STATE.md` và `notes/WORKLOG.md`; chỉ giữ những gì còn hiệu lực.

### B.1 Hệ thống cuối và phạm vi

- **Hệ thống cuối:** t3 + S1a + A6:
  - mô hình fit `pulse-live-burst-fit-1128`;
  - probe `pulse-tokens-prog-bee57bf`;
  - lượt cuối `pulse-live-diurnal-final-1128` (28–30/11).
- **Phạm vi khoá từ 02/12.** Thứ tự đã chốt: lượt kiểm RCA → áp hai mức cảnh báo → đọc lại đồ án → khoá code.
  - Không sửa đồ án và bài báo tới khi chủ đồ án mở lại.
  - Không tìm cải thiện mới.
  - Sửa code đang khoá phải được chủ đồ án đồng ý. Ví dụ: sửa IP worker cho cụm mới, đồng ý ngày 06/12.
- **Mục tiêu:** ML học từ normal phát hiện tấn công blind, với recall ≥ 95 %, precision ≥ 95 % và p95 ≤ 3 s. Binary vô hại và gánh cảnh báo càng thấp càng tốt.
- **Luật** (tripwire, novelty, bỏ phiếu) chỉ để so sánh "có và không có luật", không thay mô hình.
- **Quy trình chọn:**
  1. chọn trên LID-DS 2021 development và CB-DS;
  2. xác nhận trên LID-DS 2021 official;
  3. chạy live blind trên cụm;
  4. LID-DS 2019 làm cuối cùng.

  Mọi kỳ vọng được đăng ký trước, bằng protocol JSON trong `sentinel_pulse/protocol/`.
- **Mô hình đếm cũ** (cây + support) đã gỡ khỏi code ngày 02/12; danh sách code đã gỡ ở `validation-evidence/REMOVED_CODE.md`.

### B.2 Việc đã xong sau lượt cuối

- **RCA theo luồng** (02–03/12). Lượt `pulse-live-rca-ring-1202` trượt R_ring (53/69). Sau ba bước sửa đăng ký trước, lượt `pulse-live-rca-stream-1203` đạt:
  - L_ring 0/32;
  - L_lag p95 0,12 s;
  - W_alerts 44/44.

  Hai mức cảnh báo đã áp và diễn tập đạt (`validation-evidence/results-20261203/`).
- **Luật exec** (`exec-rule-baseline-v1`, 03/12):
  - kết quả: 306/311 tấn công, control 0, gánh 0, so với 311/311 của đường cảnh báo;
  - điều kiện đăng ký "kém không quá 1 điểm" không đạt, vì luật kém 1,6 điểm;
  - đã đưa vào đồ án (mục luật exec, chương 6) và bài báo (`tab:exec-rule`).
- **Tấn công chậm, offline** (`slow-attack-v1`, `slow-attack-defence-v1/v2`):
  - một thao tác lạ mỗi cửa sổ còn được bắt 5,5 %;
  - chèn có hiểu biết về mô hình: 0/544.

  Ứng viên A(30 s, 5) chỉ dùng offline, chưa vào hệ thống. Riêng A thêm 0,055 đợt/replica-giờ trên đuôi normal của lượt 1128.
- **Chi phí theo mức tải** (`load-cost-v1`, 04/12): xem Phần I mục 9.5. Mức 24 req/s bão hoà, nên chưa kết luận chi phí có tăng theo tải hay không.

### B.3 Tạm dừng, chờ chủ đồ án mở lại

- Baseline STIDE, mô hình học sâu (LSTM, autoencoder) và Falco (`token-baseline-v2` và amendment 1). Pha development đã chạy; pha official chưa chấm.
- Đưa A(30 s, 5) vào hệ thống.
- Ứng dụng thứ hai. Mọi lượt live mới phải gộp nhiều mục tiêu và được đề xuất trước.
- Cập nhật bài báo theo hệ thống cuối (Phần III mục P.1).

### B.4 Lab

- **Cụm cũ** (.234–.239, kernel 6.8) đã xoá ngày 04/12. Mọi kết quả của đồ án đo trên cụm này. Dữ liệu ở lại trên NFS `.233`; bản sao lưu nằm trên host (Phần V mục 14).
- **Cụm mới** (master .234, worker .235–.237, kernel 7.0) dựng ngày 05–06/12. Nền tảng đã khôi phục ngày 06/12 (Phần V mục 12.2–12.3). MinIO chạy bằng image Chainguard (chủ đồ án chọn) và Velero sao lưu được từ cùng ngày.
- **Pulse trên cụm mới** (06/12): code đã trỏ sang worker mới; probe chạy trên kernel 7.0 và đạt proof ở cả 3 worker; node đã chuẩn bị. Resolver thấy đủ 21 workload. Còn lại: học lại mô hình, bắt đầu bằng một lượt thu normal 24 giờ, profile diurnal (chủ đồ án duyệt ngày 06/12; Phần V mục 13).
