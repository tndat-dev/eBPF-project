# Phần III. Trạng thái và các quyết định đang áp dụng (06/12/2026)

Chỉ giữ những gì còn hiệu lực.

## 15. Hệ thống cuối và phạm vi

- **Hệ thống cuối:** workload model + split scoring (exec-session model cho luồng session) + noisy-workload threshold:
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

  Mọi kỳ vọng được đăng ký trước bằng protocol JSON.

## 16. Việc đã xong sau lượt cuối

- **RCA theo luồng** (02–03/12). Lượt `pulse-live-rca-ring-1202` không đạt: 53/69 case ở peak và burst thiếu binary tấn công. Sau ba bước sửa đăng ký trước, lượt `pulse-live-rca-stream-1203` đạt:
  - 0/32 case ở peak và burst thiếu binary tấn công;
  - sự kiện exec, fork của Tetragon tới RCA trễ p95 0,12 s;
  - đường cảnh báo vẫn bắt 44/44 tấn công fixture.

  Hai mức cảnh báo đã áp và diễn tập đạt.
- **Luật exec** (`exec-rule-baseline-v1`, 03/12):
  - kết quả: 306/311 tấn công, control 0, gánh 0, so với 311/311 của hệ thống cuối;
  - điều kiện đăng ký "kém không quá 1 điểm" không đạt, vì luật kém 1,6 điểm;
  - đã đưa vào đồ án và bài báo.
- **Tấn công chậm, offline** (`slow-attack-v1`, `slow-attack-defence-v1/v2`):
  - một thao tác lạ mỗi cửa sổ còn được bắt 5,5 %;
  - chèn có hiểu biết về mô hình: 0/544.

  Một ứng viên phòng thủ (điểm lấy trung bình 5 độ bất ngờ lớn nhất trên các 4-gram khác nhau trong 30 s gần nhất, thay vì một cửa sổ 0,5 s) chỉ dùng offline, chưa vào hệ thống. Riêng nó thêm 0,055 đợt/replica-giờ trên đuôi normal của lượt 1128.
- **Chi phí theo mức tải** (`load-cost-v1`, 04/12): xem Phần I mục 9.5. Mức 24 req/s bão hoà, nên chưa kết luận chi phí có tăng theo tải hay không.

## 17. Tạm dừng, chờ chủ đồ án mở lại

- So sánh với các baseline khác (STIDE, mô hình học sâu, Falco). Pha development đã chạy; pha official chưa chấm.
- Đưa phòng thủ tấn công chậm vào hệ thống.
- Ứng dụng thứ hai. Mọi lượt live mới phải gộp nhiều mục tiêu và được đề xuất trước.
- Cập nhật bài báo theo hệ thống cuối.

## 18. Lab

- **Cụm cũ** (.234–.239, kernel 6.8) đã xoá ngày 04/12. Mọi kết quả của đồ án đo trên cụm này. Dữ liệu ở lại trên NFS `.233`; bản sao lưu nằm trên host (Phần II mục 14).
- **Cụm mới** (master .234, worker .235–.237, kernel 7.0) dựng ngày 05–06/12. Nền tảng đã khôi phục ngày 06/12 (Phần II mục 12.2–12.3). MinIO chạy bằng image Chainguard (chủ đồ án chọn) và Velero sao lưu được từ cùng ngày.
- **Pulse trên cụm mới** (06/12): code đã trỏ sang worker mới; probe chạy trên kernel 7.0 và đạt proof ở cả 3 worker; resolver thấy đủ 21 workload. Lượt thu normal 24 giờ diurnal chạy từ 06/12 14:57 tới 07/12 14:57 (+07); sau đó fit mô hình cho cụm mới (Phần II mục 13).
