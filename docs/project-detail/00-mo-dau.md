# Sentinel Pulse: tài liệu chi tiết của đồ án

Hệ thống cuối, kết quả cuối, cụm hiện tại và các lệnh để dựng lại toàn bộ. Nội dung gồm:

- **Phần I. Tổng quan cho người mới:**
  - bài toán, mục đích và mọi khái niệm dùng trong đồ án;
  - ý tưởng lấy từ bài báo nào, và phần nào là của đồ án;
  - kiến trúc và mô hình, chi tiết tới công thức;
  - kết quả và giới hạn của hệ thống cuối.
- **Phần II. Toàn văn đồ án:** tóm tắt, từ viết tắt và tám chương, chuyển từ bản LaTeX (`thesis/chapters/*.tex`).
- **Phần III. Bài báo USENIX Security '27:** phần riêng của bài báo so với đồ án.
- **Phần IV. Mã nguồn:**
  - bản đồ mã nguồn (`sentinel_pulse/README.md`);
  - hướng dẫn đọc code tới từng hàm (`notes/CODE_READING_GUIDE.md`).
- **Phần V. Cụm, lệnh và dữ liệu:**
  - cụm hiện tại và các công nghệ chạy AIMS;
  - các lệnh, theo thứ tự: dựng cụm → cài từng công nghệ → kiểm tra → chạy Pulse → lấy kết quả;
  - dữ liệu, bản sao lưu và cấu trúc repo.
- **Phụ lục:**
  - biên nhận của lượt live cuối;
  - trạng thái và các quyết định đang áp dụng.

Người mới nên đọc theo thứ tự: Phần I → Phần II (chương 4–6) → Phần IV → các phần còn lại.

**Nguồn.** Mọi con số lấy từ biên nhận trong `validation-evidence/` hoặc từ bản LaTeX của đồ án. Mỗi mục ghi file nguồn để kiểm lại. Kết quả của hệ thống được đo trên cụm cũ, nay đã xoá (04/12/2026). Cụm hiện tại dựng ngày 05–06/12 và khôi phục nền tảng ngày 06/12 (Phần V).

**Bí mật.** Mật khẩu, token và khoá không ghi trong tài liệu này. Lệnh cần mật khẩu ghi `<mật khẩu lab>`.
