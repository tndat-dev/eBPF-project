# Danh mục tài liệu

## Trạng thái và nhật ký

1. [notes/STATE.md](notes/STATE.md) — trạng thái hiện tại (quyết định, kết quả mới nhất, dữ liệu, việc tiếp); [notes/WORKLOG.md](notes/WORKLOG.md) — nhật ký từng bước từ 07/11.
2. Bốn file trạng thái cũ (Pulse, syscall, RCA, rule) (xoá ngày 07/11; toàn văn trong git: `git show 8b1bc44:<tên file>`).
0. [docs/PROJECT_DETAIL.docx](docs/PROJECT_DETAIL.docx) — tài liệu chi tiết duy nhất cho người mới (06/12), chỉ hệ thống cuối và dữ liệu mới nhất, gọi các thành phần bằng tên dễ hiểu (workload model, split scoring, exec-session model, noisy-workload threshold), không nhắc mô hình cũ và đường dẫn code trong văn xuôi. Gồm: Phần I tổng quan (khái niệm, nguồn ý tưởng, kiến trúc, công thức, kết quả hệ thống cuối); Phần II cụm hiện tại, tech stack, mọi lệnh từ dựng cụm → khôi phục nền tảng → kiểm tra → Pulse, Pulse trên cụm mới, dữ liệu; Phần III trạng thái hiện hành. Đồ án và bài báo đọc ở bản gốc (`thesis/main.pdf`, `paper/`). Dựng lại: `python3 docs/project-detail/build_project_detail.py` (nguồn ở [docs/project-detail/](docs/project-detail/)). Script khôi phục nền tảng cụm mới theo thứ tự: [testbed/cluster-restore/](testbed/cluster-restore/). Báo cáo dựng lại cụm mới: [CLUSTER_REBUILD_REPORT.md](CLUSTER_REBUILD_REPORT.md); các lệnh đã chạy khi dựng: [docs/CLUSTER_REBUILD_COMMANDS.md](docs/CLUSTER_REBUILD_COMMANDS.md).
0. [docs/PROJECT_OVERVIEW.md](docs/PROJECT_OVERVIEW.md) — bản markdown tổng quan (06/12), bản cũ hơn của Phần I trong PROJECT_DETAIL.docx (còn dùng ký hiệu cũ): bài toán, mục đích, RQ; giải thích mọi khái niệm (probe, proof probe, capture, live, campaign, control idle, binary vô hại, gánh cảnh báo, diurnal, S1a, A6…); ý tưởng lấy từ bài báo nào; kiến trúc và công thức mô hình; dữ liệu; lịch sử các lượt và kết quả; công nghệ deploy AIMS; các lệnh từ dựng cụm cũ tới kết quả cuối; cụm mới (chưa cập nhật). Báo cáo dựng lại cụm mới: [CLUSTER_REBUILD_REPORT.md](CLUSTER_REBUILD_REPORT.md); các lệnh đã chạy khi dựng, theo thứ tự: [docs/CLUSTER_REBUILD_COMMANDS.md](docs/CLUSTER_REBUILD_COMMANDS.md).
7. [README.md](README.md) gốc — hướng dẫn đọc repo: thứ tự đọc, cách đánh số mục, từ con số trong báo cáo tới biên nhận, script và luật đăng ký trước; những gì không nằm trong git.
7b. [notes/CODE_READING_GUIDE.md](notes/CODE_READING_GUIDE.md) — **đường đọc code** (viết lại 02/12, thêm luồng gọi và bảng mô tả từng hàm 03/12): theo một syscall từ kernel tới người trực, khái niệm then chốt, bản đồ thư mục, script theo câu hỏi, cách đọc kết quả, và bài thực hành truy một cảnh báo.
8. [references/README.md](references/README.md) — danh mục bài báo và nguồn đã trích (`catalog.json`, SHA-256 của bản PDF đã tải).
   [references/KNOWLEDGE_SYNTHESIS.md](references/KNOWLEDGE_SYNTHESIS.md) — tri thức tổng hợp từ 70 bài theo chủ đề luận văn (CUSUM, conformal, gộp p-value/FDR, HIDS syscall, mô hình, provenance/RCA, eBPF, phương pháp đánh giá): bảo đảm lý thuyết, số liệu tác giả báo cáo, chỗ đồ án dùng, câu được nói và giới hạn.
9. README trong từng thư mục (`sentinel_pulse/`, `testbed/`, `validation-evidence/` và các thư mục `results-*`) — hướng dẫn code và nguồn gốc biên nhận, không phải báo cáo tiến độ.
10. [docs/AUDIT.md](docs/AUDIT.md) — rà soát số liệu (25/10, mở rộng 29/10): số chủ chốt của báo cáo và luận văn tính lại từ biên nhận
   (`scripts/audit/headline_numbers.py`, chạy trong bộ test) và số trích từ tài liệu so với PDF (`scripts/audit/literature_numbers.py`).

## Luận văn

- [thesis/](thesis/README.md) — luận văn bằng LaTeX (từ 29/10; build: `cd thesis && tectonic main.tex`, PDF không đưa vào git).
  8 chương, tài liệu tham khảo sinh từ `references/catalog.json`, hình lấy từ `docs/architecture/export/`. Số liệu lấy từ biên nhận.
  Bản nháp trên Claude Docs trước đó đã ngừng cập nhật.

## Báo cáo buổi họp (bản chụp tại ngày họp, không cập nhật)

- 16/10: `docs/Bao_cao_Sentinel_Pulse.docx`, `docs/Bao_cao_Thi_nghiem_Syscall_Feature.docx`, `docs/Bao_cao_RCA.docx`,
  `docs/Slide-runtime_security(16_10).pptx`.
- 23/10: `docs/Bao_cao_tien_do_16_10-23_10.docx` (tiến độ 16/10–23/10 của cả 3 thí nghiệm và phần rule, cùng định dạng
  với báo cáo 16/10; có chỉnh sửa của chủ đồ án; 5 hình: 4 hình từ `docs/figures` bản không CI và cây RCA ví dụ) và
  `docs/Slide-runtime_security(23_10).pptx` (19 slide, không có hình). Số liệu lấy từ 4 báo cáo hiện hành lúc 23/10 04:20;
  lượt xác nhận `pulse-stable-confirm` khi đó đang chạy.
- 30/10: `docs/Bao_cao_tien_do_23_10-30_10.docx` (21 trang, cùng mẫu với báo cáo 23/10; nội dung đi theo bản luận văn `thesis/`: bài toán, thiết kế, đánh giá theo 6 câu hỏi nghiên cứu, mục "Đọc đúng các con số" trả lời câu hỏi về overfitting, độ phủ 5 kịch bản, 5 chế độ tải, ADFA-LD, binary vô hại 89,5%, precision 1:1; hướng giảm gắn cờ binary vô hại theo nghiên cứu 30/10) và `docs/Slide-runtime_security(30_10).pptx` (19 slide). Số liệu lấy từ 4 báo cáo hiện hành và biên nhận lúc 30/10 01:40; lượt `pulse-live-recal-confirm` khi đó đang chạy.
- 06/11: `docs/Bao_cao_tien_do_30_10-06_11.docx` (18 trang) và `docs/Slide-runtime_security(06_11).pptx` (17 slide, bản chủ đồ án đã rút gọn, thêm 3 slide so sánh ML stable cũ với `lidds-ml-v2`, đóng góp từng bước và cách n-gram hoạt động, có nguồn), cùng mẫu các buổi trước, không ghi CI, không có biểu đồ số liệu (theo yêu cầu 06/11); slide 19 là sơ đồ kiến trúc: đổi hướng sang ML, `lidds-ml-v2`, calibration tự làm mới, RCA, bỏ cổng replica, rào cản ở probe. Số liệu đến 06/11 00:10; chưa có kết quả bảng chữ token, LSTM lớn, biến thể token.
- 13/11: `docs/Bao_cao_tien_do_06_11-13_11.docx` (28 trang, sửa trên bản chủ đồ án đã chỉnh) và `docs/Slide-runtime_security(13_11).pptx` (31 slide), cùng mẫu buổi 06/11, không ghi CI: giải thích kỹ mô hình ML (sáu bước, công thức, ba ví dụ thật), hình kiến trúc và hình probe eBPF, bảng điểm gắn probe, select1f/probe1f, sự kiện và 4-gram cùng số đo tải, file code của từng phần, kiểm từng lựa chọn, nghiên cứu điểm yếu 12–13/11 (`ml-final-study-v1`), kết quả, tiến độ. Cách dựng: `docs/meetings/2026-11-13/`.
- 04/12: `docs/Bao_cao_tien_do_04_12.docx` (13 trang, chủ đồ án xoá ngày 06/12) và `docs/Slide-runtime_security(04_12).pptx` (22 slide): kiến trúc hệ thống (4 hình draw.io), toàn bộ kết quả cuối (LID-DS 2021, CB-DS, LID-DS 2019, lựa chọn thiết kế, lượt live cuối `pulse-live-diurnal-final-1128`, process vô hại và các luật đã thử, luật exec, chi phí, cảnh báo và RCA, tấn công chậm offline), giới hạn và việc tiếp theo; không CI, không biểu đồ số liệu, mỗi phần ghi file code. Số liệu lấy từ `thesis/` lúc 04/12 01:30. Cách dựng: `docs/meetings/2026-12-04/`.
- Báo cáo docx và slide **không ghi CI** (khoảng tin cậy, bootstrap); CI đầy đủ nằm trong biên nhận và bản LaTeX (quyết định 23/10,
  áp dụng cả cho các báo cáo docx 16/10).

## Bằng chứng

`validation-evidence/` chứa biên nhận, checksum và kết quả nhỏ của từng lượt chạy
(`results-<ngày>/`; biên nhận tháng 10 của hệ thống cũ đã gỡ, xem `validation-evidence/REMOVED_CODE.md`). Không sửa file đã niêm phong để chỉnh báo cáo;
dữ liệu lớn nằm trên NFS của cụm (`/mnt/sentinel-pulse-archive`).
