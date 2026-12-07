# Biên nhận lượt thu normal trên cụm mới `pulse-token-capture-diurnal-newcluster-1206`

Protocol `sentinel_pulse/protocol/new-cluster-normal-capture-v1.json` (đăng ký 06/12 14:51 +07). Kiểm bằng
`scripts/analysis/capture_checks.py` ngày 07/12 15:15 (+07), trong unit `capture-checks-1206` (MemoryMax 2G) trên .234;
kết quả đầy đủ: `capture-checks.json`.

- **Lượt:** span `[selection_start, +86 400 s]` = `[1796543873.79, 1796630273.79]` (06/12 14:57:53 → 07/12 14:57:53 +07);
  code `e89ad5a8af6dc9b0d8d87a2057c4842c2e57f184` (snapshot `runtime-e89ad5a-20261206`); `CONFIG.json` sha256 bắt đầu
  `023fea8e50f2f42f`; probe `/home/dat/pulse-tokens-prog-efdf8c9` (token `grams`); diurnal seed 43873.
- **Q1 độ phủ: đạt.** Cả 21 workload có cửa sổ trong 1.437/1.437 khối 60 s (100 %); không khối thiếu nên không có khối
  khởi động lại pod nào phải tách. Q1 dùng các khối đủ 60 s trước khi worker sớm nhất hết dữ liệu.
- **Q2 worker: đạt, không loại khoảng nào.** Ba worker `completed_capture`, mỗi worker 86 400 s, 48 segment,
  172 848–172 849 frame (2 frame mỗi giây), 0 issue, unit không restart. Mỗi worker có 47 khoảng hở 13–16,5 s giữa
  hai cửa sổ liên tiếp; chúng trùng đúng 47 lần chuyển segment (niêm phong segment 30 phút), dưới một khối 60 s.
- **Q3 chế độ tải** (giờ trong span, so với kế hoạch một ngày; 19 pha đều `applied`, rc 0):

  | Chế độ | Giờ | Kế hoạch |
  |---|---|---|
  | night | 6,23 | 5,9 |
  | steady | 6,42 | 6,5 |
  | peak | 5,46 | 5,4 |
  | toolmix | 2,65 | 2,9 |
  | recovery | 2,67 | 2,7 |
  | burst | 0,56 | 0,6 |

- **Q4 lệnh vận hành:** 142 lần thử (protocol: khoảng 144), 127 thành công. `find` 26/31, `grep` 24/27, `sleep` 26/28,
  `stat` 20/22, `wc` 31/34. Cả 15 lần lỗi rơi vào container không có công cụ đó trong image (`istio-proxy`, `sidecar`,
  `minio`).
- **Fit:** train `[1796543873.79, 1796612993.79]` (80 % đầu), validation `[1796612993.79, 1796630273.79]` (20 % cuối);
  thư mục `/mnt/sentinel-pulse-archive/pulse-fit-newcluster-1207`, bắt đầu 07/12 15:23 (+07).
