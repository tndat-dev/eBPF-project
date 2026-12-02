# validation-evidence — biên nhận và kết quả thí nghiệm

Chỉ giữ evidence của thế hệ thí nghiệm hiện hành. Dữ liệu thô lớn nằm trên NFS
của cụm (`/mnt/sentinel-pulse-archive`); ở đây là biên nhận, checksum, bảng kết quả
và mẫu nhỏ. Không sửa nội dung đã niêm phong; nếu cần sửa báo cáo, ghi file mới.

| Thư mục | Nội dung |
|---|---|
| `results-20261029/lidds/` | LID-DS 2021 chấm bằng mô hình đếm (1.154/1.815, đồ án trích) |
| `results-20261101/lidds-v4/` | inventory cảnh báo (split, phần development/official, thời điểm exploit) mà mọi bộ chấm token dùng |
| `results-20261031/dl-baseline-smoke/`, `results-20261102/dl-baseline-partial/` | baseline học sâu trên LID-DS, tạm dừng từ 02/11 |
| `results-20261105/` trở đi | Mô hình token: so bảng chữ, chi phí probe, LID-DS, các lượt live v4–t3, LID-DS 2019, vòng burst, lượt cuối và RCA |

Evidence của các thế hệ đã gỡ code (AIMS/v8, lifecycle R9/R10, projected
counter/pressure, recovery coordinator, soak inspection 06–07/10…) đã được gỡ
khỏi nhánh ngày 18/10; tra lại bằng tag `archive/pre-refactor-20261018`. Dữ liệu thô của các
thế hệ đó (pulse500, projected, canary 08–10/2026; 642 file, 1,3 GB, chưa từng nằm trong git) chỉ còn trên NFS:
`/mnt/sentinel-pulse-archive/host-evidence-pre-refactor-20261023/`, kèm `SHA256SUMS` (chuyển và kiểm 24/10).
