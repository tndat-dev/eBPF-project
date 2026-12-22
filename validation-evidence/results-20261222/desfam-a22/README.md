# DeSFAM trên LID-DS 2021 development, đủ 15 kịch bản (amendment 22, 22/12/2026)

Cấu hình a15_full D1 (baseline DeSFAM). Sáu kịch bản hết RAM ở amendment 21 chạy lại với cụm đã tắt và bản DeSFAM tiết
kiệm RAM (`baselines/desfam/lean.py`): chỉ đổi cách lưu dữ liệu, chạy lại CVE-2017-7529 và CVE-2014-0160 trùng từng bit
với shard cũ (281 và 293 mảng điểm). Unit `desfam-a22` trên .234–.237, 19/12 23:44 (chạy lại 20/12 00:07) đến 21/12
12:36. Không lần nào hết RAM. Cùng 9 kịch bản của amendment 17 và 21: chấm đủ 15/15.

## Kết quả gộp

| Cách đọc | Kịch bản | Phát hiện | Báo nhầm | AUC |
|---|---|---|---|---|
| R1, luật tỉ lệ k 2 % | 15 | 448/544 (82 %) | 1.914/3.403 (56 %) | |
| R1, bỏ CVE-2019-5418 (mô hình hỏng) | 14 | 448/508 | 1.914/3.175 | |
| R2, ngưỡng gumbel | 9 | 96/327 | 33/2.053 | 0,668 |
| R2, ngưỡng riêng (T0) | 9 | 327/327 | 1.997/2.053 | 0,668 |
| R2, ngưỡng max | 9 | 130/327 | 59/2.053 | 0,668 |
| Pulse (gumbel), cùng 15 kịch bản | 15 | 529/544 | 5/3.403 | 0,991 |
| Pulse (gumbel), cùng 9 kịch bản | 9 | 325/327 | 3/2.053 | 0,992 |

McNemar R2 gumbel so với Pulse trên 9 kịch bản: 229 bản ghi tấn công chỉ Pulse bắt, 0 chỉ DeSFAM (p_holm 7·10⁻⁶⁹);
báo nhầm 3 chỉ Pulse, 33 chỉ DeSFAM (p_holm 4,5·10⁻⁷). Ở 12 báo nhầm DeSFAM bắt 47/327, ở 34 báo nhầm 100/327; không có
điểm nào ở 3 hoặc 5 báo nhầm.

## Từng kịch bản (R1)

| Kịch bản | Phát hiện | Báo nhầm | Đợt |
|---|---|---|---|
| Bruteforce_CWE-307 | 42/42 | 144/230 | 17 |
| CVE-2012-2122 | 36/36 | 164/229 | 17 |
| CVE-2014-0160 | 33/36 | 140/227 | 17 |
| CVE-2017-12635_6 | 36/36 | 171/226 | 22 |
| CVE-2017-7529 | 36/36 | 3/219 | 21 |
| CVE-2018-3760 | 37/37 | 104/221 | 21 |
| CVE-2019-5418 | 0/36 | 0/228 | 22 |
| CVE-2020-13942 | 9/35 | 118/227 | 22 |
| CVE-2020-23839 | 36/36 | 205/228 | 17 |
| CVE-2020-9484 | 28/36 | 1/228 | 22 |
| CWE-89-SQL-injection | 36/36 | 164/228 | 17 |
| EPS_CWE-434 | 34/36 | 227/228 | 22 |
| Juice-Shop | 15/36 | 28/228 | 22 |
| PHP_CWE-434 | 35/35 | 218/228 | 17 |
| ZipSlip | 35/35 | 227/228 | 21 |

## Những điểm phải nêu khi dùng số này

- **CVE-2019-5418: mô hình hỏng.** VAE phân kỳ ngay epoch đầu ở cả ba độ dài, trọng số thành NaN, nên T0 = NaN và
  DeSFAM không báo gì (0/36, 0/228). Mã gốc ở amendment 21 cũng NaN ở cùng các vòng. Không sửa (không có trong
  protocol); R1 báo cả có và không có kịch bản này.
- **R2 chỉ trên 9 kịch bản.** Sáu kịch bản có T0 của độ dài 5 bằng 0 hoặc NaN (CVE-2017-7529, CVE-2018-3760,
  CVE-2017-12635_6, CVE-2020-9484, Juice-Shop, CVE-2019-5418), điểm A / T0 không xác định. Quy tắc bỏ chúng chọn sau khi
  thấy hai kịch bản đầu, đăng ký ở amendment 22 trước khi có điểm của sáu kịch bản sau.
  `r2-15scenarios-as-registered-undefined.json` gộp nguyên cả 15 (AUC 0,814 ở đó không dùng được vì NaN thành 0).
- **Hết RAM ở amendment 21** không chỉ do pod của cụm: VMware balloon rút tới 11,9 GB của máy ảo (đo 20/12 00:05).
- Mã chạy được đổi một lần khi còn đang nạp (20/12 00:07, gộp chuỗi tên syscall), ghi muộn vào amendment 22.

## Chi phí

| Kịch bản | Học (giờ, 3 độ dài song song) | Chấm (giờ) | RSS lớn nhất một tiến trình |
|---|---|---|---|
| CVE-2019-5418 | 5,4 | 1,7 | 7,5 GB |
| Juice-Shop | 7,8 | 1,5 | 8,9 GB |
| CVE-2020-9484 | 8,8 | 1,7 | 4,6 GB |
| CVE-2017-12635_6 | 11,5 | 4,1 | 17,7 GB |
| CVE-2020-13942 | 17,4 | 3,3 | 13,1 GB |
| EPS_CWE-434 | 25,0 | 3,9 | 6,0 GB |

Shard và điểm: `/mnt/sentinel-pulse-archive/compare-1210/a22/lidds2021/development/desfam-a17/` (NFS qua .234), log
`/mnt/sentinel-pulse-archive/compare-1210/a22/logs/`; gộp trên host `/home/tndat/Data/compare-gpu/a21/pool15` và `pool9r2`.
