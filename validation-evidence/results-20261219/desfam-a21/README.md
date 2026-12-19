# DeSFAM trên LID-DS 2021 development, amendment 21 (19/12/2026)

Cấu hình a15_full D1 (baseline DeSFAM đã chọn), lượt chạy tiếp 9 kịch bản trên cụm, unit `desfam-a21`, 18/12 16:39 đến
19/12 22:11. Xong 3 kịch bản, 6 kịch bản bị kernel giết vì hết RAM. Cùng 6 kịch bản của amendment 17: chấm được 9/15.

## Kết quả gộp

| Cách đọc | Kịch bản | Phát hiện | Báo nhầm | AUC |
|---|---|---|---|---|
| R1, luật tỉ lệ k 2 % | 9 | 326/329 | 1.369/2.038 (67 %) | |
| R2, ngưỡng gumbel | 7 | 96/256 | 14/1.598 | 0,723 |
| R2, ngưỡng riêng (T0) | 7 | 256/256 | 1.543/1.598 | 0,723 |
| R2, ngưỡng max | 7 | 130/256 | 58/1.598 | 0,723 |
| Pulse (gumbel), cùng 9 kịch bản | 9 | 328/329 | 2/2.038 | 0,996 |
| Pulse (gumbel), cùng 7 kịch bản | 7 | 255/256 | 2/1.598 | 0,996 |

McNemar R2 gumbel so với Pulse trên 7 kịch bản: 159 bản ghi tấn công chỉ Pulse bắt, 0 chỉ DeSFAM bắt. Kết quả 6 kịch bản
của amendment 17 không đổi.

Ba kịch bản mới, R1: CVE-2018-3760 37/37 với 104/221 báo nhầm; CVE-2017-7529 36/36 với 3/219; ZipSlip 35/35 với 227/228.

## R2 không xác định ở CVE-2017-7529 và CVE-2018-3760

Điểm R2 là A / T0 theo từng độ dài. Ở hai kịch bản này T0 của độ dài 5 bằng 0 (phân vị 99,5 của điểm trên nửa chọn là 0),
nên cửa sổ điểm 0 cho 0/0 = NaN: 251/255 và 258/258 bản ghi có điểm NaN, ngưỡng gumbel và max là NaN. Bảng trên bỏ hai kịch
bản này khỏi R2 (quyết định sau khi thấy lỗi, không đăng ký trước). Gộp nguyên như đăng ký
(`r2-9scenarios-as-registered-undefined.json`) ra 96/329, 14/2.038 và AUC 0,831, nhưng AUC đó không dùng được: bộ gộp đổi
NaN thành 0, tức xếp bản ghi normal xuống dưới. R1 so A với T0 trực tiếp nên không bị ảnh hưởng.

## Kịch bản không chạy xong

| Kịch bản | Máy | Dừng lúc (+07) | Nguyên nhân | RSS đỉnh | Tới bước |
|---|---|---|---|---|---|
| CVE-2019-5418 | .236 | 18/12 19:57 | chạm MemoryMax 26G | 27,2 GB | độ dài 10, vòng 1 |
| Juice-Shop | .235 | 18/12 20:08 | hết RAM toàn máy | 23,3 GB | độ dài 5, vòng 0 |
| EPS_CWE-434 | .236 | 19/12 07:37 | hết RAM toàn máy | 22,4 GB | độ dài 10, vòng 2 |
| CVE-2020-13942 | .235 | 19/12 08:24 | hết RAM toàn máy | 17,5 GB | chưa xong lần học đầu |
| CVE-2017-12635_6 | .236 | 19/12 08:34 | hết RAM toàn máy | 21,3 GB | chưa xong lần học đầu |
| CVE-2020-9484 | .234 | 19/12 21:48 | chạm MemoryMax 16G | 16,7 GB | xong ba vòng của cả ba độ dài |

Máy có 30 GB, không swap. Trên .235/.236 pod của cụm dùng phần còn lại nên DeSFAM không có đủ 26 GB như đã đặt. Thiếu 6
kịch bản nghiêng về phía kịch bản lớn, nên số gộp không đại diện cho cả 15.

Log: `/mnt/sentinel-pulse-archive/compare-1210/a17/logs/` (NFS qua .234), bản sao host `/home/tndat/Data/compare-gpu/a21/`.
