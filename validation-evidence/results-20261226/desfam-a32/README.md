# DeSFAM (cấu hình baseline) trên LID-DS 2021 development, đủ 15 kịch bản (amendment 26 và 32)

Min–max, cửa sổ 5/10/15 chung một ngưỡng, α 0,25, T0 từ lỗi VAE, EMA phương trình 3, luật tỉ lệ k 2 %. Unit
`compare-a26` trên .234–.237, 22/12 đến 25/12 15:43. Không kịch bản nào thiếu.

## Kết quả gộp

| | DeSFAM | DeSFAM, ngưỡng từ sàn | Pulse |
|---|---|---|---|
| Bắt được | 157/544 (28,9 %) | 157/544 | 529/544 (97,2 %) |
| Báo nhầm | 28/3.403 (0,82 %) | 27/3.403 | 5/3.403 (0,15 %) |
| Precision | 0,849 | 0,853 | 0,991 |
| F1 | 0,431 | 0,431 | 0,981 |
| Accuracy | 0,895 | 0,895 | 0,995 |
| Độ chính xác cân bằng | 0,640 | 0,640 | 0,986 |
| AUC bản ghi | 0,731 | 0,733 | 0,991 |

McNemar so với Pulse: 372 bản ghi tấn công chỉ Pulse bắt, 0 chỉ DeSFAM (p_holm 4·10⁻¹¹²); báo nhầm 5 chỉ Pulse, 28 chỉ DeSFAM (p_holm 7·10⁻⁵).

Cách đọc phụ (ngưỡng của protocol trên điểm cửa sổ): gumbel 3/544, 2/3.403 báo nhầm; max 107/544, 82/3.403; ngưỡng riêng max(T0; 0,5) 535/544, 3.169/3.403; AUC 0,547. Không ngưỡng nào ở đây tốt hơn luật tỉ lệ.

Độ trễ từ lúc khai thác tới lúc luật tỉ lệ đủ điều kiện báo: p50 0,03 giây, p95 2,3 giây trên các bản ghi bắt được (Pulse 0,39 và 1,6 giây). DeSFAM chỉ tính trên 157 bản ghi, Pulse trên 529, nên không so trực tiếp được.

## Từng kịch bản

| Kịch bản | DeSFAM bắt | DeSFAM báo nhầm | AUC | Pulse bắt | Pulse báo nhầm | AUC |
|---|---|---|---|---|---|---|
| Bruteforce_CWE-307 | 1/42 | 1/230 | 0,698 | 42/42 | 0 | 1,000 |
| CVE-2012-2122 | 36/36 | 12/229 | 1,000 | 36/36 | 0 | 1,000 |
| CVE-2014-0160 | 7/36 | 9/227 | 0,595 | 36/36 | 0 | 1,000 |
| CVE-2017-12635_6 | 36/36 | 0/226 | 1,000 | 36/36 | 0 | 1,000 |
| CVE-2017-7529 | 35/36 | 0/219 | 1,000 | 36/36 | 0 | 1,000 |
| CVE-2018-3760 | 0/37 | 0/221 | 0,574 | 37/37 | 0 | 1,000 |
| CVE-2019-5418 | 7/36 | 2/228 | 0,469 | 36/36 | 0 | 1,000 |
| CVE-2020-13942 | 0/35 | 0/227 | 0,052 | 34/35 | 0 | 0,998 |
| CVE-2020-23839 | 10/36 | 0/228 | 0,978 | 36/36 | 1 | 0,996 |
| CVE-2020-9484 | 5/36 | 0/228 | 0,980 | 36/36 | 1 | 1,000 |
| CWE-89-SQL-injection | 0/36 | 1/228 | 0,527 | 36/36 | 0 | 1,000 |
| EPS_CWE-434 | 5/36 | 0/228 | 0,979 | 36/36 | 1 | 1,000 |
| Juice-Shop | 8/36 | 1/228 | 0,809 | 23/36 | 1 | 0,942 |
| PHP_CWE-434 | 7/35 | 2/228 | 0,975 | 35/35 | 0 | 1,000 |
| ZipSlip | 0/35 | 0/228 | 0,819 | 34/35 | 1 | 1,000 |

## Những điểm phải nêu khi dùng số này

- **DeSFAM được dựng lại theo bài, không tái lập được số công bố.** Trên DongTing, 675/1.529 chuỗi bắt được và 84/140 báo nhầm chỉ có vì ngưỡng khởi đầu T0 = 0,009 thấp hơn sàn 0,5; bắt đầu từ sàn thì F1 còn 0,672.
- **Trên LID-DS, chỗ khởi đầu của ngưỡng gần như không ảnh hưởng:** bắt đầu từ sàn chỉ bớt một báo nhầm, vì bản ghi dài hơn nhiều so với chuỗi của DongTing.
- **Luật 2 % bỏ sót nhiều ở kịch bản mà điểm vẫn tách được:** CVE-2020-23839, CVE-2020-9484, EPS_CWE-434 và PHP_CWE-434 có AUC 0,975–0,980 nhưng chỉ bắt 27/143, vì tỉ lệ cửa sổ bị cờ của phần lớn bản ghi tấn công dưới 2 %. CVE-2020-13942 có AUC 0,052: bản ghi bình thường có tỉ lệ cờ cao hơn bản ghi tấn công.
- **38/157 bản ghi bắt được đã đạt tỉ lệ 2 % từ trước lúc khai thác,** nên không chắc cảnh báo đó do tấn công.
- **CVE-2019-5418: mô hình độ dài 5 và 10 phân kỳ,** chỉ độ dài 15 còn đóng góp cờ. Bỏ kịch bản này: 150/508, 26/3.175, F1 0,439.
- **Phần development có lợi cho Pulse:** cấu hình Pulse được chọn trên chính phần này. DeSFAM không dùng nhãn LID-DS, nhưng cấu hình của nó được chọn bằng nhãn test DongTing.

## File

- `r1-15scenarios.json`: `desfam_lidds_a26.py pool`.
- `r2-15scenarios.json`: `compare_detectors.py pool`.
- `vs-pulse-15scenarios.json`: `compare_with_pulse.py` (có `desfam_floor`; số cờ dựng lại từ điểm đã lưu trùng shard ở mọi bản ghi).
- Shard và điểm: `/mnt/sentinel-pulse-archive/compare-1210/a26/lidds2021/development/desfam-a26/` (NFS qua .234).
