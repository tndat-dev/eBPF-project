## 9. Kết quả của hệ thống cuối

Hệ thống cuối: mô hình token **t3** cho từng workload, nhánh session **S1a** và điều chỉnh **A6**. Mô hình lấy từ fit `pulse-live-burst-fit-1128`, probe từ build `pulse-tokens-prog-bee57bf`. Mọi số dưới đây đo trên cụm cũ (sáu VM, kernel 6.8, đã xoá ngày 04/12/2026). Biên nhận nằm trong `validation-evidence/`.

### 9.1 RQ1: exploit thật trên dataset công khai

**LID-DS 2021 official** (`thesis/chapters/evaluation.tex`, bảng `tab:lidds-ml`):

| Chỉ số | Kỳ vọng | t3 (hệ thống cuối) |
|---|---|---|
| Recall | ≥ 95 % | **97,25 %** (1.236/1.271) |
| Bản ghi normal bị báo nhầm | báo kèm | **0,19 %** (15/7.938) |
| Precision theo tỉ lệ dataset | ≥ 95 % | **98,8 %** |
| Độ trễ p50 / p95 | p95 ≤ 3 s | 0,40 s / **1,54 s** |

Ma trận nhầm lẫn của t3 trên official:

| | Báo | Không báo |
|---|---|---|
| Bản ghi tấn công | TP 1.236 | FN 35 |
| Bản ghi normal | FP 15 | TN 7.923 |

- 13/15 kịch bản đạt 100 %; ZipSlip 81/83; Juice-Shop 52/85 (61,2 %).
- 28 trong 33 bản ghi Juice-Shop bị lọt không để lại dấu vết ở bất kỳ tín hiệu nào đã thử. Vì vậy trần của các tín hiệu đó là 97,8 %.
- So với số đã công bố: tác giả dataset báo STIDE đạt tỉ lệ phát hiện trung bình theo kịch bản 0,59. Tính cùng cách, mô hình token đạt 0,97.
- Tỉ lệ nền: giữ nguyên recall và tỉ lệ báo nhầm của t3, precision còn 83,9 % khi tấn công chiếm 1 % số bản ghi, và 34,0 % khi chiếm 0,1 %.

**Hai dataset khác:**
- **CB-DS:** bắt 891/891 bản ghi tấn công; 3/1.410 bản ghi normal bị báo nhầm (0,21 %).
- **LID-DS 2019** (t3, chấm một lần trên 70 % dữ liệu):
  - 817/841 (97,15 %) với dung sai nhãn 1 s, và 582/841 khi không có dung sai;
  - 0,46 % báo nhầm;
  - p95 10,95 s, không đạt mức 3 s.

### 9.2 RQ2: những lựa chọn thiết kế được giữ

- **Cỡ đọc/ghi lúc syscall trả về** mang nhiều thông tin nhất. Bỏ nó thì mất 37/544 bản ghi tấn công của tập development.
- **Chỉ cần 5 trong 39 syscall có hook.** Trên official, tập 5 syscall cho cùng 1.238 phát hiện, với 17 thay vì 26 báo nhầm.
- **Ngưỡng Gumbel.** Gumbel không khớp đúng như một phân bố. Dù vậy, nó là quy tắc ngưỡng tốt nhất trong các quy tắc chỉ dùng dữ liệu normal đã thử.
- **Mô hình hơn luật đếm 4-gram chưa thấy** khi ngân sách báo nhầm thấp. Với 6 báo nhầm, mô hình bắt 530 bản ghi và luật đếm bắt 444.
- **Không thêm nhánh tần suất**, vì nó không thêm phát hiện nào mà chỉ thêm báo nhầm.

### 9.3 Lượt live cuối `pulse-live-diurnal-final-1128`

- **Thời gian:** 28/11 17:23 → 30/11 19:23 (+07), tức 180.000 s.
- **Protocol:** `pulse-live-diurnal-final-v1`.
- **Cấu hình:** S1a + A6, fit `pulse-live-burst-fit-1128`, probe `pulse-tokens-prog-bee57bf`, snapshot `runtime-da78519-20261128`; tải diurnal suốt lượt.
- **Biên nhận:** `validation-evidence/results-20261201/pulse-live-diurnal-final-1128/README.md`.

| Giả thuyết | Kết quả |
|---|---|
| H0 tập chính | 311/311; control 0/311; precision 100 %; p95 0,48 s |
| H3 PAD 300 | 104/104 |
| H7 tốc độ chậm | 0,1 lần/s: 105/105; 0,5 lần/s: 103/103 |
| H8 bật–tắt 10 s | 103/103 (control 1/103) |
| H9 recall theo chế độ tải | 100 % ở night 100/100, peak 67/67, steady 60/60, recovery 43/43, toolmix 35/35. Burst 6/6, dưới 30 trial nên không xét |
| H10 gánh theo chế độ | Gộp 0,350; cao nhất ở burst 0,72 (gấp 2,07 lần), dưới mức 3 lần |

Mọi tốc độ gộp lại:

| Tập | Bị báo |
|---|---|
| Tấn công fixture | 728/728 |
| Control idle | 0/728 |
| LOTL | 695/728 (95,5 %) |
| Event-generator | 546/550 |
| Binary vô hại | 728/728 |
| Lệnh quản trị | 490/662 |

Sức khoẻ của lượt:
- mỗi worker chạy đủ 180.000 s;
- `insert_fail` = 0, tức map không đầy;
- 23,7 triệu cửa sổ được chấm, p95 0,32 s tính từ lúc cửa sổ đóng;
- 945/945 cặp trial chạy hết, không cặp nào dừng giữa chừng.

### 9.4 RQ4: process vô hại mới

- **Binary vô hại hầu như luôn bị gắn cờ:** 728/728 ở lượt cuối. Lệnh quản trị bị gắn cờ 490/662 (74 %).
- **Nguyên nhân** có hai phần:
  - đợt syscall dựng process lúc khởi chạy (`mprotect`, `prlimit64`, `arch_prctl`, `brk`, `seccomp`, `setuid`…);
  - chính vòng lặp `getpid`/`clock_nanosleep` của binary, chưa từng xuất hiện trong normal.
- **Chỉ xét phần native:** lệnh quản trị 0/662 và binary vô hại 0/728. Nhưng tấn công cũng 0/728, vì tấn công vào qua exec nên thuộc luồng session.
- **Luật tên chương trình trong phiên exec** (`exec-rule-baseline-v1`, không đưa vào hệ thống), đo trên tập chính:

| | Đường cảnh báo (S1a + A6) | E1 (chương trình workload chưa học) | E0 (mọi phiên exec) |
|---|---|---|---|
| Tấn công | 311/311 | 306/311 | 311/311 |
| Control idle | 0/311 | 0/311 | 191/311 |
| Lệnh quản trị | 209/282 | 156/282 | 282/282 |
| Gánh | 0,349 | 0 | 1,44 |

Vì vậy recall trên cụm chỉ là bằng chứng **yếu** cho việc cần mô hình: với tấn công vào qua exec, một tên chương trình lạ đã đủ trong hầu hết trial. Bằng chứng chính cho mô hình là LID-DS, nơi exploit đi qua chính process của dịch vụ.

### 9.5 RQ5: chi phí

- **Microbenchmark** (`token-probe-overhead-v1`):
  - container được theo dõi: mỗi syscall đơn giản thêm 0,4–0,5 µs; `open` + `close` thêm 1,8–2,1 µs;
  - container **không** được theo dõi vẫn thêm 0,2–0,3 µs mỗi syscall.
- **Thẻ dòng dõi:** không có chi phí đo được.
- **Map 4-gram** (262.144 mục): không rơi gram nào cho tới 300.000 syscall/s trên một cgroup. Cửa sổ nặng nhất của tải thật chỉ có 6.901 gram, cách giới hạn khoảng 20 lần.
- **Request của ứng dụng thật** (8 req/s, 12 vòng tắt/bật): p50 thêm 10,5 ms, p95 thêm 15,9 ms (+5,7 %).
- **Toàn bộ worker theo mức tải** (`load-cost-v1`, 04/12, `validation-evidence/results-20261204/load-cost/README.md`):
  - worker dùng 0,29–0,39 core mỗi node;
  - chấm điểm p95 0,25–0,28 s;
  - ở 8 req/s, p95 của `/` thêm 0,8 ms và của `/api/products/` thêm 50 ms;
  - không mức tải nào thêm dưới 5 %; ở 24 req/s ứng dụng bão hoà.

### 9.6 RQ6: đường tới người nhận và RCA (lượt cuối)

- **Kernel → Alertmanager:** p95 0,75 s.
- **Case riêng:** 846/935 tấn công có case của riêng nó.
- **Binary tấn công đứng hạng 1:** 65,0 % (lọt top 5: 86,4 %).
- Các case thiếu bằng chứng dồn vào hai chế độ peak và burst. Khi đó ring 120.000 sự kiện bị đầy và xoá mất sự kiện exec.
- Hai lượt kiểm ngắn sau đó (đã đưa vào hệ thống):
  - `rca-ring-1202`: 53/69 case ở peak/burst vẫn thiếu binary tấn công;
  - `rca-stream-1203`: 0/32 case thiếu, sau khi sửa bộ đọc (pipe 1 MB, mỗi luồng một process phân tích) và đặt `requests.cpu: 2` cho Tetragon.
- Xếp nghi phạm theo tên chương trình của cảnh báo thì binary tấn công đứng hạng 1 ở 780/780 case có binary đó.

## 10. Kết luận và giới hạn

**Kết luận.** Một mô hình ngôn ngữ đơn giản trên token syscall, học chỉ từ dữ liệu normal:
- bắt được exploit thật của dataset công khai (97,25 % trên LID-DS 2021 official);
- bắt được mọi tấn công trên cụm (728/728), với độ trễ dưới 1 giây;
- chạy bằng một probe eBPF đủ rẻ để bật liên tục.

Mô hình chưa phân biệt được ác ý với một process vô hại mới, và gánh cảnh báo còn gấp khoảng 3,5 lần ngân sách.

**Precision tuỳ cách tính mẫu âm:**
- **Chỉ lấy control làm mẫu âm** (định nghĩa đã đăng ký): 100 %.
- **Tính cả binary vô hại và lệnh quản trị là mẫu âm:** khoảng 37 %. Đây là phép tính bổ sung, không phải số đăng ký. Nó cho thấy giới hạn chính: mỗi lần có người chạy một chương trình vào container, mô hình gần như chắc chắn báo.

**Giới hạn:**
- Mô hình phát hiện **sự mới lạ, không phải ác ý**.
- Gánh 0,35 đợt/replica-giờ, trên ngân sách 0,1.
- Tấn công trên cụm là fixture tự viết, vào qua `kubectl exec`. Không có exploit thật vào process của dịch vụ trên cụm, vì chủ đồ án quyết định không đưa image có lỗ hổng hay exploit lên cụm.
- Mới đo trên một cụm và một ứng dụng.
- Kẻ tấn công thích nghi, chỉ dùng chuỗi syscall đã thấy, nằm ngoài phạm vi.
- Làm đầy map là một đường né.
- α′ không phải tỉ lệ báo nhầm được bảo đảm.

Phân tích đầy đủ: `thesis/chapters/discussion.tex`.
