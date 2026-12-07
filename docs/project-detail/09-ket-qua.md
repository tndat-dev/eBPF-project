## 9. Kết quả của hệ thống cuối

Hệ thống cuối gồm ba phần: **workload model** cho từng workload, **split scoring** (phần session chấm bằng **exec-session model**) và **noisy-workload threshold**. Mô hình lấy từ fit `pulse-live-burst-fit-1128`, probe từ build `pulse-tokens-prog-bee57bf`.

### 9.1 Exploit thật trên dataset công khai

**LID-DS 2021 official.** Trên dataset chỉ có phần n-gram với bộ tham số của workload model, một mô hình cho mỗi kịch bản; dataset không có phiên exec nên không có split scoring.

| Chỉ số | Kỳ vọng | Hệ thống cuối |
|---|---|---|
| Recall | ≥ 95 % | **97,25 %** (1.236/1.271) |
| Bản ghi normal bị báo nhầm | báo kèm | **0,19 %** (15/7.938) |
| Precision theo tỉ lệ dataset | ≥ 95 % | **98,8 %** |
| Độ trễ p50 / p95 | p95 ≤ 3 s | 0,40 s / **1,54 s** |

Ma trận nhầm lẫn trên official:

| | Báo | Không báo |
|---|---|---|
| Bản ghi tấn công | TP 1.236 | FN 35 |
| Bản ghi normal | FP 15 | TN 7.923 |

- 13/15 kịch bản đạt 100 %; ZipSlip 81/83; Juice-Shop 52/85 (61,2 %).
- 28 trong 33 bản ghi Juice-Shop bị lọt không để lại dấu vết ở bất kỳ tín hiệu nào đã thử. Vì vậy trần của các tín hiệu đó là 97,8 %.
- So với số đã công bố: tác giả dataset báo STIDE đạt tỉ lệ phát hiện trung bình theo kịch bản 0,59. Tính cùng cách, mô hình token đạt 0,97.
- Tỉ lệ nền: giữ nguyên recall và tỉ lệ báo nhầm, precision còn 83,9 % khi tấn công chiếm 1 % số bản ghi, và 34,0 % khi chiếm 0,1 %.

**Hai dataset khác:**
- **CB-DS:** bắt 891/891 bản ghi tấn công; 3/1.410 bản ghi normal bị báo nhầm (0,21 %).
- **LID-DS 2019** (chấm một lần trên 70 % dữ liệu):
  - 817/841 (97,15 %) với dung sai nhãn 1 s, và 582/841 khi không có dung sai;
  - 0,46 % báo nhầm;
  - p95 10,95 s, không đạt mức 3 s.

### 9.2 Những lựa chọn thiết kế được giữ

- **Cỡ đọc/ghi lúc syscall trả về** mang nhiều thông tin nhất. Bỏ nó thì mất 37/544 bản ghi tấn công của tập development.
- **Ngưỡng Gumbel.** Gumbel không khớp đúng như một phân bố. Dù vậy, nó là quy tắc ngưỡng tốt nhất trong các quy tắc chỉ dùng dữ liệu normal đã thử.

### 9.3 Lượt live cuối `pulse-live-diurnal-final-1128`

- **Thời gian:** 28/11 17:23 → 30/11 19:23, tức 50 giờ (180.000 s).
- **Vì sao 50 giờ:** độ dài tính từ lịch của lượt: 1,5 giờ pha chọn, khoảng 36,4 giờ campaign (945 cặp trial, mỗi cặp khoảng 137–139 s), rồi khoảng 12 giờ đuôi normal không có campaign để đo gánh cảnh báo. 50 giờ cũng phủ hai ngày diurnal (lượt diurnal phải dài ít nhất 24 giờ).
- **Protocol:** `pulse-live-diurnal-final-v1`.
- **Cấu hình:** hệ thống cuối, fit `pulse-live-burst-fit-1128`, probe `pulse-tokens-prog-bee57bf`, snapshot `runtime-da78519-20261128`; tải diurnal suốt lượt.

| Giả thuyết | Kết quả |
|---|---|
| H0 tập chính | 311/311; control 0/311; precision 100 %; p95 0,48 s |
| H3 PAD 300 (300 cặp `getpid` + `sched_yield` chèn sau mỗi thao tác tấn công) | 104/104 |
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

### 9.4 Process vô hại mới

- **Binary vô hại hầu như luôn bị gắn cờ:** 728/728 ở lượt cuối. Lệnh quản trị bị gắn cờ 490/662 (74 %).
- **Nguyên nhân** có hai phần:
  - đợt syscall dựng process lúc khởi chạy (`mprotect`, `prlimit64`, `arch_prctl`, `brk`, `seccomp`, `setuid`…);
  - chính vòng lặp `getpid`/`clock_nanosleep` của binary, chưa từng xuất hiện trong normal.
- Với tấn công vào qua exec, chính việc có một chương trình mới chạy trong container đã đủ gây báo. Vì vậy recall trên cụm chưa chứng minh mô hình bắt được hành vi tấn công; bằng chứng chính là LID-DS (mục 9.1 và 9.7), nơi exploit đi qua chính process của dịch vụ.

### 9.5 Chi phí

Mỗi phép đo có protocol đăng ký trước và so **có Pulse** với **không có Pulse** trên cùng cụm, xen kẽ theo vòng để tải nền ảnh hưởng hai bên như nhau.

- **Microbenchmark** (`token-probe-overhead-v1`).
  - Cách đo: một chương trình benchmark gọi lặp từng loại syscall (`getpid`, đọc 4 KB, `open` + `close`, `mmap` + `munmap`, `futex`), 10 s mỗi loại, trong một cgroup riêng. So thời gian mỗi lần gọi khi không có probe, khi có probe nhưng cgroup không được theo dõi, và khi cgroup được theo dõi. 5 vòng trên cả ba worker, thứ tự các điều kiện đổi mỗi vòng.
  - Kết quả: container được theo dõi, mỗi syscall đơn giản thêm 0,4–0,5 µs, `open` + `close` thêm 1,8–2,1 µs. Container **không** được theo dõi vẫn thêm 0,2–0,3 µs mỗi syscall.
- **Map 4-gram** (262.144 mục, `map-capacity-v1`).
  - Cách đo: một chương trình 8 thread gọi syscall ngẫu nhiên sao cho gần như mỗi lần gọi là một 4-gram mới (trường hợp xấu nhất), tăng dần từ 50.000 tới 1.200.000 lần gọi mỗi giây, 10 s mỗi mức. Đếm số lần chèn vào map thất bại, theo bộ đếm của chính probe.
  - Kết quả: không rơi gram nào cho tới 300.000 syscall/s trên một cgroup. Cửa sổ nặng nhất của tải thật chỉ có 6.901 gram, cách giới hạn khoảng 20 lần.
- **Request của ứng dụng thật** (`app-overhead-v1`).
  - Cách đo: client trên master gửi 8 request/s theo nhịp cố định (không chờ request trước xong) tới 4 endpoint của AIMS qua Istio ingress. 12 vòng, mỗi vòng một khối 300 s có probe và một khối không có, thứ tự đảo mỗi vòng. Độ trễ tính từ lúc request được lên lịch tới lúc nhận xong trả lời.
  - Kết quả: p50 thêm 10,5 ms, p95 thêm 15,9 ms (+5,7 %).
- **Toàn bộ worker theo mức tải** (`load-cost-v1`).
  - Cách đo: chạy đủ worker như lượt cuối (probe, loader, chấm điểm, ghi decision và token) ở ba mức 8, 16, 24 request/s. Mỗi mức 8 vòng, mỗi vòng một khối 300 s bật Pulse và một khối tắt. Đo độ trễ request theo endpoint, CPU của node và CPU của unit worker.
  - worker dùng 0,29–0,39 core mỗi node;
  - chấm điểm p95 0,25–0,28 s;
  - ở 8 req/s, p95 của `/` thêm 0,8 ms và của `/api/products/` thêm 50 ms;
  - không mức tải nào thêm dưới 5 %; ở 24 req/s ứng dụng bão hoà.

### 9.6 Đường tới người nhận và RCA (lượt cuối)

**Cách đo.**
- Mốc kernel của mỗi trial tấn công là sự kiện `execve` của binary tấn công do Tetragon ghi.
- Trial được ghép với đợt cảnh báo của cùng container (node, Pod UID, container) bắt đầu trong 15 s của trial. Độ trễ tới người nhận là lúc Alertmanager nhận đợt đó (bridge ghi lại lúc gửi thành công) trừ mốc kernel.
- RCA: campaign ghi binary tấn công của mỗi trial; phân tích tìm binary đó trong danh sách nghi phạm của case tương ứng và ghi thứ hạng.

**Kết quả.**
- **Kernel → Alertmanager:** p95 0,75 s.
- **Case riêng:** 846/935 tấn công có case của riêng nó.
- **Binary tấn công đứng hạng 1:** 65,0 % (lọt top 5: 86,4 %).
- **RCA hiện tại** (lượt kiểm `pulse-live-rca-stream-1203`): 0/32 case ở peak và burst thiếu binary tấn công.
- Xếp nghi phạm theo tên chương trình của cảnh báo thì binary tấn công đứng hạng 1 ở 780/780 case có binary đó.

### 9.7 Exploit thật trên cụm (lượt `pulse-live-lidds-1115`)

Lượt này chạy exploit thật vào chính process của dịch vụ trên cụm, điều mà campaign của lượt cuối không làm. Nó chạy trên cụm cũ ngày 15–16/11/2026, **trước khi có hệ thống cuối**: mô hình là mô hình LID-DS của thời điểm đó (cùng cách token hoá và cách đặt ngưỡng Gumbel, chưa có split scoring và noisy-workload threshold). Vì vậy các số dưới đây không phải số của hệ thống cuối.

**Cách làm:**
- 15 kịch bản LID-DS 2021. Mỗi kịch bản có một Deployment nạn nhân chạy đúng image dịch vụ có lỗ hổng của dataset, trong namespace riêng `lidds-live`, cô lập mạng bằng NetworkPolicy (chỉ cho lưu lượng trong namespace và DNS).
- Client normal và exploit chạy từ pod riêng, gọi nạn nhân qua mạng. Chỉ nạn nhân được probe theo dõi. Exploit vì vậy hiện ra trong cây process của chính dịch vụ, không qua `kubectl exec`.
- 15 exploit được viết thành request HTTP trực tiếp, và đã kiểm trước rằng cả 15 đều chạy thành công.
- Capture normal 8 giờ để huấn luyện mô hình và đặt ngưỡng cho từng nạn nhân, rồi live 4 giờ: 48 chu kỳ exploit và 47 chu kỳ chỉ có normal.
- Protocol `pulse-live-lidds-v1`, đăng ký trước khi chạy.

| Chỉ số | Kỳ vọng | Kết quả |
|---|---|---|
| Kịch bản bắt đủ mọi chu kỳ exploit | | 14/15 |
| Mọi chu kỳ exploit | | 43/48 |
| Recall đăng ký (các kịch bản mô hình bắt 100 % trên official, trừ Juice-Shop) | ≥ 95 % | 39/44 = 88,6 %, **không đạt**; mọi chu kỳ lọt đều là Heartbleed |
| Chu kỳ normal bị báo | ≤ 5 % | 10/47 = 21,3 %, **không đạt** |
| Độ trễ p50 / p95 | p95 ≤ 3 s | 1,23 s / 1,87 s, đạt |
| Luồng của cảnh báo | | native ở mọi kịch bản bắt được (phần session 0) |

- **Heartbleed (CVE-2014-0160) lọt 0/5.** Exploit đọc lố bộ nhớ của OpenSSL qua một gói heartbeat dị dạng. Nạn nhân không gọi syscall nào lạ, nên mô hình token không có gì để thấy.
- **Báo nhầm dồn ở các dịch vụ web:** Tomcat 2/3, DVWA SQL injection 2/4, Juice-Shop 2/2, PHP upload 2/3, CouchDB 1/6, nginx 1/5 chu kỳ normal. Mỗi kịch bản chỉ có 1–6 chu kỳ normal trong 4 giờ, nên tỉ lệ của từng kịch bản dao động mạnh.
- Cảnh báo đều nằm ở luồng native, vì exploit chạy trong process của dịch vụ chứ không qua phiên exec. Đây đúng là trường hợp mà thẻ dòng dõi được thiết kế để tách.
- Namespace, image và dữ liệu của lượt đã xoá khỏi cụm ngày 16/11. Biên nhận nằm ngoài repo, ở `/home/tndat/exploit-CVE` trên máy của chủ đồ án.

## 10. Kết luận và giới hạn

**Kết luận.** Một mô hình ngôn ngữ đơn giản trên token syscall, huấn luyện chỉ trên dữ liệu normal:
- bắt được exploit thật của dataset công khai (97,25 % trên LID-DS 2021 official);
- bắt được mọi tấn công trên cụm (728/728), với độ trễ dưới 1 giây;
- chạy bằng một probe eBPF đủ rẻ để bật liên tục.

Mô hình chưa phân biệt được ác ý với một process vô hại mới, và gánh cảnh báo trên normal còn 0,35 đợt mỗi replica-giờ.

**Precision tuỳ cách tính mẫu âm:**
- **Chỉ lấy control làm mẫu âm** (định nghĩa đã đăng ký): 100 %.
- **Tính cả binary vô hại và lệnh quản trị là mẫu âm:** khoảng 37 %. Đây là phép tính bổ sung, không phải số đăng ký. Nó cho thấy giới hạn chính: mỗi lần có người chạy một chương trình vào container, mô hình gần như chắc chắn báo.

**Giới hạn:**
- Mô hình phát hiện **sự mới lạ, không phải ác ý**.
- Tấn công trên cụm của hệ thống cuối là fixture tự viết, vào qua `kubectl exec`. Exploit thật vào process của dịch vụ chỉ chạy một lần trên cụm, với mô hình LID-DS của ngày 16/11 chứ không phải hệ thống cuối (mục 9.7): 14/15 kịch bản bắt đủ, Heartbleed lọt, 21,3 % chu kỳ normal bị báo.
- Làm đầy map là một đường né.
- α′ không phải tỉ lệ báo nhầm được bảo đảm.

Phân tích đầy đủ ở chương Thảo luận của đồ án.
