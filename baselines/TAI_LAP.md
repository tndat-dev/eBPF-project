# Tái lập U-SCAD, DeSFAM và CHIDS

Tài liệu này mô tả cách đồ án cài lại hai phương pháp của bài báo để so với Sentinel Pulse:
- đọc bài thế nào;
- code nằm ở đâu và làm gì;
- chỗ nào bài không nói nên phải tự chọn;
- kiểm tra tái lập ra sao, kết quả đến đâu.

Cập nhật lần cuối: 02/01/2027. **Việc còn phải làm và chiến lược: [CHIEN_LUOC_TAI_LAP.md](CHIEN_LUOC_TAI_LAP.md).** Gói code, protocol, kết quả và báo cáo docx để xin ý kiến thầy: [re-implement/](re-implement/README.md). Số liệu chi tiết từng bước nằm trong [docs/notes/WORKLOG.md](../docs/notes/WORKLOG.md). Lựa chọn từng mục của U-SCAD nằm trong [uscad/CHOICES.md](uscad/CHOICES.md). Tóm tắt nội dung ba bài nằm trong [source/PAPERS.md](source/PAPERS.md).

## 1. Nguyên tắc

1. **Trung thực với bài.** Mọi chi tiết bài có nêu thì làm đúng như bài. Chỗ bài không nêu, hoặc nêu mâu thuẫn, thì ghi rõ chỗ đó, lựa chọn và lý do. Không chọn theo hướng có lợi cho Pulse.
2. **Kiểm tra tái lập trước khi so.** Mỗi phương pháp phải chạy lại được con số chính của bài trên dataset công khai mà bài dùng, sai lệch không quá 0,03:
   - U-SCAD: F1 cửa sổ trung bình trên CB-DS là 0,991 (bảng 8);
   - DeSFAM: F1 lớp tấn công trên DongTing là 0,92, kèm AUC 0,94 và AP 0,87 (bảng 11).

   Chưa đạt thì vẫn so, nhưng mọi kết quả phải ghi "kiểm tra tái lập chưa đạt".
3. **Đăng ký trước.** Mọi thay đổi cấu hình được ghi vào một sửa đổi protocol trong `sentinel_pulse/protocol/` trước khi chấm. Mỗi sửa đổi ghi rõ lúc đó đã thấy dữ liệu nào.
4. **Không dùng số trong bài để so trực tiếp với Pulse.** Số của bài chỉ dùng để kiểm tra tái lập.
5. **Không dùng nội dung CVE, không chạy exploit.** Chỉ dùng bản ghi syscall có sẵn (LID-DS, CB-DS, DongTing).

## 2. Phần cứng

| Máy | Dùng cho | Cấu hình |
|---|---|---|
| Lab: master .234, worker .235 và .236 | U-SCAD bản 2 trên CPU (LID-DS, CB-DS) | 16 vCPU, khoảng 30 GB RAM mỗi máy |
| Máy host (laptop của chủ đồ án) | U-SCAD bản 3 và DeSFAM trên GPU | RTX 3060 Laptop 6 GB, 20 luồng CPU, 14 GB RAM; PyTorch 2.15.0 + CUDA 13.2 trong `~/.venvs/compare-gpu` |

Bài U-SCAD chạy trên 4 máy Intel E5-2637, 64 GB RAM. Bảng 5 của bài đo mô hình trên CPU, và bài không nhắc GPU. Bài DeSFAM dùng một GPU A100 80 GB.

Chạy U-SCAD trên GPU vì vậy **không phải điều bài làm**. Mục đích là gỡ những chỗ bản 2 phải cắt giảm vì CPU (mục 3.4), để bản cài lại gần bài hơn. Khi đo khả năng theo kịp thời gian thực, sẽ báo riêng hai trường hợp: CPU với cùng ngân sách như Pulse, và GPU (trường hợp tốt nhất cho U-SCAD).

## 3. U-SCAD

### 3.1 Bài mô tả gì

Ye và c.s., *U-SCAD*, Future Internet 17(5):218, 2025. Bài không công bố code. Repo dữ liệu KAS-DS chỉ có mã dựng môi trường. Từ 30/12 biết thêm hai nguồn công khai của cùng nhóm tác giả: dữ liệu ghi lại chín kịch bản LID-DS 2021 và bài mô tả thuật toán template (mục 4.26).

Quy trình của bài:
1. **Thu syscall** bằng Sysdig/Falco. Mỗi sự kiện vào và ra là một sự kiện riêng, kèm đủ tham số.
2. **Học luật lọc:**
   - luật chuỗi: 16-gram loại syscall, lấy các 16-gram phổ biến;
   - luật một điểm: template tham số, rút bằng thuật toán riêng của nhóm tác giả (BM25, LCS, Jaro, cây template).

   Luật chỉ được nhận khi điểm bất thường của mô hình dưới phân vị 60.
3. **Syscall2vec:** mỗi sự kiện thành một vector gồm:
   - one-hot loại syscall, chiều, loại fd, mode;
   - 5 trường số chuẩn hoá;
   - vector fastText của template và trung bình vector các biến.
4. **Mô hình:** encoder–decoder Transformer theo DGHL. Mỗi sự kiện t có một cửa sổ I_t gồm 256 vector kết thúc ở t. Mô hình tái tạo O, điểm L = ‖O − I‖. Khi huấn luyện, loại syscall bị che ngẫu nhiên.
5. **Ngưỡng:** POT (lý thuyết giá trị cực trị), **chọn động** lúc phát hiện: "dynamically select the threshold … dynamic thresholding" (mục 3.4.3), trích bài SPOT của Siffer và c.s.

### 3.2 Code

| File | Vai trò |
|---|---|
| [events.py](events.py) | Đọc bản ghi định dạng dòng LID-DS 2021 thành mảng numpy: thời điểm, thread, loại syscall, chiều, loại fd, mode, 5 trường số, chuỗi cấu trúc. CB-DS đã đổi sang cùng định dạng, bản `--proc` có thêm trường process |
| [uscad/templates.py](uscad/templates.py) | Rút template bằng Drain3 (thay thuật toán của bài, vốn không có code), học fastText trên các chuỗi cấu trúc, trả vector template và vector biến |
| [uscad/detector.py](uscad/detector.py) | Toàn bộ U-SCAD. Các phần chính liệt kê ở bảng dưới |
| [pot.py](pot.py) | Ngưỡng động SPOT: khớp phân phối Pareto tổng quát lên phần điểm vượt phân vị 98 % của dữ liệu bình thường, rồi cập nhật theo từng cửa sổ của bản ghi đang chấm |
| [../scripts/analysis/compare_detectors.py](../scripts/analysis/compare_detectors.py) | Chạy một phương pháp trên một kịch bản (`run`), chạy Pulse (`t3`), gộp và chấm (`pool`): đếm bản ghi bắt được và báo nhầm, AUC, F1 cửa sổ theo hai nhãn, McNemar |
| [../scripts/compare_run.sh](../scripts/compare_run.sh), [../scripts/compare_worker.sh](../scripts/compare_worker.sh) | Chạy hàng đợi job trên máy lab trong unit systemd có giới hạn bộ nhớ |

Các phần chính của `detector.py`:
- `Settings`: mọi tham số, mặc định theo bảng 6 của bài;
- `fit`: một lượt đọc dữ liệu huấn luyện để lấy từ vựng, cực đại của trường số và các 16-gram, đồng thời lấy mẫu cửa sổ; rồi học template, huấn luyện mô hình, quyết định luật;
- `features`: Syscall2vec;
- `build`: mạng Transformer;
- `train_model`: huấn luyện có che loại syscall, dừng sớm;
- `errors`: lỗi tái tạo theo từng sự kiện;
- `decide_rules`: nhận luật theo phân vị 60;
- `unfiltered`: lọc khi phát hiện;
- `score`: điểm cửa sổ;
- `own_threshold`: POT khớp một lần; đây là cách đọc nhầm ban đầu (mục 3.3), không dùng để kết luận nữa.

### 3.3 Chỗ bài không nêu hoặc mâu thuẫn

Bảng đầy đủ ở [uscad/CHOICES.md](uscad/CHOICES.md). Các chỗ ảnh hưởng nhiều nhất:
- **Thuật toán template** nằm ở một bài khác của nhóm (tiếng Trung, truy cập mở): có mô tả, không có code và không cho các ngưỡng. Bản cài lại dùng Drain3 với đúng cấu hình bài dùng khi so với Drain (độ sâu 4, ngưỡng 0,5). Mục 4.26 nói vì sao vẫn giữ Drain3.
- **Tham số huấn luyện** (tốc độ học, epoch, batch, tỉ lệ che) và **tham số POT** không có trong bài. Bản cài lại dùng Adam 1e-4, batch 16, tối đa 20 epoch, che 15 %, SPOT 0,98 / 10⁻⁴ (mặc định của thư viện).
- **Chiều fastText:** mục 3.4.2 ghi 100, bảng 6 ghi 50.
- **Cách chia và nhãn cửa sổ trên CB-DS** không có trong bài. Bản cài lại báo hai nhãn:
  - nhãn thời gian: cửa sổ sau thời điểm exploit;
  - nhãn process: cửa sổ chứa sự kiện của process không có trong dữ liệu normal huấn luyện.
- **CB-DS công khai có 9 kịch bản**, bài báo cáo 10 (thêm CVE-2022-0847). Trung bình 9 dòng còn lại của bảng 8 vẫn là 0,991.

**Đính chính về ngưỡng (31/12).** Bài dùng ngưỡng **động**. Đồ án từng khớp POT một lần rồi giữ cố định, và từng coi đường ngang ở hình 9 và 10 là ngưỡng cố định. Đó là đọc nhầm: đường này nằm đúng giữa trục (0,025 trên thang 0–0,05), cùng độ cao ở cả hai mô hình, và không được chú thích ở đâu.
- Những dòng ghi "POT cố định (đồ án đọc nhầm)" bên dưới được giữ làm nhật ký. Chúng không phải luật của bài và không nói lên U-SCAD tái lập được hay không.
- Kết quả của U-SCAD chỉ lấy từ các dòng SPOT.
- Cổng tái lập hiện dùng SPOT ([amendment 46](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-46.json)).

### 3.4 Bản 2 (CPU): chỗ phải cắt giảm và kết quả

Bản 2 chạy trên CPU của lab và phải cắt giảm ba chỗ so với bài:

| Chỗ | Bài | Bản 2 | Lý do |
|---|---|---|---|
| Dữ liệu huấn luyện | Toàn bộ chuỗi của ứng dụng | Tối đa 3.000 cửa sổ, lấy mẫu đều | CPU: mỗi kịch bản đã mất 2,5–3,5 giờ học |
| Cửa sổ khi chấm | Một cửa sổ cho mỗi sự kiện | Một cửa sổ mỗi 128 sự kiện | Một cửa sổ mỗi sự kiện tốn gấp 128 lần |
| Giải mã | "lặp để sinh" | Hai cách: teacher (một lượt) và free (sinh từng bước) | Free chậm gấp 2–3 lần |

Kết quả kiểm tra tái lập trên CB-DS (amendment 6, có trường process; F1 trung bình 9 kịch bản):

| Bản | Ngưỡng | F1, nhãn thời gian | F1, nhãn process | Mục tiêu |
|---|---|---|---|---|
| teacher | POT cố định (đồ án đọc nhầm) | 0 | 0 | 0,991 ± 0,03 |
| teacher | max | 0,473 | 0,659 | |
| free | mọi ngưỡng | 0 | 0 | |

Chưa đạt. Precision gần 1 nhưng recall thấp (0,32 với nhãn thời gian). POT cố định đặt ngưỡng 19,8, gấp khoảng 20 lần điểm normal cao nhất (0,98), nên không bắt được cửa sổ nào.

**Bản 2 trên LID-DS 2021 development, giải mã teacher và free (xong 16/12, amendment 18: 14 kịch bản, bỏ CVE-2020-13942 vì hết RAM):**

| | Bắt được (509 bản ghi tấn công) | Báo nhầm (3.176 bản ghi normal) | AUC bản ghi |
|---|---|---|---|
| U-SCAD teacher, POT cố định (đồ án đọc nhầm) | 195 | 394 | 0,542 |
| U-SCAD teacher, ngưỡng max | 144 | 45 | |
| U-SCAD teacher, ngưỡng Gumbel | 0 | 0 | |
| U-SCAD free, POT cố định (đồ án đọc nhầm) | 152 | 329 | 0,497 |
| U-SCAD free, ngưỡng max | 147 | 53 | |
| U-SCAD free, ngưỡng Gumbel | 38 | 2 | |
| t3 (Pulse), Gumbel | 495 | 5 | 0,992 |

- Teacher (POT cố định) bắt gần hết ở CVE-2017-12635_6, CVE-2017-7529, CVE-2020-9484, EPS_CWE-434 (36/36) và CVE-2018-3760 (32/37); chín kịch bản còn lại từ 0 đến 7 bản ghi.
- t3 sót 13 bản ghi ở Juice-Shop và 1 ở ZipSlip.
- Theo F1 cửa sổ (nhãn thời gian, gộp mọi cửa sổ) U-SCAD cao hơn: 0,926 so với 0,369. Số này đếm mọi cửa sổ sau khi khai thác là tấn công, nên kịch bản có nhiều cửa sổ nhất chi phối; phải báo kèm khi trích bảng trên.
- U-SCAD bản 2 chưa đạt kiểm tra tái lập, nên bảng này chỉ là so với bản cài lại.
- Free (POT cố định) bắt gần hết ở CVE-2017-12635_6, CVE-2017-7529 (36/36), EPS_CWE-434 (35/36) và CVE-2020-23839 (30/36); CWE-89-SQL-injection 9/36, chín kịch bản còn lại từ 0 đến 3. F1 cửa sổ 0,924. Free không tốt hơn teacher: AUC bản ghi 0,497, ngang đoán ngẫu nhiên.
- McNemar với t3 (amendment 20, tách hai loại), POT cố định: teacher có 301 bản ghi tấn công chỉ t3 bắt và 1 chỉ U-SCAD bắt; free 344 và 1; p_holm < 10⁻⁸⁷ ở cả hai. Báo nhầm chỉ một bên: teacher 3 của t3, 392 của U-SCAD; free 4 và 328.
- Kết quả trên host: `/home/tndat/Data/var/tmp/compare/pool-a18/development-summary.json` (teacher) và `/home/tndat/Data/var/tmp/compare/pool-a18-free/development-summary.json` (free); bản gốc ở `/var/tmp/compare/` trên .234.

### 3.5 Bản 3 (GPU): kế hoạch

Mục tiêu là gỡ các chỗ cắt giảm và thử những cách hiểu hợp lý của các chỗ bài không nêu, trong một tập cấu hình đăng ký trước:
1. **Chạy trên GPU.** Chỉ đổi thiết bị, không đổi phương pháp. Đặc trưng tính một lần cho cả bản ghi rồi cắt cửa sổ, thay vì tính lại cho từng cửa sổ.
2. **Huấn luyện trên toàn bộ dữ liệu huấn luyện:** mỗi epoch lấy các cửa sổ mới từ mọi vị trí, không giới hạn 3.000.
3. **Một cửa sổ cho mỗi sự kiện chưa bị lọc**, đúng như mục 3.4.2 của bài.
4. **Kiểm tra tái lập trên CB-DS trước**, rồi mới chạy LID-DS. Tập cấu hình thử để đạt kiểm tra tái lập được đăng ký trước và báo hết, kể cả cấu hình không đạt.

Đã đăng ký trong [amendment 8](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-8.json) (11/12 16:37), gồm:
- 8 cấu hình kiểm tra tái lập trên CB-DS: fastText 50 và 100 (hai con số mâu thuẫn của bài), mỗi chiều chấm với giải mã teacher và free, mỗi cách giải mã chấm với bước cửa sổ 128 và 32;
- đạt khi F1 cửa sổ trung bình với POT cố định (đọc nhầm, xem 3.3) cách 0,991 không quá 0,03, theo nhãn thời gian hoặc nhãn process;
- luật chọn cấu hình để chạy LID-DS được ghi sẵn trong amendment.

Code đã thêm vào [uscad/detector.py](uscad/detector.py):

| Thay đổi | Chỗ trong code |
|---|---|
| Chạy trên GPU | Tham số `device`. Mạng, mask và các batch được chuyển sang thiết bị đó. Test `test_uscad_cuda_matches_cpu` kiểm kết quả GPU khớp CPU |
| Học trên toàn bộ dữ liệu | Tham số `train_all`. `training_store` giữ chuỗi đặc trưng của mọi bản ghi huấn luyện; mỗi epoch `epoch_windows` lấy một cửa sổ ở vị trí ngẫu nhiên trong mỗi đoạn dài bằng bước cửa sổ, nên mọi vị trí đều được học |
| Tính đặc trưng một lần cho nhiều cửa sổ | `score` tính Syscall2vec cho cả đoạn chứa B cửa sổ rồi cắt ra, thay vì tính lại từng cửa sổ. Test `test_uscad_span_scoring_equals_per_window_features` kiểm kết quả giống hệt |
| Một lần học, nhiều cách chấm | `compare_detectors.py run --variant "decode=free,stride=32"`: học một lần, chấm lần lượt từng biến thể, mỗi biến thể ghi một shard riêng |

Đo trên host bằng dữ liệu ngẫu nhiên, mạng U-SCAD chạy nhanh hơn khoảng 11 lần so với 6 luồng CPU: chấm teacher 436 cửa sổ/s, chấm free 102 cửa sổ/s, học 91 cửa sổ/s ở batch 16.

## 4. DeSFAM

### 4.1 Bài mô tả gì

Zehra và c.s., *DeSFAM*, IEEE Access 13, 2025. Bài không công bố code. Ngày 11/12 đã tìm trên GitHub và web nhưng không thấy: hai repo trùng tên không liên quan, tài khoản GitHub của tác giả liên hệ không có repo DeSFAM. Chủ đồ án gửi mail hỏi tác giả liên hệ (Hassan Jamil Syed, APU). Đến 13/12 tác giả của cả hai bài (DeSFAM, U-SCAD) đều không trả lời và địa chỉ mail trường dùng để gửi đã bị vô hiệu, nên không liên hệ thêm; các phần bài không mô tả do đồ án tự dựng (mục 4.9). DeSFAM có ba pha:
1. **Danh sách syscall cho phép:** phân tích tĩnh, profile động và lọc theo CVE, sinh seccomp profile.
2. **SyscallAD** (phần phát hiện):
   - cửa sổ 15 syscall, bước 3;
   - đặc trưng: tần suất theo nhóm chức năng, thống kê khoảng thời gian, khớp mẫu PrefixSpan;
   - mô hình: VAE 32–8–32 và Isolation Forest 2 %, điểm A = 0,7·VAE + 0,3·iForest;
   - ngưỡng: phân vị 99,5 trên dữ liệu benign validation, cập nhật dần bằng EMA.
3. **Chấm rủi ro theo MITRE ATT&CK** và chặn bằng eBPF LSM.

### 4.2 Dữ liệu DongTing (đã kiểm ngày 11/12)

- Nguồn: Zenodo record 6627050, tải về `/home/tndat/Data/dongting/` trên máy host.
- 18.966 chuỗi: 12.116 tấn công (chương trình kích hoạt lỗi kernel) và 6.850 normal (bốn bộ regression test).
- Cách chia chính thức trong `Baseline.xlsx`: 14.843 train, 1.812 validation, 2.311 test (80/10/10).
- Mỗi chuỗi **chỉ có tên syscall**, không có thời điểm, PID hay namespace. Bài DeSFAM viết dữ liệu có các trường này. Hệ quả: đặc trưng thời gian không tính được trên DongTing.
- Phần normal thô có 110 triệu syscall (trung vị 61 mỗi chuỗi, dài nhất 14,4 triệu). Bài ghi "hơn 2,6 triệu syscall". Con số này nhiều khả năng ứng với bản chuỗi đã cắt ngắn mà DongTing công bố (độ dài 8–4.495). Sẽ kiểm khi có phần tấn công.
- Bản `npz` của DongTing chỉ đọc được qua pickle. Không dùng, vì nạp pickle từ file tải về có thể chạy code lạ.

### 4.3 Kế hoạch cài đặt

- **Cài:**
  - SyscallAD đúng các tham số trên;
  - PrefixSpan trên phần benign của tập train;
  - α chọn trong {0; 0,25; 0,5; 0,7; 0,85; 1} trên tập validation, như bài làm;
  - ngưỡng p99.5 cố định, EMA báo kèm;
  - nhánh điểm rủi ro MITRE (bảng 2 của bài, chặn ở mức ≥ 8);
  - profile syscall học từ dữ liệu normal.
- **Không cài:**
  - syscall rút từ mô tả CVE;
  - chặn bằng LSM;
  - tăng cường dữ liệu bằng chuỗi tấn công sửa đổi. Phần này cần chuỗi tấn công lúc huấn luyện; trên LID-DS và CB-DS chỉ được học từ normal.
- **Kiểm tra tái lập:** trên tập test chính thức của DongTing, đơn vị là chuỗi. Mục tiêu F1 lớp tấn công 0,92 ± 0,03.
- **Sau đó:** chạy trên LID-DS 2021 và CB-DS với cùng quy tắc chấm như U-SCAD và Pulse.

Chi tiết đã đăng ký trong amendment 8, mục `desfam`. Một số chỗ bài không nêu và lựa chọn của bản cài lại:

| Chỗ | Lựa chọn |
|---|---|
| Danh sách 10 nhóm chức năng | Bài chỉ nêu tên vài nhóm. Bản cài lại dùng 10 nhóm theo man page: file, bộ nhớ, mạng, process/thread, IPC và đồng bộ, signal, thời gian, định danh và quyền, namespace/mount/module/kernel, khác |
| Đặc trưng PrefixSpan | Tỉ lệ syscall của cửa sổ nằm trong một mẫu benign (mẫu dài 2–5, support ≥ 1 %, khai thác trên tối đa 50.000 cửa sổ benign) |
| "Bỏ qua chấm sâu khi khớp chuỗi" | Cửa sổ có chuỗi 15 syscall xuất hiện ít nhất 5 lần trong dữ liệu benign huấn luyện thì điểm 0 |
| Gộp hai điểm | Mỗi thành phần chia cho phân vị 99,5 của chính nó trên cửa sổ huấn luyện, để hai thành phần cùng thang trước khi cộng theo α |
| Huấn luyện | Chỉ học chuỗi benign. Bài có cân bằng lớp và tăng cường chuỗi tấn công nhưng không mô tả cách làm; điều này có thể làm F1 thấp hơn bài |
| Chuỗi DongTing | Cắt ở 4.495 syscall đầu, độ dài lớn nhất của bản mã hoá mà DongTing công bố |

### 4.4 Code

| File | Vai trò |
|---|---|
| [desfam/groups.py](desfam/groups.py) | Bảng nhóm chức năng của syscall x86-64 (`GROUP_OF`, `group_index`) và độ nghiêm trọng theo bảng 2 của bài (`SEVERITY`) |
| [desfam/detector.py](desfam/detector.py) | Toàn bộ DeSFAM. `Settings` chứa tham số của bài. Ba chế độ: `syscallad` (VAE + Isolation Forest), `risk` (tổng độ nghiêm trọng, chặn ở mức ≥ 8), `profile` (syscall ngoài tập đã thấy khi học) |
| [../scripts/analysis/desfam_dongting.py](../scripts/analysis/desfam_dongting.py) | Kiểm tra tái lập trên DongTing: đọc hai zip lồng nhau, ghép file với dòng của `Baseline.xlsx`, cắt chuỗi, học, chọn α trên validation, chấm test một lần, ghi `dongting-summary.json` |
| [../scripts/analysis/compare_detectors.py](../scripts/analysis/compare_detectors.py) | Thêm arm `desfam`, `desfam-risk`, `desfam-profile` để chạy trên LID-DS và CB-DS như U-SCAD |
| [../tests/test_desfam.py](../tests/test_desfam.py) | Test trên dữ liệu tổng hợp nhỏ, gồm một lượt chạy đầy đủ runner DongTing trên bộ dữ liệu giả |

Các hàm chính của `detector.py`:
- `window_bounds`: biên các cửa sổ 15/3; chuỗi ngắn hơn 15 là một cửa sổ;
- `pattern_coverage`: với mỗi mẫu PrefixSpan, tìm lần khớp dãy con đầu tiên trong cửa sổ (tính theo vector trên mọi cửa sổ) và đánh dấu các vị trí được phủ;
- `raw_features`: 14 đặc trưng (10 tỉ lệ nhóm, 3 thống kê khoảng thời gian, 1 tỉ lệ phủ);
- `fit_sequences`: tập bỏ qua, PrefixSpan, chuẩn hoá, `train_vae`, Isolation Forest, hai hệ số chia;
- `scaled_components` và `window_scores`: điểm từng cửa sổ;
- `own_threshold`: p99,5 trên cửa sổ validation (risk: 8; profile: 0,5);
- `ema_flags`: ngưỡng EMA theo phương trình 3 của bài.

### 4.5 Kiểm tra tái lập trên DongTing (11/12)

Dữ liệu: ba file Zenodo khớp md5 công bố. Đọc được đủ 18.966 chuỗi, mọi file đều ghép được với một dòng của `Baseline.xlsx`.

| Số liệu | Giá trị |
|---|---|
| Syscall normal, thô / sau cắt 4.495 | 109.954.521 / 2.254.681 |
| Syscall tấn công, thô / sau cắt 4.495 | 12,38 tỉ / 19.286.909 |
| Cửa sổ huấn luyện (benign train) | 608.162 |
| Chuỗi cửa sổ được bỏ qua chấm (≥ 5 lần) | 7.726 |
| Mẫu PrefixSpan | 6.357 |
| Thời gian (CPU 4 luồng): đọc / học / chấm | 4 / 3 / 5 phút |

Con số "hơn 2,6 triệu syscall" của bài không khớp với cách đếm nào ở trên.

**Lần 1, amendment 8** (T0 = p99,5 cửa sổ benign validation, ngưỡng cố định): α chọn trên validation là 0, tức chỉ dùng Isolation Forest. Test: F1 tấn công 0,514, precision 0,889, recall 0,361, AUC 0,820, AP 0,910, accuracy 0,517. **Chưa đạt.**

Khi xem kết quả, thấy bài nêu hai nguồn T0 khác nhau:
- mục VAE: "99,5 % lỗi benign **huấn luyện**";
- Algorithm 2: "99,5 % lỗi benign **validation**".

Algorithm 2 còn dùng ngưỡng **EMA** (phương trình 3) làm luật lúc chạy. Amendment 9 (đăng ký 20:27, sau khi đã thấy kết quả lần 1) thử đủ 4 tổ hợp. Cấu hình được chọn theo F1 validation, test của cả 4 đều báo:

| Cấu hình | α | F1 validation | F1 test | Precision | Recall | Accuracy |
|---|---|---|---|---|---|---|
| validation + cố định (amendment 8) | 0 | 0,543 | 0,514 | 0,889 | 0,361 | 0,517 |
| **validation + EMA (được chọn)** | 0 | **0,834** | **0,796** | 0,786 | 0,806 | 0,708 |
| train + cố định | 0 | 0,526 | 0,503 | 0,940 | 0,344 | 0,521 |
| train + EMA | 0 | 0,834 | 0,790 | 0,784 | 0,795 | 0,701 |

AUC 0,820 và AP 0,910 giống nhau ở mọi cấu hình, vì chúng chỉ phụ thuộc điểm của chuỗi, không phụ thuộc ngưỡng. Lần chạy thứ hai cho lại đúng F1 0,514 ở cấu hình amendment 8, tức kết quả tất định.

**Kết luận: kiểm tra tái lập DeSFAM chưa đạt** (F1 0,796 so với mục tiêu 0,92 ± 0,03).

Hai số tham chiếu, chỉ để đọc kết quả, không tính vào cổng:
- **Đoán mọi chuỗi là tấn công:** F1 0,828, accuracy 0,707 (70,7 % chuỗi test là tấn công). F1 lớp tấn công trên DongTing vì vậy dễ đạt cao; accuracy và AUC phân biệt tốt hơn.
- **Ngưỡng chỉnh bằng nhãn** (chọn trên validation để F1 lớn nhất): F1 test 0,916–0,922 tuỳ α, accuracy 0,87–0,88. Thứ tự điểm của bản cài lại đủ để đạt F1 0,92 nếu ngưỡng được đặt bằng nhãn tấn công. Dù vậy accuracy (0,88 so với 0,96) và AUC (0,82 so với 0,94) vẫn thấp hơn bài.

Khả năng cao phần chênh nằm ở chỗ bài huấn luyện trên tập "cân bằng" có chuỗi tấn công sinh thêm, mà bài không mô tả cách làm. Chỗ này không tái lập được nếu không có code hoặc trả lời của tác giả (tác giả không trả lời, xem mục 4.9).

### 4.6 Đối chiếu lại hai bài (11/12 tối)

Đọc lại toàn văn hai bài và so từng chi tiết với code. Phần lớn đã khớp hoặc đã ghi trong [uscad/CHOICES.md](uscad/CHOICES.md) và các amendment. Có ba phát hiện mới.

**1. Bảng 8 của U-SCAD (CB-DS) so với số chấm theo bản ghi.** Cột HIDS của bảng 8 trùng từng số với bảng 4 của bài CB-DS (El Khairi và c.s., CCSW 2022). Ví dụ recall 0,9962 / 0,9937 / 0,9912 / 0,9912 / 0,9887 / 0,9987 / 0,9962 / 0,9937 / 0,9912 / 0,9987 làm tròn thành đúng dãy của bảng 8; precision 0,9974 thành 0,997. Bài CB-DS chấm theo **bản ghi**: "we consider a trace malicious if one of its sequences is malicious", kiểm chéo 4 lần (4-fold), mỗi kịch bản 99 bản ghi tấn công, 1.700 bản ghi normal.

Bài U-SCAD viết P/R/F1 "cho mỗi cửa sổ đầu vào" (mục 5.4) và cho rằng kết quả của mình "gần bằng HIDS". Hai cách đọc đều có căn cứ:
- U-SCAD chấm theo cửa sổ (như cổng hiện tại), đặt cạnh số theo bản ghi của HIDS;
- U-SCAD chấm cùng đơn vị với HIDS, tức theo bản ghi.

Cổng hiện tại chỉ dùng cách đọc thứ nhất. Theo bản ghi, U-SCAD bản 2 ở ngưỡng max bắt 891/891 bản ghi tấn công với 1/1.410 báo nhầm, F1 mỗi kịch bản khoảng 0,99. Ở POT cố định thì vẫn 0/891, nhưng đó là cách đọc nhầm của đồ án (mục 3.3).

**2. POT "động".** Mục 3.4.3 viết POT được dùng "ở pha test để chọn ngưỡng động" và trích SPOT (Siffer và c.s.). SPOT gốc khởi tạo bằng điểm huấn luyện rồi cập nhật theo dòng điểm test. Bản cài lại khi đó khớp POT một lần trên điểm validation rồi giữ cố định, tức là **làm khác bài**. Đây là nguyên nhân chính khiến các dòng POT trượt: bản 2 có POT 19,8 trong khi điểm normal cao nhất 0,98. Ngưỡng ngoại suy với q = 10⁻⁴ từ ít cửa sổ validation thì quá cao. Chưa thử SPOT theo dòng test.

**3. DeSFAM: tập test của bài không phải tập test chính thức của DongTing.** Bài nêu precision 94 %, recall 90 % (tóm tắt), F1 0,92 và accuracy 96 % (bảng 11). Với precision 0,94 và recall 0,90, accuracy 0,96 chỉ xảy ra khi khoảng 25 % chuỗi test là tấn công: accuracy = 1 − 0,157·p nên p ≈ 0,25. Tập DTDS-test chính thức có 70,7 % là tấn công, và ở tỉ lệ đó cùng precision và recall chỉ cho accuracy khoảng 0,89. Điều này khớp với câu "sampling techniques were applied" (giảm số chuỗi tấn công). Vì vậy số của bài và số trên tập chính thức không so trực tiếp được. Tỉ lệ báo nhầm thì so được: bài khoảng 2 % chuỗi benign, bản cài lại 53 % (EMA) hoặc 11 % (ngưỡng cố định). Nguyên nhân là chuỗi benign dài (tới 1.494 cửa sổ sau khi cắt), nên chỉ cần một cửa sổ vượt ngưỡng p99,5 là cả chuỗi bị gắn cờ. Bài không nói gộp cửa sổ thành chuỗi thế nào; Algorithm 2 chỉ gắn cờ từng cửa sổ.

**Những chỗ đã kiểm và khớp:**
- U-SCAD: kích thước mô hình (bảng 6), che loại syscall, luật 16-gram và ngưỡng phân vị 60, lọc với cửa sổ 128 (thí nghiệm 2), một mô hình mỗi ứng dụng, học trên toàn bộ chuỗi (bản 3).
- DeSFAM: cửa sổ 15/3, 10 nhóm (tỉ lệ thay cho số đếm, tương đương sau chuẩn hoá vì cửa sổ đủ 15), thống kê khoảng thời gian, PrefixSpan trên phần benign, VAE 32–8–32 SELU dropout 0,2 + L2, iForest 2 %, α 0,7 và lưới α, T0 p99,5, EMA cập nhật chỉ khi cửa sổ không bị gắn cờ (đúng Algorithm 2).

**Còn khác bài, chưa làm** (đã ghi ở amendment 8/9): cửa sổ 5/10/15 song song, sinh thêm chuỗi tấn công, thuật toán template của U-SCAD, điều kiện (2)(3) khi nhận luật.

### 4.7 Kết quả amendment 10 (cách đọc phụ, 11/12)

[Amendment 10](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-10.json) được đăng ký lúc 22:15, sau khi đã thấy các kết quả ở 4.5 và 4.6. Mỗi cách đọc có kết luận riêng. Kết luận chính của amendment 5, 6, 8, 9 giữ nguyên.

**U-SCAD, chấm theo bản ghi như CHIDS** (F1 trung bình 9 kịch bản; báo nhầm trên 1.410 bản ghi normal):

| Bản | POT cố định (đồ án đọc nhầm) | Ngưỡng max |
|---|---|---|
| Bản 2, teacher (CPU) | 0 (bắt 0/891) | **0,995** (bắt 891/891, báo nhầm 1) |
| Bản 2, free | 0 | 0 (báo nhầm 8) |
| Bản 3, ft50 teacher, bước 128 | 0 | 0,371 (báo nhầm 4) |
| Bản 3, ft50 free, bước 128 | 0 | 0,003 (báo nhầm 93) |
| t3 (Pulse), để đối chiếu | 0,985 ở ngưỡng riêng (báo nhầm 3) | 1,000 |

Ở POT cố định thì **chưa đạt**. Bản 2 ở ngưỡng max cho số theo bản ghi ngang bài (0,995 so với 0,991). Nhưng ngưỡng max là điểm lớn nhất của validation chứ không phải luật của U-SCAD, nên không tính đạt. Điều này cho thấy mô hình bản 2 phân biệt được bản ghi; chỗ hỏng là ngưỡng cố định do đồ án tự đặt. Kết quả: `/home/tndat/Data/compare-gpu/a10-recording/all-summary.json` (host).

**U-SCAD, SPOT theo dòng test:** sẽ có cho các cấu hình fastText 100 của gate. Từ commit 71f5e14, mỗi shard ghi kèm file `.scores.npz` chứa điểm từng cửa sổ.

**DeSFAM trên DongTing** (cùng fit; các số của amendment 9 ra y hệt):

| Cách đọc | Cấu hình được chọn | F1 test | Khác | Kết luận |
|---|---|---|---|---|
| Theo cửa sổ (nhãn của chuỗi) | validation + EMA, α 0 | 0,958 | P 0,967, R 0,949, accuracy 0,924, AUC 0,804, AP 0,966 | Chưa đạt: cao hơn 0,92 quá 0,03 |
| Đổi trọng số về 25,4 % tấn công | train + EMA, α 0 | 0,475 | báo nhầm 53 % chuỗi benign; accuracy 0,55 | Chưa đạt |

F1 theo cửa sổ cao chỉ vì 91,7 % cửa sổ test thuộc chuỗi tấn công (chuỗi tấn công dài hơn nhiều). Đoán "tất cả là tấn công" đã được F1 0,957 và accuracy 0,917. Bản cài lại báo nhầm 36 % cửa sổ benign. Cách đọc này vì vậy không phải bằng chứng phân biệt.

Kết luận chung cho DeSFAM: dưới mọi cách đọc đã đăng ký, bản cài lại chưa tái lập được bảng 11. Chỗ lệch chính là tỉ lệ báo nhầm trên chuỗi benign: bài khoảng 2 %, bản cài lại 11–53 % tuỳ luật ngưỡng.

### 4.8 Amendment 11–13: rút gọn gate, chỉnh tham số bài không nêu, lượt chạy ngắn

**Kiểm tra giữa chừng (12/12 00:26).** U-SCAD bản 3 fastText 50 xong 3/8 cấu hình. Cả ba bắt 0/891 bản ghi tấn công ở POT. Ở ngưỡng max bắt 320 (teacher, bước 128), 297 (teacher, bước 32) và 3 (free, bước 128; AUC 0,64). Bản 3 kém bản 2 ngay ở ngưỡng max: học trên toàn bộ 20.993 cửa sổ như bài làm điểm của cửa sổ tấn công thấp xuống. Kết quả: `/home/tndat/Data/compare-gpu/check-1212/all-summary.json` (host).

**DeSFAM trên CB-DS** (bản chạy đủ, xong 11/12 23:22, trước quy tắc chạy ngắn):

| Nhánh | Ngưỡng riêng: bắt / báo nhầm | Ở 3 báo nhầm | Window F1 nhãn tiến trình |
|---|---|---|---|
| SyscallAD | 891 / 1.391 | 557 | 0,43 |
| Điểm rủi ro MITRE | 891 / 662 | 890 | 0,24 |
| Danh sách syscall | 891 / 0 | 891 | 0,26 |
| t3 (Pulse) | 891 / 3 | 891 | 0,87 |

Danh sách syscall bằng t3 khi chấm theo bản ghi. Bản ghi tấn công của CB-DS đều chứa syscall chưa thấy khi học, nên chấm theo bản ghi trên CB-DS dễ. t3 hơn ở chỗ chỉ đúng tiến trình tấn công.

**[Amendment 11](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-11.json)** (00:28): fit fastText 100 chỉ chấm decode teacher, bỏ hai cấu hình free vì free hỏng ở mọi lần chạy.

**[Amendment 12](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-12.json)** (00:33, sửa 00:34 trước khi chấm, theo yêu cầu "trung thực với bài báo"): giữ mọi luật bài đã nêu, chỉ chọn tham số bài không nêu, luôn trên dữ liệu tách khỏi phần báo cáo.
- U-SCAD: level và q của POT/SPOT, chọn bằng kiểm định chéo 4 phần như CHIDS; ba cách đọc: theo bản ghi, theo cửa sổ nhãn thời gian, nhãn tiến trình. Code: `cv_reading`, `cv_folds`, `cv_metric` trong `compare_detectors.py`, lệnh `pool --cv`.
- DeSFAM: giữ ngưỡng p99.5 và EMA của Algorithm 2; chỉ chọn trên validation tỉ lệ cửa sổ bị cờ k để gọi cả chuỗi là tấn công (bài không nói). Code: `flag_shares`, `share_metrics`, `amendment_12` trong `desfam_dongting.py`.
- Đã bỏ khỏi bản sửa: luật học 3.000 cửa sổ của bản 2 và ngưỡng DeSFAM chỉnh theo nhãn, vì cả hai không phải luật của bài.

**[Amendment 13](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-13.json)** (00:41, sửa 00:43): kiểm tra tái lập chạy ngắn trước, cho cả U-SCAD và DeSFAM. U-SCAD chấm tập con gồm 2 kịch bản CVE-2016-9962 và CVE-2019-5736 (99 + 99 bản ghi) và 300/1.410 bản ghi normal (seed 1212); bước học và validation vẫn đầy đủ. Chỉ chạy đủ khi một cách đọc nằm trong 0,991 ± 0,03. Code: `run --subset --normal-sample`, `screening_subset`.

**DeSFAM trên DongTing, amendment 12** (các số của amendment 9 và 10 ra y hệt):

| Cách đọc | Chọn trên validation | F1 test | P | R | Accuracy | AUC | Kết luận |
|---|---|---|---|---|---|---|---|
| D1: luật chuỗi k | validation + EMA, α 0, k 10 % | 0,803 | 0,802 | 0,803 | 0,721 | 0,742 | Chưa đạt |
| D2: theo tỉ lệ 25,4 % | train + EMA, α 0,25, k 20 % | 0,445 | 0,347 | 0,618 | 0,608 | 0,726 | Chưa đạt |
| Bài (bảng 11, tóm tắt) | | 0,92 | 0,94 | 0,90 | 0,96 | 0,94 | |

- F1 test cao nhất trong toàn lưới (192 điểm, chỉ để biết trần, không dùng để chọn) là 0,803. Đổi luật chuỗi không giúp được.
- AUC lấy theo điểm cửa sổ lớn nhất là 0,82 và không phụ thuộc ngưỡng. Khoảng cách tới 0,94 của bài vì vậy nằm ở chính mô hình và đặc trưng, không ở cách đặt ngưỡng.
- Những phần bài không mô tả đủ để làm lại trung thực: cân bằng lớp, tăng cường chuỗi tấn công lúc học, danh sách đầy đủ 10 nhóm chức năng. Tác giả không trả lời mail; mục 4.9 tự dựng hai cơ chế bài có nêu.
- Kết quả: `/home/tndat/Data/compare-gpu/desfam/dongting-a12/dongting-summary.json` (host).

**U-SCAD bản 3, lượt chạy ngắn (amendment 13, 198 bản ghi tấn công / 300 normal):**

| fastText | Bước cửa sổ | AUC bản ghi | POT cố định (đồ án đọc nhầm) | F1 cao nhất theo CV (amendment 12) | Ngưỡng max validation (không phải luật của bài) |
|---|---|---|---|---|---|
| 50 | 128 | 0,955 | bắt 0 | 0,924 (POT, nhãn thời gian) | F1 0,066 |
| 50 | 32 | 0,946 | bắt 0 | 0,924 (POT, nhãn thời gian) | F1 0 |
| 100 | 128 | 1,000 | bắt 0 | **0,985** (POT theo bản ghi, level 0,99, q 10⁻⁴); SPOT 1,000; theo cửa sổ 0,924 / 0,829 | F1 0,992 (198/198, 3 báo nhầm) |
| 100 | 32 | 1,000 | bắt 0 | **1,000** (POT theo bản ghi, level 0,98, q 10⁻³); SPOT 0,990; theo cửa sổ 0,924 / 0,828 | F1 0,985 |

- fastText 50 không đạt (cần ≥ 0,961), không chạy đủ. Kết quả: `/home/tndat/Data/compare-gpu/a13/cbds-ft50/all-summary.json` (host).
- fastText 100 tách hai lớp hoàn toàn (AUC 1,0). POT cố định mặc định (level 0,98, q 10⁻⁴) không bắt được gì; khi level và q được chọn bằng CV (amendment 12), cách đọc theo bản ghi đạt cổng: 0,985 (bước 128) và 1,000 (bước 32), các fold 0,96–1,0. Cách đọc theo cửa sổ (nhãn thời gian 0,924, nhãn tiến trình 0,83) không đạt. Kết quả: `/home/tndat/Data/compare-gpu/a13/cbds/all-summary.json` (host).
- Theo quy tắc chạy ngắn, fastText 100 chạy đủ 9 kịch bản và mọi bản ghi normal (unit `uscad-a13-full100`, ra `/home/tndat/Data/compare-gpu/a13/cbds-full100`), sau đó tự pool `--cv` (unit `uscad-a13-pool-full100`, 14 tiến trình).
- Hồ sơ py-spy của bước pool: gần như toàn bộ thời gian là SPOT khớp lại phân phối Pareto (scipy `genpareto.fit`) mỗi khi thêm một đỉnh; lượt ngắn mất 2,5 giờ với 6 tiến trình.

**U-SCAD bản 3 fastText 100, chạy đủ (9 kịch bản, 891 bản ghi tấn công / 1.410 normal; pool `--cv` xong 14/12 00:31):**

| Bước cửa sổ | AUC bản ghi | POT cố định (đồ án đọc nhầm) | CV theo bản ghi: POT / SPOT | CV theo cửa sổ nhãn thời gian: POT / SPOT | CV nhãn tiến trình: POT / SPOT |
|---|---|---|---|---|---|
| 128 | 0,989 | bắt 0 | 0,699 / **0,967** | 0,890 / 0,881 | 0,822 / 0,686 |
| 32 | 0,991 | bắt 0 | 0,780 / 0,821 | 0,890 / 0,883 | 0,820 / 0,708 |

- Cổng (amendment 12: trung bình 4 fold giữ ra trong 0,991 ± 0,03, tức ≥ 0,961): **đạt một cách đọc, SPOT theo bản ghi ở bước 128: 0,967**. Cả 4 fold chọn cùng điểm level 0,98, q 10⁻³, các fold giữ ra 0,954–0,976; ở điểm này trên toàn tập bắt 837/891 bản ghi tấn công, 0/1.410 báo nhầm. Mọi cách đọc khác chưa đạt, kể cả cổng chính khi đó (POT cố định, bắt 0).
- So với lượt ngắn: theo bản ghi giảm từ 0,985–1,000 xuống 0,70–0,97 khi thêm 7 kịch bản; bước 32 giảm mạnh nhất (SPOT 0,990 → 0,821). Lượt ngắn chỉ có 2 kịch bản nên lạc quan; cổng tính theo lượt đủ.
- Theo amendment 12, cấu hình đi tiếp sang LID-DS là bước 128 với SPOT level 0,98, q 10⁻³ (chọn trên cả 4 fold), mọi kết quả LID-DS phải ghi cách đọc này và ghi rằng cổng chính không đạt. LID-DS chạy ngắn trước (amendment 13: tối đa 2 kịch bản, nêu trong amendment khởi động).
- Thời gian: học và chấm 74 phút (bước 128) và 98 phút (bước 32) trên GPU; pool `--cv` 14 tiến trình, lần cuối chạy 13/12 12:32 → 14/12 00:31, qua hai lần host tắt (12/12 19:41, 13/12 sau 20:02); lần sau giữ được 76/84 phần nhờ lưu từng phần. Kết quả: `/home/tndat/Data/compare-gpu/a13/cbds-full100/all-summary.json` (host).

### 4.9 Amendment 15: tự dựng phần bài nêu nhưng không mô tả (13/12)

Tác giả không trả lời, chủ đồ án quyết định tự dựng. Đọc lại bài, có hai cơ chế bài nêu rõ nhưng bản cài lại của amendment 8 chưa làm. [Amendment 15](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-15.json) chốt cách dựng trước khi có điểm nào:

| Cơ chế | Bài viết | Cách dựng |
|---|---|---|
| Vòng phản hồi | Mục IV.D.6: cửa sổ bị cờ được xác nhận là báo nhầm thì thêm vào dữ liệu benign, VAE + iForest học lại định kỳ | Chia chuỗi benign của DTDS-validation làm hai nửa (seed 1212): nửa phản hồi F và nửa chọn S. Mỗi vòng: học trên benign train + các cửa sổ đã thêm; T0 = p99,5 của A (α 0,7) trên cửa sổ của S; chạy luật EMA của Algorithm 2 trên F; mọi cửa sổ bị cờ trong F (đều là báo nhầm) thêm vào dữ liệu học. Tối đa 3 vòng học lại, dừng sớm khi F không còn cửa sổ bị cờ |
| Cửa sổ nhiều độ dài | Algorithm 2 dòng 1: cửa sổ 5, 10, 15 | Mỗi độ dài một mô hình (đều có vòng phản hồi, bước 3). Mỗi độ dài cờ cửa sổ bằng T0 và luật riêng; tỉ lệ cửa sổ bị cờ của chuỗi tính trên cửa sổ mọi độ dài; điểm chuỗi (cho AUC) là A / T0 lớn nhất |
| Tăng cường chuỗi tấn công, cân bằng lớp | Mục IV.D.1/3 | Không dựng: theo chính bài, VAE và iForest chỉ học cửa sổ benign, nên chuỗi tấn công (thật hay sinh thêm) không có chỗ trong bước học; bài không nói chúng dùng ở đâu khác |

- Hai nhánh: `a15_full` (vòng phản hồi + 5/10/15, nhánh chính của cổng) và `a15_feedback` (vòng phản hồi, chỉ độ dài 15, để tách tác dụng).
- Cách đọc như amendment 12 (D1 luật chuỗi k, D2 đổi trọng số về 25,4 %). Bước chọn dùng mọi chuỗi tấn công của DTDS-validation và nửa S; nửa F không bao giờ dùng để chọn. Test chấm một lần.
- Cổng: D1 của `a15_full`, F1 test trong 0,92 ± 0,03.
- Code: [../scripts/analysis/desfam_dongting_a15.py](../scripts/analysis/desfam_dongting_a15.py) (`split_benign`, `fit_with_feedback`, `shares_of`, `readings`); test trong [../tests/test_desfam.py](../tests/test_desfam.py).
- Chạy trên host (CPU, 4 luồng), unit `desfam-a15`, tự bắt đầu sau pool U-SCAD ft100; kết quả `/home/tndat/Data/compare-gpu/desfam/dongting-a15/dongting-a15-summary.json`, log `/home/tndat/Data/compare-gpu/desfam/logs/dongting-a15.log`.

**Kết quả (14/12 01:03, chạy 32 phút trên CPU):**

| Nhánh, cách đọc | Chọn trên validation | F1 test | P | R | Accuracy | AUC | Báo nhầm chuỗi benign | Kết luận |
|---|---|---|---|---|---|---|---|---|
| `a15_full`, D1 (nhánh chính) | validation + EMA, α 0,25, k 2 % | **0,904** | 0,824 | 1,000 | 0,849 | 0,749 | 348/678 (51 %) | **Đạt cổng F1** (0,92 ± 0,03) |
| `a15_full`, D2 (tỉ lệ 25,4 %) | validation + EMA, α 0,5, k 10 % | 0,530 | 0,532 | 0,527 | 0,762 | 0,782 | 16 % | Chưa đạt |
| `a15_feedback`, D1 (chỉ độ dài 15) | validation + EMA, α 0, k 10 % | 0,799 | 0,801 | 0,797 | 0,717 | 0,742 | | Chưa đạt |
| `a15_feedback`, D2 | validation + EMA, α 0,5, k 10 % | 0,435 | 0,429 | 0,442 | 0,709 | 0,771 | | Chưa đạt |
| Bài (bảng 11, tóm tắt) | | 0,92 | 0,94 | 0,90 | 0,96 | 0,94 | khoảng 2 % | |

- Cổng đã đăng ký chỉ xét F1, và D1 của `a15_full` nằm trong khoảng: **đạt**. Nhưng các số khác vẫn xa bài: precision 0,82 (bài 0,94), accuracy 0,85 (0,96), AUC 0,75 (0,94). Mô hình bắt mọi chuỗi tấn công bằng cách báo nhầm 51 % chuỗi benign.
- Tập test có 70,7 % chuỗi tấn công (1.633/2.311). Gọi mọi chuỗi là tấn công đã cho F1 0,828, nên F1 trên tập này không tách tốt mô hình mạnh với mô hình yếu. Khi viết, F1 phải đi kèm tỉ lệ báo nhầm benign và AUC.
- Phần tăng so với amendment 12 (D1 0,803) đến từ cửa sổ nhiều độ dài: chỉ vòng phản hồi (`a15_feedback`) giữ nguyên 0,799. Vòng phản hồi giảm số chuỗi benign bị cờ ở nửa phản hồi (độ dài 5: 96 → 45 chuỗi/342 qua 3 vòng; 15: 32 → 18) nhưng không nâng AUC.
- Kết quả: `/home/tndat/Data/compare-gpu/desfam/dongting-a15/dongting-a15-summary.json`, log `/home/tndat/Data/compare-gpu/desfam/logs/dongting-a15.log` (host).

U-SCAD không còn chỗ nào phải chờ tác giả: thuật toán template đã thay bằng Drain3 (mục 3.3), tham số POT bài không nêu chọn bằng kiểm định chéo (amendment 12).

### 4.10 Amendment 16: U-SCAD bản 3 trên LID-DS, lượt chạy ngắn (14/12)

Chủ đồ án đồng ý chạy ngắn trên LID-DS sau khi U-SCAD bản 3 đạt một cách đọc trên CB-DS. [Amendment 16](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-16.json) (00:51) chốt trước khi có điểm nào:

- Cấu hình: đúng cấu hình đã đạt trên CB-DS (fastText 100, học trên mọi chuỗi, decode teacher, bước 128).
- Kịch bản: Bruteforce_CWE-307 và CVE-2012-2122, hai kịch bản đầu tiên theo thứ tự tên (cùng luật amendment 13 dùng cho CB-DS), phần development. Mỗi kịch bản học trên bản ghi train của nó, validation để hiệu chỉnh ngưỡng.
- Cách đọc: các ngưỡng của protocol gốc (gumbel, POT cố định, max), AUC bản ghi; và SPOT tại điểm CV đã chọn trên CB-DS (level 0,98, q 10⁻³), hiệu chỉnh trên validation của từng kịch bản. Kết quả SPOT luôn ghi kèm rằng cổng chính trên CB-DS không đạt.
- Đối chiếu: t3 và U-SCAD bản 2 trên cùng hai kịch bản (shard chép nguyên từ NFS).
- Chạy tiếp: U-SCAD không công bố số trên LID-DS, nên không có mốc "sát số công bố". 13 kịch bản còn lại chỉ chạy khi chủ đồ án xem kết quả lượt ngắn và đồng ý.
- Code: `pool --spot-point 0.98,0.001` trong `compare_detectors.py`, test `test_pool_spot_point_overrides_the_shard_q_and_level` (20 test qua).
- Chạy trên host GPU sau DeSFAM amendment 15, unit `uscad-a16-lidds`; kết quả `/home/tndat/Data/compare-gpu/a16/lidds2021/development-summary.json` (host).

**Kết quả lượt ngắn (14/12 03:03; 78 bản ghi tấn công, 459 normal của 2 kịch bản):**

| Phương pháp, ngưỡng | Phát hiện | Báo nhầm | AUC bản ghi |
|---|---|---|---|
| t3 (Pulse), gumbel | 78/78 | 0/459 | 1,000 |
| U-SCAD bản 3, gumbel | 0/78 | 0/459 | 0,833 |
| U-SCAD bản 3, POT cố định (đồ án đọc nhầm) | 11/78 | 9/459 | |
| U-SCAD bản 3, max | 11/78 | 11/459 | |
| U-SCAD bản 3, SPOT 0,98 / 10⁻³ (cách đọc của amendment 12; cổng chính CB-DS không đạt) | 49/78 | 37/459 | |
| U-SCAD bản 2 (teacher), POT cố định (đồ án đọc nhầm) | 5/78 | 3/459 | 0,563 |

- Theo kịch bản (POT cố định): Bruteforce_CWE-307 bắt 1/42 (1 báo nhầm/230), CVE-2012-2122 bắt 10/36 (8/229). t3 bắt đủ cả hai, 0 báo nhầm.
- Ở 3 báo nhầm, U-SCAD bản 3 bắt 9/78; ở 12 báo nhầm bắt 37/78. McNemar với t3 (POT cố định, đã đính chính theo amendment 20): 67 bản ghi tấn công chỉ t3 bắt, 0 chỉ U-SCAD, p_holm 1·10⁻¹⁹; báo nhầm 0 chỉ t3, 9 chỉ U-SCAD, p_holm 0,02.
- Bản 3 tốt hơn bản 2 (AUC 0,83 so với 0,56) nhưng vẫn kém xa t3. Trên CB-DS, bản 3 tách hai lớp gần hoàn toàn (AUC 0,99); trên LID-DS thì không.
- Học 46 và 49 phút, chấm 2 và 4 phút trên GPU. Kết quả: `/home/tndat/Data/compare-gpu/a16/lidds2021/development-summary.json` (host).
- **Kết luận (14/12, chủ đồ án):** U-SCAD **chưa đạt tái lập** theo cổng chính khi đó: POT cố định bắt 0/891 bản ghi tấn công trên CB-DS. (Đính chính 31/12: POT cố định là đồ án đọc nhầm, không phải luật của bài.) Chỉ cách đọc phụ theo bản ghi, với level và q của SPOT chọn bằng kiểm định chéo (bài không cho), đạt 0,967; theo cửa sổ chỉ 0,89. Mô hình phân biệt được bản ghi (AUC 0,99), chỗ hỏng là ngưỡng. Vì chưa đạt tái lập, 13 kịch bản LID-DS còn lại không chạy; kết quả LID-DS của U-SCAD là lượt ngắn 2 kịch bản này (ghi vào `outcome` của amendment 16).

### 4.11 Amendment 17: DeSFAM trên LID-DS, lượt chạy ngắn (14/12)

DongTing đạt cổng F1 (mục 4.9), chủ đồ án đồng ý chạy ngắn trên LID-DS. [Amendment 17](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-17.json) (01:21) chốt trước khi có code và điểm:

- Cấu hình: đúng bản đạt trên DongTing (`a15_full`: cửa sổ 5/10/15, bước 3, vòng phản hồi tối đa 3 vòng). Chuỗi của một bản ghi là các syscall theo thời gian, có thời điểm (DongTing không có thời điểm nên đặc trưng khoảng cách bằng 0; ở LID-DS thì có).
- Dữ liệu: học trên mọi bản ghi train của kịch bản; bản ghi validation (đều normal) chia đôi theo tên (seed 1212) thành nửa phản hồi F và nửa chọn S như amendment 15. Không dùng bản ghi tấn công nào trước khi chấm test.
- Điểm vận hành mang nguyên từ DongTing, không chọn lại: α 0,25, T0 từng độ dài = p99,5 của A trên cửa sổ của S, luật EMA của Algorithm 2.
- R1 (luật của DongTing): tỉ lệ cửa sổ bị cờ trên cả bản ghi ≥ 2 % thì báo; bản ghi tấn công chỉ tính phát hiện khi có cửa sổ bị cờ kết thúc sau thời điểm exploit.
- R2 (ngưỡng của protocol gốc): điểm cửa sổ A / T0 của mọi độ dài; gumbel, ngưỡng riêng (= 1), max; AUC bản ghi; McNemar với t3.
- Cùng hai kịch bản với amendment 16; 13 kịch bản còn lại chỉ chạy khi chủ đồ án đồng ý.
- Code: [../scripts/analysis/desfam_lidds_a17.py](../scripts/analysis/desfam_lidds_a17.py); test `test_lidds_a17_fit_and_share_rule`, `test_lidds_a17_run_writes_a_shard_and_r1` (29 test DeSFAM + baseline qua).
- Chạy trên host (CPU, 4 luồng) sau lượt U-SCAD của amendment 16, unit `desfam-a17-lidds`; kết quả `/home/tndat/Data/compare-gpu/a17/lidds2021/` (host).
- **Kết quả lượt ngắn (host, xong 14/12 11:03; Bruteforce_CWE-307 + CVE-2012-2122, 78 tấn công / 459 normal):**

| Cách đọc | Phát hiện | Báo nhầm | AUC bản ghi |
|---|---|---|---|
| R1 (luật tỉ lệ của DongTing, k 2 %) | 78/78 | 308/459 (67 %) | |
| R2 gumbel | 30/78 | 5/459 | 0,862 |
| R2 ngưỡng riêng (A / T0 > 1) | 78/78 | 449/459 | |
| R2 max | 63/78 | 18/459 | |
| t3 (Pulse) | 78/78 | 0/459 | 1,000 |

  Ở 5 báo nhầm DeSFAM bắt 33/78, ở 15 báo nhầm 55/78. Điểm vận hành của DongTing báo nhầm phần lớn bản ghi normal: mỗi bản ghi LID-DS dài, nên ở T0 = p99,5 hầu như bản ghi nào cũng có trên 2 % cửa sổ bị cờ. Vòng phản hồi không gỡ được: 24–30/30 bản ghi của nửa phản hồi vẫn bị cờ sau mỗi vòng. Kết quả `/home/tndat/Data/compare-gpu/a17/lidds2021/` (host), học 35 và 21 phút, chấm 10 và 4 phút trên CPU.
- **Chạy đủ (14/12 03:29, chủ đồ án quyết định trước khi có điểm lượt ngắn):** 13 kịch bản còn lại chạy cạnh job U-SCAD bản 2 trên worker1 .235 (7 kịch bản) và worker2 .236 (6 kịch bản), unit hệ thống `desfam-a17-full` (CPUWeight 20, Nice 10, MemoryMax 8G); ngoại lệ cho quy tắc 1 job nặng mỗi máy, chủ đồ án đồng ý. Code `/var/tmp/compare/src-a17` (commit 545cfeb), cùng phiên bản thư viện với host; thêm `prefixspan` 0.5.2 vào venv `/home/dat/.venvs/compare` của hai worker. Kết quả `/mnt/sentinel-pulse-archive/compare-1210/a17/lidds2021/` (NFS qua .234); hai kịch bản lượt ngắn giữ shard của host.
- **Dừng sớm (14/12 10:59, chủ đồ án):** sau khi xem kết quả tạm 3 kịch bản (R1 báo nhầm 489/685; R2 gumbel 65/114, AUC 0,64; t3 114/114) và chi phí (CWE-89-SQL-injection học hơn 7 giờ, RAM sát trần 8G), chỉ chấm 6 kịch bản: Bruteforce_CWE-307, CVE-2012-2122 (host), CVE-2014-0160, CVE-2020-23839, PHP_CWE-434 (.235), CWE-89-SQL-injection (.236). 9 kịch bản còn lại không chạy; mọi kết quả ghi tên 6 kịch bản này.
- **Kết quả 6 kịch bản (xong 15/12 00:52, gộp 09:35; 221 tấn công / 1.370 normal, phần development):**

| Cách đọc | Phát hiện | Báo nhầm | AUC bản ghi |
|---|---|---|---|
| R1 (luật tỉ lệ của DongTing, k 2 %) | 218/221 | 1.035/1.370 (76 %) | |
| R2 gumbel | 96/221 | 11/1.370 | 0,757 |
| R2 ngưỡng riêng (A / T0 > 1) | 221/221 | 1.316/1.370 | |
| R2 max | 130/221 | 57/1.370 | |
| t3 (Pulse) | 221/221 | 1/1.370 | 0,998 |

  Ở 5 báo nhầm DeSFAM bắt 59/221, ở 12 báo nhầm 100/221. Theo kịch bản, R1 báo nhầm 140–218 trên 227–230 bản ghi normal mỗi kịch bản; R2 gumbel bắt 0/36 ở CVE-2014-0160 và CWE-89-SQL-injection, 1/36 ở CVE-2012-2122, 29/42 ở Bruteforce_CWE-307, 30/35 ở PHP_CWE-434, 36/36 ở CVE-2020-23839. McNemar với t3 ở ngưỡng gumbel (đã đính chính theo amendment 20): 125 bản ghi tấn công chỉ t3 bắt, 0 chỉ DeSFAM, p_holm 1·10⁻³⁷; báo nhầm 1 chỉ t3, 11 chỉ DeSFAM, p_holm 0,013. Chi phí trên worker (4 luồng, cạnh job U-SCAD bản 2): PHP_CWE-434 16 giờ 44 (học 15,4 giờ, RAM đỉnh 7,6 GB), CWE-89-SQL-injection 13 giờ 10. Kết quả `/home/tndat/Data/compare-gpu/a17-full/lidds2021/development-summary.json` (R2) và `development-a17-r1.json` (R1) trên host; shard của 4 kịch bản lab ở `/mnt/sentinel-pulse-archive/compare-1210/a17/lidds2021/development/desfam-a17/` (NFS qua .234).

- **Chạy tiếp (amendment 21, 18–19/12):** 3 kịch bản nữa xong (CVE-2018-3760, CVE-2017-7529, ZipSlip), 6 kịch bản hết RAM (CVE-2019-5418, Juice-Shop, EPS_CWE-434, CVE-2020-13942, CVE-2017-12635_6, CVE-2020-9484). Chấm được 9/15:

| Cách đọc | Kịch bản | Phát hiện | Báo nhầm | AUC bản ghi |
|---|---|---|---|---|
| R1 | 9 | 326/329 | 1.369/2.038 (67 %) | |
| R2 gumbel | 7 | 96/256 | 14/1.598 | 0,723 |
| t3 (Pulse) | 9 | 328/329 | 2/2.038 | 0,996 |

  R2 bỏ CVE-2017-7529 và CVE-2018-3760 vì T0 của độ dài 5 bằng 0, điểm A / T0 thành 0/0. Chi tiết: [biên nhận](../validation-evidence/results-20261219/desfam-a21/README.md).

- **Đủ 15 kịch bản (amendment 22, 19–21/12):** sáu kịch bản hết RAM chạy lại khi cụm đã tắt, với bản DeSFAM tiết kiệm RAM (trùng từng bit trên hai kịch bản đã chấm):

| Cách đọc | Kịch bản | Phát hiện | Báo nhầm | AUC bản ghi |
|---|---|---|---|---|
| R1 | 15 | 448/544 | 1.914/3.403 (56 %) | |
| R2 gumbel | 9 | 96/327 | 33/2.053 | 0,668 |
| t3 (Pulse) | 15 | 529/544 | 5/3.403 | 0,991 |

  CVE-2019-5418: VAE phân kỳ (NaN), DeSFAM không báo gì; R1 bỏ kịch bản này là 448/508, 1.914/3.175. R2 bỏ sáu kịch bản có T0 = 0 hoặc NaN. Chi tiết: [biên nhận](../validation-evidence/results-20261222/desfam-a22/README.md).

### 4.12 Amendment 19: kiểm lại vì sao khác bài (15/12)

Chủ đồ án yêu cầu nghiên cứu kỹ xem tái lập đã đúng chưa. Đọc lại bài, lần này xem cả hình, rồi chấm chẩn đoán. [Amendment 19](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-19.json) đăng ký trước khi chấm. Đây là chẩn đoán, không phải cổng, không đổi kết luận của các cổng trước.

**Ba điều thấy trong bài DeSFAM:**
- **AUC 0,94 và AP 0,87 tính từ nhãn 0/1, không phải từ điểm.** Đường ROC ở hình 15 chỉ có một điểm gãy. Tính lại: (0,90 + 0,98)/2 = 0,94; 0,94·0,895 + 0,265·0,105 = 0,87. Số tương ứng của bản cài lại là độ chính xác cân bằng (balanced accuracy) ở điểm hoạt động, không phải AUC của điểm. Các bảng ở 4.5–4.9 đặt hai loại AUC cạnh nhau là chưa đúng.
- **Tập test của bài có khoảng 26,5 % tấn công** (mút phải của đường PR). Tập DTDS-test chính thức có 70,7 %.
- **Thang điểm:** bài cộng điểm thô và đặt sàn T_min = 0,5 tuyệt đối. Bản cài lại chia từng thành phần cho p99,5.

**Cổng F1 của amendment 15 không phân biệt được.** F1 0,904 ứng với recall 1,00 và báo nhầm 51 %. Đổi về tỉ lệ 26,5 % của bài thì F1 chỉ còn 0,584, độ chính xác cân bằng 0,743. Cổng vẫn ghi là đạt như đã đăng ký, nhưng không được dùng làm bằng chứng đã tái lập.

**DeSFAM trên DTDS-test, quy về 26,5 % tấn công** (một lần học, cửa sổ 15):

| Cách đọc | Recall | Báo nhầm | Độ chính xác cân bằng | Precision | F1 | Accuracy |
|---|---|---|---|---|---|---|
| Bài | 0,90 | 0,02 | 0,94 | 0,94 | 0,92 | 0,96 |
| Amendment 15, D1 | 1,00 | 0,51 | 0,743 | 0,413 | 0,584 | 0,623 |
| Đúng chữ của bài (α 0,7, T0 từ lỗi VAE, EMA), thang thô S1 | 0,048 | 0,009 | 0,520 | 0,663 | 0,090 | 0,741 |
| Như trên, thang hiện tại S0 | 0,259 | 0,025 | 0,617 | 0,788 | 0,390 | 0,785 |
| Như trên, thang min–max S3 | 0,457 | 0,475 | 0,491 | 0,258 | 0,329 | 0,507 |
| Theo chuỗi, chọn trên validation, tốt nhất (S3, α 0,7, ngưỡng cố định, k 20 %) | 0,993 | 0,324 | 0,834 | 0,524 | 0,686 | 0,760 |
| Trần: ngưỡng tốt nhất chọn bằng nhãn test | 0,994 | 0,279 | 0,858 | 0,562 | 0,718 | 0,793 |

- **Không ngưỡng hay thang điểm nào đã thử tới được số của bài.** Trần 0,858 (72 cách tính điểm chuỗi) so với 0,94.
- **AUC của điểm phụ thuộc cách gộp cửa sổ:** điểm lớn nhất cho 0,820, trung bình các cửa sổ cho 0,921. Phần AUC thấp trước đây chủ yếu do gộp bằng điểm lớn nhất; bài không nói gộp thế nào.
- **Đối chứng:** mô hình trigram chỉ học chuỗi benign, trên đúng dữ liệu đã nạp, đạt AUC 0,914 (recall 0,744, báo nhầm 3,4 %). Riêng độ dài chuỗi cho AUC 0,361. Khâu đọc dữ liệu và nhãn vì vậy không phải nguyên nhân. Mốc bên ngoài: poster của Helsinki System Security Lab báo Transformer 0,979 và LSTM 0,972 (chỉ học normal, test 50/50; không phải bài có phản biện).
- Dữ liệu của bài có thể khác: bài mô tả DongTing là container web, cơ sở dữ liệu kèm thời điểm và PID; Readme của DongTing ghi phần normal là bốn bộ regression test của kernel, và chuỗi chỉ có tên syscall.

**U-SCAD, đọc lại điểm cửa sổ đã lưu** (fastText 100, CB-DS đủ):

| Ngưỡng tĩnh tốt nhất chọn bằng nhãn (trần F1 trung bình 9 kịch bản) | Bước 128 | Bước 32 | Bài |
|---|---|---|---|
| Cửa sổ, nhãn thời gian | 0,890 | 0,890 | 0,991 |
| Cửa sổ, nhãn tiến trình | 0,823 | 0,823 | 0,991 |
| Bản ghi | 0,719 | 0,793 | 0,991 |

- Theo cửa sổ, **không ngưỡng tĩnh nào đưa mô hình này tới 0,961**. Nhãn cửa sổ của bài không được nêu, nên một phần khoảng cách có thể do nhãn.
- Ngưỡng khớp ban đầu ở level 0,98, q 10⁻⁴ là 1,52, cao hơn điểm tấn công cao nhất (1,08). Nguyên nhân: 6/58 bản ghi validation và 97/1.409 bản ghi normal của test có một đợt cửa sổ điểm cao (thường 4–5 cửa sổ, tới 0,89), phần lớn ở giây 6–7. Đợt này nằm giữa bản ghi, không phải lỗi đệm cửa sổ. Mô hình dựng lại kém hành vi normal hiếm này.
- SPOT đạt 0,967 theo bản ghi vì ngưỡng tự hạ trong lúc đọc bản ghi tấn công (0,92 xuống khoảng 0,86 khi báo lần đầu, mẫu 40 bản ghi). Điểm SPOT này đồ án chọn bằng nhãn.
- **Bài U-SCAD có số không khớp nhau:** 4 ô F1 ở bảng 7 và 9 không suy ra được từ P và R (ví dụ P 0,802, R 0,822 ghi F1 0,779, tính lại 0,812); hai cặp hàng LSTM-VAE ở bảng 7 trùng hệt nhau; báo nhầm 1,4 % và precision 0,91 cần khoảng 13 % cửa sổ bất thường, trong khi bài ghi dữ liệu có 0,005 % sự kiện bất thường.

**Kết luận:** phần bài mô tả đã được cài, và đối chứng loại trừ lỗi dữ liệu. Cả hai bài **chưa được tái lập**. Chưa thể nói số của bài sai: phần thiếu (code, dữ liệu đã lấy mẫu, nhãn cửa sổ, tham số học) có thể giải thích chênh lệch, nhưng chưa kiểm được. Không tìm thấy bản tái lập độc lập nào của hai bài (tìm web 15/12).

Code: [reproduction_check_a19.py](../scripts/analysis/reproduction_check_a19.py). Kết quả: `/home/tndat/Data/compare-gpu/a19/` (host).

### 4.13 Đọc lại bài DeSFAM lần ba (22/12)

Đọc lại toàn văn bài, cả các bảng và hình dạng ảnh (bảng 5, 6, 11, 13; hình 6 và 15). Không chạy gì mới. Ngoài những điều đã ghi ở 4.5, 4.6 và 4.12, có ba nhóm điều cần ghi lại.

**1. Số trong bài không khớp nhau:**

| Đại lượng | Các chỗ trong bài |
|---|---|
| Báo nhầm của SyscallAD | Bảng 11: recall lớp normal 0,98, tức khoảng 2 %. Bảng 6: FPR 1,6 %. Bảng 13 (DeSFAM đầy đủ): 0,0. Kết luận: "zero false positives" |
| F1 ở α = 0,7 | Bảng 11: 0,92. Hình 6: khoảng 0,93 |
| Tỉ lệ chặn tấn công | Bảng 6: 94 %. Bảng 5 và bảng 13: chặn 14/14 CVE |
| Mức giảm syscall (SRR) | Bảng 4 và mục V.C.1: 78,60 %. Bảng 12: 76,8 %. Bảng 13: 81,6 % |
| Chi phí CPU | Tóm tắt: dưới 1 %. Mục V.D.1: 1,74 %. Kết luận: 1,94 % |
| Độ trễ | Bảng 5: phát hiện trung bình 1,82 ms. Bảng 6: chặn 0,540 µs. Mục VI.C: syscall dưới 300 ns, trong khi bảng 10 đếm syscall ở khoảng 512–1.000 µs |
| Cập nhật EMA | Phương trình 3: cập nhật "sau mỗi cửa sổ". Algorithm 2: chỉ cập nhật khi cửa sổ không bị cờ. Bản cài lại theo Algorithm 2 |
| Ngữ cảnh trong đặc trưng | Mục III.C: PID, namespace và thời điểm được đưa vào đặc trưng. Mục IV.D.3: không có đặc trưng PID hay namespace |

Bảng 11 tự khớp với tập test có khoảng 25 % tấn công: macro recall (0,98 + 0,90)/2 = 0,94; weighted avg 0,96 = accuracy; precision lớp normal tính lại được 0,967. Điều này khớp với 4.12: số 0,94 của bài là độ chính xác cân bằng ở một điểm vận hành.

**2. Chỗ bản cài lại còn khác chữ của bài, chưa thử lúc viết mục này** (hai chỗ đầu đã thử ở mục 4.14):
- **Bỏ qua chấm sâu (bypass):** bài cho những cửa sổ khớp với *cơ sở mẫu PrefixSpan* bỏ qua bước chấm. Bản cài lại (amendment 8) bỏ qua những cửa sổ 15 syscall đã xuất hiện ít nhất 5 lần trong dữ liệu benign. Mẫu PrefixSpan chỉ dài 2–5, nên nếu đọc "khớp" là "chứa một mẫu" thì gần như cửa sổ nào cũng được bỏ qua. Bài không nói rõ khớp nghĩa là gì.
- **Một ngưỡng chung cho ba độ dài:** Algorithm 2 dùng một ngưỡng T và một cặp mô hình cho mọi cửa sổ 5, 10 và 15. `a15_full` dùng mỗi độ dài một mô hình và một T0 riêng. Ba T0 của `a15_full` gần nhau (0,73 / 0,77 / 0,78), nên lúc viết đoán là ít ảnh hưởng. Đoán này sai một phần, xem 4.14.
- **EMA:** bản cài lại đặt lại T về T0 ở đầu mỗi chuỗi (amendment 9). Algorithm 2 chạy trên một dòng syscall liên tục. Biến thể cập nhật sau mọi cửa sổ (phương trình 3) cũng chưa thử.
- **Contamination 2 % của Isolation Forest:** tham số này không đổi `score_samples`, chỉ dời `decision_function` một hằng số. Thang S2 của amendment 19 đã thử cách dời này.
- **Làm sạch dữ liệu:** bài viết đã bỏ các vết "hỏng hoặc không đầy đủ" và chuẩn hoá để giảm nhiễu, nhưng không nói tiêu chí. Bản cài lại không bỏ chuỗi nào, chỉ cắt mỗi chuỗi ở 4.495 syscall.

Hai chỗ đầu đổi điểm của cửa sổ, nên có thể đổi được trần 0,858 của amendment 19. Hai chỗ về EMA chỉ đổi luật quyết định. Không chỗ nào chạm tới hai nguyên nhân chính đã thấy: DongTing chỉ có tên syscall, và bài huấn luyện với chuỗi tấn công sinh thêm theo cách không mô tả. Đối chứng trigram (AUC 0,914) cũng cho thấy dữ liệu phân biệt được, nhưng 11 đặc trưng còn dùng được trên DongTing (10 tỉ lệ nhóm, 1 độ phủ mẫu) bỏ mất tên từng syscall.

**3. Sai sót trong tài liệu của đồ án:** amendment 9 dẫn "Section III-D-2-a" và "III-D-2-d". Đúng ra là mục IV.D.4.a (VAE) và IV.D.4.d (ngưỡng động). Amendment đã đăng ký nên không sửa file; đính chính ghi ở đây.

**Kết luận không đổi:** DeSFAM chưa tái lập; `a15_full` D1 vẫn là cấu hình gần bài nhất. Các số không khớp ở nhóm 1 nên vào phần hạn chế khi viết: không có một con số nào của bài để đối chiếu chắc chắn, ngay cả tỉ lệ báo nhầm.

### 4.14 Amendment 23: hai cách đọc sát chữ của bài trên DongTing (22/12)

[Amendment 23](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-23.json) đăng ký 22/12 10:32, trước khi chấm. Hai nhánh giữ mọi thứ khác của `a15_full` (vòng phản hồi, cửa sổ 5/10/15, cách chọn trên validation):
- `a23_shared`: một ngưỡng chung cho ba độ dài, như Algorithm 2. T0 là p99,5 của điểm gộp từ cửa sổ của cả ba độ dài; EMA chạy một dòng qua mọi cửa sổ của chuỗi. Dùng chung mô hình với `a15_full`.
- `a23_pattern`: cửa sổ được mẫu PrefixSpan benign phủ hết thì bỏ qua chấm, thay cho luật "đã gặp ít nhất 5 lần". Học lại từ đầu.

`a15_full` học lại trong cùng lượt ra đúng số cũ (F1 0,9037, 348 báo nhầm).

| D1, tập test chính thức | `a15_full` | `a23_shared` | `a23_pattern` | Bài |
|---|---|---|---|---|
| Chọn trên validation | validation + EMA, α 0,25, k 2 % | validation + EMA, α 0,25, k 10 % | training + EMA, α 0, k 10 % | α 0,7 |
| F1 | 0,904 | **0,914** | 0,852 | 0,92 |
| Precision / recall | 0,824 / 1,000 | 0,842 / 1,000 | 0,750 / 0,986 | 0,94 / 0,90 |
| Báo nhầm chuỗi benign | 348/678 (51 %) | **306/678 (45 %)** | 537/678 (79 %) | khoảng 2 % |
| AUC của tỉ lệ cửa sổ bị cờ | 0,749 | **0,894** | 0,522 | |
| AUC của điểm cửa sổ lớn nhất | 0,781 | 0,776 | 0,590 | |
| Độ chính xác cân bằng | 0,743 | **0,774** | 0,597 | 0,94 |
| Ở 26,5 % tấn công: F1 / accuracy | 0,584 / 0,623 | 0,615 / 0,668 | 0,471 / 0,414 | 0,92 / 0,96 |
| Cổng F1 (0,92 ± 0,03) | Đạt | Đạt | Không đạt | |

- **Chưa nhánh nào tái lập bài.** Luật đăng ký đòi F1, độ chính xác cân bằng và accuracy ở 26,5 % tấn công đều cách bài không quá 0,03. `a23_shared` chỉ đạt F1.
- **`a23_shared` đủ điều kiện thay `a15_full` D1 làm baseline** (qua cổng F1, báo nhầm thấp hơn, độ chính xác cân bằng cao hơn). Việc thay cần chủ đồ án quyết định và một amendment cho LID-DS. Đến lúc đó, kết quả LID-DS vẫn là của `a15_full` D1.
- AUC tăng ở *tỉ lệ cửa sổ bị cờ*, không ở điểm cửa sổ lớn nhất (0,776 so với 0,781). Mô hình không đổi; phần tăng đến từ luật ngưỡng và EMA chung. Lượt này không tách được tác dụng của T0 chung với tác dụng của dòng EMA chung.
- `a23_pattern` kém hơn hẳn. Trên test, luật mới chỉ bỏ qua 23–52 % cửa sổ benign, luật cũ 64–74 %, nên nhiều cửa sổ benign hơn bị chấm điểm.
- D2 (chọn theo tỉ lệ 25,4 %) của `a23_shared`: k 20 %, recall 0,922, báo nhầm 209/678 (31 %), độ chính xác cân bằng 0,807; ở 26,5 % tấn công F1 0,664. Tốt hơn D2 của `a15_full`, vẫn xa bài.

Kết quả: `/home/tndat/Data/compare-gpu/desfam/dongting-a23/dongting-a23-summary.json` (host). Code: [desfam_dongting_a23.py](../scripts/analysis/desfam_dongting_a23.py). Chạy 1 giờ 16 phút trên laptop, RAM đỉnh 1,9 GB.

### 4.15 Amendment 24–25: cấu hình có EMA, sát bài nhất (22/12)

Chủ đồ án: baseline phải giữ EMA vì bài nhấn mạnh, và càng sát bài càng tốt cả về số liệu lẫn cách dựng. [Amendment 24](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-24.json) tìm trên thang min–max (S3 của 4.12): α {0,25; 0,5; 0,7; 0,85}, T0 từ lỗi VAE hoặc điểm gộp, EMA cập nhật theo Algorithm 2 (chỉ cửa sổ không bị cờ) hoặc theo phương trình 3 (mọi cửa sổ), cửa sổ 15 hoặc 5/10/15 một ngưỡng, có hoặc không vòng phản hồi, k. [Amendment 25](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-25.json) đăng ký luật chọn theo độ sát cách dựng, trước khi thấy điểm test nhưng sau khi thấy một phần điểm validation.

| Tập test DongTing | Bài | Chọn theo luật (amendment 25) | Trùng cả bốn điểm cách dựng | EMA, chỉ cửa sổ 15 | Min–max, ngưỡng cố định (4.12) |
|---|---|---|---|---|---|
| α | 0,7 | 0,25 | **0,7** | 0,25 | 0,7 |
| Cập nhật EMA | hai chỗ mâu thuẫn | phương trình 3 | Algorithm 2 | phương trình 3 | không có |
| Cửa sổ | 5/10/15 | 5/10/15 | 5/10/15 | 15 | 15 |
| k | không nêu | 2 % | 10 % | 10 % | 20 % |
| F1 | 0,92 | **0,926** | 0,909 | 0,858 | 0,933 |
| Precision / recall | 0,94 / 0,90 | 0,916 / 0,936 | 0,849 / 0,977 | 0,963 / 0,774 | 0,881 / 0,993 |
| Báo nhầm benign | khoảng 2 % | 140/678 (21 %) | 283/678 (42 %) | 49/678 (7 %) | 220/678 (32 %) |
| Độ chính xác cân bằng | 0,94 | **0,865** | 0,780 | 0,851 | 0,834 |
| Ở 26,5 % tấn công: F1 / accuracy | 0,92 / 0,96 | 0,746 / 0,831 | 0,623 / 0,687 | 0,784 / 0,887 | 0,686 / 0,760 |

- **Chưa tái lập:** F1 đạt, độ chính xác cân bằng và accuracy ở 26,5 % tấn công vẫn cách bài hơn 0,03.
- Cả hai cấu hình 5/10/15 lấy T0 từ lỗi VAE và có vòng phản hồi. Vòng phản hồi không đổi gì: trên thang này vòng đầu không có chuỗi benign nào bị cờ.
- T0 trên thang min–max chỉ khoảng 0,009, thấp hơn sàn T_min = 0,5 của bài. Từ lần cập nhật đầu tiên của mỗi chuỗi, ngưỡng do sàn 0,5 và EMA quyết định, không phải do T0.
- Còn khác bài: thang min–max thay cho điểm thô, k do đồ án đặt, không có tăng cường chuỗi tấn công, và α 0,25 ở cấu hình chọn theo luật.
- Test đã được xem nhiều lần từ amendment 8, và thang min–max được chọn sau khi thấy điểm test của nó. Các số này không phải đánh giá độc lập.
- **Đính chính:** `a15_full` D1 không phải cấu hình duy nhất qua mốc F1. Cấu hình min–max ngưỡng cố định của amendment 19 (15/12) đã có F1 0,933 trên tập test chính thức, nhưng 4.12 chỉ báo 0,686 ở tỉ lệ 26,5 %.

Kết quả: `/home/tndat/Data/compare-gpu/desfam/dongting-a24/dongting-a24-summary.json`, `/home/tndat/Data/compare-gpu/desfam/dongting-a24/dongting-a25-summary.json` (host). Code: [desfam_dongting_a24.py](../scripts/analysis/desfam_dongting_a24.py), [desfam_dongting_a25.py](../scripts/analysis/desfam_dongting_a25.py), [minmax.py](desfam/minmax.py).

### 4.16 Amendment 30–32: lỗi khởi đầu ngưỡng, lượt thử cuối và cấu hình được giữ (23/12)

- **F1 0,926 ở mục 4.15 không phải bằng chứng gần tái lập.** T0 = 0,009 thấp hơn sàn 0,5, nên cửa sổ đầu tiên được chấm của mỗi chuỗi luôn bị báo; với k 2 %, chuỗi có từ 50 cửa sổ trở xuống bị báo chỉ vì cửa sổ đó. 675/1.529 chuỗi bắt được và 84/140 báo nhầm chỉ có nhờ điều này. Bắt đầu từ sàn: 854/1.633, 56/678, F1 0,672. Bỏ VAE: F1 0,924.
- **Sửa khởi đầu ngưỡng và thang điểm (amendment 30):** α 0,25 F1 0,720, độ chính xác cân bằng 0,750; α 0,7 F1 0,685 và 0,727.
- **Lượt thử cuối (amendment 31):** chia ngẫu nhiên, cắt 315 syscall, 26,5 % tấn công, 4 lượt chia. Trần độ chính xác cân bằng 0,808 (học trên benign) và 0,801 (rừng cô lập học thêm tấn công), dưới mốc 0,91; trigram 0,828. Theo luật dừng lúc đó: không tái lập được từ bài. (Luật dừng này đã rút ngày 31/12 vì thầy chưa chấp nhận bản nào; xem 4.27.)
- **Cấu hình dùng tạm (amendment 32, chủ đồ án chọn, thầy chưa chấp nhận):** cấu hình của mục 4.15 (α 0,25), vì gần F1 và độ chính xác cân bằng của bài nhất trong các cấu hình có EMA và cửa sổ 5/10/15. Việc chọn dùng nhãn test. Căn cứ theo chữ: Algorithm 2 đặt T = T0 và chỉ áp T_min khi cập nhật. Mọi số của nó phải kèm câu "không tái lập được" và tác dụng của ngưỡng khởi đầu; trên LID-DS báo thêm bản bắt đầu từ sàn.

### 4.17 Amendment 33–34: U-SCAD học lâu hơn cho kết quả tệ hơn (24/12)

Bài U-SCAD không nêu số vòng học. [Amendment 33](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-33.json) tăng giới hạn từ 20 lên 200 vòng (dừng sau 10 vòng lỗi không giảm, trước là 3). Ngưỡng giữ nguyên: SPOT level 0,98, q 10⁻³, chấm theo bản ghi. CB-DS đủ 9 kịch bản:

| | Tối đa 20 vòng | Học lâu (87 vòng) | Bài |
|---|---|---|---|
| Bắt được | 837/891 | 836/891 | |
| Báo nhầm | 0/1.410 | 53/1.410 | |
| F1 trung bình kịch bản | 0,967 | **0,755** | 0,991 |
| AUC bản ghi | 0,989 | 0,995 | |

- **Học lâu hơn thì kết quả tệ hơn ở điểm vận hành đã chốt:** thêm 53 báo nhầm, không bắt thêm được bản ghi nào.
- Khả năng phân biệt của mô hình không giảm (AUC 0,995). Điểm số đổi thang: ngưỡng khởi đầu của SPOT giảm từ 0,922 xuống 0,662, trong khi bản ghi bình thường cao nhất vẫn đạt 0,812. Level và q được chọn bằng nhãn trên điểm của bản 20 vòng, nên phép so này nghiêng về bản đó. Không chọn lại level và q cho bản học lâu.
- LID-DS mới chấm một kịch bản với bản học lâu (CVE-2017-7529): 36/36, 5/219 báo nhầm; bản 20 vòng 36/36, 3/219.
- **Kết luận ([amendment 34](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-34.json)):** baseline là bản tối đa 20 vòng, gần số của bài nhất. Độ dài học được chọn sau khi thấy kết quả CB-DS. LID-DS chạy tiếp 12 kịch bản còn lại với bản này.

### 4.18 DeSFAM trên LID-DS 2021 development, đủ 15 kịch bản (25/12)

Cấu hình được giữ ở mục 4.16. Bảng từng kịch bản và cách đọc phụ: [validation-evidence/results-20261226/desfam-a32](../validation-evidence/results-20261226/desfam-a32/README.md).

| | DeSFAM | DeSFAM, ngưỡng từ sàn | Pulse |
|---|---|---|---|
| Bắt được | 157/544 (28,9 %) | 157/544 | 529/544 (97,2 %) |
| Báo nhầm | 28/3.403 (0,82 %) | 27/3.403 | 5/3.403 (0,15 %) |
| Precision | 0,849 | 0,853 | 0,991 |
| F1 | 0,431 | 0,431 | 0,981 |
| Accuracy | 0,895 | 0,895 | 0,995 |
| Độ chính xác cân bằng | 0,640 | 0,640 | 0,985 |
| AUC bản ghi | 0,731 | 0,733 | 0,991 |

McNemar so với Pulse: 372 bản ghi tấn công chỉ Pulse bắt, 0 chỉ DeSFAM (p_holm 4·10⁻¹¹²); báo nhầm 5 chỉ Pulse, 28 chỉ DeSFAM (p_holm 7·10⁻⁵).

- **DeSFAM được dựng lại theo bài, không tái lập được số công bố.** Trên DongTing, 675/1.529 chuỗi bắt được và 84/140 báo nhầm chỉ có vì ngưỡng khởi đầu T0 = 0,009 thấp hơn sàn 0,5; bắt đầu từ sàn thì F1 còn 0,672.
- **Trên LID-DS, chỗ khởi đầu của ngưỡng gần như không ảnh hưởng:** bắt đầu từ sàn chỉ bớt một báo nhầm, vì bản ghi dài hơn nhiều so với chuỗi của DongTing.
- **Luật 2 % bỏ sót nhiều ở kịch bản mà điểm vẫn tách được:** CVE-2020-23839, CVE-2020-9484, EPS_CWE-434 và PHP_CWE-434 có AUC 0,975–0,980 nhưng chỉ bắt 27/143, vì tỉ lệ cửa sổ bị cờ của phần lớn bản ghi tấn công dưới 2 %. CVE-2020-13942 có AUC 0,052: bản ghi bình thường có tỉ lệ cờ cao hơn bản ghi tấn công.
- **38/157 bản ghi bắt được đã đạt tỉ lệ 2 % từ trước lúc khai thác,** nên không chắc cảnh báo đó do tấn công.
- **CVE-2019-5418: mô hình độ dài 5 và 10 phân kỳ,** chỉ độ dài 15 còn đóng góp cờ. Bỏ kịch bản này: 150/508, 26/3.175, F1 0,439.
- **Phần development có lợi cho Pulse:** cấu hình Pulse được chọn trên chính phần này. DeSFAM không dùng nhãn LID-DS, nhưng cấu hình của nó được chọn bằng nhãn test DongTing.

Số này thay cho số LID-DS của các bản DeSFAM trước (amendment 17, 21–22).

### 4.19 Ngưỡng có phải lý do bắt được ít trên LID-DS không (amendment 36, 26/12)

[Amendment 36](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-36.json) chỉ chẩn đoán trên điểm đã lưu, có dùng nhãn tấn công, không đổi cấu hình nào. Số đầy đủ: [threshold.json](../validation-evidence/results-20261226/threshold-a36/threshold.json).

**DeSFAM: ngưỡng không quá thấp. Mức 2 % quá cao ở một số kịch bản, nhưng phần lớn phần bỏ sót là do điểm số.**
- Bài cho ngưỡng cửa sổ (T0 = p99,5 lỗi VAE, sàn 0,5, β 0,9). Bài không nói bao nhiêu cửa sổ bị cờ thì tính cả bản ghi; k 2 % do đồ án đặt, chọn trên DongTing (chuỗi tối đa 4.495 syscall). Trên LID-DS, trung vị số cửa sổ mỗi bản ghi từ khoảng 1.000 đến 834.000, nên đoạn tấn công ngắn bị pha loãng.
- Sàn 0,5 nằm gần p99,5 của điểm cửa sổ bình thường trên LID-DS (0,49–0,75 tuỳ kịch bản), đúng ý của bài. T0 thấp hơn sàn ở mọi kịch bản nên không còn tác dụng.

| Quy tắc, 15 kịch bản | Bắt được | Báo nhầm | AUC |
|---|---|---|---|
| EMA phương trình 3 từ sàn, k 2 % | 157/544 | 27/3.403 | 0,729 |
| EMA Algorithm 2 từ sàn, k 2 % | 165/544 | 54/3.403 | 0,727 |
| Ngưỡng cố định 0,4, k 2 % | 178/544 | 131/3.403 | 0,707 |
| Ngưỡng cố định 0,3, k 2 % | 234/544 | 292/3.403 | 0,723 |
| EMA phương trình 3, 2 % trong một đoạn 4.490 cửa sổ bất kỳ | 223/544 | 197/3.403 | 0,700 |
| EMA phương trình 3, k 0,24 % (độ chính xác cân bằng cao nhất, chọn bằng nhãn) | 308/544 | 638/3.403 | 0,729 |

- Hạ ngưỡng thì bắt thêm nhưng báo nhầm tăng nhanh; AUC không tăng. Giữ 28 báo nhầm thì không quy tắc nào đã thử bắt quá 174/544.
- **7 kịch bản có AUC từ 0,975** (CVE-2012-2122, CVE-2017-12635_6, CVE-2017-7529, CVE-2020-23839, CVE-2020-9484, EPS_CWE-434, PHP_CWE-434): hiện bắt 134/251; chọn k riêng từng kịch bản bằng nhãn, mỗi kịch bản tối đa 5 báo nhầm, được 226/251.
- **8 kịch bản còn lại** (AUC 0,05–0,82): hiện 23/293; cũng cách chọn đó chỉ được 44/293. Ở đây lỗi nằm ở điểm số, không ở ngưỡng.
- Hai con số chọn bằng nhãn là trần, không phải kết quả.

**U-SCAD (7 kịch bản đã xong): ngưỡng quá thấp khi bản ghi dài.** Bài chỉ nói dùng POT để chọn ngưỡng động, không cho level hay q. q = 10⁻³ là xác suất vượt ngưỡng của *mỗi cửa sổ* và được chọn trên CB-DS. Bản ghi vài nghìn cửa sổ thì trung bình có vài lần vượt dù không có tấn công.

| Kịch bản | Cửa sổ mỗi bản ghi bình thường (trung vị) | Bản ghi bình thường vượt ngưỡng đầu | Bản ghi tấn công vượt ngưỡng đầu | AUC |
|---|---|---|---|---|
| CVE-2017-7529 | 16 | 3/219 | 36/36 | 0,996 |
| CVE-2014-0160 | 25 | 10/227 | 0/36 | 0,275 |
| CVE-2012-2122 | 120 | 21/229 | 12/36 | 0,682 |
| CVE-2017-12635_6 | 2.886 | 129/226 | 36/36 | 1,000 |
| CVE-2019-5418 | 5.785 | 212/228 | 21/36 | 0,207 |
| Juice-Shop | 6.189 | 202/228 | 27/36 | 0,471 |
| CVE-2020-13942 | 11.276 | 162/227 | 34/35 | 0,917 |

Bảng này dùng ngưỡng đầu của SPOT, chưa cho ngưỡng cập nhật dọc bản ghi, nên có thể lệch vài bản ghi so với số chính thức. Nâng ngưỡng sẽ cứu CVE-2017-12635_6 và phần lớn CVE-2020-13942. CVE-2014-0160, CVE-2019-5418 và Juice-Shop có AUC dưới 0,5, không ngưỡng nào cứu được.

**Kết luận:** cấu hình đang dùng đúng những gì hai bài có nêu. Hai tham số bài không nêu (k của DeSFAM, q của U-SCAD) được chọn trên bộ dữ liệu có bản ghi ngắn và không hợp với bản ghi dài của LID-DS. Pulse hiệu chỉnh ngưỡng riêng từng kịch bản trên dữ liệu bình thường, hai baseline chưa có bước tương đương cho k và q; phải ghi điểm này khi so sánh.

### 4.20 Cách đọc phụ: mức báo chỉnh theo từng kịch bản bằng dữ liệu bình thường (amendment 37, 27/12)

Chủ đồ án duyệt 27/12. [Amendment 37](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-37.json) đăng ký trước khi có số. Mức báo của từng kịch bản lấy từ các bản ghi bình thường giữ lại, đúng luật và hằng số của Pulse (Gumbel cắt đuôi, trim 0,005, α' 0,0003). Bên cạnh là mức bằng giá trị lớn nhất của các bản ghi đó. **Số chính vẫn là 4.18; bảng này chỉ đặt cạnh.**

**DeSFAM, 15 kịch bản** (thay k 2 %, giữ nguyên luật cửa sổ và EMA):

| | Số chính (k 2 %) | Mức theo luật của Pulse | Mức bằng giá trị lớn nhất | Pulse |
|---|---|---|---|---|
| Bắt được | 157/544 | 163/544 (30,0 %) | 202/544 (37,1 %) | 529/544 |
| Báo nhầm | 28/3.403 | 20/3.403 (0,59 %) | 64/3.403 (1,88 %) | 5/3.403 |
| Precision | 0,849 | 0,891 | 0,759 | 0,991 |
| F1 | 0,431 | 0,448 | 0,499 | 0,981 |
| Độ chính xác cân bằng | 0,640 | 0,647 | 0,676 | 0,985 |
| AUC (không đổi theo mức) | 0,731 | 0,731 | 0,731 | 0,991 |

- **Chỉnh theo kịch bản cải thiện rất ít.** Kết luận so với Pulse không đổi: ở luật của Pulse, 366 bản ghi tấn công chỉ Pulse bắt, 0 chỉ DeSFAM (p_holm 3·10⁻¹¹⁰); báo nhầm 5 chỉ Pulse, 20 chỉ DeSFAM (p_holm 0,004).
- Ngưỡng cửa sổ bắt đầu từ sàn: 167/544, 20/3.403 báo nhầm, F1 0,457.
- Bỏ CVE-2019-5418 (hai độ dài phân kỳ): 156/508, 17/3.175, F1 0,458.
- Mức tính ra khác nhau nhiều giữa các kịch bản (0,1 % đến 8,8 %). Ở PHP_CWE-434 mức lên 7,9 % vì dữ liệu giữ lại có bản ghi bình thường bị cờ tới 10,7 % cửa sổ, nên bắt được 0/35 dù AUC 0,975. Trần 270/544 của mục 4.19 cần nhãn tấn công, dữ liệu bình thường không cho được mức đó.

| Kịch bản | k 2 %: bắt · báo nhầm | Mức theo luật của Pulse | Bắt · báo nhầm | Mức lớn nhất | Bắt · báo nhầm |
|---|---|---|---|---|---|
| Bruteforce_CWE-307 | 1/42 · 1 | 8,81 % | 1/42 · 0 | 11,54 % | 1/42 · 0 |
| CVE-2012-2122 | 36/36 · 12 | 3,68 % | 36/36 · 0 | 2,45 % | 36/36 · 5 |
| CVE-2014-0160 | 7/36 · 9 | 2,23 % | 7/36 · 8 | 1,98 % | 7/36 · 9 |
| CVE-2017-12635_6 | 36/36 · 0 | 0,25 % | 36/36 · 0 | 0,14 % | 36/36 · 8 |
| CVE-2017-7529 | 35/36 · 0 | 1,04 % | 36/36 · 2 | 1,64 % | 36/36 · 1 |
| CVE-2018-3760 | 0/37 · 0 | 1,01 % | 0/37 · 0 | 1,22 % | 0/37 · 0 |
| CVE-2019-5418 | 7/36 · 2 | 1,47 % | 7/36 · 3 | 6,25 % | 2/36 · 0 |
| CVE-2020-13942 | 0/35 · 0 | 0,10 % | 0/35 · 1 | 0,07 % | 1/35 · 7 |
| CVE-2020-23839 | 10/36 · 0 | 0,85 % | 21/36 · 1 | 0,58 % | 27/36 · 4 |
| CVE-2020-9484 | 5/36 · 0 | 0,43 % | 11/36 · 2 | 0,44 % | 11/36 · 2 |
| CWE-89-SQL-injection | 0/36 · 1 | 2,14 % | 0/36 · 1 | 3,75 % | 0/36 · 0 |
| EPS_CWE-434 | 5/36 · 0 | 0,23 % | 5/36 · 0 | 0,10 % | 33/36 · 24 |
| Juice-Shop | 8/36 · 1 | 8,06 % | 1/36 · 0 | 4,52 % | 6/36 · 0 |
| PHP_CWE-434 | 7/35 · 2 | 7,92 % | 0/35 · 1 | 10,67 % | 0/35 · 0 |
| ZipSlip | 0/35 · 0 | 0,22 % | 2/35 · 1 | 0,18 % | 6/35 · 4 |

**Phải nêu khi dùng:** cách đọc này thêm vào sau khi đã thấy kết quả LID-DS development, là phần của đồ án, không có trong bài. Hằng số của luật được chọn cho Pulse trên chính phần này. DeSFAM vẫn là bản không tái lập được số công bố (4.16).

**U-SCAD:** mục 4.21. Dữ liệu: [desfam-15scenarios.json](../validation-evidence/results-20261227/calibrated-a37/desfam-15scenarios.json).

### 4.21 U-SCAD trên LID-DS 2021 development, đủ 15 kịch bản, và so ba phương pháp (27/12)

Cấu hình được chấp nhận (amendment 34/35): fastText 100, tối đa 21.000 cửa sổ học mỗi kịch bản, tối đa 20 vòng, SPOT level 0,98, q 10⁻³, chấm theo bản ghi. Không kịch bản nào thiếu hay lỗi. CVE-2012-2122 học trên GPU, 14 kịch bản còn lại trên CPU lab.

| 15 kịch bản | U-SCAD | DeSFAM | Pulse |
|---|---|---|---|
| Bắt được | 352/544 (64,7 %) | 157/544 (28,9 %) | 529/544 (97,2 %) |
| Báo nhầm | 1.531/3.403 (45,0 %) | 28/3.403 (0,82 %) | 5/3.403 (0,15 %) |
| Precision | 0,187 | 0,849 | 0,991 |
| F1 | 0,290 | 0,431 | 0,981 |
| Accuracy | 0,563 | 0,895 | 0,995 |
| Độ chính xác cân bằng | 0,599 | 0,640 | 0,985 |
| AUC trung bình các kịch bản | 0,672 | 0,764 | 0,996 |

AUC ở đây là trung bình từng kịch bản, vì thang điểm U-SCAD của mỗi kịch bản khác nhau (gộp chung: U-SCAD 0,565, DeSFAM 0,731, Pulse 0,991).

McNemar so với Pulse: 186 bản ghi tấn công chỉ Pulse bắt, 9 chỉ U-SCAD (đều ở Juice-Shop, nơi U-SCAD báo nhầm 202/228); báo nhầm 2 chỉ Pulse, 1.528 chỉ U-SCAD (p_holm dưới 10⁻⁴³ ở cả hai).

- **8 kịch bản U-SCAD tách được tấn công** (AUC 0,917–1,000): bắt 288/294, nhưng báo nhầm 841/1.807. Vấn đề ở đây là ngưỡng (4.19).
- **7 kịch bản không tách được** (AUC 0,111–0,682): bắt 64/250, báo nhầm 690/1.596. Đổi ngưỡng không giúp.
- U-SCAD không có số công bố trên LID-DS 2021, nên không đối chiếu được với bài.

**Cách đọc phụ (amendment 37)**, mức báo theo từng kịch bản lấy từ dữ liệu bình thường, thay cho SPOT; không phải ngưỡng POT:

| U-SCAD, 15 kịch bản | Số chính (SPOT) | Mức theo luật của Pulse | Mức bằng giá trị lớn nhất |
|---|---|---|---|
| Bắt được | 352/544 | 39/544 | 195/544 |
| Báo nhầm | 1.531/3.403 | 0/3.403 | 39/3.403 |
| Precision | 0,187 | 1,000 | 0,833 |
| F1 | 0,290 | 0,134 | 0,501 |
| Độ chính xác cân bằng | 0,599 | 0,536 | 0,673 |

- Luật của Pulse quá chặt với điểm của U-SCAD: hết báo nhầm nhưng chỉ còn bắt 39/544. Hằng số α' 0,0003 được chọn cho Pulse, không hợp với phân phối điểm của U-SCAD.
- Mức bằng giá trị lớn nhất cho kết quả cân đối nhất của U-SCAD: F1 0,501, xấp xỉ DeSFAM ở cùng cách đọc (0,499).
- **Dưới cả ba cách đọc, cả hai baseline đều kém Pulse xa.** Các điều phải nêu ở 4.20 áp dụng cho cả bảng này.

**Từng kịch bản** (mỗi ô: bắt · báo nhầm; "luật" là luật của Pulse, "lớn nhất" là giá trị lớn nhất):

| Kịch bản | U-SCAD số chính | AUC | U-SCAD luật | U-SCAD lớn nhất | DeSFAM số chính | AUC | Pulse | AUC |
|---|---|---|---|---|---|---|---|---|
| Bruteforce_CWE-307 | 37/42 · 17/230 | 0,979 | 0 · 0 | 23 · 2 | 1 · 1 | 0,698 | 42 · 0 | 1,000 |
| CVE-2012-2122 | 11/36 · 21/229 | 0,682 | 3 · 0 | 9 · 2 | 36 · 12 | 1,000 | 36 · 0 | 1,000 |
| CVE-2014-0160 | 0/36 · 10/227 | 0,275 | 0 · 0 | 0 · 2 | 7 · 9 | 0,595 | 36 · 0 | 1,000 |
| CVE-2017-12635_6 | 36/36 · 130/226 | 1,000 | 36 · 0 | 36 · 3 | 36 · 0 | 1,000 | 36 · 0 | 1,000 |
| CVE-2017-7529 | 36/36 · 3/219 | 0,996 | 0 · 0 | 36 · 1 | 35 · 0 | 1,000 | 36 · 0 | 1,000 |
| CVE-2018-3760 | 37/37 · 126/221 | 0,992 | 0 · 0 | 35 · 7 | 0 · 0 | 0,574 | 37 · 0 | 1,000 |
| CVE-2019-5418 | 21/36 · 213/228 | 0,207 | 0 · 0 | 0 · 0 | 7 · 2 | 0,469 | 36 · 0 | 1,000 |
| CVE-2020-13942 | 34/35 · 162/227 | 0,917 | 0 · 0 | 0 · 0 | 0 · 0 | 0,052 | 34 · 0 | 0,998 |
| CVE-2020-23839 | 1/36 · 63/228 | 0,299 | 0 · 0 | 1 · 4 | 10 · 0 | 0,978 | 36 · 1 | 0,996 |
| CVE-2020-9484 | 36/36 · 121/228 | 1,000 | 0 · 0 | 36 · 4 | 5 · 0 | 0,980 | 36 · 1 | 1,000 |
| CWE-89-SQL-injection | 36/36 · 133/228 | 0,962 | 0 · 0 | 0 · 3 | 0 · 1 | 0,527 | 36 · 0 | 1,000 |
| EPS_CWE-434 | 36/36 · 149/228 | 0,977 | 0 · 0 | 18 · 4 | 5 · 0 | 0,979 | 36 · 1 | 1,000 |
| Juice-Shop | 27/36 · 202/228 | 0,471 | 0 · 0 | 1 · 1 | 8 · 1 | 0,809 | 23 · 1 | 0,942 |
| PHP_CWE-434 | 3/35 · 127/228 | 0,111 | 0 · 0 | 0 · 1 | 7 · 2 | 0,975 | 35 · 0 | 1,000 |
| ZipSlip | 1/35 · 54/228 | 0,219 | 0 · 0 | 0 · 5 | 0 · 0 | 0,819 | 34 · 1 | 1,000 |

**Phải nêu khi dùng:** U-SCAD chưa tái lập theo cách của bài; chấm theo bản ghi, level và q chọn bằng nhãn trên CB-DS là phần đồ án thêm. Phần development có lợi cho Pulse vì cấu hình Pulse được chọn trên đó. Dữ liệu: [uscad-a34](../validation-evidence/results-20261227/uscad-a34/vs-pulse-15scenarios.json), [calibrated-a37](../validation-evidence/results-20261227/calibrated-a37/uscad-15scenarios.json).

### 4.22 Đối chiếu lại U-SCAD và DeSFAM với bài (amendment 39, 28/12)

Chủ đồ án yêu cầu xem kỹ hai bản tái lập có lệch nhiều so với bài không. Đọc lại nguyên văn hai bài (cả hình) và toàn bộ code của gói `re-implement`, rồi đo trên điểm và mô hình đã lưu. [Amendment 39](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-39.json) đăng ký trước khi đo; đây là chẩn đoán, không đổi cấu hình hay số chính nào.

**Kết luận**

| | U-SCAD | DeSFAM |
|---|---|---|
| Khung xử lý | Đúng bài: lọc 16-gram và template, Syscall2vec, Transformer 3 lớp, 8 đầu, 512, ngưỡng động POT (SPOT) | Đúng bài: cửa sổ 5/10/15, VAE 32–8–32, Isolation Forest, EMA |
| Mức lệch | **Vừa.** Hai chỗ nhúng tham số khác bài mà trước đây chưa ghi (mục 1) | **Lớn.** Phần VAE gần như không góp vào điểm (mục 3), α và luật 2 % không phải của bài |
| Số của bài | Khớp được nếu bài chấm kiểu TranAD (mục 2); chưa chứng minh được | Không tái lập được |

**1. U-SCAD: hai chỗ lệch mới thấy, đều ở Syscall2vec**

- **Độ lớn vector fastText.** Bài trích thư viện fastText của Facebook. Hàm vector câu của thư viện đó chia mỗi vector từ cho độ dài của nó trước khi lấy trung bình; hình 5 của bài cũng ghi các giá trị 0,04 và 0,06. Bản cài lại dùng gensim và lấy trung bình vector thô. Đo trên bốn mô hình LID-DS, chỉ bản ghi validation bình thường:

| Kịch bản | Giá trị điển hình mỗi chiều của vector template | Phần lỗi tái tạo đến từ fastText | Phần lỗi đến từ loại syscall |
|---|---|---|---|
| CVE-2018-3760 | 1,06 | 97,5 % | 1,2 % |
| CVE-2020-23839 | 1,45 | 95,0 % | 3,3 % |
| EPS_CWE-434 | 0,78 | 97,5 % | 1,1 % |
| ZipSlip | 0,50 | 95,5 % | 2,5 % |

  Điểm của U-SCAD vì vậy gần như chỉ đo chuỗi tham số. Syscall lạ, giá trị số lạ gần như không làm điểm tăng.
- **Một vector chung thay cho từng trường.** Hình 5 ghi `evt.path:[(0,04,..),(0,06,..)]`, tức mỗi trường cấu trúc có cặp vector template và biến riêng; bài còn tính lỗi theo từng tham số. Bản cài lại ghép mọi trường của sự kiện thành một chuỗi rồi lấy một cặp vector.
- Phụ: khi thay vector nén của encoder bằng một vector trung bình cố định, lỗi trên dữ liệu bình thường chỉ tăng 1,2–1,8 lần, trong khi phương sai của dữ liệu lớn hơn lỗi 5–35 lần. Mạng chủ yếu đoán sự kiện kế tiếp từ các sự kiện trước, ít dùng cả cửa sổ. Bài không nêu cách nén nên chưa kết luận được đây là lệch.

Hai chỗ đầu có thể làm U-SCAD trên LID-DS yếu hơn bản của bài, nhất là ở 7 kịch bản có AUC tối đa 0,682. Mức ảnh hưởng đo trên bốn trường hợp ở 4.23: rất lớn ở PHP_CWE-434 và CB-DS, không đáng kể ở hai kịch bản kia. **Khi trích số U-SCAD trên LID-DS phải nêu điều này.**

**2. U-SCAD: bài nhiều khả năng chấm theo kiểu TranAD**

- Đoạn cửa sổ cục bộ K, cách đệm và POT ở mục 3.4.2–3.4.3 gần trùng lời văn của TranAD (Tuli và c.s., VLDB 2022). Bài lại trích DGHL, một mô hình không có encoder theo bài báo của nó. Đính chính 30/12: repo của DGHL có thêm một bản thử có encoder, cũng dùng cửa sổ 256, và cũng chấm theo đoạn (mục 4.26).
- Code công khai của TranAD tính cả đoạn tấn công là bắt được khi có một điểm trong đoạn vượt ngưỡng (point adjustment, `adjust_predicts` trong `src/pot.py`).
- Hình 9 của bài: trong vùng tấn công, nhiều cửa sổ có điểm thấp ngang mức bình thường. (Đính chính 31/12: bản trước lấy đường ngang trong hình làm ngưỡng để tính tỉ lệ. Đường đó chỉ là giữa trục, nên con số ấy đã bỏ.) Bảng 7 ghi recall 0,998 cho chính kịch bản đó. Đếm thẳng từng cửa sổ khó ra con số này.

Chấm lại điểm CB-DS đã lưu theo cửa sổ (F1 trung bình 9 kịch bản, bài 0,991):

| Ngưỡng | Đếm thẳng từng cửa sổ | Kiểu TranAD |
|---|---|---|
| SPOT đang dùng, level 0,98, q 10⁻³ (chọn bằng nhãn theo bản ghi) | 0,151 | **0,969** |
| Chọn bằng nhãn (trần) | 0,890 | **0,995** |
| Đối chứng: điểm ngẫu nhiên, ngưỡng chọn bằng nhãn | 0,299 | 0,910–0,920 |

- Đếm thẳng thì không ngưỡng nào tới 0,991. Kiểu TranAD thì tới: 0,995 với ngưỡng chọn bằng nhãn, 0,969 với SPOT đang dùng (precision 1,000, recall 0,942), trong khoảng ± 0,03 của bài. Code TranAD cũng đặt level riêng cho từng bộ dữ liệu.
- Đây là **bằng chứng tương thích, không phải bằng chứng tác giả đã làm vậy**. Cách chấm này còn rất dễ: điểm ngẫu nhiên đã được 0,91–0,92.
- Trên CB-DS, mỗi bản ghi tấn công là một đoạn, nên kiểu TranAD gần với cách đọc theo bản ghi mà thầy chấp nhận (F1 0,967).

**3. DeSFAM: VAE gần như bị tắt**

Thang min–max lấy lỗi VAE lớn nhất khi học làm mốc 1. Mốc này là giá trị ngoại lai (tới 4.868 ở Bruteforce_CWE-307, 77.076 ở CVE-2019-5418), nên lỗi VAE của các cửa sổ khác bị ép về gần 0:

- Trên DongTing, 99,5 % cửa sổ validation bình thường được VAE cộng tối đa 0,002 vào điểm, trong khi sàn ngưỡng là 0,5. Bỏ hẳn VAE, F1 vẫn 0,924 so với 0,926 (4.16).
- Trên LID-DS, mức cộng tối đa đó dưới 0,01 ở 8/15 kịch bản, lớn nhất 0,115 (CVE-2014-0160).
- **Baseline DeSFAM thực chất gần như chỉ là Isolation Forest.** Bài đặt trọng số VAE 0,7. Điều này cũng giải thích vì sao phải dùng α 0,25: cửa sổ nào có lỗi VAE gần 0 thì với α 0,7 chỉ đạt điểm tối đa khoảng 0,3, không vượt được sàn 0,5.

Các chỗ lệch khác đã ghi từ trước: ngưỡng xuất phát 0,009 thấp hơn sàn; luật 2 % cửa sổ chọn bằng nhãn; bỏ qua cửa sổ đã gặp ít nhất 5 lần thay cho mẫu PrefixSpan; tập test 70,7 % tấn công so với khoảng 26,5 %; DongTing không có thời gian. Các thang điểm khác đã thử ở amendment 19, 30 và 31. Độ chính xác cân bằng cao nhất vẫn là 0,865 của cấu hình đang giữ, so với 0,94 của bài, nên sửa riêng thang điểm không đủ để tái lập.

**4. Những chỗ đã kiểm và khớp:** kích thước mạng, che loại syscall, luật 16-gram và phân vị 60, mã hoá số (dấu, trị tuyệt đối), phương trình 2 và 3 của DeSFAM, β 0,9, T_min 0,5, phân vị 99,5, bước 3. **Đính chính 2/1:** câu cũ ở đây nói tỉ lệ sự kiện còn lại sau lọc của U-SCAD (19 %) cùng cỡ với bài (13 %). So như vậy là sai, vì con số của bài tính cả phần ngữ cảnh quanh sự kiện; tính đúng cách đó thì bản cài lại giữ 67 % ở bản ghi bình thường và 94 % ở bản ghi tấn công (mục 4.29).

Dữ liệu: [fidelity-a39](../validation-evidence/results-20261228/fidelity-a39/). Code: [fidelity_check.py](../scripts/analysis/fidelity_check.py). Sau khi đăng ký, script chỉ đổi cách nạp file mô hình, chạy song song và ghi kết quả sớm; cách tính giữ nguyên.

### 4.23 U-SCAD sau khi sửa hai chỗ lệch, lượt ngắn (amendment 40, 30/12)

Hai sửa đổi: vector từ chia cho độ dài trước khi lấy trung bình (`unit_vectors`), và mỗi trường cấu trúc có cặp vector template và biến riêng (`per_field`; LID-DS 2 trường, CB-DS 6 trường). Mọi thứ khác giữ như bản được chấp nhận, kể cả ngưỡng SPOT level 0,98, q 10⁻³, chấm theo bản ghi. **Baseline được chấp nhận chưa đổi.** Mỗi trường hợp chỉ học một lần, trên CPU lab.

| Dữ liệu | Bản | Phát hiện | Báo nhầm | F1 | AUC |
|---|---|---|---|---|---|
| CB-DS | được chấp nhận | 837/891 | 0/1.410 | 0,967 | 0,989 |
| | sửa cả hai | 891/891 | 37/1.410 | 0,843 | **1,000** |
| PHP_CWE-434 | được chấp nhận | 3/35 | 127/228 | 0,036 | 0,111 |
| | sửa cả hai | 35/35 | 114/228 | 0,380 | **1,000** |
| CVE-2014-0160 | được chấp nhận | 0/36 | 10/227 | 0 | 0,275 |
| | sửa cả hai | 0/36 | 14/227 | 0 | 0,278 |
| | chỉ `unit_vectors` | 0/36 | 17/227 | 0 | 0,292 |
| | chỉ `per_field` | 0/36 | 9/227 | 0 | 0,240 |
| CVE-2017-7529 | được chấp nhận | 36/36 | 3/219 | 0,960 | 0,996 |
| | sửa cả hai | 36/36 | 2/219 | 0,973 | 0,995 |
| | chỉ `unit_vectors` | 36/36 | 3/219 | 0,960 | 0,996 |
| | chỉ `per_field` | 36/36 | 6/219 | 0,923 | 0,996 |

F1 của CB-DS là trung bình 9 kịch bản; F1 của LID-DS tính trên bản ghi của từng kịch bản.

- **Khác biệt đáng kể theo mức đã đăng ký** ở CB-DS (F1 −0,125, AUC +0,011) và PHP_CWE-434 (AUC +0,889). Hai kịch bản LID-DS còn lại không đổi.
- **Điểm số tốt lên, ngưỡng cũ không còn hợp.** Trên CB-DS, bản ghi tấn công thấp nhất đạt 0,079 còn bản ghi bình thường cao nhất 0,045. Trên PHP_CWE-434 là 0,077 so với 0,069, khoảng cách hẹp. Bộ 0,98 / 10⁻³ được chọn bằng nhãn trên điểm của mô hình cũ, và báo nhầm nhiều trên mô hình mới. Chưa chọn lại ngưỡng, vì đó là một cách đọc chưa đăng ký.
- **CVE-2014-0160 vẫn không bắt được**, nên hai chỗ lệch không phải nguyên nhân ở đó.
- **Chưa biết sửa đổi nào có tác dụng** ở CB-DS và PHP_CWE-434, vì hai nơi này chỉ chạy bản sửa cả hai.
- Lỗi tái tạo giờ trải đều hơn. Phần của vector fastText giảm từ 95–98 % (bốn mô hình ở 4.22) xuống 16–33 %, phần của loại syscall tăng từ 1–3 % lên 23–49 % (ba mô hình LID-DS ở đây). Thay vector nén bằng vector trung bình chỉ làm lỗi tăng 1,01–1,11 lần, nên mạng vẫn hầu như không dùng cả cửa sổ.

**Chấm CB-DS theo cửa sổ** (cách tính của 4.22, bài 0,991):

| Ngưỡng | Đếm thẳng | Kiểu TranAD |
|---|---|---|
| SPOT level 0,98, q 10⁻⁴ (mặc định, không dùng nhãn) | 0,747 | 1,000 |
| SPOT level 0,98, q 10⁻³ | 0,777 | 0,999 |
| Chọn bằng nhãn (trần) | 0,842 | 1,000 |
| Đối chứng: điểm ngẫu nhiên | 0,299 | 0,912–0,917 |

Với bản sửa, chấm kiểu TranAD vào khoảng ± 0,03 của bài ở cả ngưỡng động mặc định, tức không cần chọn ngưỡng bằng nhãn. Đếm thẳng từng cửa sổ vẫn không tới số của bài. Kết quả này vẫn chỉ là tương thích với cách chấm TranAD, chưa chứng minh tác giả đã chấm như vậy.

**Hệ quả.** Số U-SCAD trên LID-DS ở 4.18 và 4.21 có thể thấp hơn thực lực của phương pháp ở một số kịch bản. Theo luật đã đăng ký: đề xuất chạy đủ 15 kịch bản và báo thầy. Bốn trường hợp trên được chọn sau khi biết kết quả cũ, không đại diện cho 15 kịch bản. Nếu thay baseline, lý do phải là sát bài hơn, và phải ghi là đổi sau khi đã thấy kết quả CB-DS.

Dữ liệu: [uscad-a40](../validation-evidence/results-20261230/uscad-a40/). Code: [uscad_a40.py](../scripts/analysis/uscad_a40.py), [compare_a40_lab.sh](../scripts/compare_a40_lab.sh).

### 4.24 U-SCAD đã sửa: chọn lại ngưỡng, chạy đủ LID-DS (amendment 41)

[Amendment 41](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-41.json) chọn lại ngưỡng SPOT trên CB-DS đúng quy trình đã cho ra bộ 0,98 / 10⁻³ (amendment 12: chọn bằng nhãn, 4 fold, theo bản ghi), trên điểm đã lưu của 4.23.

| Ngưỡng trên bản đã sửa | Phát hiện | Báo nhầm | F1 |
|---|---|---|---|
| cũ, level 0,98, q 10⁻³ | 891/891 | 37/1.410 | 0,843 |
| **chọn lại, level 0,99, q 10⁻⁴** | 891/891 | 6/1.410 | **0,971** |

- Trung bình 4 fold giữ ra 0,971 (0,980; 0,980; 0,962; 0,960), trong khoảng 0,991 ± 0,03 của cổng amendment 12. Cả 4 fold chọn cùng một điểm.
- Level 0,98 với q 10⁻⁴ (mặc định dùng từ amendment 5) cho cùng F1; luật đã đăng ký chọn level lớn hơn.
- q 10⁻⁴ nằm ở mép lưới. F1 tăng đều khi q giảm nên q nhỏ hơn có thể còn tốt hơn; không mở rộng lưới, theo đăng ký.
- Ngưỡng được ghi trước khi có điểm của 12 kịch bản LID-DS mới. Các kịch bản này đang chạy, kết quả sẽ ghi vào đây. Baseline được chấp nhận chưa đổi.

Dữ liệu: [cbds-threshold.json](../validation-evidence/results-20261230/uscad-a41/cbds-threshold.json).

### 4.25 U-SCAD: template gần nhất thay cho vector 0 (amendment 42, 30/12)

Bài (mục 3.4.2) lấy template khớp nhất với tham số rồi coi phần khác là biến. Bản cài lại chỉ nhận template khớp hoàn toàn; tham số không khớp template nào thì vector template bằng 0. [Amendment 42](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-42.json) chấm lại mô hình đã lưu của ba kịch bản ở 4.23 theo cách của bài, không học lại.

| Kịch bản | Bản ghi có tham số không khớp | AUC | Phát hiện | Báo nhầm |
|---|---|---|---|---|
| CVE-2014-0160 | 0/323 | không đổi | không đổi | không đổi |
| CVE-2017-7529 | 0/307 | không đổi | không đổi | không đổi |
| PHP_CWE-434 | 35/35 tấn công, 1/228 bình thường | 1,000 → 1,000 | 35/35 → 35/35 | 20 → 21/228 |

Phát hiện và báo nhầm tính ở ngưỡng của 4.24 (level 0,99, q 10⁻⁴).

- **Không đáng kể theo mức đã đăng ký**, nên amendment 41 chạy tiếp như cũ.
- AUC 1,000 trên PHP_CWE-434 không phải do vector 0: điểm tấn công thấp nhất còn tăng từ 0,077 lên 0,093, điểm bình thường cao nhất từ 0,069 lên 0,077.
- CB-DS chưa đo theo cách này.

Dữ liệu: [uscad-a42](../validation-evidence/results-20261230/uscad-a42/). Code: [uscad_a42.py](../scripts/analysis/uscad_a42.py).

### 4.26 Rà soát U-SCAD và DeSFAM lần nữa, và chiến lược tái lập (30/12)

Lần này đọc thêm hai nguồn công khai của nhóm tác giả U-SCAD mà trước đây đồ án chưa biết, và thử hai chỗ bài DeSFAM để ngỏ trong cách dựng đặc trưng, chưa lần nào được đổi. [Amendment 43](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-43.json) đăng ký hai phép thử trước khi chấm.

**1. Nguồn mới**

- **Dữ liệu của tác giả U-SCAD:** repo [wsl-fd/dataset_RADSCCBUSCRG](https://github.com/wsl-fd/dataset_RADSCCBUSCRG), bản phát hành `recap.tar.gz`. Chín kịch bản LID-DS 2021 do tác giả ghi lại bằng Sysdig, có đúng các cột tham số ở bảng 1 của bài. Chỉ có lưu lượng bình thường, nên không chấm được phát hiện; dùng được để kiểm bước rút template.
- **Bài mô tả thuật toán template:** tài liệu [23] của U-SCAD, Netinfo Security 2023, 23(12): 91–102, [doi 10.3969/j.issn.1671-1122.2023.12.009](http://netinfo-security.org/CN/10.3969/j.issn.1671-1122.2023.12.009), tiếng Trung, truy cập mở. Có mô tả thuật toán, không có code, không cho các ngưỡng. Khi phân tích, bản ghi không khớp được gán template gần nhất, đúng cách đã thử ở 4.25.
- **KAS-DS:** repo [wsl-fd/KAS-DS](https://github.com/wsl-fd/KAS-DS) vẫn không có bản ghi nào, dù bài viết là đã công bố. Bảng 7 và bảng 9 của bài vì vậy không kiểm được. Code ghi dữ liệu cho biết nhãn là khoảng thời gian (bắt đầu, kết thúc), và bộ lọc lúc ghi bỏ `futex` và `stat`.
- **DGHL:** repo [cchallu/dghl](https://github.com/cchallu/dghl) có một bản thử có encoder, dùng cửa sổ 256, và chấm F1 sau khi tính cả đoạn (`segment_adjust=True`). Vậy cả hai công trình mà U-SCAD dựa vào, TranAD về lời văn và DGHL về trích dẫn, đều chấm theo đoạn.

**2. Hai điều cần nhớ khi đọc số của U-SCAD**

- **CB-DS chỉ có nhãn cho cả bản ghi**, không có thời điểm tấn công hay nhãn từng sự kiện. Đếm thẳng từng cửa sổ phải coi mọi cửa sổ của bản ghi tấn công là tấn công, kể cả lúc chưa có gì xảy ra. Vì vậy ngay cả ngưỡng chọn bằng nhãn cũng chỉ được 0,842 (4.23).
- **Bảng 3 của bài không dùng làm mốc được.** Mười hai giá trị loss trong bảng trùng khít với bốn dòng đầu bảng 3 của [23], trong khi dữ liệu và số template khác nhau. Công thức loss chứa số template, nên các giá trị đó không thể là số đo trên KAS-DS.

**3. Thuật toán template của tác giả: không kiểm được (amendment 43, phần A)**

Muốn dựng lại thuật toán của [23] thì phải có số để đối chiếu. Mốc dễ nhất là cột Drain trong bảng 3 của [23]: thuật toán và cấu hình đã biết, dữ liệu công khai, chỉ thiếu cách ghép dòng đầu vào. Đã thử 48 cách ghép. Tiêu chí: số template lệch không quá 20 % ở ít nhất 6 trên 8 file.

| | 12635_6 | 3760 | 5418 | 9484 | 13942 | 23839 | EPS | PHP |
|---|---|---|---|---|---|---|---|---|
| Số template Drain, bài [23] | 12 | 57 | 38 | 17 | 93 | 27 | 77 | 55 |
| Cách ghép gần nhất | 26 | 40 | 38 | 31 | 51 | 35 | 52 | 49 |

- **Không cách nào đạt**, tốt nhất 2/8 file. Cả số của Drain còn không ra được thì không có cách nào biết bản dựng lại thuật toán của tác giả có đúng không. Theo luật đã đăng ký: giữ Drain3, không tìm thêm.
- Ảnh hưởng có giới hạn: đổi cách xử lý tham số không khớp gần như không đổi kết quả (4.25).
- File `CVE-2017-7529_Normal.csv` chứa container của hai kịch bản khác, không có nginx, nên để riêng.

**4. DeSFAM: bảng nhóm syscall và thang đặc trưng (amendment 43, phần B)**

Bài chỉ nêu ba ví dụ về nhóm syscall và không nói có chuẩn hoá đặc trưng hay không. Mọi lần trước đều dùng mười nhóm và đặc trưng đã chuẩn hoá. Lần này thử ba bảng nhóm, chi tiết nhất là mỗi tên syscall một nhóm, với hai thang đặc trưng. Mốc đi tiếp: trần độ chính xác cân bằng từ 0,91 trở lên (bài 0,94). Bảng ghi trung bình hai lần chia ngẫu nhiên:

| Bảng nhóm, thang đặc trưng | Số đặc trưng | Trần: ngưỡng chọn bằng nhãn test | Đúng chữ của bài, k tốt nhất | Trần khi học bằng chuỗi tấn công có nhãn |
|---|---|---|---|---|
| 10 nhóm, chuẩn hoá (như trước) | 14 | 0,842 | 0,711 | 0,992 |
| 10 nhóm, đếm thô | 14 | 0,841 | 0,674 | 0,993 |
| 28 nhóm, chuẩn hoá | 32 | 0,818 | 0,716 | 0,998 |
| 28 nhóm, đếm thô | 32 | 0,814 | 0,670 | 0,998 |
| Từng tên syscall, chuẩn hoá | 333 | 0,843 | 0,696 | 0,996 |
| Từng tên syscall, đếm thô | 333 | 0,827 | 0,516 | 0,996 |

- **Không tổ hợp nào tới 0,91** khi chia theo chuỗi. Luật dừng của lượt này đã rút ngày 31/12 (mục 4.27).
- Các tham số học bài không nêu (tốc độ học, số vòng học, số cây) chưa được dò riêng. Chúng khó đổi được kết luận: với mười nhóm, trần cao nhất đạt được khi bỏ hẳn VAE (α = 0), và hai cách không dùng mô hình này cũng dừng ở mức tương tự (trigram 0,828; tỉ lệ cửa sổ chưa từng gặp 0,824; amendment 31).
- **Đặc trưng có đủ thông tin, nhưng chỉ khai thác được khi học bằng nhãn tấn công.** Rừng ngẫu nhiên học trên cùng đặc trưng, có nhãn, đạt trên 0,99. Bài viết rằng VAE chỉ học dữ liệu bình thường, nhưng cũng nhắc tới tập huấn luyện "cân bằng" và việc biến đổi chuỗi tấn công. Nếu nhãn tấn công có tham gia lúc học thì mức 0,94 là trong tầm với. Bài không cho biết, và đồ án không kết luận điều này.
- Cột cuối cao không phải vì dữ liệu trùng. 57–60 % chuỗi tấn công của tập test giống hệt một chuỗi đã học, nhưng chấm riêng các chuỗi không trùng vẫn được 0,995–0,997 với ngưỡng cố định 0,5 (kiểm thêm ngoài đăng ký, trên tần suất từng tên syscall).
- Các cột trần dùng nhãn test nên chỉ là giới hạn trên, không phải kết quả của DeSFAM.
- Kiểm tra chéo: trên 48 cách tính chung với amendment 31, trần lệch trung bình 0,0025. Trần 0,842 cao hơn 0,808 của lần đó vì có thêm một cách gộp cửa sổ (phân vị 80).

**5. U-SCAD đã sửa: vào khoảng số công bố trên CB-DS mà không cần nhãn**

Mục 4.23 và 4.24 đọc bản đã sửa ở ngưỡng chọn bằng nhãn. Sát bài hơn là để U-SCAD tự đặt ngưỡng: ngưỡng động SPOT với tham số mặc định của thư viện (level 0,98, q 10⁻⁴), khởi tạo trên dữ liệu bình thường rồi cập nhật dọc từng bản ghi, như bài mô tả. Đọc lại điểm đã lưu của amendment 40:

| Đơn vị chấm | F1, bản đã sửa | Bài | Đối chứng: điểm ngẫu nhiên, ngưỡng chọn bằng nhãn |
|---|---|---|---|
| Bản ghi (891/891 phát hiện, 6/1.410 báo nhầm) | **0,971** | 0,991 | 0,220 |
| Cửa sổ, kiểu TranAD | 1,000 | 0,991 | 0,917 |
| Cửa sổ, đếm thẳng | 0,747 | 0,991 | 0,299 |

- Ở cùng ngưỡng này, bản được chấp nhận chỉ đạt F1 0,605 theo bản ghi. (Đính chính 31/12: bản trước ghi "không bắt được bản ghi nào", vì khi đó tính bằng POT cố định.)
- Theo bản ghi và theo kiểu TranAD, kết quả nằm trong khoảng ± 0,03 của bài. Đếm thẳng từng cửa sổ, tức cổng chính của amendment 5–6, vẫn không đạt. Bài không nói đã chấm theo đơn vị nào.
- Hạn chế: mới có một lần học. Hai chỗ sửa, 100 chiều fastText và đơn vị bản ghi đều được chốt sau khi đã thấy kết quả CB-DS. CB-DS cũng dễ: chỉ cần danh sách syscall đã thấy là bắt đủ 891/891, không báo nhầm (4.8).

**6. Chiến lược tái lập**

*U-SCAD: còn khả năng tái lập trên CB-DS.*

1. Cố định bản đã sửa: hai chỗ sửa của 4.23, giữ Drain3, ngưỡng do U-SCAD tự đặt. Không chỉnh thêm gì theo kết quả.
2. Thử giải mã đúng chữ của bài (decoder nhận đầu ra của chính nó) trên một mẫu bản ghi CB-DS. Đây là chỗ lệch đáng kể nhất còn lại so với lời văn của phương pháp, mới thử với bản cũ và thất bại. **Đã chạy 30/12: dùng được với bản đã sửa.** Trên mẫu 90 bản ghi tấn công và 90 bản ghi bình thường, AUC 1,000, bằng cách đang dùng. Nhưng biên hẹp hơn nhiều: điểm bình thường cao nhất 0,084, điểm tấn công thấp nhất 0,087 (cách đang dùng: 0,041 và 0,131). Chưa đếm bắt và báo nhầm ở ngưỡng động trên mẫu này; số đó lấy từ lượt chấm đủ. Theo luật đã đăng ký, cổng tái lập chấm thêm cách này trên đủ CB-DS.
3. Chạy cổng tái lập: học lại từ đầu hai lần với seed mới, thêm một lần với 50 chiều fastText (bảng 6 của bài). Tiêu chí chính chấm theo cách giải mã đang dùng; cách đúng chữ của bài báo cạnh, trên cả mô hình đã có của 4.23. Đạt khi F1 theo bản ghi, ở ngưỡng động mặc định và không dùng nhãn, nằm trong khoảng ± 0,03 của bài ở cả hai seed ([amendment 46](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-46.json)). Trượt thì coi kết quả hiện có là một lần chạy không lặp lại được, và giữ baseline cũ. Biên khá hẹp: khi bắt đủ mọi bản ghi tấn công, F1 đạt mốc 0,961 chỉ khi báo nhầm không quá 8/1.410; lần học hiện có báo nhầm 6. **Seed 1 đạt (chấm xong 31/12): 891/891, 3/1.410 báo nhầm, F1 0,985; kiểu TranAD 1,000, đếm thẳng cửa sổ 0,747** ([gate-seed1.json](../validation-evidence/results-20270101/uscad-a44/gate-seed1.json)). **Seed 2 đạt, sát mép (chấm xong 1/1): 891/891, 8/1.410 báo nhầm, F1 0,961; kiểu TranAD 1,000, đếm thẳng cửa sổ 0,751** ([gate-seed2.json](../validation-evidence/results-20270101/uscad-a44/gate-seed2.json)). **Cả hai seed đạt, nên cổng đạt.** Seed 2 dùng hết số báo nhầm cho phép: thêm một báo nhầm là trượt. Ba lần học của bản đã sửa cho F1 0,971, 0,985 và 0,961, trung bình 0,972 (bài 0,991).
4. Cổng đã đạt, nên trình thầy thay baseline bằng bản đã sửa, kèm số LID-DS của 4.24 khi chạy xong.

Bước 2 và 3 đăng ký ở [amendment 44](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-44.json). Bước 3 chạy từ 30/12 trên .237, sau khi chủ đồ án đồng ý. Còn lại của bước này: lần học với 50 chiều fastText và lượt chấm theo cách giải mã đúng chữ của bài. Các chỗ lệch nhỏ hơn không đưa vào chiến lược, nhưng phải nêu khi viết: mỗi 128 sự kiện mới lấy một cửa sổ, thay vì mỗi sự kiện một cửa sổ, vì chi phí tính toán; và không có bước lọc sơ bộ ở bộ thu ([uscad/CHOICES.md](uscad/CHOICES.md)).

Cổng đạt, nhưng câu viết ra vẫn phải là: "đạt F1 công bố trên CB-DS khi chấm theo bản ghi; bài không nêu cách đếm, và đếm từng cửa sổ thì không đạt". Kết quả trên KAS-DS không kiểm được vì tác giả không công bố bản ghi.

*DeSFAM: chưa tái lập được, thầy chưa chấp nhận bản nào, làm tiếp từ 31/12 (mục 4.27).*

- Cấu hình ở 4.16 chỉ là bản dùng tạm; số của nó luôn kèm câu "dựng lại theo bài, chưa tái lập được số công bố".
- Khi so sánh với Pulse, baseline đáng tin nhất là CHIDS vì chạy bằng code của tác giả (mục 5).

Dữ liệu: [baselines-a43](../validation-evidence/results-20261230/baselines-a43/), [uscad-a44](../validation-evidence/results-20261230/uscad-a44/). Code: [uscad_a43_drain.py](../scripts/analysis/uscad_a43_drain.py), [desfam_dongting_a43.py](../scripts/analysis/desfam_dongting_a43.py), [desfam_a43_nodup.py](../scripts/analysis/desfam_a43_nodup.py), [uscad_a44_decode.py](../scripts/analysis/uscad_a44_decode.py), [uscad_a44_gate.py](../scripts/analysis/uscad_a44_gate.py).

### 4.27 DeSFAM: bài chấm theo cửa sổ, không theo chuỗi (31/12–2/1, amendment 47–61)

Thầy chưa chấp nhận bản DeSFAM nào, nên việc tái lập được mở lại.

**Hình 15 cho biết tập test của bài.** Hình là đồ hoạ vector, toạ độ ghi ba chữ số thập phân. Hai đường cong vẽ từ dự đoán 0/1 nên mỗi đường có một góc gãy:

| | Đọc từ hình | Bảng 11 |
|---|---|---|
| Tỉ lệ báo nhầm | 0,020874 | recall lớp bình thường 0,98 |
| Recall tấn công | 0,893548 | 0,90 |
| Precision tấn công | 0,939086 | 0,94 |
| Tỉ lệ mẫu tấn công | 0,264762 | không ghi |

Bốn số này phải sinh ra từ số nguyên mẫu. Bộ nhỏ nhất khớp là 16.747 mẫu, trong đó 12.313 bình thường; cho sai số đọc gấp đôi thì vẫn cần 9.678. DongTing có 6.850 chuỗi bình thường, nên **bài không đếm theo chuỗi**, trừ khi chuỗi bình thường bị lặp lại trong tập test. Công thức 2–4 và thuật toán 2 của bài cũng tính điểm và báo theo cửa sổ. Tỉ lệ báo nhầm 2,09 % gần đúng bằng mức 2 % đặt cho Isolation Forest, là điều xảy ra khi cửa sổ bình thường của tập test giống cửa sổ lúc học.

**Các lượt trước lệch ở đâu.** Tất cả chia theo chuỗi, và gần như mọi cách đọc đều kết luận theo chuỗi. Lượt này cắt cửa sổ trước rồi chia ngẫu nhiên, mỗi cửa sổ là một mẫu. Thiết kế và luật đi tiếp ghi trong [amendment 47](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-47.json).

**Kết quả bốn lượt ngắn đầu (31/12, mức cắt 315; lượt 47 hai cách chia, các lượt sau một cách chia).** Mốc để đi tiếp: bắt từ 0,8635 ở mức báo nhầm khoảng 2 %.

| Lượt | Thay đổi | Bắt tốt nhất ở mức báo nhầm của bài | Đúng công thức và ngưỡng của bài: F1, bắt, báo nhầm |
|---|---|---|---|
| [47](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-47.json) | Chia ngẫu nhiên theo cửa sổ | 0,415 | 0,673; 0,603; 0,068 |
| 47 | Như trên, chuỗi tấn công có chèn syscall rủi ro | 0,623 | 0,810; 0,809; 0,068 |
| [48](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-48.json) | Nhãn theo `clone`/`setuid`, cách gần bài nhất (C) | 0,361 | **0,833; 0,849; 0,068** |
| [49](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-49.json) | Kho mẫu từ toàn bộ phần bình thường, mô hình quyết định | không áp dụng | 0,796; 0,661; 0 |
| 49 | Như trên, chỉ tra kho mẫu | không áp dụng | 0,951; 0,907; 0 |
| [50](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-50.json) | VAE chỉ tối thiểu lỗi tái tạo, bỏ thành phần KL | 0,456 | 0,717; 0,659; 0,065 |
| 50 | Như trên, tấn công trong tập test bị thay một syscall bằng `clone`/`setuid` | 0,495 | 0,826; 0,825; 0,062 |
| Bài | | 0,894 | 0,92; 0,90; 0,02 |

- **Chưa lượt nào đạt.** Trừ dòng chỉ tra kho mẫu, các số "đúng công thức" đều dùng bảng mỗi tên syscall một nhóm, thuật toán 2, và cho qua cửa sổ đã gặp trong dữ liệu bình thường.
- Lượt 49 có báo nhầm bằng 0 chỉ vì cửa sổ bình thường của tập test nằm sẵn trong kho mẫu. Bài có 2,09 %, nên giả thuyết này không giải thích được bài.
- Tỉ lệ 26,38 % cửa sổ có `clone`/`setuid` gần 26,48 % của bài, nhưng hai cách gán nhãn dựa trên nó (A, B) là kém nhất. Đây là trùng hợp.
- **Rừng ngẫu nhiên học bằng nhãn tấn công** bắt 0,85–0,94 ở cùng mức báo nhầm, tuỳ bảng nhóm. Con số 0,894 của bài nằm trong khoảng này, còn VAE và Isolation Forest như bài mô tả chỉ tới 0,415. Đây là giới hạn trên để so, không phải kết quả của DeSFAM.
- Lượt 47 dừng ở 18/24 mô hình vì làm chậm lượt học U-SCAD trên cùng máy.

**Chỗ cài khác bài, tìm ra 31/12:** bài viết VAE học bằng cách tối thiểu lỗi tái tạo (mục IV.D.4), còn bản của đồ án cộng thêm thành phần KL trọng số 1. [Amendment 50](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-50.json) bỏ thành phần này, học lâu hơn và dùng rừng lớn hơn, 25 mô hình:

- VAE tái tạo tốt hơn nhiều (bảng mười nhóm: lỗi giảm từ 0,113 xuống 0,013–0,022), nhưng phát hiện không tốt hơn. Thành phần KL không phải lý do lệch số của bài.
- Mười cách đọc rơi vào khoảng ± 0,03 của bài (F1 0,903–0,904), nhưng chỉ khi kho mẫu chứa sẵn cửa sổ bình thường của tập test, và tấn công đã biến đổi hoặc được chọn theo `clone`/`setuid`. Riêng việc tra kho mẫu đã cho F1 0,998–1,000 ở đó, và báo nhầm bằng 0 trong khi bài có 2,09 %. Luật đã đăng ký loại trường hợp này; **không phải tái lập.**
- F1 theo α không có dạng của hình 6: cao nhất 0,602, bài 0,93.

**Cho cửa sổ tấn công tham gia lúc học (1/1, [amendment 51](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-51.json)): có số nằm trong ± 0,03 của bài mà không dùng kho mẫu rò rỉ, trên một cách chia, sát mép. Không giữ được trên cách chia mới (phần xác nhận bên dưới).**

Bài viết dùng "18,966 labeled sequences to train and calibrate", lấy mẫu để có "a balanced and high-quality training set", và biến đổi chuỗi tấn công để tăng "model robustness". Ba câu này chỉ có nghĩa khi tấn công tham gia lúc học, nhưng bài không nói bằng cách nào; mục IV.D.4 lại viết VAE chỉ học cửa sổ bình thường. Bảy cách ghép, chấm trên cửa sổ tấn công nguyên bản:

| Cách ghép, từ sát chữ nhất đến xa nhất | Bắt tốt nhất ở mức báo nhầm của bài | Đúng công thức và ngưỡng của bài: F1, bắt, báo nhầm | Số cách đọc trong ± 0,03 |
|---|---|---|---|
| Hai mô hình của bài, học trên hỗn hợp cân bằng, không dùng nhãn | 0,072 | 0,254; 0,173; 0,069 | 0/40 |
| VAE học cửa sổ bình thường, rừng cô lập học hỗn hợp | 0,399 | 0,710; 0,645; 0,062 | 0/40 |
| **VAE học có nhãn, rừng cô lập học cửa sổ bình thường** | 0,853 | **0,890; 0,853; 0,023** | 2/40 |
| VAE học có nhãn, rừng cô lập học hỗn hợp | 0,853 | 0,892; 0,856; 0,022 | 2/40 |
| Mỗi lớp một VAE và một rừng, lấy hiệu hai điểm | 0,863 | 0,568; 0,405; 0,007 | 0/40 |
| VAE học cửa sổ bình thường, rừng ngẫu nhiên học nhãn | 0,938 | 0,820; 0,805; 0,057 | 0/40 |
| VAE học có nhãn, rừng ngẫu nhiên học nhãn | 0,938 | 0,909; 0,875; 0,018 | 4/40 |
| Bài | 0,894 | 0,92; 0,90; 0,02 | |

"VAE học có nhãn": hạ lỗi tái tạo của cửa sổ bình thường và đẩy lỗi của cửa sổ tấn công lên tới 1.

Luật đã đăng ký chọn dòng in đậm, vì là cách sát chữ nhất trong các cách đạt: bảng 28 nhóm chuẩn hoá, nửa số cửa sổ tấn công lúc học bị thay một syscall bằng `clone` hoặc `setuid`, α 0,7, T0 là phân vị 99,5, sàn 0,5, thuật toán 2, cho qua cửa sổ đã gặp trong dữ liệu bình thường lúc học.

| | Bài | Cấu hình được chọn |
|---|---|---|
| F1 | 0,92 | 0,890 |
| Precision | 0,94 | 0,932 |
| Bắt được | 0,90 (hình 15: 0,894) | 0,853 |
| Báo nhầm | 0,02 (hình 15: 0,0209) | 0,0226 |
| Độ chính xác cân bằng | 0,94 | 0,915 |
| Độ chính xác | 0,96 | 0,944 |

Khi tấn công trong tập test cũng bị thay một syscall như bài mô tả, F1 là 0,937 và bắt được 0,937.

Điều phải nêu kèm:

- **Chỉ đạt một trong hai mốc đã đăng ký.** F1, độ chính xác cân bằng và độ chính xác nằm trong ± 0,03 của bài. Mốc bắt 0,8635 ở mức báo nhầm của bài thì chưa tới trên tấn công nguyên bản (cao nhất 0,853); trên tấn công đã biến đổi thì đạt (0,935).
- **Dùng nhãn tấn công để học VAE là giả định của đồ án**, trái với câu chữ ở mục IV.D.4. Mô hình đã thấy loại tấn công nó được chấm, nên đây không phải phát hiện tấn công chưa biết.
- **Hình 6 không khớp.** Bài có F1 0,87 khi chỉ dùng rừng cô lập và đỉnh 0,93 ở α 0,7. Ở đây chỉ dùng rừng thì F1 là 0,367; từ α 0,5 đến 1 gần như phẳng, 0,883–0,891. Rừng cô lập hầu như không đóng góp.
- **Cập nhật ngưỡng theo phương trình 3 không đạt** (F1 0,720); chỉ thuật toán 2 đạt.
- **Dữ liệu trùng:** 62,7 % cửa sổ tấn công của tập test giống hệt một cửa sổ tấn công lúc học. Trong số còn lại, mô hình bắt 95,5 %. Nhưng chia theo cửa sổ vẫn để cửa sổ cạnh nhau của cùng một chuỗi ở cả hai phía, nên phải chạy thêm cách chia theo chuỗi.
- 9,3 % cửa sổ tấn công giống hệt cửa sổ bình thường đã học nên không thể bắt; mức bắt tối đa vì vậy là 0,907.
- Mức đẩy 1 do đồ án đặt, gấp đôi sàn 0,5. Kết quả không nhờ vào đó: lấy ngưỡng từ dữ liệu bình thường ở mức báo nhầm của bài thì vẫn bắt 0,849.
- Cấu hình được chọn trong 70 tổ hợp trên một cách chia, nên phải đúng lại trên bốn cách chia mới. **Nó đã không đúng lại**, xem ngay dưới.
- **LID-DS không có bản ghi tấn công trong phần học,** nên không học được bản này ở đó nếu không mượn tấn công từ nguồn khác.

**Xác nhận trên cách chia mới (1/1, [amendment 52](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-52.json)): không đạt.** Cấu hình trên được khoá nguyên, tiêu chí là ± 0,03 của bài ở cả bốn cách chia mới theo cửa sổ, tấn công nguyên bản. Không cách chia nào đạt:

| Cách chia | F1 | Bắt được | Báo nhầm | Độ chính xác cân bằng | Độ chính xác | Trong ± 0,03 |
|---|---|---|---|---|---|---|
| Bài | 0,92 | 0,894 | 0,021 | 0,94 | 0,96 | |
| Theo cửa sổ, 0 (dùng để chọn) | 0,890 | 0,853 | 0,023 | 0,915 | 0,944 | có |
| Theo cửa sổ, 2 | 0,864 | 0,830 | 0,033 | 0,899 | 0,931 | không |
| Theo cửa sổ, 3 | 0,852 | 0,810 | 0,033 | 0,889 | 0,926 | không |
| Theo cửa sổ, 4 | 0,887 | 0,855 | 0,026 | 0,914 | 0,942 | không |
| Theo cửa sổ, 5 | 0,828 | 0,774 | 0,035 | 0,870 | 0,915 | không |
| Theo chuỗi, 2 và 3, trung bình | 0,792 | 0,780 | 0,069 | 0,856 | 0,891 | không |
| Theo chuỗi, chuỗi giống hệt ở cùng một phía, trung bình | 0,800 | 0,779 | 0,061 | 0,859 | 0,896 | không |

- **Con số 0,890 có phần may.** Trung bình bốn cách chia mới là 0,858.
- **Cửa sổ gần trùng đóng góp khoảng 0,06 F1.** Khi cửa sổ của một chuỗi chỉ nằm ở một phía, báo nhầm tăng gấp đôi, từ 0,032 lên 0,061–0,069.
- **Với tấn công đã biến đổi thì khác.** Khi mỗi cửa sổ tấn công của tập test bị thay một syscall bằng `clone` hoặc `setuid`, cùng cấu hình này nằm trong ± 0,03 ở cả bốn cách chia mới: trung bình F1 0,924, độ chính xác cân bằng 0,951, độ chính xác 0,959. Bắt được cao hơn bài (0,933), báo nhầm cũng cao hơn (0,032). Theo chuỗi thì không đạt (F1 0,856–0,878). Cách đọc này đăng ký là số phụ nên tự nó không xác nhận gì; muốn dùng phải đăng ký riêng và chạy trên cách chia khác nữa.
- **F1 đi theo số vòng VAE học được trước khi dừng sớm**, khi chia theo cửa sổ: 12 vòng 0,828; 14 vòng 0,852; 26 vòng 0,864; 38 vòng 0,887; 50 vòng 0,890. Khi chia theo chuỗi thì không thấy. Bài không nêu số vòng học. Đây là nhận xét sau khi thấy số.

**Học đúng chữ bài, quét số syscall chèn vào tấn công (1/1, [amendment 53](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-53.json)): không đạt.** Mục IV.D.3 viết chuỗi tấn công được biến đổi bằng cách chèn `clone`, `setuid`, nhưng không nói bao nhiêu. Lượt này không dùng nhãn: hai mô hình chỉ học cửa sổ bình thường, và chỉ số syscall bị thay trong cửa sổ tấn công của tập test là thay đổi. Vì số này tự do nên khớp riêng bảng 11 chưa chứng minh được gì; phải khớp thêm sáu số F1 của hình 6.

- Trong 1.040 cách đọc, 27 cách khớp bảng 11, **không cách nào khớp hình 6**.
- **Ở mức báo nhầm của bài, hai mô hình chỉ đạt mức bắt của bài khi khoảng một nửa số syscall của mỗi cửa sổ tấn công bị thay.** Thay 1–4 trên 15 thì bắt nhiều nhất 0,72.
- Với mỗi tên syscall một nhóm, thay từ 3 syscall là F1 đã 0,89–0,92. Nhưng báo nhầm 6,2–6,5 % và precision 0,84–0,85, trong khi bài là 2,1 % và 0,94.
- Cách đọc gần mọi con số nhất: phương trình 3 như bài viết, thay 70 % syscall, cho F1 0,914, precision 0,930, bắt 0,900, báo nhầm 0,025. Khi đó hơn hai phần ba số syscall trong cửa sổ tấn công là `clone` và `setuid`, còn F1 theo α phẳng ở 0,91 và bằng 0 khi chỉ dùng rừng cô lập.

Việc chèn syscall vì vậy không giải thích được số của bài.

**VAE học lâu hơn, và rừng cô lập trên biểu diễn ẩn của VAE (1/1, [amendment 54](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-54.json)): khớp bảng 11 và hình 15, chưa khớp hình 6.** Hai chỗ này bài không nêu. Lượt này chấm trung bình trên năm cách chia đã dùng, không lấy cách chia tốt nhất như amendment 51.

Cấu hình được đi tiếp: VAE học có nhãn, tối đa 200 vòng (dừng sớm sau 20 vòng không giảm), rừng cô lập trên đặc trưng của cửa sổ. Phần còn lại giữ như amendment 52. Một nửa số cửa sổ tấn công của tập test bị thay một syscall bằng `clone` hoặc `setuid`, bằng tỉ lệ lúc học.

| | Bài | Trung bình năm cách chia | Từng cách chia (0, 2, 3, 4, 5) |
|---|---|---|---|
| Precision, lớp tấn công | 0,94 | 0,933 | 0,937; 0,907; 0,945; 0,934; 0,941 |
| Recall, lớp tấn công | 0,90 | 0,903 | 0,916; 0,884; 0,908; 0,899; 0,908 |
| F1, lớp tấn công | 0,92 | **0,918** | 0,926; 0,895; 0,926; 0,916; 0,924 |
| Precision, recall, F1, lớp bình thường | 0,97; 0,98; 0,97 | 0,965; 0,976; 0,971 | |
| Độ chính xác | 0,96 | 0,957 | 0,961; 0,945; 0,962; 0,956; 0,961 |
| AUC của hình 15 (độ chính xác cân bằng) | 0,94 | 0,940 | 0,947; 0,926; 0,944; 0,938; 0,944 |
| Average precision của hình 15 | 0,87 | 0,868 | 0,880; 0,832; 0,882; 0,866; 0,879 |
| Báo nhầm của hình 15 | 0,021 | 0,024 | 0,022; 0,033; 0,019; 0,023; 0,020 |

Cả mười số trung bình lệch không quá 0,01 so với bài, và cả năm cách chia nằm trong ± 0,03. Điều phải nêu kèm:

- **Riêng lượt này chưa xác nhận được gì.** Năm cách chia này đã dùng ở các lượt trước, và nhiều cấu hình đã được thử trên đó. Lượt xác nhận trên cách chia 6–9 nằm ở cuối mục này.
- **Tỉ lệ tấn công bị biến đổi là một số tự do.** Bài nói có biến đổi nhưng không nói bao nhiêu. Mức bắt tăng đều theo tỉ lệ này: không đổi 0,854, đổi một nửa 0,903, đổi hết 0,951. Vì vậy luôn có một tỉ lệ cho đúng 0,90. Mức một nửa được đặt trước khi chạy, và mức báo nhầm 0,024 không phụ thuộc vào nó.
- **Với tấn công nguyên bản:** F1 0,890, bắt 0,854, báo nhầm 0,024, bốn trong năm cách chia nằm trong ± 0,03. Mốc đã đăng ký là 0,90 nên không đạt.
- **Học lâu hơn có ích khi có nhãn.** F1 trên tấn công nguyên bản tăng từ 0,864 lên 0,890, chênh lệch giữa các cách chia giảm từ 0,063 xuống 0,037. Không có nhãn thì học lâu làm kết quả kém đi (0,322 xuống 0,218).
- **Rừng cô lập trên biểu diễn ẩn không tốt hơn:** riêng rừng cho F1 0,24–0,37, trên đặc trưng là 0,38–0,43.
- **Không dùng nhãn thì mọi biến thể chỉ đạt F1 0,22–0,39.**
- **Ngưỡng theo phương trình 3 không đạt** (F1 0,775, bắt 0,64); chỉ thuật toán 2 đạt.

**Hình 6 đọc đủ 12 giá trị.** Trước đây chỉ dùng đường F1. Hình là đồ hoạ vector và cả 12 điểm là số chẵn tới phần trăm ([desfam_figure6.py](../scripts/analysis/desfam_figure6.py)):

| α | 0 (chỉ rừng) | 0,25 | 0,5 | 0,7 | 0,85 | 1 (chỉ VAE) |
|---|---|---|---|---|---|---|
| F1 | 0,87 | 0,89 | 0,91 | 0,93 | 0,91 | 0,86 |
| AUC | 0,90 | 0,91 | 0,92 | 0,94 | 0,93 | 0,89 |
| Suy ra: bắt được | 0,83 | 0,84 | 0,84 | 0,89 | 0,88 | 0,80 |
| Suy ra: báo nhầm | 0,026 | 0,015 | 0,004 | 0,008 | 0,019 | 0,023 |
| F1 của cấu hình trên | 0,40 | 0,91 | 0,92 | 0,92 | 0,92 | 0,92 |

Hai dòng suy ra dựa trên giả định AUC tính từ dự đoán 0/1 như hình 15, với cùng tỉ lệ tấn công; do làm tròn nên sai số khoảng ± 0,03 ở mức bắt và ± 0,016 ở mức báo nhầm. Theo đó, riêng rừng và riêng VAE của bài mạnh ngang nhau nhưng bỏ sót những cửa sổ khác nhau. Ở cấu hình trên, riêng rừng rất yếu và tổng gần như chỉ là VAE. 

**Đầu vào khác cho rừng cô lập (1/1, [amendment 55](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-55.json)): khớp hai đầu của hình 6, thiếu đỉnh.** Mạng giữ nguyên, chỉ đổi thứ rừng nhìn vào. 21 trong 120 cách đọc khớp bảng 11, không cách nào khớp hình 6.

| Rừng học trên | F1 khi chỉ dùng rừng, tấn công nguyên bản |
|---|---|
| Đặc trưng của cửa sổ (như trước) | 0,376 |
| **Lỗi tái tạo của từng đặc trưng** | **0,887** (bài 0,87) |
| Lớp ẩn của VAE | 0,226 |
| Biểu diễn ẩn kèm lỗi | 0,480 |
| Hai rừng, một cho mỗi lớp (có dùng nhãn) | 0,730 |

Khi rừng học trên lỗi tái tạo, F1 theo α là 0,887; 0,890; 0,890; 0,889; 0,889; 0,888 (bài 0,87; 0,89; 0,91; 0,93; 0,91; 0,86). Sáu giá trị AUC đều trong ± 0,03, sáu giá trị F1 thì không, vì thiếu đỉnh ở α 0,7. Rừng và VAE khi đó mạnh ngang nhau như trong bài, nhưng bỏ sót cùng những cửa sổ, nên cộng lại không hơn.

**Xác nhận trên các cách chia chưa dùng (1/1, [amendment 56](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-56.json)): ĐẠT ở cả bốn.** Cấu hình của amendment 54 được khoá nguyên trước khi chạy, tiêu chí là từng cách chia phải trong ± 0,03 ở F1, độ chính xác cân bằng và độ chính xác.

| | F1 | Precision | Bắt được | Báo nhầm | Độ chính xác cân bằng | Độ chính xác | Trong ± 0,03 |
|---|---|---|---|---|---|---|---|
| Bài | 0,92 | 0,94 | 0,90 | 0,021 | 0,94 | 0,96 | |
| Cách chia 6 | 0,898 | 0,921 | 0,876 | 0,027 | 0,925 | 0,947 | có |
| Cách chia 7 | 0,901 | 0,921 | 0,882 | 0,027 | 0,927 | 0,949 | có |
| Cách chia 8 | 0,921 | 0,938 | 0,905 | 0,021 | 0,942 | 0,959 | có |
| Cách chia 9 | 0,911 | 0,926 | 0,897 | 0,026 | 0,936 | 0,954 | có |
| **Trung bình** | **0,908** | 0,926 | 0,890 | 0,025 | 0,932 | 0,952 | |
| Chia theo chuỗi (số phụ) | 0,899 | 0,888 | 0,911 | 0,041 | 0,935 | 0,946 | có |
| Theo chuỗi, chuỗi giống hệt ở cùng một phía (số phụ) | 0,856 | 0,826 | 0,888 | 0,068 | 0,910 | 0,921 | không |

Khi trích kết quả này phải nói đủ:

- **Có hai phần đồ án thêm vào phương pháp của bài:** nhãn tấn công khi học VAE, và một nửa số tấn công của tập test bị thay một syscall. Học đúng chữ bài, không nhãn, thì F1 chỉ tới 0,39.
- Với tấn công nguyên bản, trung bình F1 là 0,882 và chỉ một trong bốn cách chia đạt.
- Cửa sổ giống nhau ở hai phía đóng góp 0,009 khi chia theo chuỗi, 0,052 khi chuỗi giống hệt cũng được giữ ở cùng một phía.
- Hình 6 vẫn không khớp, và phương trình 3 vẫn không đạt (F1 0,769).
- Thầy chưa chấp nhận bản nào.

**Những chỗ bài có mô tả mà đồ án chưa dựng ở mức cửa sổ (2/1, [amendment 59](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-59.json)): không cấu hình nào đi tiếp theo luật đã đăng ký.** Thử cửa sổ 5, 10, 15 gộp chung; học trên toàn bộ cửa sổ bình thường; vòng phản hồi ba lượt (IV.D.6); T0 lấy từ dữ liệu học (IV.D.4). Trong 2.112 cách đọc, 189 cách khớp bảng 11, đều là bản có nhãn; không cách nào khớp hình 6.

| Cửa sổ 15, tấn công nguyên bản, trung bình ba cách chia đã dùng | F1 | Precision | Bắt được | Báo nhầm | Cách chia trong ± 0,03 |
|---|---|---|---|---|---|
| Không nhãn, chưa phản hồi | 0,290 | 0,822 | 0,178 | 0,014 | 0/3 |
| Không nhãn, ba lượt phản hồi | 0,404 | 0,864 | 0,265 | 0,015 | 0/3 |
| Có nhãn, chưa phản hồi | 0,896 | 0,927 | 0,866 | 0,024 | 3/3 |
| **Có nhãn, ba lượt phản hồi** | 0,899 | 0,939 | 0,863 | 0,020 | 3/3 |
| Có nhãn, đối chứng: thêm cùng số cửa sổ, không theo báo nhầm | 0,884 | 0,922 | 0,849 | 0,026 | 2/3 |

- **Học đúng chữ bài, không nhãn, vẫn không đạt** với mọi kiểu tấn công.
- **Có nhãn và phản hồi thì tấn công nguyên bản cũng khớp bảng 11**, tức có thể bỏ phần "thay một syscall" do đồ án thêm. Ba cách chia này đã dùng nên phải xác nhận trên cách chia mới (ngay dưới đây: không đạt).
- Gộp cửa sổ 5/10/15 kém hơn chỉ dùng cửa sổ 15. T0 lấy ở đâu không ảnh hưởng với thuật toán 2.

**Xác nhận bản có phản hồi, tấn công nguyên bản (2/1, [amendment 60](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-60.json)): KHÔNG đạt.** Luật đòi cả bốn cách chia chưa dùng (10–13) trong ± 0,03; cách chia 11 chỉ có F1 0,852.

| Cửa sổ 15, có nhãn | F1 trung bình | F1 cách chia 10; 11; 12; 13 | Precision | Bắt được | Báo nhầm | Trong ± 0,03 |
|---|---|---|---|---|---|---|
| **Nguyên bản, ba lượt phản hồi (tiêu chí)** | 0,887 | 0,897; 0,852; 0,900; 0,898 | 0,932 | 0,846 | 0,022 | 3/4 |
| Nguyên bản, chưa phản hồi | 0,893 | 0,891; 0,888; 0,896; 0,897 | 0,929 | 0,860 | 0,024 | 3/4 |
| Nguyên bản, đối chứng | 0,888 | 0,890; 0,877; 0,889; 0,895 | 0,925 | 0,854 | 0,025 | 1/4 |
| Một nửa tấn công bị thay một syscall, chưa phản hồi (số phụ) | 0,917 | 0,916; 0,913; 0,920; 0,917 | 0,932 | 0,902 | 0,024 | 4/4 |
| Một nửa tấn công bị thay một syscall, ba lượt phản hồi (số phụ) | 0,916 | 0,921; 0,889; 0,928; 0,924 | 0,936 | 0,896 | 0,022 | 3/4 |

- **Với tấn công nguyên bản, F1 nằm ngay mép dung sai** (0,885–0,897 dù phản hồi mấy lượt, mốc là 0,89), nên từng cách chia rơi về hai phía. Vòng phản hồi không thay được phần "thay một syscall".
- Dừng ở hai lượt phản hồi thì cả bốn cách chia đạt, nhưng ở ba cách chia trước chỉ đạt 2/3. Chọn hai lượt bây giờ là chọn theo kết quả.
- Bản gần bài nhất vẫn là bản của amendment 56. Cấu hình đó, chỉ khác là học trên toàn bộ cửa sổ bình thường, lại đạt cả bốn cách chia mới.
- Học không nhãn vẫn không đạt, F1 cao nhất 0,429. Hai cách đọc lọt dung sai hình 6 nhưng gần như không báo tấn công nào ở ngưỡng của bài, nên không tính.

**Cho mô hình thấy thứ tự syscall (2/1, [amendment 61](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-61.json)): KHÔNG đạt.** Bài viết VAE "reconstruct benign syscall windows" và "models nonlinear sequence structures", trong khi tần suất không chứa thứ tự. Ba cách chia đã dùng, tấn công nguyên bản, VAE học tối đa 200 vòng:

| Đầu vào | Không nhãn: F1 | Bắt được | Báo nhầm | Có nhãn: F1 | Bắt được | Báo nhầm |
|---|---|---|---|---|---|---|
| Tần suất (như trước) | 0,231 | 0,134 | 0,009 | 0,888 | 0,853 | 0,025 |
| Nhóm của từng vị trí | 0,701 | 0,749 | 0,140 | 0,709 | 0,763 | 0,140 |
| Nhóm của từng vị trí và tần suất | 0,703 | 0,744 | 0,134 | 0,720 | 0,777 | 0,137 |
| Số hiệu 15 syscall | 0,215 | 0,131 | 0,030 | 0,741 | 0,785 | 0,120 |
| Số hiệu 15 syscall và tần suất | 0,448 | 0,320 | 0,037 | 0,822 | 0,818 | 0,062 |
| Không dùng mô hình: gắn cờ mọi cửa sổ chưa gặp lúc học | 0,759 | 0,910 | 0,175 | | | |

- **F1 0,70 của bản không nhãn không đến từ mô hình.** Chỉ gắn cờ mọi cửa sổ chưa gặp trong dữ liệu học bình thường đã được 0,76; chấm theo thang min–max thì F1 của bản này ra đúng 0,759, tức là gắn cờ tất cả. Ở mức báo nhầm của bài, bản này chỉ bắt khoảng 25 % tấn công.
- Với nhãn, tần suất vẫn là đầu vào tốt nhất.
- Bỏ các cửa sổ tấn công giống hệt cửa sổ bình thường đã học (9 %) không giúp bản không nhãn đạt: F1 tối đa 0,75 với tổng thô, 0,80 với min–max, lại đúng bằng cách gắn cờ tất cả.
- Bản gần bài nhất vẫn là bản của amendment 56.

Code: [desfam_figure15.py](../scripts/analysis/desfam_figure15.py), [desfam_dongting_a47.py](../scripts/analysis/desfam_dongting_a47.py), [desfam_dongting_a48.py](../scripts/analysis/desfam_dongting_a48.py), [desfam_dongting_a49.py](../scripts/analysis/desfam_dongting_a49.py), [desfam_dongting_a50.py](../scripts/analysis/desfam_dongting_a50.py), [desfam_dongting_a51.py](../scripts/analysis/desfam_dongting_a51.py), [desfam_dongting_a52.py](../scripts/analysis/desfam_dongting_a52.py), [desfam_dongting_a53.py](../scripts/analysis/desfam_dongting_a53.py), [desfam_dongting_a54.py](../scripts/analysis/desfam_dongting_a54.py), [desfam_dongting_a55.py](../scripts/analysis/desfam_dongting_a55.py), [desfam_dongting_a56.py](../scripts/analysis/desfam_dongting_a56.py), [desfam_dongting_a59.py](../scripts/analysis/desfam_dongting_a59.py), [desfam_figure6.py](../scripts/analysis/desfam_figure6.py). Dữ liệu: [desfam-a47](../validation-evidence/results-20261231/desfam-a47/), [desfam-a48](../validation-evidence/results-20261231/desfam-a48/), [desfam-a49](../validation-evidence/results-20261231/desfam-a49/), [desfam-a50](../validation-evidence/results-20261231/desfam-a50/), [desfam-a51](../validation-evidence/results-20270101/desfam-a51/), [desfam-a52](../validation-evidence/results-20270101/desfam-a52/), [desfam-a53](../validation-evidence/results-20270101/desfam-a53/), [desfam-a54](../validation-evidence/results-20270101/desfam-a54/), [desfam-a55](../validation-evidence/results-20270101/desfam-a55/), [desfam-a56](../validation-evidence/results-20270101/desfam-a56/).

### 4.28 U-SCAD: coi như chưa chấp nhận, đọc lại toàn bài và thử mọi cấu hình gần bài (1/1, amendment 57–58)

Ngày 01/01/2027 chủ đồ án yêu cầu coi U-SCAD là chưa được chấp nhận và thử hết các cấu hình gần bài nhất. Bản thầy duyệt ngày 18/12 và bản đã sửa (4.23, 4.26) từ nay đều chỉ là ứng viên.

**1. Đọc lại toàn bài: chỗ nào bản đã sửa vẫn khác**

| Chỗ | Bài viết | Bản đã sửa | Biến thể thử ở amendment 58 |
|---|---|---|---|
| Trường tham số | Bảng 1 có **chín** trường: proc.sname, pname, name, exe, args; evt.arg.name, addr, tuple, path | Sáu trường, bốn tham số gộp làm một | `nine`: đủ chín, mỗi trường một cặp vector |
| Encoder và decoder | Hình 5 vẽ Transformer encoder–decoder | Decoder chỉ nhìn một vector trung bình | `full`: decoder nhìn đầu ra của encoder ở mọi sự kiện |
| fastText | 3.4.2: "a reduced 100-dimensional feature vector" | Học từ văn bản của tập học | `reduced`: vector công khai cc.en.300 rút còn 100 chiều bằng phép chiếu của chính thư viện fastText |
| Rút template | 3.3.2: BM25, LCS, Jaro, cây template | Drain3 | `miner`: dựng lại theo mô tả; các ngưỡng bài không nêu do đồ án đặt trước |
| Tỉ lệ học và test | 5.2: 50 % và 50 % | 210/1.700 bản ghi bình thường, tức 12 % | `half`: 850 bản ghi đầu theo thời gian để học, 850 bản ghi sau để test |
| Ngưỡng áp lên đâu | 3.4.3: chuỗi bất thường "if there are items in the sequence with an anomaly score greater than the POT threshold" | Lỗi trung bình của cả cửa sổ | Chấm thêm theo **từng sự kiện**, cho mọi biến thể và ba mô hình đã có |
| Cả năm chỗ cùng lúc | | | `nine+full+reduced+miner+half`: sát chữ bài nhất mà đồ án dựng được |

Năm biến thể đầu mỗi cái chỉ đổi một chỗ, để biết chỗ nào có tác dụng. Mỗi biến thể học lại từ đầu với seed 0; biến thể nào đạt thì học thêm seed 1 và 2 trước khi gọi là tái lập được.

**2. Cách đếm của bảng 8**

- Bài viết đơn vị là "each input sequence window, if it carries an anomaly label", nhưng CB-DS chỉ có nhãn cho cả bản ghi. Đồ án dựng ba cách gán nhãn cửa sổ từ thời điểm tấn công: cửa sổ sau lúc tấn công bắt đầu, cửa sổ có sự kiện của tiến trình tấn công, cửa sổ nằm trong khoảng từ sự kiện tấn công đầu đến cuối.
- Cột HIDS ở bảng 8 của U-SCAD trùng số của bài CHIDS, mà CHIDS tính precision bằng TPR/(TPR + FPR), tức coi hai lớp đông như nhau. Theo công thức đó, ba mô hình đã có của bản đã sửa cho F1 0,998; 0,999; 0,997 theo bản ghi (bài 0,991). Theo số đếm là 0,971; 0,985; 0,961.
- [Amendment 57](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-57.json) tính mọi cách đếm này trên điểm đã lưu của ba mô hình, không học lại. Ngưỡng SPOT 0,98 / 10⁻⁴, không dùng nhãn, bắt đầu lại ở mỗi bản ghi:

| Cách đếm | Precision | Recall | F1 (seed 0; 1; 2) | Cả ba mô hình trong ± 0,03 |
|---|---|---|---|---|
| Bài, bảng 8 | 0,989 | 0,994 | 0,991 | |
| **Bản ghi, theo tỉ lệ** | 0,994–0,998 | 1,000 | **0,998; 0,999; 0,997** | **có** |
| Bản ghi, theo số đếm | 0,925–0,971 | 1,000 | 0,971; 0,985; 0,961 | chỉ seed 1 |
| Cửa sổ có sự kiện của tiến trình tấn công | 0,745–0,755 | 0,987–0,991 | 0,844; 0,848; 0,840 | không |
| Cửa sổ nằm trong khoảng tấn công | 0,911–0,915 | 0,698–0,702 | 0,779; 0,781; 0,782 | không |
| Cửa sổ sau lúc tấn công bắt đầu | 0,999 | 0,625–0,630 | 0,748; 0,747; 0,752 | không |

- **Chỉ một cách đếm đạt ở cả ba mô hình:** bản ghi theo tỉ lệ, đúng công thức của cột HIDS bên cạnh. Theo luật đã đăng ký, riêng điều này chưa đủ để gọi là tái lập được, vì suy ra từ số đã thấy và bài không nói dùng công thức nào.
- **Theo cửa sổ thì không cách nào đạt.** CB-DS không có nhãn theo thời điểm, nên không tách được lỗi của mô hình và lỗi của nhãn suy ra.
- **Chạy ngưỡng liền một mạch qua mọi bản ghi thì hỏng:** chỉ bắt 136–229/891, vì cửa sổ tấn công của bản ghi trước kéo ngưỡng lên.
- Khác bản đăng ký: đuôi phân phối được khớp lại khi số đỉnh tăng 1 % thay vì ở mỗi đỉnh. Trên 30.604 cửa sổ của 160 bản ghi ngẫu nhiên, hai cách cho cảnh báo giống hệt nhau.

**3. Thứ tự đề xuất khi có kết quả** (ghi trước khi chạy): bản gộp cả năm chỗ nếu đạt; rồi tới biến thể đơn đạt; rồi mới tới bản đã sửa. Kết quả trên LID-DS không dùng để chọn.

Các lượt LID-DS của bản đã sửa (amendment 41) tạm dừng để nhường máy: xong 7/12, ZipSlip dừng sau vòng 7, CWE-89-SQL-injection dừng sau vòng 4, ba kịch bản chưa bắt đầu. Tất cả chạy tiếp được từ chỗ dừng.

Code: [uscad_a57_readings.py](../scripts/analysis/uscad_a57_readings.py), [uscad_a58.py](../scripts/analysis/uscad_a58.py), [uscad_a58_read.py](../scripts/analysis/uscad_a58_read.py), [uscad_a58_lab.sh](../scripts/uscad_a58_lab.sh).

### 4.29 Đọc lại hai bài từ bản PDF: bộ lọc của U-SCAD dựng sai (2/1, amendment 62)

Đọc từng trang của cả hai bài, gồm hình, bảng và công thức, rồi đối chiếu với code.

**U-SCAD**

| Bài viết | Bản cài lại | Đánh giá |
|---|---|---|
| 3.4.1: lúc phát hiện, mô hình nhận chuỗi **đã lọc**. 5.3: giữ khối 128 sự kiện có sự kiện lạ và 128 sự kiện kế tiếp, còn 13 % số syscall (từng dịch vụ 7–49 %) | Mô hình nhận 67 % sự kiện ở bản ghi bình thường, 94 % ở bản ghi tấn công | **Lệch lớn** |
| 3.3.2, điều kiện 4: điểm bất thường của **chuỗi** dưới phân vị 60 | Xét sai số của **từng sự kiện**. Template phổ biến nhất chiếm 79 % sự kiện nên chỉ nó đạt: 1 luật trong 194 template, dù 136 template đủ tần suất | Dựng lệch chữ của bài, nhưng **không phải nguyên nhân duy nhất**: xem đính chính dưới bảng |
| 5.4: "For each input sequence window, if it carries an anomaly label…" | Bản đã sửa chỉ đạt khi chấm theo bản ghi | Recall 0,994; 0,996; 0,988; 0,995; 0,992 ở bảng 8 không thể ra từ một lượt chấm trên 99 bản ghi mỗi kịch bản (0,994 cần ít nhất 154 mẫu, 0,996 cần 223). Bài đếm theo cửa sổ, nên đạt theo bản ghi chưa phải là tái lập bảng 8 |
| Bảng 1, hình 5, 3.3.2, 3.4.2, 5.2 | Năm chỗ khác đã biết | Đang học lại (mục 4.28) |

**Đính chính sau khi có log đầu tiên (mô hình seed 0):** xét điều kiện 4 theo điểm của chuỗi cũng chỉ nhận 1 luật, bằng cách cũ. Nhận định ban đầu, rằng lệch là do xét theo từng sự kiện, không đứng vững. Nếu chỉ dùng tần suất (điều kiện 1–3) thì có 136 luật, nên điều kiện 4 vẫn là chỗ loại gần hết luật, nhưng chưa rõ bài áp dụng nó thế nào để còn 13 %.

**DeSFAM:** không thấy thêm chỗ nào dựng sai.

- Hình 4 đưa cả "DongTing Normal/Abnormal" vào phần học offline. Điều này hợp với việc mô hình có thấy tấn công lúc học, nhưng mục IV.D.4 vẫn viết VAE chỉ học cửa sổ bình thường.
- Hình 15 có một điểm gãy duy nhất, tức vẽ từ nhãn 0/1, không từ điểm số.
- Mục III.C nói đưa PID, namespace và thời điểm vào đặc trưng. Bản DongTing đang dùng không có các trường này.

**Sửa bộ lọc ([amendment 62](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-62.json), đang chạy):** nhận luật theo điểm của chuỗi, giữ khối 128 và 128 sự kiện kế tiếp; đọc lại từ điểm đã lưu của bốn mô hình, không học lại. Có đối chứng không dùng mô hình: mọi cửa sổ lọt qua bộ lọc đều là cảnh báo. Code: [uscad_a62_filter.py](../scripts/analysis/uscad_a62_filter.py).

**Đơn vị chấm (chủ đồ án, 2/1, [amendment 63](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-63.json)):** U-SCAD được xét theo **bản ghi**, như Pulse và các baseline khác; mốc là F1 0,961, không dùng nhãn. Bản đã sửa đạt ở cả bốn lần học (0,971; 0,985; 0,961; fastText 50: 0,975). Số theo cửa sổ vẫn ghi kèm nhưng không quyết định. Chỉ được viết "đạt F1 công bố khi chấm theo bản ghi", không viết "tái lập được bảng 8". Dùng bản nào làm baseline thì chờ sáu biến thể.

## 5. CHIDS

### 5.1 Bài và code

CHIDS (El Khairi và cộng sự, CCSW 2022) là bài gốc của bộ dữ liệu CB-DS. Tác giả công bố code tại `github.com/Asbatel/ContainerHIDS` (giấy phép MIT); đồ án dùng commit 84f5b86, không sửa dòng nào.

Cách làm của bài:
- Đọc scap bằng `sysdig -r`, cắt mỗi trace thành chuỗi 1 giây.
- Mỗi chuỗi thành một đồ thị chuỗi syscall, rút vector bất thường 3 chiều: kích thước đồ thị so với tối đa khi học, syscall chưa thấy, đối số chưa thấy (đường dẫn của open/stat/execve/clone).
- Autoencoder nhỏ (2-1-1-2, sigmoid, L1 0,01, 120 epoch) học trên chuỗi normal. Ngưỡng bằng lỗi tái tạo lớn nhất khi học nhân γ = 1,4.
- Trace là tấn công khi có một chuỗi vượt ngưỡng.
- Đánh giá: kiểm định chéo 4 phần, 25 % trace normal để học, 75 % còn lại và 99 trace tấn công của mỗi kịch bản để chấm.

### 5.2 Cài đặt

| Thành phần | Lựa chọn |
|---|---|
| Đăng ký | [Amendment 14](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-14.json) (12/12 00:57), trước mọi lần chấm |
| Máy | Worker2 (.236), CPU, `/var/tmp/chids` |
| Môi trường | Python 3.9.25, đúng mọi phiên bản trong `requirements.txt` của repo (tensorflow 2.9.1) |
| sysdig | Image `sysdig/sysdig` ghim theo sha256 (sysdig 0.41.4). Output `sysdig -r` của mỗi scap được lưu một lần; một shim tên `sysdig` trên PATH trả lại output đó |
| Dữ liệu | Bản CB-DS gốc, sha256 khớp: 1.700 trace normal, 9 kịch bản × 99 trace tấn công |
| Chia fold | Tên file normal theo thứ tự số, hoán vị bằng seed 1212, chia 4 phần; fold k học trên phần k |
| Driver | [chids_cbds.py](../scripts/analysis/chids_cbds.py): học bằng `Baseline.get_training_elements()` của repo; chấm từng trace bằng các lớp của repo (`Sysdig`, `Trace`, `AnomalyVector`, `Testing`). Test: [test_chids_driver.py](../tests/test_chids_driver.py) |
| Thước đo chính | F1 với precision tính theo tỉ lệ TPR/(TPR+FPR), vì trong bảng 4 của bài accuracy gần bằng F1, tức là hai lớp được cân bằng. F1 theo số đếm và AUC báo kèm |
| Cổng | F1 mỗi kịch bản trong khoảng ± 0,03 so với bảng 4 |

Ba trục trặc khi chạy, đều ghi vào `execution_note` của amendment 14 trước khi có điểm:
- Code của repo tạo `Pool()` 5 lần mà không đóng. Worker nhàn rỗi giữ bản sao dữ liệu học nên chạm giới hạn 16 GB, OOM giết worker và `map` treo. Driver cho các `map` này chạy ngay trong tiến trình chính (`--pool-size 0`): kết quả như cũ, bộ nhớ đỉnh 3,8 GB.
- Ổ đĩa worker2 sẽ vượt ngưỡng evict của kubelet nếu giải nén hết. Sau khi lưu output sysdig, scap của 7 kịch bản sau được giữ dưới dạng file thưa cùng kích thước (CHIDS chỉ kiểm kích thước). Zip gốc vẫn giữ.
- Lượt đủ dùng lại model của từng fold trong lượt ngắn và chỉ chấm thêm trace mới, như bài dùng một model cho mọi kịch bản của một fold.

Hành vi của code tác giả được giữ nguyên: `_sysdig_stream` dừng đọc ngay khi tiến trình sysdig kết thúc, nên phần đuôi output có thể bị bỏ. Số sự kiện của cùng một trace vì vậy lệch nhẹ giữa các lần đọc (ví dụ trung vị 23.287 so với 23.334 sự kiện).

### 5.3 Kết quả (12/12): đạt cổng ở cả 9 kịch bản

Lượt ngắn (CVE-2016-9962, CVE-2019-5736) xong lúc 06:18, đạt, nên chạy đủ 7 kịch bản còn lại theo quy tắc chạy ngắn.

| Kịch bản | F1 bài (bảng 4) | F1 tái lập | Recall | FPR | F1 theo số đếm | AUC |
|---|---|---|---|---|---|---|
| CVE-2016-9962 | 0,9968 | 0,9996 | 1,00 | 0,08 % | 0,995 | 1,00 |
| CVE-2019-5736 | 0,9943 | 0,9996 | 1,00 | 0,08 % | 0,995 | 1,00 |
| CVE-2022-0492 | 0,9943 | 0,9996 | 1,00 | 0,08 % | 0,995 | 1,00 |
| M-MKNOD | 0,9955 | 0,9996 | 1,00 | 0,08 % | 0,995 | 1,00 |
| M-NET | 0,9943 | 0,9996 | 1,00 | 0,08 % | 0,995 | 1,00 |
| M-SYS_ADMIN | 0,9968 | 0,9996 | 1,00 | 0,08 % | 0,995 | 1,00 |
| M-SYS_MOD | 0,9981 | 0,9996 | 1,00 | 0,08 % | 0,995 | 1,00 |
| M_SOCKET | 0,9955 | 0,9996 | 1,00 | 0,08 % | 0,995 | 1,00 |
| M_UHELPER | 0,9981 | 0,9996 | 1,00 | 0,08 % | 0,995 | 1,00 |

- Mọi kịch bản ra cùng một số vì cả 891 trace tấn công đều bị bắt ở mọi fold. Phần khác nhau duy nhất là báo nhầm trên normal: 2/1.275 ở fold 0 và 1, 0 ở fold 2 và 3.
- Biên rất rộng: loss nhỏ nhất của trace tấn công là 14,8 (M-SYS_ADMIN), loss lớn nhất của normal là 0,023, ngưỡng khoảng 0,017. Trace tấn công của CB-DS đều có syscall hoặc đối số chưa thấy khi học, và autoencoder sigmoid bão hoà nên loss tấn công gần như không đổi giữa các fold.
- Mỗi fold: học 425 trace khoảng 12 phút, chấm 1.473 trace khoảng 12 phút (4 tiến trình).
- Kết quả: `/home/tndat/Data/var/tmp/chids/out/full/summary.json` (host; bản gốc ở `/var/tmp/chids/out/full/` trên worker2). Lượt ngắn: `/home/tndat/Data/var/tmp/chids/out/screen/`.

So với t3 trên CB-DS (891 bắt, 3 báo nhầm trên 1.410 normal theo bản ghi): CHIDS ngang ở mức trace. CHIDS chỉ báo cả trace, không chỉ ra tiến trình hay thời điểm, và mỗi chuỗi 1 giây cần đọc lại scap bằng sysdig.

### 5.4 CHIDS trên LID-DS 2021 development, đủ 15 kịch bản (28/12)

Code của tác giả, không sửa ([amendment 38](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-38.json), đăng ký trước khi học và chấm). Mỗi kịch bản học một mô hình trên toàn bộ bản ghi học bình thường của nó. Ngưỡng là lỗi tái tạo lớn nhất khi học nhân 1,4, như bài. Luật tính bắt và báo nhầm giống các baseline khác. Bài không có số trên LID-DS 2021, nên đây là phép so sánh, không phải phép tái lập.

Code gốc giữ mọi bản ghi học trong RAM, LID-DS không cho phép. [chids_lidds.py](../scripts/analysis/chids_lidds.py) đi từng bản ghi qua chính các hàm của tác giả. Vector trùng khít với code gốc trên các bản ghi học và validation đã đối chiếu, gồm cả chuỗi có syscall hoặc đối số chưa thấy (bản ghi validation được đối chiếu ngày 28/12, sau khi chấm).

| 15 kịch bản | CHIDS | U-SCAD | DeSFAM | Pulse |
|---|---|---|---|---|
| Bắt được | 485/544 (89,2 %) | 352/544 (64,7 %) | 157/544 (28,9 %) | 529/544 (97,2 %) |
| Báo nhầm | 424/3.403 (12,5 %) | 1.531/3.403 (45,0 %) | 28/3.403 (0,82 %) | 5/3.403 (0,15 %) |
| Precision | 0,534 | 0,187 | 0,849 | 0,991 |
| F1 | 0,668 | 0,290 | 0,431 | 0,981 |
| Accuracy | 0,878 | 0,563 | 0,895 | 0,995 |
| Độ chính xác cân bằng | 0,883 | 0,599 | 0,640 | 0,985 |
| AUC trung bình các kịch bản | 0,855 | 0,672 | 0,764 | 0,996 |

McNemar so với Pulse: 46 bản ghi tấn công chỉ Pulse bắt, 2 chỉ CHIDS; báo nhầm 4 chỉ Pulse, 423 chỉ CHIDS (p_holm dưới 10⁻¹¹ ở cả hai). Độ trễ từ lúc khai thác đến cảnh báo, trung vị: CHIDS 0,84 s, Pulse 0,39 s, tính trên các bản ghi mỗi bên bắt được, chưa gồm thời gian xử lý. Tính cả bản ghi theo luật của bài (chuỗi nào vượt ngưỡng cũng tính, kể cả trước lúc khai thác) vẫn là 485/544. Bốn seed khác cũng bắt 485, báo nhầm 423–435, F1 0,663–0,668.

**CHIDS là baseline mạnh nhất trong ba baseline về F1, nhưng vẫn kém Pulse ở cả bắt lẫn báo nhầm.**

- **378/424 báo nhầm nằm ở hai kịch bản:** CVE-2020-13942 (226/227) và EPS_CWE-434 (152/228). CHIDS nhớ nguyên đường dẫn file đã thấy khi học. Elasticsearch ở kịch bản đầu đặt tên thư mục chỉ mục ngẫu nhiên, Ghostscript ở kịch bản sau tạo file tạm tên ngẫu nhiên, nên bản ghi bình thường vẫn có đường dẫn mới: 87 % số chuỗi 1 giây ở kịch bản đầu, 17 % ở kịch bản sau.
- 35/35 ở CVE-2020-13942 vì vậy không cho thấy khả năng phát hiện: AUC 0,052. Bỏ kịch bản này: 450/509, 198/3.176 báo nhầm, F1 0,778 (tính sau khi xem kết quả).
- **CVE-2014-0160 (Heartbleed): bắt 0/36.** Tấn công không tạo syscall lạ, gần như không có đối số lạ và không làm đồ thị lớn hơn, nên cả ba đặc trưng của CHIDS đều không đổi.
- Juice-Shop 23/36, bằng Pulse; CVE-2017-7529 29/36.

**Cách đọc phụ (luật của amendment 37)**, mức báo theo từng kịch bản lấy từ bản ghi validation bình thường:

| CHIDS, 15 kịch bản | Số chính (× 1,4) | Mức theo luật của Pulse | Mức bằng giá trị lớn nhất |
|---|---|---|---|
| Bắt được | 485/544 | 451/544 | 449/544 |
| Báo nhầm | 424/3.403 | 21/3.403 | 40/3.403 |
| Precision | 0,534 | 0,956 | 0,918 |
| F1 | 0,668 | 0,888 | 0,869 |
| Độ chính xác cân bằng | 0,883 | 0,911 | 0,907 |

Mức chỉnh lại nâng F1 lên 0,888, chủ yếu vì hai kịch bản trên chỉ còn 1 báo nhầm; đổi lại CVE-2020-13942 còn bắt 0/35. Dù vậy vẫn dưới Pulse (0,981).

**Từng kịch bản** (mỗi ô: bắt · báo nhầm):

| Kịch bản | CHIDS số chính | AUC | Mức theo luật của Pulse | Mức lớn nhất |
|---|---|---|---|---|
| Bruteforce_CWE-307 | 40/42 · 38/230 | 0,970 | 37 · 2 | 38 · 3 |
| CVE-2012-2122 | 36/36 · 0/229 | 1,000 | 36 · 0 | 36 · 0 |
| CVE-2014-0160 | 0/36 · 4/227 | 0,135 | 0 · 5 | 0 · 10 |
| CVE-2017-12635_6 | 36/36 · 0/226 | 1,000 | 36 · 0 | 36 · 2 |
| CVE-2017-7529 | 29/36 · 0/219 | 0,916 | 33 · 5 | 30 · 0 |
| CVE-2018-3760 | 37/37 · 1/221 | 1,000 | 37 · 1 | 37 · 2 |
| CVE-2019-5418 | 36/36 · 2/228 | 0,998 | 36 · 2 | 36 · 2 |
| CVE-2020-13942 | 35/35 · 226/227 | 0,052 | 0 · 0 | 0 · 0 |
| CVE-2020-23839 | 36/36 · 1/228 | 0,996 | 36 · 1 | 36 · 11 |
| CVE-2020-9484 | 36/36 · 0/228 | 1,000 | 36 · 2 | 36 · 2 |
| CWE-89-SQL-injection | 36/36 · 0/228 | 1,000 | 36 · 0 | 36 · 4 |
| EPS_CWE-434 | 36/36 · 152/228 | 1,000 | 36 · 1 | 36 · 0 |
| Juice-Shop | 23/36 · 0/228 | 0,759 | 23 · 0 | 23 · 0 |
| PHP_CWE-434 | 35/35 · 0/228 | 1,000 | 35 · 0 | 35 · 1 |
| ZipSlip | 34/35 · 0/228 | 0,999 | 34 · 2 | 34 · 3 |

**Phải nêu khi dùng:** cấu hình Pulse được chọn trên chính phần development này, cấu hình CHIDS lấy từ bài (CB-DS). CHIDS dùng đối số file, còn U-SCAD và DeSFAM thì không. Cách đọc phụ được đồ án thêm sau khi xem kết quả của hai baseline kia, hằng số chọn cho Pulse. Dữ liệu: [chids-a38](../validation-evidence/results-20261228/chids-a38/chids-15scenarios.json).

## 6. Trạng thái

| Việc | Trạng thái |
|---|---|
| U-SCAD bản 2 trên LID-DS development (CPU, lab) | Xong cả hai cách giải mã, 14 kịch bản. POT cố định (đồ án đọc nhầm): teacher 195/509, báo nhầm 394/3.176, AUC 0,542; free 152/509, 329/3.176, 0,497 (t3 495/509, 5/3.176, 0,992; mục 3.4). Bỏ CVE-2020-13942 vì hết RAM (amendment 18) |
| U-SCAD bản 2, kiểm tra tái lập CB-DS | Xong, chưa đạt |
| Môi trường GPU trên host | Xong |
| Dữ liệu trên host: CB-DS (có trường process), DongTing | Xong, DongTing khớp md5 của Zenodo |
| Amendment 8 (DeSFAM, U-SCAD bản 3), 9 (ngưỡng DeSFAM), 10 (cách đọc phụ), 11 (bỏ free ở ft100), 12 (tham số bài không nêu), 13 (chạy ngắn trước), 14 (CHIDS), 15 (DeSFAM tự dựng), 16 (U-SCAD bản 3 trên LID-DS, chạy ngắn), 17 (DeSFAM trên LID-DS, chạy ngắn), 18 (bỏ CVE-2020-13942 khỏi U-SCAD bản 2), 19 (kiểm lại vì sao khác bài), 20 (đính chính McNemar), 21–22 (DeSFAM trên đủ 15 kịch bản LID-DS), 23 (hai cách đọc sát chữ của DeSFAM trên DongTing), 24–25 (cấu hình DeSFAM có EMA sát bài nhất) | Đã đăng ký |
| U-SCAD bản 3, kiểm tra tái lập CB-DS | fastText 50: chạy đủ và lượt ngắn đều chưa đạt (CV tốt nhất 0,924); fastText 100: lượt ngắn đạt cổng theo bản ghi (CV: 0,985 / 1,000); **chạy đủ (14/12): đạt một cách đọc, SPOT theo bản ghi bước 128, 0,967 (837/891, 0 báo nhầm)**; cổng chính và các cách đọc theo cửa sổ chưa đạt |
| U-SCAD sửa hai chỗ lệch, lượt ngắn (amendment 40) | Xong 30/12: AUC CB-DS 0,989 → 1,000, PHP_CWE-434 0,111 → 1,000, hai kịch bản kia không đổi; ngưỡng cũ báo nhầm 37/1.410 trên CB-DS (mục 4.23). Baseline chưa đổi, chờ chủ đồ án và thầy |
| U-SCAD đã sửa, ngưỡng chọn lại, 12 kịch bản LID-DS còn lại (amendment 41) | Ngưỡng xong 30/12 (level 0,99, q 10⁻⁴); lượt chạy LID-DS đang chạy (mục 4.24) |
| U-SCAD, template gần nhất (amendment 42) | Xong 30/12, không đáng kể (mục 4.25) |
| Rà soát lần nữa, thuật toán template của U-SCAD và bảng nhóm syscall của DeSFAM (amendment 43) | Xong 30/12: giữ Drain3 vì không kiểm được thuật toán của tác giả; **DeSFAM: trần cao nhất 0,843 khi chia theo chuỗi, dưới mốc 0,91** (mục 4.26); luật dừng rút ngày 31/12 |
| DeSFAM, đơn vị là cửa sổ (amendment 47–60) | Bốn lượt đầu chưa đạt (chia theo cửa sổ, gán nhãn theo syscall rủi ro, kho mẫu toàn phần bình thường, bỏ thành phần KL); cho tấn công tham gia lúc học thì F1 0,890 trên một cách chia, nhưng chỉ 0,828–0,887 trên bốn cách chia mới nên không được xác nhận (amendment 52). Học đúng chữ bài và quét số syscall chèn vào tấn công cũng không đạt (amendment 53). VAE học có nhãn, tối đa 200 vòng, một nửa tấn công của tập test bị thay một syscall: khớp bảng 11 và hình 15 (amendment 54), **xác nhận ngày 1/1 trên cả bốn cách chia chưa dùng, F1 0,898–0,921 (amendment 56)**; hình 6 chưa khớp, học không nhãn chưa đạt. Thầy chưa chấp nhận; amendment 59 xong, không cấu hình nào đi tiếp; bản có phản hồi với tấn công nguyên bản không được xác nhận, 3/4 cách chia (amendment 60); mô hình thấy thứ tự syscall không đạt (amendment 61, mục 4.27) |
| U-SCAD, coi như chưa chấp nhận từ 01/01/2027: mọi cách đếm trên điểm đã lưu (amendment 57) và sáu biến thể sát bài hơn, học lại (amendment 58) | Đang chạy (mục 4.28) |
| U-SCAD đã sửa, cổng tái lập với các lần học mới (amendment 44) | Phép thử giải mã đúng chữ của bài xong 30/12: dùng được trên mẫu 180 bản ghi, biên hẹp. **Cổng đạt ngày 1/1: seed 1 F1 0,985, seed 2 F1 0,961 (sát mép).** **fastText 50 (2/1): 891/891, 5/1.410, F1 0,975**, nên số chiều không quyết định kết quả; đếm từng cửa sổ vẫn chỉ 0,742. Đang chấm đủ CB-DS theo cách giải mã này (mục 4.26) |
| U-SCAD đã sửa, ngưỡng động mặc định không dùng nhãn (amendment 45–46) | Đăng ký 31/12, trước khi có điểm của các lần học mới. Cổng tái lập dùng ngưỡng này thay cho POT cố định mà đồ án đọc nhầm. Mô hình đã lưu: 891/891, 6/1.410, F1 0,971. LID-DS sẽ đọc thêm ở cùng ngưỡng |
| CHIDS, kiểm tra tái lập CB-DS (amendment 14) | Xong, đạt cả 9 kịch bản (F1 0,9996, bài 0,9943–0,9981) |
| CHIDS trên LID-DS 2021 development (amendment 38) | Xong 28/12, đủ 15 kịch bản: 485/544, 424/3.403 báo nhầm, F1 0,668 (mục 5.4) |
| DeSFAM, kiểm tra tái lập DongTing | Xong, chưa đạt dưới mọi cách đọc (amendment 8, 9, 10, 12) |
| DeSFAM tự dựng vòng phản hồi + cửa sổ 5/10/15 (amendment 15) | Xong 14/12: **đạt cổng F1** (D1 0,904), nhưng báo nhầm 51 % chuỗi benign, AUC 0,75 (bài 0,94, tính từ nhãn 0/1, xem 4.12); D2 và nhánh chỉ phản hồi chưa đạt. **Amendment 19: cổng F1 này không phân biệt được; ở tỉ lệ tấn công của bài F1 là 0,584, coi là chưa tái lập** |
| DeSFAM, hai cách đọc sát chữ trên DongTing (amendment 23) | Xong 22/12, **chưa tái lập**: ngưỡng chung F1 0,914, báo nhầm 45 %; bỏ qua theo mẫu PrefixSpan F1 0,852, báo nhầm 79 %. Chờ chủ đồ án quyết định có thay baseline bằng ngưỡng chung không |
| DeSFAM, cấu hình có EMA sát bài nhất (amendment 24–25) | Xong 22/12: F1 0,926, báo nhầm 21 %, độ chính xác cân bằng 0,865; chưa tái lập. **Dùng tạm (amendment 32), thầy chưa chấp nhận; LID-DS 2021 development đủ 15 kịch bản xong 25/12: 157/544, 28/3.403 báo nhầm, F1 0,431 (Pulse 529/544, 5/3.403, 0,981; mục 4.18)** |
| Liên hệ tác giả U-SCAD, DeSFAM | Không trả lời; mail trường đã bị vô hiệu (13/12). Dừng, tự dựng phần thiếu |
| DeSFAM trên CB-DS | Xong (3 nhánh) |
| **Kết quả LID-DS 2021 development của hai baseline, 15 kịch bản (dùng số này)** | Xong 27/12: U-SCAD 352/544, 1.531/3.403 báo nhầm, F1 0,290; DeSFAM 157/544, 28/3.403, 0,431; Pulse 529/544, 5/3.403, 0,981 (mục 4.18, 4.21; cách đọc phụ 4.20, 4.21) |
| DeSFAM và U-SCAD bản 3 trên LID-DS (các lượt trước) | U-SCAD bản 3, lượt ngắn 2 kịch bản (amendment 16) xong 14/12: POT cố định (đồ án đọc nhầm) bắt 11/78, 9/459 báo nhầm; SPOT 0,98 / 10⁻³ bắt 49/78, 37/459; AUC 0,83 (t3 78/78, 0/459); U-SCAD chưa đạt tái lập theo cổng chính nên không chạy đủ (chủ đồ án 14/12). DeSFAM (amendment 17): dừng sớm theo chủ đồ án, chấm 6/15 kịch bản, xong 15/12: R1 218/221 với 1.035/1.370 báo nhầm; R2 gumbel 96/221, 11/1.370, AUC 0,757 (t3 221/221, 1/1.370). Đủ 15 kịch bản (amendment 21–22, xong 21/12): R1 448/544 với 1.914/3.403 báo nhầm; R2 gumbel trên 9 kịch bản 96/327, 33/2.053, AUC 0,668 (t3 529/544, 5/3.403) |
