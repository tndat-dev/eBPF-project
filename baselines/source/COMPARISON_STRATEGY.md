# Chiến lược so sánh Sentinel Pulse với U-SCAD và FedMon

Ngày lập: 10/12/2026. Trạng thái: đang làm tầng 1 (protocol `baseline-comparison-v1`). 10/12: chủ đồ án bỏ LID-DS 2019 khỏi phép so (amendment 1).

Góp ý của giảng viên hướng dẫn:
- Phần đồ án làm chủ yếu là triển khai, đo đạc và cách đánh giá.
- n-gram không mới, chưa có cải tiến trực tiếp về AI hay tiền xử lý dữ liệu.
- Muốn viết báo thì phải so với U-SCAD và FedMon bằng cách triển khai chúng trên cùng hệ thống của đồ án.

Tài liệu này nêu cách làm phép so sánh đó.

## 1. Tóm tắt

- Không so số trong bài báo với số của Pulse. Mỗi bài dùng dữ liệu, đơn vị chấm và ngưỡng khác nhau. U-SCAD chấm F1 theo cửa sổ 256 sự kiện, FedMon chỉ báo F1 gộp trên 3 cụm kind, còn Pulse chấm theo bản ghi và theo trial. Ta cài lại cả hai phương pháp, rồi cho ba hệ thống chạy trên **cùng dữ liệu đầu vào, cùng nhãn, cùng cách chia train/dev/official, cùng ngân sách điều chỉnh tham số**.
- Thí nghiệm gồm ba tầng:
  1. **dataset công khai**: LID-DS 2021, LID-DS 2019, CB-DS, và KAS-DS nếu tác giả gửi;
  2. **thí nghiệm giai thừa** tách phần đóng góp của biểu diễn, mô hình và ngưỡng;
  3. **lượt live trên cụm AIMS**: Pulse chạy live, đồng thời ghi syscall thô có tham số để chấm U-SCAD và FedMon trên đúng các trial và cùng đuôi normal.
- Cái so sánh phải trả lời không phải "Pulse có F1 cao hơn không", mà là: mô hình nặng hơn (Transformer tái tạo trên embedding tham số; VAE + Isolation Forest học liên kết) mang lại gì so với n-gram trên token trong kernel? Câu hỏi được trả lời trên các trục mà hai bài không đo:
  - gánh cảnh báo theo replica-giờ;
  - độ trễ kernel → cảnh báo;
  - process vô hại mới;
  - tấn công chậm và tấn công có đệm.
- Tính mới có thể đến từ phép so sánh này, ở hai dạng: một khung đánh giá ở mức triển khai, và các phát hiện mà chỉ đánh giá offline không thấy được. Ví dụ: nếu cả ba mô hình đều gắn cờ binary vô hại thì giới hạn đó không phụ thuộc mô hình. Xem mục 11.

## 2. Hai bài báo

Thư mục `baselines/source/` có PDF của hai bài này. Đường dẫn DOAJ (library.kab.ac.ug, bản ghi `doaj-art-b6e7083533a0467bbb90cbe6e69c62e9`) là bản ghi của bài thứ ba, DeSFAM (Zehra, Syed, Samad, Faseeha, IEEE Access 13, 2025), cùng nhóm tác giả với FedMon. DeSFAM không làm baseline: không có code, và bài đánh giá trên DongTing (lỗi kernel Linux), không phải tấn công container. Nội dung cả ba bài tóm tắt ở [PAPERS.md](PAPERS.md).

| | U-SCAD | FedMon |
|---|---|---|
| Trích dẫn | Ye và c.s., Future Internet 17(5):218, 2025, doi:10.3390/fi17050218 | Zehra, Syed, Faseeha, arXiv:2510.10126v1, 11/10/2025 |
| File | `baselines/source/uscad.pdf` | `baselines/source/Fedmon: Federated eBPF.pdf` |
| Thu syscall | Sysdig kernel module; Falco 0.32.2 sửa lại, đẩy sự kiện thô qua Kafka | Agent eBPF (DaemonSet), syscall và sự kiện mạng |
| Tiền xử lý | Hai tầng lọc tự sinh:<br>1. luật chuỗi 16 loại syscall (rolling hash), lọc trong cửa sổ 128 sự kiện;<br>2. luật một điểm từ template tham số (BM25 + LCS + Jaro, phân cụm phân cấp).<br>Còn 13 % sự kiện | "Histogram tần suất, thống kê thời gian, chuỗi syscall ngắn" (không nêu cụ thể) |
| Biểu diễn | Syscall2vec:<br>- one-hot cho kiểu (`evt.type`, `evt.dir`, `fd.type`, `mode`);<br>- dấu + trị tuyệt đối chuẩn hoá cho số;<br>- fastText cho template và biến (đường dẫn, tên process, đối số);<br>- cửa sổ trượt K | Vector đặc trưng theo cửa sổ (độ dài cửa sổ không nêu) |
| Mô hình | Encoder–decoder tái tạo theo DGHL (bảng 6: 3 lớp, 8 head, 512 chiều, cửa sổ 256), che ngẫu nhiên loại syscall khi huấn luyện; điểm = sai số tái tạo L2 | VAE học liên kết (Flower, FedAvg, có thể đổi sang Krum) + Isolation Forest cục bộ trên embedding của VAE; điểm gộp |
| Ngưỡng | POT (Extreme Value Theory, Siffer 2017) | Không nêu |
| Môi trường thử | K8s 1.18, 4 máy vật lý E5-2637 64 GB; ứng dụng Spring Cloud (gateway, organization, department, employee, Redis, MySQL) | 3 cụm kind trên một máy Ryzen 9 5900X 64 GB; nginx và redis |
| Tấn công | 5 CVE ứng dụng, 3 khai thác cấu hình sai (docker.sock, kubeconfig, host mount), 2 truy cập trực tiếp DB | Đào tiền ảo (vòng lặp CPU), rò dữ liệu (DNS/HTTP POST), reverse shell |
| Kết quả công bố | KAS-DS: P 0,915, R 0,978, F1 0,944, FPR 0,014 (bảng 7); CB-DS: F1 0,991, HIDS 0,995 (bảng 8); lọc còn 13 % sự kiện (bảng 4) | P 0,94, R 0,91, F1 0,92; băng thông giảm hơn 60 % so với tập trung |
| Code | Không công bố | Không công bố |
| Dữ liệu | Repo `github.com/wsl-fd/KAS-DS` chỉ có mã dựng môi trường (49 KB, không có file capture, không có release; kiểm ngày 10/12/2026) | Không công bố |

Những chỗ mơ hồ phải tự chọn và ghi lại khi cài:
- **U-SCAD:**
  - Chiều fastText: mục 3.4.2 ghi 100, bảng 6 ghi 50.
  - Bảng 6 có "attention heads", nhưng DGHL gốc không phải Transformer.
  - Bảng 4 có số lọc theo luật lớn hơn số lọc theo chuỗi ở Gateway.
  - Hình 8 ghi tên "SCUM-AD, CHIDS".
  - Thuật toán template lấy từ bài trước của nhóm [23] và chỉ được mô tả một phần.
- **FedMon:** không có định nghĩa đặc trưng, độ dài cửa sổ, ngưỡng, kiến trúc VAE hay cách gộp điểm.

## 3. Pulse hiện ở đâu

Nguồn: `docs/PROJECT_DETAIL.docx` mục 9; biên nhận trong `validation-evidence/results-20261201/pulse-live-diurnal-final-1128/`.

| Dữ liệu | Kết quả của hệ thống cuối |
|---|---|
| LID-DS 2021 official | Recall 97,25 % (1.236/1.271 bản ghi tấn công); 0,19 % bản ghi normal bị báo (15/7.938); precision 98,8 %; độ trễ p50 0,40 s, p95 1,54 s; 13/15 kịch bản đạt 100 % |
| LID-DS 2019 (70 % chấm một lần) | 817/841 (97,15 %) với dung sai nhãn 1 s; 0,46 % báo nhầm |
| CB-DS | 891/891 bản ghi tấn công; 3/1.410 bản ghi normal bị báo |
| Lượt live 28/11-30/11 (50 giờ, tải diurnal, 21 workload) | Tấn công fixture 728/728, control 0/728; LOTL 695/728; event-generator 546/550; binary vô hại bị gắn cờ 728/728; lệnh quản trị 490/662; gánh cảnh báo 0,350 đợt/replica-giờ; kernel → Alertmanager p95 0,75 s |

Giới hạn đã biết, và cũng là câu hỏi cần đặt cho hai đối thủ:
- Mô hình bắt sự mới lạ chứ không phân biệt được ác ý (binary vô hại 728/728).
- Tấn công chèn có hiểu biết về mô hình còn lọt (offline).

## 4. Câu hỏi so sánh

- **C1. Phát hiện trên dữ liệu chung.** Trên cùng bản ghi và cùng ngân sách báo nhầm, U-SCAD và FedMon bắt nhiều hơn hay ít hơn Pulse? Kịch bản nào khác nhau (ví dụ Juice-Shop và ZipSlip của LID-DS 2021, nơi Pulse lọt 35 bản ghi)?
- **C2. Nguồn gốc khác biệt.** Khác biệt đến từ biểu diễn (token 32 bit có tham số dựng trong kernel, so với Syscall2vec, so với histogram), từ mô hình (n-gram, tái tạo chuỗi, VAE + iForest) hay từ ngưỡng (Gumbel trên normal, POT, phân vị)?
- **C3. Mức triển khai.** Trên cụm AIMS với tải diurnal, mỗi phương pháp cho bao nhiêu:
  - gánh cảnh báo mỗi replica-giờ theo từng chế độ tải;
  - độ trễ kernel → cảnh báo;
  - tỉ lệ gắn cờ binary vô hại và lệnh quản trị;
  - recall với tấn công chậm và tấn công có đệm?
  Có phương pháp nào chạy kịp thời gian thực với cùng ngân sách CPU của worker Pulse không?
- **C4. Học liên kết (riêng FedMon).** Trên một cụm, chia khách theo worker thì mô hình liên kết có hơn mô hình riêng từng worker và mô hình tập trung không?

## 5. Cài lại hai phương pháp

### 5.1 U-SCAD

Cài theo mô tả trong bài. Mọi lựa chọn cho chỗ mơ hồ ghi vào `baselines/uscad/CHOICES.md` trước khi chạy dữ liệu official.

| Thành phần | Cài đặt dự kiến |
|---|---|
| Lọc theo chuỗi | 16-gram loại syscall, rolling hash (Rabin–Karp); giữ ứng viên trong phân vị 90 về tần suất, chỉ nhận luật khi điểm tái tạo dưới phân vị 60; cửa sổ lọc 128 |
| Lọc một điểm | Template tham số bằng Drain3 (miễn phí) thay thuật toán của [23]; ghi là thay thế; đo chất lượng template bằng loss ở công thức (5)–(8) của bài để so với bảng 3 |
| Syscall2vec | Như bảng 1; fastText 50 chiều (theo bảng 6), thử 100 chiều trên development |
| Mô hình | Encoder–decoder tái tạo, 3 lớp, 8 head, 512 chiều, cửa sổ 256, MSE, che ngẫu nhiên loại syscall khi huấn luyện; PyTorch trên CPU |
| Ngưỡng | POT/SPOT; đã có trong danh mục tài liệu tham khảo của đồ án (Siffer và c.s., KDD 2017) |
| Ablation của chính bài | Có/không tham số × cửa sổ {64, 128, 256}, như bảng 9 |

**Cổng trung thành.** KAS-DS không có file capture, nên kiểm trên CB-DS, dataset mà bài cũng báo số. Bản cài lại phải đạt F1 trung bình theo cửa sổ trong khoảng ±0,03 quanh 0,991 (bảng 8), với cách chia gần nhất có thể theo mô tả. Không đạt thì:
- dừng;
- ghi lại chênh lệch;
- hỏi tác giả trước khi dùng làm baseline.

Nếu tác giả gửi capture KAS-DS, thêm cổng theo bảng 7 (F1 trung bình 0,944).

### 5.2 FedMon

| Thành phần | Cài đặt dự kiến |
|---|---|
| Đặc trưng theo cửa sổ | Histogram tên syscall, số sự kiện, trung bình và độ lệch khoảng cách thời gian, 3-gram loại syscall băm vào 256 ô. Cửa sổ 0,5 s, giống Pulse, để cùng nhịp quyết định; thử thêm 5 s trên development |
| VAE | MLP 2 lớp, latent 16; huấn luyện bằng Flower, FedAvg; Krum chỉ để kiểm tính bền, không thuộc phép so chính |
| Isolation Forest | Mỗi khách một rừng trên latent của VAE; điểm gộp = trung bình hai điểm đã chuẩn hoá theo phân vị trên validation |
| Khách | Ba worker của cụm là ba khách: tải mỗi node khác nhau nên dữ liệu không cùng phân bố. Trên dataset: mỗi kịch bản hoặc mỗi nhóm bản ghi là một khách |
| Biến thể | Riêng từng khách, tập trung, liên kết, như phần đánh giá của bài |
| Không so | Thực thi chặn bằng eBPF/LSM (Pulse chỉ ở chế độ shadow) và băng thông WAN (chỉ có một cụm) |

**Cổng trung thành.** Bài không có dữ liệu và bảng theo từng tấn công nên không có số để khớp. Ta chỉ kiểm sơ bộ: dựng lại kịch bản nhỏ của bài (nginx và redis, ba tấn công ở mục 7.3) và kiểm F1 ở mức 0,9 trở lên. Ghi rõ đây là kiểm sơ bộ, không phải tái lập.

### 5.3 Liên hệ tác giả

Chủ đồ án gửi email xin code và capture:
- U-SCAD: myan@fudan.edu.cn, jwu@fudan.edu.cn;
- FedMon: tác giả liên hệ trên arXiv.

Có code gốc thì dùng code gốc, bản cài lại chỉ để đối chiếu.

## 6. Nguyên tắc công bằng

1. **Cùng đầu vào.**
   - Trên dataset: ba hệ thống đọc cùng bản ghi gốc có tham số.
   - Trên cụm: ba hệ thống đọc cùng bản ghi syscall thô của cùng khoảng thời gian (mục 7.3). Pulse được chấm thêm offline từ bản ghi thô bằng bộ dựng token ở user space. Bộ này dùng cùng hàm token với probe, và trên dataset đã cho xác suất khớp với bản chấm trên cụm tới 10⁻¹². Riêng bản ghi sysdig thì phải kiểm lại cho khớp với decision live trước khi dùng.
2. **Cùng dữ liệu huấn luyện.**
   - Chỉ dùng normal.
   - Cùng cửa sổ thời gian hoặc cùng tập bản ghi training/validation.
   - Pulse có hai dạng:
     - hệ thống cuối như đã triển khai;
     - Pulse fit lại trên đúng tập huấn luyện của hai baseline. Dạng này dùng cho phép so chính.
3. **Cùng cách chia và kỷ luật chấm một lần.**
   - Chọn tham số trên development.
   - Chấm official một lần, theo protocol `baseline-comparison-v1` đăng ký trong `sentinel_pulse/protocol/` trước khi chạy official. LID-DS 2021 giữ cách chia 30/70 đã dùng.
4. **Cùng ngân sách điều chỉnh.** Mỗi phương pháp có tối đa cùng số cấu hình thử trên development (ví dụ 24). Mặc định là tham số trong bài.
5. **Hai cách đặt ngưỡng.**
   - (a) Ngưỡng của chính phương pháp: Gumbel cho Pulse, POT cho U-SCAD, phân vị cho FedMon.
   - (b) Ngưỡng chung: mọi phương pháp chỉnh về cùng tỉ lệ báo nhầm trên validation normal, rồi so recall. Cách (b) tách được tác dụng của mô hình khỏi tác dụng của luật ngưỡng.
   - Thêm AUC ROC/PR không phụ thuộc ngưỡng.
6. **Cùng đơn vị chấm.**
   - Chỉ số chính theo đơn vị của dữ liệu: bản ghi (LID-DS, CB-DS), trial và đợt cảnh báo (cụm).
   - F1 theo cửa sổ riêng của từng phương pháp báo kèm, để đối chiếu với bài gốc, không dùng để xếp hạng.
7. **Cùng ngân sách tính toán khi đo độ trễ.** Trên cụm, baseline được phát lại theo nhịp thời gian thực, giới hạn đúng 3 core, 3 GB mỗi node như worker Pulse. Thời điểm báo = thời điểm sự kiện cuối của cửa sổ báo + độ trễ xử lý đo được. Phương pháp tồn đọng (không kịp) thì ghi rõ.

## 7. Ba tầng thí nghiệm

### 7.1 Tầng 1: dataset công khai

| Dataset | Có tham số | Dùng cho |
|---|---|---|
| LID-DS 2021 | Có (tham số, giá trị trả về) | So chính; 15 kịch bản exploit thật; development 30 % / official 70 % |
| LID-DS 2019 | Có | Dataset thứ hai; 70 % chấm một lần |
| CB-DS | Có (sysdig) | Cổng trung thành của U-SCAD; dataset U-SCAD cũng báo số |
| KAS-DS | Có (sysdig) | Chỉ khi tác giả gửi capture: Pulse chạy trên dataset sân nhà của U-SCAD |

- Dữ liệu gốc không còn trên lab sau khi xoá cụm cũ (kiểm ngày 10/12/2026). Phải tải lại bằng `scripts/lidds_fetch.py` và chuyển định dạng bằng `sentinel_pulse/lidds/lidds2019.py` và `sentinel_pulse/lidds/cbds.py`.
- Khung chấm `scripts/analysis/lidds_baselines.py` (protocol `token-baseline-v2`, có STIDE, BoSC + IF, AE, LSTM) dùng lại được làm khung: thêm hai nhánh `USCAD` và `FedMon`, giữ nguyên cách tính bản ghi phát hiện và báo nhầm.

### 7.2 Tầng 2: thí nghiệm giai thừa

Trả lời câu hỏi C2. Các nhân tố:

| Nhân tố | Mức |
|---|---|
| Biểu diễn | token Pulse (tên syscall, cờ, lỗi, cỡ đọc/ghi, thư mục đầu); Syscall2vec; histogram cửa sổ |
| Mô hình | n-gram Witten–Bell (điểm top-3 bất ngờ); encoder–decoder tái tạo; VAE + iForest |
| Ngưỡng | Gumbel trên normal; POT; tỉ lệ báo nhầm chung |

- Chạy trên development của LID-DS 2021, rồi chấm official cho cấu hình tốt nhất của mỗi hàng và một vài ô then chốt (ví dụ token Pulse với encoder–decoder; Syscall2vec với n-gram trên template).
- Có thể không làm đủ 27 ô: ưu tiên các ô trả lời được "tham số giúp ở đâu", là luận điểm chính của U-SCAD (hình 9, 10, bảng 9).

### 7.3 Tầng 3: lượt live trên cụm AIMS

Đây là phần "triển khai trên cùng hệ thống" mà góp ý yêu cầu.

**Chuẩn bị cụm:**
- Nâng 3 worker về 16 vCPU và 32 GB. Hiện là 8 vCPU và 15 GB, không đủ cho AIMS cộng thêm Pulse.
- Bật lại tầng ứng dụng AIMS (Argo CD auto-sync, các Rollout) và các load generator.
- Kiểm mesh như sau mỗi lần khởi động lại.

**Ghi syscall thô:**
- Chạy song song với Pulse trên mỗi worker bằng sysdig (bản mã nguồn mở, driver modern eBPF; Falco 0.45 đang dùng driver này trên kernel 7.0).
- Lọc theo container của 21 workload. Ghi xuống đĩa local của worker, không ghi NFS trong lượt live.
- Trước hết chạy thử 10 phút để đo GB/giờ mỗi worker. Hiện mỗi worker còn khoảng 54–58 GB trống. Độ dài các đoạn ghi bên dưới chốt theo số đo này.

**Đoạn huấn luyện chung:** một đoạn normal diurnal ghi thô, đủ dài để phủ các chế độ tải. Cả ba phương pháp, gồm cả Pulse fit lại, đều fit trên đoạn này.

**Lượt đánh giá:**
- Campaign như lượt cuối: tấn công fixture, control idle, LOTL, event-generator, binary vô hại, lệnh quản trị, tốc độ chậm và đệm PAD 300.
- Thêm ba hành vi của FedMon dưới dạng fixture tự viết, vào qua `kubectl exec`, không dùng CVE: vòng lặp CPU giả đào tiền ảo, HTTP POST ra một sink trong cụm, reverse shell tới listener trong cụm. Cần chủ đồ án duyệt (mục 12).
- Sau campaign có một đuôi normal để đo gánh cảnh báo.

**Chấm:**
- Pulse: lấy decision live, và chấm thêm offline từ bản ghi thô để kiểm tra chéo.
- U-SCAD, FedMon: chấm offline trên bản ghi thô, phát lại theo nhịp thời gian thực với giới hạn 3 core, 3 GB.
- Cùng `INTERVALS.jsonl`, cùng luật ghép trial (đợt cảnh báo của cùng container trong 15 s), cùng luật đợt (im 15 s).

Lượt live chỉ chạy khi gộp được nhiều mục tiêu. Có thể gộp với: kiểm hệ thống sau khi cụm đổi cấu hình, đo lại tấn công chậm, và dữ liệu cho bài báo.

## 8. Chỉ số

| Chỉ số | Định nghĩa chung | Pulse đang báo | U-SCAD báo | FedMon báo |
|---|---|---|---|---|
| Recall bản ghi | Bản ghi tấn công có ít nhất một cửa sổ báo kết thúc sau thời điểm exploit | Có | Không (theo cửa sổ) | Không |
| Bản ghi normal bị báo | Bản ghi normal có ít nhất một cửa sổ báo | Có | FPR theo cửa sổ | Không |
| Recall ở tỉ lệ báo nhầm chung | Như trên, sau khi chỉnh ngưỡng theo nguyên tắc 5(b) | Mới | Mới | Mới |
| AUC ROC/PR | Theo bản ghi (điểm lớn nhất của bản ghi) và theo cửa sổ | Mới | ROC theo nhóm kịch bản | Không |
| F1 theo cửa sổ riêng | Như bài gốc, chỉ để đối chiếu | Không | Có | Có |
| Recall theo trial (cụm) | Trial có đợt cảnh báo của cùng container trong 15 s | Có | Không | Không |
| Gánh cảnh báo | Đợt (im 15 s) mỗi replica-giờ trên đuôi normal, theo chế độ tải | Có | Không | Không |
| Độ trễ | Kernel → quyết định báo (offline: theo nhịp phát lại); với Pulse thêm kernel → Alertmanager | Có | Không | Không |
| Process vô hại mới | Tỉ lệ binary vô hại, lệnh quản trị bị gắn cờ | Có | Không | Không |
| Tấn công chậm, có đệm | Recall ở 0,1 và 0,5 lần/s, PAD 300 | Có | Không | Không |
| Kịp thời gian thực | Tồn đọng khi phát lại với 3 core, 3 GB | Có (p95 chấm 0,32 s) | "Gần thời gian thực" trên CPU (bảng 5) | Không |

Các cột "U-SCAD báo" và "FedMon báo" cho thấy phần lớn trục đánh giá là của đồ án. Đây là chỗ phép so có giá trị riêng.

## 9. Thống kê

- So phát hiện theo cặp trên cùng bản ghi hoặc trial: kiểm định McNemar, hiệu chỉnh Holm cho nhiều cặp phương pháp.
- Khoảng tin cậy 95 %:
  - Wilson cho các tỉ lệ;
  - bootstrap theo khối giờ cho gánh cảnh báo;
  - bootstrap theo bản ghi cho AUC.
- Báo cáo `.md` giữ đủ khoảng tin cậy. Docx và slide bỏ khoảng tin cậy theo quy ước hiện có.

## 10. Các pha và cổng

Thời gian dưới đây là ước tính, chưa đo. Thời gian huấn luyện encoder–decoder trên CPU chưa biết, sẽ đo ở pha 1.

| Pha | Việc | Cổng để qua pha sau | Ước tính |
|---|---|---|---|
| 0. Chuẩn bị | Đăng ký protocol `baseline-comparison-v1`; tải lại LID-DS 2021, LID-DS 2019, CB-DS; gửi email tác giả | Protocol có `registered_before` trước mọi lần chấm official | 2–3 ngày |
| 1. Cài lại | U-SCAD, FedMon; đo thời gian huấn luyện | Cổng trung thành mục 5.1 và 5.2 | 1–1,5 tuần |
| 2. Dataset | Development → official một lần trên ba dataset (thêm KAS-DS nếu có) | Kết quả official chép vào `validation-evidence/` kèm biên nhận | 1 tuần |
| 3. Giai thừa | Mục 7.2 | Bảng biểu diễn × mô hình × ngưỡng | 3–5 ngày |
| 4. Cụm | Nâng VM, bật AIMS, chạy thử ghi thô, đoạn huấn luyện chung, lượt đánh giá, phân tích | Lượt chạy đủ, không trial nào dừng giữa chừng; bản ghi thô đủ cho mọi trial | 1,5–2 tuần, gồm thời gian chạy |
| 5. Viết | Bảng và mục so sánh cho bài báo | — | — |

## 11. Kết quả có thể và cách viết

- **Baseline ngang Pulse trên dataset nhưng kém trên cụm** (gánh cao hơn, trễ hơn, không kịp thời gian thực): đóng góp là phép đánh giá ở mức triển khai, cho thấy khác biệt mà đánh giá offline che mất.
- **U-SCAD bắt được các bản ghi Pulse lọt** (ví dụ Juice-Shop): thí nghiệm giai thừa chỉ ra phần biểu diễn nào giúp. Đó là hướng cải tiến có căn cứ cho Pulse. Theo quy tắc hiện hành, mọi cải tiến phải chạy lại LID-DS 2021 và giữ kết quả cũ để đối chiếu. Cải tiến chỉ làm khi chủ đồ án mở lại.
- **Cả ba mô hình đều gắn cờ binary vô hại**: giới hạn "phát hiện sự mới lạ, không phải ác ý" không phụ thuộc độ phức tạp của mô hình. Đây là phát hiện có giá trị cho cộng đồng, vì cả hai bài đều không đo đối chứng này.
- **Pulse kém trên mọi trục**: vẫn báo cáo trung thực. Khi đó đóng góp còn lại là khung đánh giá và dữ liệu công khai.

Không viết rằng Pulse "vượt" U-SCAD hay FedMon nếu chỉ dựa vào số trong bài gốc.

## 12. Quyết định cần chủ đồ án

1. **Phạm vi:**
   - chỉ tầng 1–2 (dataset), hoặc
   - thêm tầng 3 (cụm). Tầng 3 cần nâng 3 worker lên 16 vCPU và 32 GB, bật lại tầng ứng dụng AIMS và load generator.
2. **Ba fixture kiểu FedMon** (vòng lặp CPU, HTTP POST ra sink trong cụm, reverse shell tới listener trong cụm): tự viết, không dùng CVE, vào qua `kubectl exec`. Có cho chạy trên cụm không?
3. **Email tác giả** xin code U-SCAD và capture KAS-DS, xin code FedMon. Chủ đồ án gửi.
4. **Tài nguyên:** U-SCAD lấy giảm tài nguyên làm luận điểm chính (lọc còn 13 %), nhưng PROJECT_DETAIL đã bỏ phần chi phí. Có so CPU/bộ nhớ không, hay chỉ ghi "kịp thời gian thực hay không"?
5. **Học liên kết:** chỉ so bộ phát hiện của FedMon (khuyến nghị: ba biến thể riêng / tập trung / liên kết, ba worker là ba khách) hay bỏ phần liên kết?
6. **Thứ tự:** tầng 1 trước, quyết định tầng 3 sau khi có kết quả official của tầng 1 (khuyến nghị).

## 13. Ràng buộc áp dụng

- **Không nội dung CVE, không exploit trên cụm.**
  - Không dựng lại KAS-DS: dataset này cần image Spring/Redis/MySQL có lỗ hổng.
  - Chỉ dùng capture offline nếu tác giả gửi, như đã làm với LID-DS.
  - Không mở các script khai thác trong repo KAS-DS.
- **Chỉ công cụ miễn phí:** PyTorch (CPU), fastText, Drain3, Flower, scikit-learn, sysdig bản mã nguồn mở.
- **Job huấn luyện trên master** chạy trong unit có `MemoryMax` và `OOMPolicy=continue`.
- **Trong lượt live:** không chạy job nặng trên NFS; bản ghi thô ghi xuống đĩa local, chép lên NFS sau lượt.
- **Kỷ luật protocol:** đăng ký trước, chấm official một lần, thời điểm lấy từ `date`.

## 14. File dự kiến

| File | Nội dung |
|---|---|
| `sentinel_pulse/protocol/baseline-comparison-v1.json` | Protocol đăng ký trước |
| `baselines/uscad/` | Lọc, Syscall2vec, encoder–decoder, POT, `CHOICES.md` |
| `baselines/fedmon/` | Đặc trưng cửa sổ, VAE, Isolation Forest, khách/chủ Flower, `CHOICES.md` |
| `scripts/analysis/lidds_baselines.py` | Thêm hai nhánh `USCAD`, `FedMon` |
| `scripts/analysis/compare_detectors.py` | Chấm chung: bản ghi, trial, đợt, gánh, độ trễ, McNemar, bootstrap |
| `scripts/capture/raw_capture.sh` | Ghi syscall thô theo container trên worker (sysdig) |
| `validation-evidence/results-<ngày>/baseline-comparison/` | Biên nhận |
