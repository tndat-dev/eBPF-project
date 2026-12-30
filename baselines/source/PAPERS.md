# Tổng hợp ba bài báo: U-SCAD, FedMon, DeSFAM

Lập ngày 10/12/2026 từ ba bản PDF trong thư mục này. Các file PDF không vào git (xem `.gitignore`).

- Mỗi bài được tóm tắt theo đúng thứ tự của nó:
  1. thông tin xuất bản;
  2. bài toán;
  3. các nghiên cứu liên quan mà bài nêu;
  4. phương pháp;
  5. thực nghiệm và kết quả;
  6. giới hạn và hướng phát triển do tác giả nêu;
  7. khả năng tái lập.
- Mọi số liệu đều lấy từ bài, có ghi số bảng, hình hoặc mục. Số đọc từ hình được ghi là "đọc từ hình" và chỉ là xấp xỉ.
- Mục cuối của mỗi bài liệt kê các chỗ không nhất quán **kiểm được** ngay trong bài: phép tính lại từ bảng, hoặc hai chỗ trong bài ghi khác nhau. Mục này không đánh giá phương pháp.

Kế hoạch so sánh với Sentinel Pulse ở [COMPARISON_STRATEGY.md](COMPARISON_STRATEGY.md). Các lựa chọn khi cài lại ở [../uscad/CHOICES.md](../uscad/CHOICES.md) và [../fedmon/CHOICES.md](../fedmon/CHOICES.md).

## 0. Tổng quan

| | U-SCAD | FedMon | DeSFAM |
|---|---|---|---|
| Tên đầy đủ | U-SCAD: An Unsupervised Method of System Call-Driven Anomaly Detection for Containerized Edge Clouds | FedMon: Federated eBPF Monitoring for Distributed Anomaly Detection in Multi-Cluster Cloud Environments | DeSFAM: An Adaptive eBPF and AI-Driven Framework for Securing Cloud Containers in Real Time |
| Tác giả | Jiawei Ye, Ming Yan, Shenglin Wu, Jingxuan Tan, Jie Wu (Đại học Phúc Đán, Thượng Hải) | Sehar Zehra, Hassan Jamil Syed, Ummay Faseeha (FAST-NUCES Karachi; APU Kuala Lumpur) | Sehar Zehra, Hassan Jamil Syed, Fahad Samad, Ummay Faseeha (cùng hai cơ sở) |
| Nơi đăng | Future Internet 17(5):218, MDPI; nhận 08/04/2025, đăng 14/05/2025 | arXiv:2510.10126v1 [cs.DC], 11/10/2025 (bản thảo, chưa ghi nơi bình duyệt) | IEEE Access 13:139203–139224; nhận 01/07/2025, chấp nhận 17/07/2025, đăng 24/07/2025 |
| DOI | 10.3390/fi17050218 | không có | 10.1109/ACCESS.2025.3592192 |
| Giấy phép | CC BY 4.0 | không ghi trong bản PDF | CC BY 4.0 |
| Số trang | 23 | 7 | 22 |
| File | `uscad.pdf` | `Fedmon: Federated eBPF.pdf` | `DeSFAM.pdf` |
| Mục tiêu | Phát hiện bất thường syscall trong container, giảm lượng dữ liệu phải phân tích | Phát hiện bất thường trên nhiều cụm Kubernetes bằng học liên kết | Thu hẹp tập syscall, phát hiện bất thường, chặn syscall trong kernel |
| Thu syscall | Sysdig kernel module, Falco 0.32.2 sửa lại, Kafka | Agent eBPF (DaemonSet), syscall và sự kiện mạng | eBPF (bcc/bpftrace), tracepoint `raw_syscalls` |
| Biểu diễn | Syscall2vec: one-hot, số chuẩn hoá, template tham số nhúng fastText | Histogram tần suất, thống kê thời gian, chuỗi syscall ngắn | Tần suất theo nhóm syscall, khoảng thời gian, khớp mẫu PrefixSpan |
| Mô hình | Encoder–decoder tái tạo theo DGHL | VAE học liên kết + Isolation Forest cục bộ | VAE + Isolation Forest (SyscallAD), cộng điểm rủi ro theo luật |
| Ngưỡng | POT (lý thuyết giá trị cực trị) | không nêu | Phân vị 99,5, cập nhật theo EMA |
| Dữ liệu đánh giá | KAS-DS (tự dựng), CB-DS | 3 cụm kind, nginx và redis, 3 hành vi tấn công | DongTing; 14 CVE; 6 container |
| Kết quả chính | KAS-DS: P 0,915, R 0,978, F1 0,944; CB-DS: F1 0,991 | P 0,94, R 0,91, F1 0,92; băng thông giảm hơn 60 % | P 0,94, R 0,90, F1 0,92, AUC 0,94; chặn 14/14 CVE; SRR 78,6 % |
| Code | không công bố | không công bố | không công bố |
| Dữ liệu | Bài ghi đã công bố capture trên `github.com/wsl-fd/KAS-DS` | không công bố | DongTing công khai; dữ liệu container và CVE không công bố |

Quan hệ giữa các bài:
- FedMon và DeSFAM cùng nhóm tác giả. FedMon trích DeSFAM là tài liệu [23] và mô tả DeSFAM là "centralized ML (VAE + iForest)" trên một cụm (bảng I của FedMon).
- Bộ phát hiện của FedMon cùng cấu trúc VAE + Isolation Forest, nhưng VAE được huấn luyện liên kết.
- U-SCAD không trích hai bài kia. Cả ba đều trích Song và c.s. (CLOUD 2023) về lọc syscall theo chuỗi. DeSFAM và FedMon cùng trích thêm Confine và KubeRosy.

## 1. U-SCAD

### 1.1 Bài toán và đóng góp

Bài nêu bốn vấn đề của các phương pháp phát hiện bất thường dựa trên syscall trong container (mục 1, 2):
1. **Chi phí xử lý cao:** một container có thể sinh hàng triệu syscall mỗi giây.
2. **Báo nhầm nhiều:** khối lượng dữ liệu lớn dẫn tới ngập cảnh báo.
3. **Mất thông tin tham số:** đa số phương pháp chỉ dùng loại syscall, hoặc chỉ dùng đường dẫn file.
4. **Luật khó viết và khó bảo trì** với phương pháp dựa trên luật.

Ba đóng góp tự nêu:
1. Tự sinh luật lọc không giám sát ở mức cụm, gồm luật theo template tham số và luật theo chuỗi loại syscall. Luật hỗ trợ phân tích trực tuyến và cập nhật nóng, đồng thời tránh nhiễm luật từ dữ liệu bất thường.
2. Syscall2vec để nhúng chuỗi syscall có tham số, cùng một mô hình phát hiện. Mô hình che ngẫu nhiên khi huấn luyện để tăng độ bền, và cho điểm lỗi theo từng tham số để tìm nguyên nhân.
3. Dataset KAS-DS dựng trên ứng dụng microservice. Tác giả mô tả dataset có tính thực tế, nhãn chính xác theo thời điểm, và ít trùng lặp.

### 1.2 Nghiên cứu liên quan (mục 2)

- **Dựa trên luật:**
  - Seccomp và AppArmor (trên LSM), Falco, Tracee.
  - Sinh luật tự động: Confine (Ghavamnia và c.s.) quét tĩnh image; Lic-sec (Zhu, Gehrmann) sinh luật AppArmor từ tham số và audit log; Song và c.s. dùng GSP để tìm chuỗi syscall của exploit, cho thêm 69–86 % khả năng phòng thủ trên lý thuyết so với lọc từng syscall.
  - Hạn chế bài nêu: phân tích tĩnh chỉ hợp với một số ngôn ngữ và thư viện (C/C++, glibc); LSM có thể quá lỏng hoặc quá chặt; cấu hình tĩnh không theo kịp thay đổi.
- **Dựa trên học máy:**
  - STIDE và BoSC (Flora, Antunes);
  - DBSCAN + Random Forest (Shen và c.s.);
  - CDL / SHIL (Lin và c.s.);
  - LSTM có giám sát (KubAnomaly, Tien và c.s., 98 % phát hiện);
  - KAD (SARIMA, HMM, LSTM, autoencoder);
  - Pudding (BiLSTM-VAE, Wang và c.s.);
  - HIDS dựa trên đồ thị syscall có tham số (El Khairi và c.s.);
  - histogram + autoencoder (Kotenko và c.s.);
  - SST-LOF (Bu và c.s.).
- Ba thách thức chung bài rút ra: chi phí xử lý, báo nhầm, mất thông tin tham số.

### 1.3 Định nghĩa bài toán (mục 3.1)

- **Khai thác luật:** từ tập syscall S sinh trong vận hành bình thường, sinh tập luật thô R sao cho mỗi syscall khớp đúng một luật. Bỏ các luật không thoả điều kiện để được tập luật chính thức.
- **Phát hiện:** với chuỗi syscall S = S1…ST cùng dạng với chuỗi huấn luyện, dự đoán Y = y1…yT với yt ∈ {0, 1}.

### 1.4 Kiến trúc (mục 3.2, hình 1–2)

- **Giai đoạn huấn luyện:**
  - Trên mỗi worker có ba module: thu syscall, lọc theo luật cơ bản (ví dụ bỏ `getuid`), và xuất sự kiện.
  - Dịch vụ phân tích nhận sự kiện, phân biệt chủ thể, rồi lưu thành tập huấn luyện.
  - Module khai thác luật sinh template theo loại syscall và tham số. Mô hình được huấn luyện cho từng ứng dụng, và các mẫu chuỗi mô hình sinh ra được đưa ngược về module luật.
  - Module luật gộp template với mẫu chuỗi thành bộ luật lọc nhiều tầng, rồi báo cho các worker cập nhật.
- **Giai đoạn phát hiện:**
  - Mỗi container giữ một số sự kiện gần nhất.
  - Với mỗi sự kiện, ghép thành chuỗi loại syscall với lịch sử và kiểm bằng rolling hash. Không khớp luật chuỗi thì kiểm luật một điểm theo tham số.
  - Sự kiện không bị lọc kéo theo một số sự kiện trước và sau nó sang bộ phân tích. Bộ phân tích nhúng chuỗi theo template, chạy mô hình và sinh cảnh báo.
- **Nguồn syscall:** module kernel Sysdig. Bài chọn nó vì hỗ trợ container và hiệu năng tốt hơn strace và systemtap.

### 1.5 Khai thác luật lọc (mục 3.3, hình 3–4)

- **Hai loại luật:**
  - Luật một điểm theo tham số (đường dẫn truy cập, tham số khởi chạy process), thay cho luật LSM viết tay.
  - Luật chuỗi theo loại syscall; đây là tầng lọc đầu tiên.
- **Tiền xử lý:**
  - Nhận diện trường: tham số syscall và metadata container/Kubernetes.
  - Nhận diện thực thể: container ID, image ID, thông tin process; có thể thay bằng nhãn Pod, Deployment.
  - Tách token: nội dung đặc biệt được nhận bằng biểu thức chính quy và che bằng định danh; nội dung còn lại tách theo dấu phân cách.
- **Tìm ứng viên template:**
  - Chuỗi ngắn (thường ≤ 3 token): chọn template có độ dài chênh trong một khoảng.
  - Chuỗi dài: điểm BM25 (công thức 1–2), lấy các template vượt ngưỡng và có độ dài gần.
  - Khi mục tiêu là phân tích mà tập ứng viên rỗng, lấy template có BM25 cao nhất.
- **Phân cụm phân cấp:**
  - Template là một cây: nút không lá là mẫu, nút lá là bản ghi gốc; bậc và chiều cao cây bị giới hạn.
  - Căn chỉnh với đầu vào bằng LCS mức từ. Wildcard `<*>` khớp số token bất kỳ và không tính vào độ dài LCS.
  - Độ tương tự giữa các phần khác nhau dùng Jaro (công thức 3); độ tương tự tổng ở công thức 4. Chọn template con giống nhất.
  - Phần khác được gán thành biến liệt kê `<E>`, khoảng `<R>` hoặc tự do `<*>` (hình 4, ví dụ URL dịch vụ trong cụm).
  - Thuật toán chi tiết nằm ở bài trước của nhóm [23] (Wu, Liu, Yan, Wu, Netinfo Security 23:91–102, 2023; [truy cập mở](http://netinfo-security.org/CN/10.3969/j.issn.1671-1122.2023.12.009)). Bài đó có mô tả thuật toán, không có code, không cho các ngưỡng; xem [TAI_LAP.md](../TAI_LAP.md) mục 4.26.
- **Luật chuỗi:**
  - Mỗi loại syscall ánh xạ vào 0–255; dùng thuật toán Rabin–Karp.
  - Độ dài cố định 16, dựa theo Song và c.s. và theo phân tích độ dài chuỗi bất thường thật.
  - Thu các 16-gram trong tập huấn luyện, xếp theo tần suất; các 16-gram "trong phân vị 90" là ứng viên. Sau đó lọc tiếp theo điểm bất thường của mô hình.
- **Quyết định nhận template** (bốn điều kiện):
  1. syscall tương tự từ cùng loại thực thể trên toàn cụm, đủ tần suất và số container;
  2. khoảng cách thời gian giữa các lần xuất hiện, để tránh coi chúng là nhiều sự kiện bất thường;
  3. ngữ cảnh tương tự;
  4. điểm bất thường của chuỗi dưới phân vị 60.
- **Cập nhật luật:** sau mỗi chu kỳ, phần template thay đổi được đổi thành luật mới và lưu trong cơ sở dữ liệu của cụm. Module lọc trên các node được báo để nạp lại (cập nhật nóng).

### 1.6 Mô hình phân loại (mục 3.4, hình 5)

**Syscall2vec** (bảng 1). Tham số được chia bốn loại:

| Loại | Trường (theo tên trường của Falco) | Cách nhúng |
|---|---|---|
| Kiểu | `evt.type`, `evt.dir`, `fd.type`, `evt.arg.mode` | One-hot |
| Số | `evt.deltatime`, `fd.num`, `evt.rawres`, `evt.arg.size`, `evt.buflen` | Dấu và trị tuyệt đối chia cho cực đại của tập huấn luyện; ví dụ cực đại 4 thì −2 thành (1; 0,5) |
| Cấu trúc | `proc.sname`, `proc.pname`, `proc.name`, `proc.exe`, `proc.args`, `evt.arg.name`, `evt.arg.addr`, `evt.arg.tuple`, `evt.arg.path` | Theo template: tìm template khớp nhất và danh sách biến (phần không khớp thêm vào cuối danh sách); template nhúng bằng fastText 100 chiều; biến lấy trung bình vector |
| Văn bản | được nêu là một loại trong lời văn, bảng 1 không có dòng riêng | — |

- **Lý do chọn fastText:** xử lý được từ ngoài từ điển nhờ vector subword; theo bài, nó đạt độ tương tự gần 74 % so với SentenceBERT mà chỉ tốn một phần thời gian.
- **Cửa sổ cục bộ:** với mỗi vector Vt, lấy cửa sổ It gồm K vector kết thúc ở t. Khi t < K thì đệm bằng cách lặp Vt.
- **Mô hình** theo DGHL (Challu và c.s., AISTATS 2022):
  - encoder nén chuỗi I;
  - decoder "kết hợp vector nén với chuỗi đích đã sinh trước đó", lặp để sinh phần tái tạo O;
  - khi huấn luyện, che ngẫu nhiên loại syscall.
- **Huấn luyện offline:** dùng toàn bộ chuỗi của từng ứng dụng, giả định không có bất thường. Các mẫu chuỗi loại syscall có loss dưới phân vị 60 được đưa về module luật làm luật lọc chính.
- **Phát hiện online:**
  - Điểm bất thường là L = ‖O − I‖ (chuẩn L2).
  - Ngưỡng chọn động bằng POT (Siffer và c.s., KDD 2017), khớp phân bố Pareto tổng quát.
  - Phần tử có điểm vượt ngưỡng là bất thường.
  - Loss được tính riêng cho từng tham số để chỉ nguyên nhân.
- **Cấu hình** (bảng 6): input 512, 3 lớp encoder, 8 attention head, feed-forward 512, cửa sổ tối đa 256, MSELoss, fastText 50 chiều.
- **Cấu hình baseline** (bảng 6): HIDS ngưỡng 0,8; LSTM-VAE hidden 2048, latent 1024.

### 1.7 Dataset KAS-DS (mục 4, 5.2)

- **Lý do dựng dataset mới:** hai dataset container phù hợp nhất hiện có là LID-DS và CB-DS, nhưng tác giả muốn một môi trường microservice gần thực tế hơn.
- **Ứng dụng:** mẫu Spring Cloud trên Kubernetes gồm WebUI, Gateway, Organization, Department, Employee, Redis, MySQL (hình 6).
- **Tải normal:** người dùng ngoài truy cập Gateway qua WebUI với 1–1.000 request/s. Các thao tác thêm, xoá, sửa, truy vấn được chọn ngẫu nhiên theo tỉ lệ.
- **Mô hình đe doạ:**
  - kẻ tấn công từ bên ngoài, chưa có quyền truy cập ban đầu;
  - không xét DoS, không xét tấn công vào hệ điều hành và phần cứng;
  - không xét việc kẻ tấn công can thiệp vào bộ thu syscall sau khi leo quyền.
- **Phiên bản có lỗ hổng:** Spring Boot 2.6.3, Spring Cloud 2021.0.0, Spring Cloud Gateway 3.0.6, MySQL "5.23", mở Actuator của Gateway.
- **Mười kịch bản** (bảng 2):

| Nhóm | Kịch bản | Mô tả theo bài |
|---|---|---|
| CVE ứng dụng | CVE-2022-22965 | Spring Framework RCE qua data binding, JDK 9+ |
| | CVE-2022-22947 | Spring Cloud Gateway Actuator, chèn mã SpEL |
| | CVE-2022-0543 | Redis Lua sandbox escape, RCE |
| | CVE-2020-1938 | Apache Tomcat AJP, đọc/include file tuỳ ý |
| | CVE-2012-2122 | MySQL, vượt xác thực |
| Cấu hình sai | Docker_sock | Dùng docker.sock được mount để điều khiển Docker daemon của host |
| | Kubeconfig | Dùng token Kubernetes trong pod để gọi API server |
| | Host_mount | Đọc/ghi file host qua thư mục `/etc` được mount |
| Truy cập trực tiếp | redis_unacc | Truy cập thẳng Redis |
| | mysql_unacc | Truy cập thẳng MySQL |

- Các khai thác cấu hình sai đi tiếp sau một trong các RCE ở trên. Bước tiếp theo được trễ vài giây, và thời điểm bắt đầu thật được ghi vào nhãn.
- **Thu thập:** Sysdig, 2 giờ, 323.881.547 sự kiện, mỗi kịch bản 0,005 % là tấn công hoặc truy cập bất thường. Chia 50 % huấn luyện, 50 % kiểm thử. Khai thác luật và huấn luyện riêng cho Gateway, Employee, Redis, MySQL.
- **Bốn tính chất tác giả nêu:**
  - tính thực tế;
  - nhãn chính xác theo thời điểm thay vì theo cả đoạn;
  - ít trùng lặp nhờ nhiều container và nhiều môi trường;
  - mở rộng và tái lập được nhờ cấu hình Skaffold.

### 1.8 Thực nghiệm và kết quả (mục 5)

**Môi trường** (mục 5.1):
- Kubernetes 1.18 trên 4 máy Intel E5-2637, 64 GB RAM, CentOS 7; Python 3.8.
- Falco 0.32.2 sửa lại, đẩy syscall thô qua Kafka.
- Template và luật lưu trong Redis; kết quả ghi ra Elasticsearch.

**Exp1, chất lượng template** (bảng 3):
- So với Drain (độ sâu 4, ngưỡng 0,5, thêm biểu thức chính quy cho URL và đường dẫn) và SwissLog (thêm dấu phân cách), cả hai chạy trực tuyến.
- Hàm loss lấy từ ML-Parser (công thức 5–8, θ = 1,5).

| Dịch vụ | Số template U-SCAD | Drain | SwissLog | Loss U-SCAD | Drain | SwissLog |
|---|---|---|---|---|---|---|
| Employee | 17 | 24 | 19 | 5,160 | 5,590 | 6,920 |
| Gateway | 11 | 22 | 14 | 6,060 | 9,110 | 6,010 |
| Redis | 15 | 38 | 27 | 13,780 | 66,370 | 23,330 |
| MySQL | 21 | 57 | 61 | 13,190 | 28,410 | 30,680 |

**Exp2, hiệu quả lọc** (bảng 4, 5, hình 7):
- Cửa sổ lọc 128: nếu cửa sổ có một chuỗi đã biết, hoặc có hành vi ngoài whitelist, thì cửa sổ đó và 128 sự kiện tiếp theo được phân tích.
- Mỗi ứng dụng thu 30 phút, số liệu là syscall trung bình mỗi giây.

| Dịch vụ | Gốc | Lọc theo chuỗi | Lọc theo luật | Cuối |
|---|---|---|---|---|
| Employee | 71.602 | 53.104 | 13.417 | 5.081 |
| Gateway | 30.388 | 10.217 | 14.077 | 6.094 |
| Redis | 7.337 | 1.495 | 2.248 | 3.594 |
| MySQL | 16.756 | 11.463 | 3.540 | 1.753 |

- Theo bài, lọc theo chuỗi giảm trung bình 40 %, sau hai tầng còn 13 % số syscall.
- Bảng 5 (chạy mô hình trên CPU):

| | Gốc | Sau lọc |
|---|---|---|
| CPU trung bình (s) | 27,08 | 3,35 |
| Thời gian kiểm thử (s) | 6,24 | 0,81 |

- Bài kết luận đạt tốc độ "gần thời gian thực", không tồn đọng đáng kể.

**Exp3, phân loại trên KAS-DS** (bảng 7, hình 8):
- Một cửa sổ có nhãn bất thường mà bị phân loại là bất thường thì là TP, ngược lại là FN.
- Baseline: HIDS (El Khairi và c.s., CCSW 2022), LSTM-VAE (Wang và c.s., ICASSP 2022).

| Kịch bản | U-SCAD P | R | F1 | HIDS P | R | F1 | LSTM-VAE P | R | F1 |
|---|---|---|---|---|---|---|---|---|---|
| CVE-2022-22965 | 0,856 | 0,999 | 0,922 | 0,861 | 0,900 | 0,880 | 0,543 | 0,768 | 0,636 |
| CVE-2022-22947 | 0,978 | 0,991 | 0,989 | 0,627 | 0,181 | 0,281 | 0,348 | 0,884 | 0,499 |
| CVE-2022-0543 | 0,845 | 0,998 | 0,913 | 0,761 | 1,000 | 0,864 | 0,308 | 0,723 | 0,432 |
| CVE-2020-1938 | 0,990 | 0,992 | 0,995 | 0,941 | 1,000 | 0,970 | 0,738 | 0,945 | 0,829 |
| CVE-2012-2122 | 0,897 | 0,998 | 0,945 | 0,735 | 0,510 | 0,602 | 0,543 | 0,768 | 0,636 |
| Docker_sock | 0,953 | 0,973 | 0,963 | 0,932 | 0,990 | 0,960 | 0,704 | 0,954 | 0,810 |
| Kubeconfig | 0,987 | 0,990 | 0,988 | 0,805 | 0,890 | 0,845 | 0,588 | 0,883 | 0,706 |
| Host_mount | 0,988 | 0,988 | 0,981 | 0,914 | 0,980 | 0,946 | 0,820 | 0,979 | 0,892 |
| redis_unacc | 0,804 | 0,982 | 0,884 | 0,431 | 0,500 | 0,463 | 0,308 | 0,723 | 0,432 |
| mysql_unacc | 0,847 | 0,872 | 0,859 | 0,797 | 0,820 | 0,808 | 0,741 | 0,887 | 0,807 |
| **Trung bình** | 0,915 | 0,978 | 0,944 | 0,780 | 0,777 | 0,762 | 0,564 | 0,851 | 0,668 |

- FPR trung bình của U-SCAD là 0,014.
- Bài giải thích U-SCAD hơn HIDS vì HIDS chỉ dùng đường dẫn file và phân tích cả host, không tách theo ứng dụng.
- Phần tóm tắt nói F1 tăng 23,88 % so với HIDS và 41,31 % so với LSTM-VAE; đó đúng là các tỉ số 0,944/0,762 và 0,944/0,668.

**Exp3, CB-DS** (bảng 8). Bài kết luận U-SCAD "gần như tương đương" HIDS trên dataset này.

| Kịch bản | U-SCAD P | R | F1 | HIDS P | R | F1 |
|---|---|---|---|---|---|---|
| CVE-2016-9962 | 0,977 | 0,990 | 0,983 | 0,997 | 0,996 | 0,997 |
| M-Socket | 0,989 | 0,994 | 0,991 | 0,997 | 0,994 | 0,996 |
| CVE-2019-5736 | 0,995 | 1,000 | 0,997 | 0,997 | 0,991 | 0,994 |
| CVE-2022-0492 | 0,988 | 1,000 | 0,994 | 0,997 | 0,991 | 0,994 |
| CVE-2022-0847 | 0,993 | 0,996 | 0,994 | 0,997 | 0,989 | 0,993 |
| M-SYS_MOD | 0,990 | 0,988 | 0,989 | 0,997 | 0,999 | 0,998 |
| M-SYS_ADMIN | 0,987 | 0,995 | 0,991 | 0,997 | 0,996 | 0,997 |
| M-MKNOD | 0,994 | 0,990 | 0,992 | 0,997 | 0,994 | 0,996 |
| M-NET | 0,984 | 0,995 | 0,989 | 0,997 | 0,991 | 0,994 |
| M-U_HELPER | 0,993 | 0,992 | 0,992 | 0,997 | 0,998 | 0,998 |
| **Trung bình** | 0,989 | 0,994 | 0,991 | 0,997 | 0,994 | 0,995 |

**Exp4, ví dụ:**
- Hình 9–10 vẽ điểm theo cửa sổ của CVE-2012-2122 và CVE-2022-22947, có và không có tham số. Theo bài, khi có tham số thì điểm tăng rõ lúc exploit bắt đầu; khi không có tham số thì không phân biệt được ở CVE-2012-2122.
- Hình 11: AUC ROC ≥ 0,98 cho ba nhóm (CVE ứng dụng, cấu hình sai, truy cập trực tiếp).

**Exp5, ablation theo cửa sổ** (bảng 9):

| Cửa sổ | Có tham số P | R | F1 | FPR | Không tham số P | R | F1 | FPR |
|---|---|---|---|---|---|---|---|---|
| 64 | 0,629 | 1,000 | 0,772 | 0,020 | 0,579 | 0,819 | 0,679 | 0,019 |
| 128 | 0,774 | 1,000 | 0,873 | 0,011 | 0,677 | 0,843 | 0,751 | 0,013 |
| 256 | 0,914 | 0,978 | 0,944 | 0,014 | 0,802 | 0,822 | 0,779 | 0,031 |

- Theo bài, cửa sổ 128 có tham số đã hơn cửa sổ 256 không tham số, và ở cửa sổ 256 F1 chênh 16,5 %.

### 1.9 Kết luận và hướng phát triển (mục 6)

- Ba kết luận tương ứng ba đóng góp. Hai số được nhắc lại: còn 13 % syscall sau lọc; F1 tăng 23,88 % và 41,31 %.
- **Hướng phát triển:**
  - thêm payload của một số syscall (read, write);
  - dùng LLM để giải thích kết quả;
  - đánh giá trên cụm lớn, tải cao;
  - so với thêm phương pháp và dataset.
- **Tài trợ:** dự án khoa học công nghệ Thượng Hải, NSFC, Intel.

### 1.10 Khả năng tái lập

- **Code:** không công bố.
- **Dữ liệu:** mục "Data Availability Statement" và mục 4 ghi mã dựng môi trường và file capture đã công bố trên `github.com/wsl-fd/KAS-DS`. Kiểm ngày 10/12/2026: repo chỉ có mã dựng môi trường (49 KB), không có file capture, không có release.
- **Phần chỉ mô tả một phần:** thuật toán template nằm ở bài [23], chỉ được mô tả một phần trong bài này.
- **Không nêu:** tham số huấn luyện (tốc độ học, số epoch, kích thước batch); tham số POT; tỉ lệ che; cách chia và nhãn cửa sổ trên CB-DS.

### 1.11 Điểm không nhất quán kiểm được trong bài

- **Chiều fastText:** mục 3.4.2 ghi 100, bảng 6 ghi 50.
- **Bảng 6** có "Attention heads = 8", trong khi mục 3.4.3 nói dùng encoder–decoder của DGHL.
- **Bảng 7:** bốn dòng có F1 khác với giá trị tính từ P và R cùng dòng.
  - CVE-2022-22947: tính ra 0,984, bài ghi 0,989.
  - CVE-2022-0543: tính ra 0,915, bài ghi 0,913.
  - CVE-2020-1938: tính ra 0,991, bài ghi 0,995.
  - Host_mount: P = R = 0,988 nên F1 = 0,988, bài ghi 0,981.
  - Dòng trung bình khớp với trung bình cột.
- **Bảng 7, LSTM-VAE:** hai cặp dòng trùng nhau hoàn toàn.
  - CVE-2022-22965 và CVE-2012-2122 cùng là 0,543 / 0,768 / 0,636.
  - CVE-2022-0543 và redis_unacc cùng là 0,308 / 0,723 / 0,432.
- **Bảng 4:**
  - Tiêu đề cột ghi "Total Templates", nhưng mục 5.3 nói đó là số syscall trung bình mỗi giây.
  - 13 % và 40 % khớp với tỉ lệ gộp bốn dịch vụ (16.525/126.083 = 13,1 %; 1 − 76.279/126.083 = 39,5 %). Tính trung bình theo dịch vụ thì phần còn lại là 21,7 %.
  - Ở Redis, cột "Cuối" (3.594) lớn hơn cả hai cột lọc (1.495 và 2.248). Ở Gateway, cột lọc theo luật (14.077) lớn hơn cột lọc theo chuỗi (10.217), dù luật một điểm chạy sau luật chuỗi.
- **Hình 8** ghi chú thích "SCUM-AD, CHIDS, LSTM-VAE" cho ba mô hình mà bảng 7 gọi là U-SCAD, HIDS, LSTM-VAE.
- **Bảng 8** dùng 10 kịch bản CB-DS, có CVE-2022-0847. Bản CB-DS công khai có 9 kịch bản, không có CVE-2022-0847. Trung bình 9 dòng còn lại vẫn là P 0,989, R 0,994, F1 0,991.
- **Bảng 9:** dòng cửa sổ 256 có tham số ghi P 0,914, bảng 7 ghi 0,915 (khác ở làm tròn).

## 2. FedMon

### 2.1 Bài toán và đóng góp (mục I–II)

- **Bối cảnh:** ứng dụng trải trên nhiều cụm Kubernetes. Các công cụ eBPF (Falco, Cilium, Tetragon, KubeArmor) giám sát tốt nhưng chỉ trong một cụm. Gom telemetry về trung tâm thì tốn băng thông, lộ dữ liệu, và dữ liệu giữa các cụm không cùng phân bố.
- **Câu hỏi nghiên cứu:**
  - làm sao đưa telemetry syscall và mạng thu bằng eBPF vào học liên kết trên nhiều cụm;
  - làm sao giữ riêng tư, giảm truyền thông và thích nghi với tải khác nhau mà vẫn phát hiện thời gian thực.
- **Năm thách thức:**
  1. trích đặc trưng ở quy mô lớn;
  2. giữ riêng tư (cập nhật mô hình có thể lộ thông tin nếu không có tổng hợp an toàn và differential privacy);
  3. dữ liệu không cùng phân bố giữa các cụm;
  4. thực thi thích ứng (ghi log, giới hạn, chặn) theo MITRE ATT&CK;
  5. bền trước khách gian lận đầu độc mô hình.
- **Bốn đóng góp tự nêu:**
  - khung đầu tiên gộp telemetry eBPF với học liên kết;
  - bộ phát hiện lai VAE + Isolation Forest;
  - bản cài trên nhiều cụm Kubernetes với agent eBPF, thư viện học liên kết và gRPC;
  - đánh giá với tải đa dạng và "tấn công dựa trên CVE", hơn cách tập trung và cách một cụm.

### 2.2 Nghiên cứu liên quan (mục III, bảng I)

| Công trình | Nguồn telemetry | Cách học | Phạm vi | Riêng tư | Thực thi |
|---|---|---|---|---|---|
| R-HFL (Zhou và c.s.) | Dữ liệu ứng dụng/biên | Học liên kết phân cấp + lọc bất thường | Cloud–edge–end | Lọc khách độc hại | Không |
| Smart grid (Jithish và c.s.) | Dữ liệu đồng hồ điện | FedAvg | Các nút lưới điện | Cập nhật qua TLS | Không |
| Khảo sát (Albshaier và c.s.) | Nhiều lĩnh vực | Tổng quan học liên kết | Bảo mật cloud/edge | Nêu thách thức DP và truyền thông | Không |
| kube-Flower (Parra-Ullauri và c.s.) | Tải ML trong Kubernetes | Học liên kết có DP | Cụm Kubernetes | Cách ly + DP | Không |
| ESSTs (Her và c.s.) | Syscall, probe kernel, mạng | Luật, không học liên kết | Kubernetes | Tuỳ công cụ | KubeArmor/Tetragon chặn; Falco/Tracee chỉ ghi |
| DeSFAM (Zehra và c.s.) | Chuỗi syscall qua eBPF | Học tập trung (VAE + iForest) | Một cụm | Chấm rủi ro theo CVE | Thực thi thích ứng qua eBPF/LSM |
| Các công trình eBPF khác [13]–[15] | Syscall, số đo kernel, call stack | Thống kê/học máy | Linux hoặc một cụm | Không | Chủ yếu giám sát |
| FedMon | Syscall + telemetry mạng qua eBPF | VAE liên kết (toàn cục) + iForest cục bộ | Nhiều cụm Kubernetes | Học liên kết, tổng hợp an toàn + DP | Thực thi thích ứng theo rủi ro qua eBPF/LSM |

- Khoảng trống bài nêu: học liên kết hiếm khi dùng telemetry mức kernel, còn hệ thống eBPF thì chỉ trong một cụm.

### 2.3 Thiết kế (mục IV, hình 1–2)

- **Mục tiêu thiết kế:** riêng tư, hiệu năng, bền với dữ liệu không cùng phân bố và với một số khách gian lận, phản ứng nhanh.
- **Mô hình đe doạ:** quản trị cụm đáng tin; máy chủ học liên kết "trung thực nhưng tò mò"; kẻ tấn công có thể nắm một số cụm khách để đầu độc mô hình hoặc chiếm container.
- **Thành phần:**
  - **Agent eBPF** (DaemonSet): thu syscall và sự kiện mạng từ tracepoint, đổi ngay thành đặc trưng gọn (ví dụ histogram tần suất, embedding chuỗi); dữ liệu thô không rời cụm.
  - **Bộ phát hiện cục bộ:** VAE học liên kết làm mô hình normal chung, cộng Isolation Forest cục bộ trên embedding của VAE để tinh chỉnh theo từng cụm.
  - **Khách học liên kết:** huấn luyện VAE cục bộ, chỉ gửi cập nhật đã mã hoá và cắt chuẩn.
  - **Máy chủ:** FedAvg mặc định, có thể chuyển sang Krum khi có khách gian lận; hình 1 ghi thêm tổng hợp an toàn, quản lý phiên bản, kênh WAN qua TLS và masking.
- **Luồng hoạt động:**
  1. thu và trích đặc trưng;
  2. huấn luyện liên kết;
  3. suy luận liên tục bằng VAE toàn cục và iForest cục bộ, ra điểm gộp cho từng cửa sổ sự kiện;
  4. thực thi theo rủi ro, từ ghi log tới giới hạn hoặc chặn syscall.

### 2.4 Cài đặt và giao thức đánh giá (mục V)

- **Môi trường:** 3 cụm kind trên một máy AMD Ryzen 9 5900X, 64 GB, Ubuntu 22.04. Mỗi cụm có 1 control-plane và 1 worker. Tải chuẩn: nginx, redis.
- **Đặc trưng:** "histogram tần suất, thống kê thời gian, chuỗi syscall ngắn"; điểm gộp được xuất ra để giám sát.
- **Học liên kết:** Flower. Cập nhật được cắt chuẩn, có thể thêm nhiễu, gửi qua tổng hợp an toàn. FedAvg mặc định, Krum khi cần.
- **Tấn công:** mỗi cụm một loại khác nhau:
  1. đào tiền ảo (vòng lặp nặng CPU);
  2. rò dữ liệu (DNS, HTTP POST);
  3. reverse shell.
- **So sánh với:** Isolated (không học liên kết) và Centralized (đẩy đặc trưng thô liên tục về trung tâm).
- **Chỉ số:** F1 theo vòng, thông lượng ứng dụng, băng thông, độ bền khi bị đầu độc.

### 2.5 Kết quả (mục VI)

Kết quả chỉ có ở dạng hình. Số dưới đây đọc từ hình nên là xấp xỉ.

- **Hình 3, F1 theo vòng** (10 vòng):
  - cụm 1 từ khoảng 0,79 lên 0,83;
  - cụm 2 từ khoảng 0,77 lên 0,81;
  - cụm 3 từ khoảng 0,78 lên 0,81.
  - Bài: học liên kết cải thiện độ chính xác khi dữ liệu không cùng phân bố.
- **Hình 4, thông lượng** (request/s):

| Chế độ | Thông lượng |
|---|---|
| Không giám sát | khoảng 20.000 |
| Chỉ agent | khoảng 19.600 |
| FedMon | khoảng 19.000 |
| Gom tập trung | khoảng 14.000 |

- **Hình 5, băng thông** (60 phút): gom tập trung khoảng 12 MB/phút liên tục; FedMon khoảng 1 MB/phút với đỉnh khoảng 7 MB/phút mỗi 10 phút (vòng học liên kết). Bài: giảm hơn 60 %.
- **Hình 6, đầu độc:**
  - Bài ghi có một khách đầu độc từ vòng 3.
  - Trục tung là "Accuracy", 15 vòng: FedAvg giảm từ khoảng 0,85 xuống 0,63; Krum giữ khoảng 0,86 đến 0,83.
- **Số tổng ở tóm tắt và kết luận:** P 94 %, R 91 %, F1 0,92.
- **Giới hạn tự nêu** (mục VI.E): chỉ chạy trên kind cùng một máy, chi phí tuyệt đối có thể khác khi phân tán địa lý; tập tấn công chưa đầy đủ.

### 2.6 Thảo luận và hướng phát triển (mục VII–VIII)

- **Kết luận của bài:**
  - học liên kết giúp các cụm chưa thấy một kiểu tấn công vẫn hưởng lợi từ cụm khác;
  - trích đặc trưng tại chỗ giảm băng thông;
  - differential privacy là tuỳ chọn, cho phép cân bằng tiện ích và bảo mật;
  - Krum chống được khách gian lận.
- **Hướng phát triển:**
  - mở rộng tới hàng chục, hàng trăm cụm, học liên kết phân cấp;
  - cá nhân hoá (FedPer, FedProx);
  - thêm telemetry mạng L7, log ứng dụng, tương quan liên tầng;
  - kiểm chứng hình thức phần tổng hợp và DP, dùng TEE;
  - Kubernetes Operator, tích hợp phản ứng sự cố, dashboard.

### 2.7 Khả năng tái lập

- Không công bố code và dữ liệu.
- Bài không định nghĩa:
  - đặc trưng cụ thể và độ dài cửa sổ;
  - kiến trúc và tham số huấn luyện của VAE;
  - cách gộp điểm VAE với iForest, và ngưỡng;
  - số mẫu huấn luyện và kiểm thử, số vòng của phép đo cuối;
  - đơn vị tính precision và recall.
- Không có kết quả theo từng tấn công.

### 2.8 Điểm không nhất quán kiểm được trong bài

- **F1:** tóm tắt và kết luận ghi F1 0,92. Hình 3, hình duy nhất vẽ F1, có giá trị cao nhất khoảng 0,83.
- **"CVE-based attacks":** phần đóng góp ghi đánh giá "with ... CVE-based attacks". Ba tấn công ở mục V.D (đào tiền ảo, rò dữ liệu, reverse shell) không gắn với CVE nào.
- **Riêng tư và thực thi:** bảng I và mục VIII nêu tổng hợp an toàn, differential privacy và thực thi qua eBPF/LSM, nhưng mục VI không có phép đo nào cho riêng tư hay thực thi.
- **Hình 6:** bài ghi khách đầu độc bắt đầu ở vòng 3, nhưng đường FedAvg đã giảm từ vòng 1.

## 3. DeSFAM

### 3.1 Bài toán và đóng góp (mục I–II)

- **Bối cảnh:** container dùng chung kernel, nên syscall là bề mặt tấn công. Có ba loại mối đe doạ:
  - leo quyền (setuid, clone, execve theo chuỗi);
  - thoát container (ví dụ CVE-2022-0847 Dirty Pipe, CVE-2019-5736 runc);
  - lạm dụng profile quá rộng.
- **Bốn hạn chế của Seccomp, AppArmor, SELinux:**
  - luật tĩnh;
  - không xét chuỗi;
  - khó mở rộng;
  - phải cấu hình tay.
- eBPF cho phép thực thi tức thì, xét ngữ cảnh (namespace, cgroup, đối số) và mở rộng tốt. Học máy trên chuỗi syscall (VAE, Isolation Forest) bổ sung cho giám sát eBPF.
- **Năm đóng góp tự nêu:**
  1. pipeline lai tĩnh–động để sinh danh sách syscall cho phép;
  2. SyscallAD, bộ phát hiện VAE + iForest độ trễ thấp;
  3. chấm rủi ro theo ngữ cảnh bằng MITRE ATT&CK và CVE;
  4. thực thi syscall chi tiết bằng eBPF map và hook LSM;
  5. vòng phản hồi tự siết profile theo vi phạm.

### 3.2 Nghiên cứu liên quan (mục III, bảng 1)

| Phương pháp | Năm | Vấn đề giải quyết | Hạn chế (theo bài) | Kỹ thuật |
|---|---|---|---|---|
| Optimus | 2024 | Logic chính sách syscall động | Cần người vận hành duyệt; dừng cập nhật khi phân tích liên kết lỗi | eBPF, lọc theo liên kết |
| Hybrid Syscall Profiling | 2024 | Khoảng trống giữa profile tĩnh và động | Phức tạp khi mật độ cao | Tĩnh + động + eBPF |
| KubeRosy | 2024 | Thiếu thực thi syscall thời gian thực | Chỉ chạy trong Kubernetes | eBPF, LSM, cập nhật động |
| TinyML Escape Detector | 2024 | Thoát container trên IoT ít tài nguyên | Mô hình lão hoá, khó mở rộng trên cloud | TinyML, mô hình ngữ nghĩa syscall |
| Confine | 2023 | Chính sách syscall quá rộng | Báo nhầm, chỉ tĩnh | Phân tích tĩnh, Seccomp |
| Condo | 2023 | Rò quyền kernel | Cần TEE | Kiểm toàn vẹn kernel, TEE |
| C2C | 2022 | Syscall thừa qua file cấu hình | Cần nhập tay | Phân tích tĩnh, lọc YAML |
| PACED | 2022 | Lạm dụng quyền giữa container | Chi phí theo dõi provenance liên tục | eBPF, provenance |
| IDS dựa trên BoSC | 2021 | Phát hiện syscall bất thường | Phải huấn luyện lại khi có tấn công mới | Học máy, BoSC, cửa sổ trượt |
| Prof-gen | 2021 | Thu hẹp syscall tĩnh | Không bắt được thay đổi hành vi | ELF tĩnh, tracing |
| Sprofiler | 2021 | Profile syscall để cách ly container | Dễ báo nhầm khi môi trường nhiễu | Tĩnh + động |

- Theo mô tả của bài: Confine đạt SRR 47,6 %; KubeRosy dùng CRD để cập nhật chính sách; TinyML Escape Detector dành cho IoT; PACED tốn chi phí dựng đồ thị provenance; Condo cần TEE.
- **Hạn chế chung bài nêu:**
  - chính sách tĩnh;
  - thiếu thực thi thời gian thực;
  - học máy phải huấn luyện lại;
  - phụ thuộc phần cứng.

### 3.3 Pha 1: danh sách syscall và seccomp profile (mục IV.C, hình 2, thuật toán 1)

- **Phân tích tĩnh:** objdump, readelf trên ELF và thư viện của image; đồ thị gọi hàm tĩnh bằng NetworkX → S_static. Không bắt được syscall của thư viện nạp lúc chạy hoặc code JIT.
- **Profile động:**
  - Chạy container dưới benchmark theo vai trò:
    - Nginx: wrk 500–10.000 kết nối, ApacheBench 1.000–10.000 request/s;
    - MySQL, Redis, MongoDB: SysBench OLTP 100–500 luồng, hơn 1 triệu giao dịch; redis-benchmark 1 triệu thao tác/s; kịch bản kiểu TPC-C;
    - Node.js, Python: Locust 50–500 người dùng; xử lý JSON/CSV cỡ GB.
  - Các tải này phủ "phân vị 90 của lưu lượng thật", khởi động và tắt container, tương tác giữa dịch vụ, và các lỗi (timeout, reset kết nối).
  - Probe eBPF (bcc/bpftrace) gắn vào `sys_enter_*` và exit, ghi ID syscall, PID, thời điểm, namespace vào `perf_event_array`, gộp qua 3 chu kỳ tải → S_dynamic.
- **CVE:**
  - Lấy mô tả CVE từ NVD qua REST API.
  - Rút tên syscall bằng từ điển tên syscall (lấy từ `unistd64.h`, `syscall_64.tbl`, `syscalls.h`, man-pages mục 2) và regex.
  - Lọc theo phiên bản kernel, kiến trúc, capability, thiết bị (phụ lục A, bảng 14) → S_blocked.
  - Ví dụ ở phụ lục: CVE-2022-0185 (ioctl, mount) chỉ chặn khi container có CAP_SYS_ADMIN; CVE-2021-22555 (setsockopt) bị bỏ nếu kernel host là 5.15.
- **S_template:** lấy từ seccomp mặc định của Docker và moby, luật Falco, seccomp của `containers/common`, tài liệu syscall của kernel, và trace benign.
- **Gộp** (công thức 1): S_final = (S_static ∪ S_dynamic) ∩ S_template \ S_blocked \ S_template. Syscall vừa nằm trong S_blocked vừa nằm trong S_template được giữ lại nhưng theo dõi chặt ở các pha sau. Kết quả biên dịch thành `seccomp_profile.json`.
- **Nạp chính sách:** `policy_loader` ghi chính sách theo container vào eBPF map ghim tại `/sys/fs/bpf/blocked_syscalls`, khoá theo namespace, không cần khởi động lại container (hình 3).

### 3.4 Pha 2: SyscallAD (mục IV.D, hình 4–7, thuật toán 2)

- **Dữ liệu:**
  - Theo bài: DongTing, 18.966 chuỗi, hơn 2,6 triệu syscall, "thu từ ứng dụng container".
  - 6.850 chuỗi benign (web server, database: open, read, mmap, futex…) và 12.116 chuỗi malicious ("sinh qua tấn công mô phỏng": setuid, unlink, socket).
  - Mỗi chuỗi có ID syscall, thời điểm, metadata (PID, namespace).
  - Dữ liệu được làm sạch và chuẩn hoá; có lấy mẫu để cân bằng lớp.
- **PrefixSpan** trên phần benign tạo cơ sở mẫu benign. Cửa sổ khớp mẫu được xếp benign sớm và bỏ qua chấm sâu.
- **Đặc trưng:**
  - cửa sổ trượt dài 15, bước 3 (thuật toán 2 dùng song song cửa sổ 5, 10, 15);
  - tần suất theo nhóm chức năng (file I/O, bộ nhớ, mạng);
  - khoảng thời gian giữa các syscall (mean, std, max);
  - khớp mẫu PrefixSpan;
  - tăng cường dữ liệu bằng cách chèn hoặc hoán vị syscall rủi ro cao (clone, setuid) vào chuỗi malicious để mô phỏng zero-day.
- **VAE:** 32 → 8 → 32, SELU, dropout 0,2, L2; lỗi tái tạo bình phương trung bình; gắn cờ khi vượt phân vị 99,5 của lỗi benign.
- **Isolation Forest:** contamination 2 %.
- **Gộp điểm:** A = 0,7·A_VAE + 0,3·A_iForest. α được chọn trong {0; 0,25; 0,5; 0,7; 0,85; 1} trên DongTing, cho F1 và AUC tốt nhất (hình 6).
- **Ngưỡng động:**
  - T0 = phân vị 99,5 của lỗi tái tạo trên benign validation.
  - Sau mỗi cửa sổ không bị gắn cờ: T ← max(T_min, βT + (1 − β)A), với β 0,9 và T_min 0,5.
  - Cửa sổ có A > T bị gắn cờ và chuyển sang pha 3.
- **Thu syscall lúc chạy:**
  - Tracepoint `raw_syscalls:sys_enter` và `sys_exit`.
  - PID của container lấy từ Docker và nạp vào `pid_map`.
  - Mỗi sự kiện gồm ID syscall, thời điểm ns, PID và PPID, tên lệnh, tên container, giá trị trả về; đẩy qua ring buffer, ghi JSON theo container.
  - Hàng đợi cửa sổ 15 cho mỗi container.
- **Hình 5:** ví dụ test-mysql bình thường; test-redis bị gắn cờ ở clone và ioctl.
- **Phản hồi DevOps:** người phân tích gán nhãn đúng/sai; mẫu báo nhầm đã xác nhận được thêm vào tập benign, và mô hình được huấn luyện lại định kỳ.

### 3.5 Pha 3: thực thi (mục IV.E, hình 8, thuật toán 3)

- **Điểm rủi ro** (công thức 5–7) = tổng mức nghiêm trọng của các syscall trong cửa sổ + 5 nếu cửa sổ khớp chữ ký exploit CVE.
- **Ánh xạ MITRE ATT&CK** (bảng 2):

| Syscall | Kỹ thuật | Chiến thuật | Mức nghiêm trọng |
|---|---|---|---|
| ptrace | T1055 Process Injection | Defense Evasion | 9 |
| execve | T1059 Command and Scripting Interpreter | Execution | 8 |
| clone | T1055.012 | Defense Evasion | 7 |
| setuid | T1548 Abuse Elevation Control Mechanism | Privilege Escalation | 8 |
| mprotect | T1027 Obfuscated Files or Information | Defense Evasion | 7 |
| socket | T1071 Application Layer Protocol | Command and Control | 6 |
| kill | T1561 | Impact | 5 |
| unshare | T1611 Escape to Host | Privilege Escalation | 9 |
| mount | T1006 Direct Volume Access | Persistence | 8 |
| chroot | T1610 Deploy Container | Defense Evasion | 8 |
| userns | T1068 Exploitation for Privilege Escalation | Privilege Escalation | 9 |
| setns | T1611 Escape to Host | Privilege Escalation | 9 |
| bpf | T1547 Boot or Logon Autostart Execution | Persistence | 7 |

- **Quyết định** (công thức 8): ≥ 8 thì chặn; 5 tới dưới 8 thì giới hạn tốc độ; dưới 5 thì ghi log. Ngưỡng chỉnh theo kinh nghiệm và cấu hình được.
- **Ví dụ** (bảng 3):

| Chuỗi | Điểm | Hành động |
|---|---|---|
| open → read → write | 4 | Ghi log |
| socket → connect → sendto | 5,5 | Giới hạn |
| execve → setuid → mount | 8,5 | Chặn |
| clone → unshare → setns | 9 | Chặn |
| open("/var/log/syslog") | 3 | Ghi log |
| ptrace → mprotect → execve (CVE-2021-4034) | 13 | Chặn |

- **Thực thi bằng eBPF:**
  - Chương trình gắn vào hook LSM `security_syscall` (`SEC("lsm/syscall")`).
  - `policy_map` là hash map khoá theo (mntns, pidns), tối đa 144 mục.
  - Chặn bằng `bpf_override_return(regs, -EPERM)`; giới hạn N lần/phút bằng bộ đếm nguyên tử; ghi log qua ring buffer.
  - Syscall không có trong map được cho qua.
- **Tự siết:**
  - `probation_map` (LRU, 512 mục) đếm số lần chặn theo (mntns, pidns, syscall).
  - Bị chặn từ 3 lần trở lên trong một khoảng và chưa được đánh dấu benign thì kernel gửi SIGUSR1 (`bpf_send_signal`) cho daemon.
  - Daemon gỡ syscall khỏi seccomp profile cho các container sau.
- **Mô hình hình thức** (công thức 9–10): P : S × M × N → {0, 1}; cho qua khi P = 1, chặn khi P = 0.
- **Ví dụ:** chuỗi clone → setuid → execve trong (mntns 1001, pidns 2001); setuid có giá trị 0 trong map nên bị chặn.

### 3.6 Thực nghiệm (mục V)

**Môi trường:**
- Máy bare-metal 16 nhân, 64 GB, NVIDIA A100 80 GB, NVMe 512 GB, Ubuntu 24.04.
- Sáu container: Nginx, MySQL, Redis, Node.js, Python, MongoDB; tải bằng wrk, ApacheBench, redis-benchmark và script Python.
- Tấn công:
  - mục V.A.4: "tiêm" CVE-2021-4034 (Polkit), CVE-2022-0847 (Dirty Pipe), CVE-2017-5123 (waitid) vào container đang chạy;
  - mục V.C.3: phát lại chuỗi syscall đã công bố của từng CVE để an toàn và tái lập được.
- Baseline: Confine, Prof-gen, NIMOS, Optimus, KubeRosy, "cài lại theo cấu hình gốc", tích hợp Docker/Kubernetes.

**Chỉ số:**
- SRR = (1 − |danh sách DeSFAM| / |danh sách mặc định của Docker|) × 100; Docker mặc định cho phép 414 syscall.
- Recall, precision, F1, AUC, AP.
- Độ trễ từ syscall độc hại tới thực thi.
- CPU, bộ nhớ, độ trễ xử lý syscall.
- Độ trễ cập nhật luật, ảnh hưởng thời gian hoạt động.
- Tỉ lệ chặn tấn công, độ ổn định với tải benign, FPR.

**SRR** (bảng 4, hình 9–10):

| Khung | SRR (%) |
|---|---|
| Confine | 47,60 |
| Prof-Gen | 67,80 |
| NIMOS | 63,40 |
| Optimus | 57,10 |
| KubeRosy | 45,30 |
| DeSFAM | 78,60 |

**Ổn định:** mọi container chạy không lỗi và không bị từ chối dưới profile của DeSFAM. Confine và Prof-gen đôi khi cho qua syscall thừa.

**Chặn CVE** (bảng 5):

| CVE | Chuỗi exploit | DeSFAM | Confine | Prof-Gen | NIMOS | Optimus | KubeRosy |
|---|---|---|---|---|---|---|---|
| CVE-2021-4034 | execve → setuid | Chặn | Lọt | Lọt | Lọt | Ghi log | Chặn |
| CVE-2022-0847 | splice → pipe → writev | Chặn | Lọt | Lọt | Lọt | Lọt | Chặn |
| CVE-2017-5123 | clone → waitid | Chặn | Lọt | Lọt | Lọt | Ghi log | Chặn |
| CVE-2022-0185 | add_key → keyctl → setxattr | Chặn | Lọt | Lọt | Lọt | Lọt | Lọt |
| CVE-2019-5736 | openat → read → write → execve | Chặn | Lọt | Lọt | Lọt | Ghi log | Chặn |
| CVE-2021-3493 | openat → mount → setuid | Chặn | Lọt | Lọt | Lọt | Lọt | Chặn |
| CVE-2020-14386 | socket → recvmsg → sendmsg | Chặn | Lọt | Lọt | Lọt | Lọt | Lọt |
| CVE-2018-18955 | mmap → munmap → ioctl | Chặn | Lọt | Lọt | Lọt | Lọt | Lọt |
| CVE-2021-3156 | execve → setresuid → openat | Chặn | Lọt | Lọt | Lọt | Lọt | Lọt |
| CVE-2016-8655 | socket → setsockopt → sendmmsg | Chặn | Lọt | Lọt | Lọt | Lọt | Lọt |
| CVE-2022-2588 | open → keyctl → commit_creds | Chặn | Lọt | Lọt | Lọt | Ghi log | Lọt |
| CVE-2021-22555 | socket → setsockopt → sendmsg | Chặn | Lọt | Lọt | Ghi log | Chặn | Chặn |
| CVE-2019-15666 | socket → sendmsg → recvmsg | Chặn | Lọt | Lọt | Lọt | Lọt | Chặn |
| CVE-2019-5736 | open → read → write → execve | Chặn | Lọt | Lọt | Lọt | Ghi log | Chặn |
| **Độ trễ phát hiện trung bình (ms)** | | 1,82 | 35,4 | 28,7 | 22,3 | 18,9 | 12,7 |

**So sánh với baseline** (bảng 6):

| Khung | Số syscall cho phép | Chặn tấn công (%) | Ổn định benign (%) | FPR (%) | Độ trễ thực thi (µs) |
|---|---|---|---|---|---|
| Confine | 217 | 48 | 93 | 4,2 | không có |
| Prof-Gen | 133 | 67 | 95 | 3,6 | không có |
| NIMOS | 152 | 63 | 91 | 6,0 | không có |
| Optimus | 178 | 71 | 94 | 2,8 | 61.480 |
| KubeRosy | 226 | 75 | 97 | 2,3 | 0,722 |
| DeSFAM | 89 | 94 | 99 | 1,6 | 0,540 |

**Chi phí** (bảng 7, 8):

| Container | CPU không có (%) | CPU có DeSFAM (%) | Bộ nhớ không có (MB) | Bộ nhớ có DeSFAM (MB) | Chênh |
|---|---|---|---|---|---|
| Nginx | 51,0 | 52,5 | 832 | 780 | +1,5 %, −52 MB |
| MySQL | 53,0 | 54,8 | 825 | 770 | +1,8 %, −55 MB |
| Redis | 50,1 | 51,5 | 821 | 768 | +1,4 %, −53 MB |
| Node.js | 58,0 | 59,8 | 839 | 787 | +1,8 %, −52 MB |
| Python | 56,2 | 57,9 | 823 | 772 | +1,7 %, −51 MB |
| MongoDB | 59,0 | 60,9 | 828 | 778 | +1,9 %, −50 MB |

- Bảng 8 (tổng hợp): CPU 50–60 % không có DeSFAM, 48–58 % có DeSFAM, chênh +1,74 %; bộ nhớ khoảng 820 MB và khoảng 770 MB, chênh −6,1 %. Bài giải thích bộ nhớ giảm là do syscall bị chặn và exploit bị ngăn.

**Cập nhật luật** (bảng 9, hình 13):
- Thời gian chèn luật 65–75 µs, lan truyền 74–82 µs.
- Không container nào gián đoạn; mọi cập nhật xong dưới 100 µs.

**Độ trễ syscall** (bảng 10, hình 14): đếm số syscall tần suất cao rơi vào khoảng 512–1.000 µs theo histogram bpftrace.

| Container | Syscall | Số lần |
|---|---|---|
| Redis | read, close, epoll_wait | 720, 610, 760 |
| NGINX | epoll_wait, recvfrom | 125, 92 |
| Python | futex, poll, recvfrom | 472, 168, 60 |
| Node.js | futex, write, openat | 214, 432, 390 |
| MySQL | write, read, openat, futex, close | 60, 66, 71, 42, 48 |
| MongoDB | read, futex, epoll_wait | 185, 174, 163 |

**Phát hiện bất thường** (bảng 11, hình 15):

| Lớp | Precision | Recall | F1 |
|---|---|---|---|
| Normal | 0,97 | 0,98 | 0,97 |
| Attack | 0,94 | 0,90 | 0,92 |
| Macro avg | 0,95 | 0,94 | 0,94 |
| Weighted avg | 0,96 | 0,96 | 0,96 |
| Accuracy | 0,96 | | |

- AUC 0,94, AP 0,87. Phần mô tả chỉ số ghi rằng tổ hợp VAE + iForest hơn cách chỉ dùng LSTM (như NIMOS), nhưng phần kết quả không có bảng số cho NIMOS.

**So sánh tính năng** (bảng 12):

| Tính năng | Confine | Prof-Gen | NIMOS | Optimus | KubeRosy | DeSFAM |
|---|---|---|---|---|---|---|
| Sinh chính sách | Tĩnh | Lai | Động (offline) | Theo liên kết | Theo trace | Lai + thích ứng |
| Thực thi lúc chạy | không | không | không | có (giám sát) | có | có (AI + eBPF) |
| Lọc bằng eBPF | không | không | không | có | có | có |
| Phát hiện theo chuỗi | không | không | có | không | không | có |
| Phát hiện bằng học máy | không | không | không | không | không | có (VAE + iForest) |
| Cập nhật chính sách trực tiếp | không | không | không | một phần | có | có |
| Không cần khởi động lại container | không | không | không | không | có | có |
| Độ mịn | Process | Container | Container | Process | Container | Namespace + container |
| Chặn CVE | có (tĩnh) | có (lai) | không | có (quan sát) | có (định sẵn) | có (thời gian thực) |
| SRR (%) | 47,6 | 67,8 | 63,4 | 57,1 | 45,3 | 76,8 |
| Chi phí CPU | không báo | không báo | không báo | khoảng 1,41 % | khoảng 0,3 % | khoảng 1,74 % |
| Độ trễ chính sách | không có | không có | không có | chậm (khởi động lại container) | khoảng 80 µs | dưới 80 µs |

**Ablation** (bảng 13):

| Cấu hình | CVE bị chặn | Giảm syscall (%) | Báo nhầm |
|---|---|---|---|
| Chỉ pha 1 | 3 | 62,4 | 4,2 |
| Pha 1 + pha 2 | 8 | 66,1 | 0,3 |
| Pha 1 + pha 3 | 10 | 72,9 | 0,2 |
| Đủ DeSFAM | 14 | 81,6 | 0,0 |

### 3.7 Thảo luận, giới hạn và hướng phát triển (mục VI–VII)

- **Thảo luận:**
  - Profile lai tránh được việc thiếu syscall của phân tích tĩnh (Confine) và thừa syscall của phân tích động (NIMOS).
  - SRR 78,6 % mà không mất chức năng.
  - CPU tăng 1,74 %, bộ nhớ khoảng 50 MB, độ trễ syscall dưới 300 ns; công cụ user space như auditd thường trễ cỡ ms.
  - Accuracy 96 %, F1 tấn công 0,92; phát hiện và phản ứng với Polkit, Dirty Pipe, gỡ setuid, splice, clone.
- **Giới hạn tự nêu:**
  - độ chính xác phụ thuộc mức đại diện của dữ liệu huấn luyện;
  - lọc chỉ ở mức syscall (ID và chuỗi), không xét đối số.
- **Hướng phát triển:**
  - profile theo tải, phân loại vai trò container, học liên tục;
  - phân tích đối số và theo dõi truy cập bộ nhớ;
  - tích hợp Kubernetes qua CRI hook.
- **Kết luận:** nêu lại kết quả, với CPU trung bình 1,94 %, chặn 14/14 CVE và không báo nhầm.

### 3.8 Khả năng tái lập

- **Code:** không công bố. Các link GitHub trong bài chỉ trỏ tới seccomp profile của moby, luật Falco và seccomp của `containers/common`.
- **DongTing:** công khai trên Zenodo (record 6627050) và GitHub `HNUSystemsLab/DongTing`. Theo mô tả của record Zenodo và bài gốc (Duan và c.s., J. Systems and Software 203:111745, 2023):
  - phần bất thường gồm 12.116 file chuỗi syscall tái hiện lỗi kernel Linux trên 26 bản kernel;
  - phần normal lấy từ bốn bộ regression test;
  - toàn bộ khoảng 85 GB sau giải nén.
- **Dữ liệu container, trace CVE, mô hình đã huấn luyện:** không công bố.

### 3.9 Điểm không nhất quán kiểm được trong bài

- **Mô tả DongTing** (dữ liệu thu từ ứng dụng container; benign là web server và database; malicious sinh từ tấn công mô phỏng) khác với mô tả của chính dataset ở mục 3.8.
- **Cách chạy CVE:** mục V.A.4 ghi tiêm CVE vào container đang chạy, mục V.C.3 ghi phát lại chuỗi syscall. Mục V.A.4 nêu 3 CVE, bảng 5 có 14 dòng (CVE-2019-5736 xuất hiện hai lần với hai chuỗi khác nhau).
- **Tỉ lệ chặn:** bảng 5 cho DeSFAM chặn cả 14 dòng; bảng 6 ghi 94 %; bảng 13 và kết luận ghi 14/14.
- **Báo nhầm:** bảng 6 ghi FPR 1,6 %; bảng 13 và kết luận ghi 0.
- **SRR:** 78,6 % (bảng 4, mục VI.B), 76,8 % (bảng 12), 81,6 % (bảng 13).
- **CPU:**
  - dưới 1 % (tóm tắt), 1,74 % (mục V.D, bảng 8, bảng 12), 1,94 % (kết luận);
  - bảng 7 cho CPU tăng ở cả 6 container, nhưng bảng 8 ghi khoảng CPU có DeSFAM (48–58 %) thấp hơn khi không có (50–60 %).
- **Bộ nhớ:** bảng 7, 8 cho giảm khoảng 50 MB (−6,1 %); mục VI.C ghi tăng khoảng 50 MB.
- **Độ trễ:**
  - Mục V.B.3 định nghĩa độ trễ phát hiện tính bằng µs; bảng 5 báo trung bình 1,82 ms; bảng 6 báo độ trễ thực thi 0,540 µs.
  - Mục VI.C ghi độ trễ syscall dưới 300 ns; bảng 10 và mục V.D.3 nói về khoảng 512–1.000 µs.
- **Hook và helper eBPF:**
  - Bài dùng hook LSM `security_syscall` và helper `bpf_get_ns_id`.
  - Trên kernel 7.0 của máy host (kiểm 10/12/2026), `/proc/kallsyms` có 293 hàm `bpf_lsm_*` nhưng không có `bpf_lsm_syscall`.
  - `/usr/include/linux/bpf.h` không có `bpf_get_ns_id`; helper đọc namespace có trong header là `bpf_get_ns_current_pid_tgid`.

## 4. So sánh ba bài

| Khía cạnh | U-SCAD | FedMon | DeSFAM |
|---|---|---|---|
| Đơn vị đánh giá | Cửa sổ sự kiện (256), F1 theo kịch bản | Không nêu | Chuỗi DongTing; dòng CVE; container |
| Dataset công khai dùng trong bài | CB-DS | Không | DongTing |
| Dataset tự dựng | KAS-DS (10 kịch bản, 2 giờ) | 3 cụm kind | 6 container, 14 CVE |
| Baseline | HIDS, LSTM-VAE (phát hiện) | Isolated, Centralized (biến thể của chính nó) | Confine, Prof-gen, NIMOS, Optimus, KubeRosy (chủ yếu là lọc syscall) |
| Chia train/test | 50/50 theo thời gian (KAS-DS) | Không nêu | Không nêu |
| Đo chi phí | CPU và thời gian phân tích trước/sau lọc | Thông lượng, băng thông | CPU, bộ nhớ, độ trễ cập nhật luật |
| Thực thi chặn | Không | Mô tả, không đo | Có, đo |
| Code, dữ liệu | Không code; repo dữ liệu chỉ có mã dựng môi trường | Không | Không code; DongTing công khai |

## 5. Vai trò trong đồ án

- **U-SCAD và FedMon:** là baseline được cài lại theo protocol `baseline-comparison-v1` và các amendment trong `sentinel_pulse/protocol/`. Lựa chọn cài đặt ghi trong [../uscad/CHOICES.md](../uscad/CHOICES.md) và [../fedmon/CHOICES.md](../fedmon/CHOICES.md); tiến độ và kết quả trong [../../docs/notes/WORKLOG.md](../../docs/notes/WORKLOG.md).
- **DeSFAM:** không cài lại. Không có code, dữ liệu đánh giá là lỗi kernel thay vì tấn công container, và phần CVE cần chạy exploit. Bài chỉ được dùng ở phần nghiên cứu liên quan.
- **Sửa một giả định cũ:** đường dẫn DOAJ `library.kab.ac.ug/Record/doaj-art-b6e7083533a0467bbb90cbe6e69c62e9` là bản ghi của DeSFAM. Mục 2 của [COMPARISON_STRATEGY.md](COMPARISON_STRATEGY.md) giả định đó là U-SCAD vì ngày 10/12 trang này không mở được.
