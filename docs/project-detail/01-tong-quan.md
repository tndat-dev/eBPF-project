## 1. Bài toán, mục đích và câu hỏi nghiên cứu

### 1.1 Bối cảnh

Kubernetes chạy container của nhiều ứng dụng trên cùng một kernel Linux. Một container bị chiếm quyền có thể dò kernel, đổi namespace, chạy binary lạ, hay theo dõi process khác. Một exploit đi qua ứng dụng có thể đọc file ngoài thư mục quen hoặc ghi dữ liệu bất thường. Mọi hành vi đó phải đi qua **syscall**, nên syscall là điểm quan sát chung cho tấn công ở tầng process.

Hiện có hai hướng giám sát:

| Hướng | Cách làm | Mạnh | Yếu |
|---|---|---|---|
| Luật runtime (Falco, Tetragon) | So sự kiện với mẫu đã viết sẵn | Nhanh, dễ giải thích | Chỉ bắt hành vi mà người viết luật đã lường trước |
| Phát hiện bất thường từ syscall | Huấn luyện trên hành vi bình thường, báo khi lệch | Bắt cả hành vi chưa có luật | Nhiều báo nhầm; ít được đo khi vận hành thật |

Hướng thứ hai có từ năm 1996 [@forrest1996]. Đồ án chỉ ra ba khoảng trống khi đưa hướng này vào vận hành:

1. **Phần lớn công trình đánh giá offline**, trên trace ghi sẵn có đủ tham số. Chưa biết mô hình còn đúng không khi chỉ có thông tin mà một probe chi phí thấp thu được trên cụm, và chưa ai đo độ trễ từ kernel tới người nhận cảnh báo.
2. **Hiếm công trình đo gánh cảnh báo** trên tải thật kéo dài nhiều giờ. Gánh này mới quyết định người vận hành có dùng hệ thống hay không.
3. **Gần như không có đối chứng là một process vô hại mới** chạy cùng đường exec với tấn công. Thiếu nó, không biết detector bắt ác ý hay chỉ bắt sự mới lạ.

### 1.2 Mục đích

Xây và đánh giá live một hệ thống phát hiện bất thường runtime cho container, gọi là **Sentinel Pulse**:

- thu syscall bằng eBPF;
- huấn luyện một mô hình ngôn ngữ trên token syscall cho từng workload, **chỉ từ dữ liệu bình thường**, không dùng nhãn tấn công, để bắt được cả tấn công chưa biết;
- báo đủ nhanh để người vận hành kịp phản ứng.

Hệ thống chạy ở **chế độ shadow**: chỉ cảnh báo và dựng bằng chứng, không tự cách ly pod.

### 1.3 Bốn kỳ vọng, đặt trước mọi lượt đánh giá

| Kỳ vọng | Ngưỡng | Vì sao đo |
|---|---|---|
| Recall | ≥ 95 % | Bắt được gần hết tấn công |
| Precision | ≥ 95 % | Phần lớn cảnh báo là thật |
| Tỉ lệ control idle bị báo (trên cụm) | ≤ 5 % | Container không làm gì thì không được báo |
| p95 độ trễ kernel → cảnh báo | < 2 s ưu tiên, ≤ 3 s chấp nhận | Kịp phản ứng (mục tiêu của chủ đồ án) |

Đồ án còn báo kèm hai đại lượng, càng thấp càng tốt:
- **gánh cảnh báo** trên normal (số đợt cảnh báo mỗi replica-giờ);
- **tỉ lệ process vô hại mới bị gắn cờ**.

### 1.4 Sáu câu hỏi nghiên cứu

| Câu hỏi | Trả lời ở |
|---|---|
| Mô hình huấn luyện trên normal, chỉ dùng thông tin probe eBPF thu được, có bắt được exploit thật với recall và precision bao nhiêu? | mục 9.1, 9.7 |
| Lựa chọn thiết kế nào mang kết quả (loại thông tin, tham số, cách đặt ngưỡng)? | mục 9.2 |
| Trên cụm thật, mô hình có đạt bốn kỳ vọng không, gánh cảnh báo bao nhiêu? | mục 9.3 |
| Mô hình tách được tấn công khỏi một process vô hại mới đến đâu? | mục 9.4 |
| Probe và worker tốn bao nhiêu tài nguyên? | mục 9.5 |
| Cảnh báo tới người nhận nhanh đến đâu; RCA có chỉ ra process gây cảnh báo không? | mục 9.6 |

## 2. Khái niệm cơ bản

Mỗi khái niệm có nghĩa và lý do cần dùng.

### 2.1 Kernel và eBPF

| Khái niệm | Giải thích |
|---|---|
| **Syscall** (lời gọi hệ thống) | Cách process nhờ kernel làm việc: mở file (`openat`), đọc (`read`), tạo process (`clone`, `execve`), đổi namespace (`setns`), kết nối mạng (`connect`). Kernel 6.8 x86-64 của cụm cũ có 373 ID syscall. Một ứng dụng ổn định chỉ dùng một phần nhỏ, theo những chuỗi lặp lại. |
| **eBPF** | Cơ chế nạp chương trình nhỏ vào kernel đang chạy. **Verifier** của kernel kiểm trước rằng chương trình kết thúc và chỉ truy cập bộ nhớ hợp lệ. Chương trình gắn vào một điểm móc (hook) và ghi kết quả vào **map** (bảng khoá–giá trị mà user space đọc được). eBPF không có số thực dấu phẩy động, nên mọi phép tính xác suất của Pulse nằm ở user space. |
| **Raw tracepoint `sys_enter` / `sys_exit`** | Hai hook chạy trước và sau **mọi** syscall của node. Ở `sys_exit` có giá trị trả về (mã lỗi, số byte). Vì chạy cho mọi syscall, container không được theo dõi cũng trả một phần chi phí. |
| **BTF, CO-RE** | Thông tin kiểu của kernel. Nhờ nó, probe đọc được `struct file` và cây dentry mà không phải biên dịch lại cho từng kernel. Khi build, kiểu của kernel được đọc từ BTF của chính kernel đang chạy. |
| **cgroup** | Nhóm tài nguyên của kernel. Mỗi container có một cgroup riêng, nên ID cgroup xác định duy nhất container trên node. Probe lọc theo ID này. |
| **Probe** | Phần eBPF của đồ án. Biến mỗi syscall của container được theo dõi thành một token 32 bit và đếm 4-gram theo thread. Có bốn chương trình BPF: `raw_tp/sys_enter`, `raw_tp/sys_exit`, `fexit/__seccomp_filter`, `raw_tp/sched_process_fork`. |
| **Loader** | Chương trình C ở user space. Nó attach probe, nạp allow-list cgroup vào map `pulse_cgroups` (đọc file mỗi 500 ms), và mỗi 0,5 s rút các cửa sổ đã đóng khỏi map thành một dòng JSON (frame). |
| **Build probe** | Một thư mục chứa object eBPF, loader, fixture và benchmark, tạo bằng `make tokens`. Tên build mang commit, ví dụ `pulse-tokens-prog-bee57bf` của lượt cuối trên cụm cũ, `pulse-tokens-prog-efdf8c9` trên cụm mới. |
| **Proof probe** | Bằng chứng rằng một build chạy đúng **trên đúng kernel đó**. Proof token chạy một fixture trong cgroup cô lập rồi kiểm: mỗi syscall cho đúng một token, token mẫu đúng giá trị mong đợi, đường seccomp đúng, không rơi sự kiện. Proof dòng dõi kiểm thẻ dòng dõi trên pod thật. Proof ghi SHA-256 của object, loader và phiên bản kernel. **Worker từ chối chạy** nếu kernel, object hay proof không khớp. Vì vậy đổi kernel (cụm mới chạy 7.0) là phải build và proof lại. |
| **Resolver** | Unit thường trực trên mỗi worker. Cứ 15 s nó hỏi container runtime (`crictl`), không cần quyền Kubernetes API, để biết pod nào của namespace `production` đang chạy trên node. Nó ghi hai file: allow-list cgroup (`/run/sentinel-pulse/allowed-cgroups`) và metadata cgroup → pod, container, workload (`/run/sentinel-pulse/cgroups.json`). Pod tạo tải, runner tấn công và chính Pulse bị loại. |

### 2.2 Kubernetes và công cụ quanh nó

| Khái niệm | Giải thích |
|---|---|
| **Pod, controller, replica** | Pod là đơn vị chạy (một hoặc vài container). Controller (Deployment, StatefulSet, Argo Rollout) tạo nhiều pod giống nhau gọi là **replica**, trải trên nhiều node. |
| **Workload** | Cặp (controller, tên container), ví dụ `production/aims-redis:aims-redis`. Các replica cùng image và code, nên Pulse huấn luyện **một mô hình cho mỗi workload**, dùng chung cho mọi replica. Cả cụm cũ lẫn cụm mới có 21 workload trong `production`. |
| **Namespace `production`** | Nơi chạy ứng dụng AIMS. Đây là phạm vi được bảo vệ. Pod hạ tầng, pod tạo tải và master không được chấm điểm. |
| **`kubectl exec`** | Lệnh chạy một process mới bên trong container đang chạy. Mọi tấn công, lệnh quản trị và binary vô hại của campaign đi vào container qua đường này. |
| **Tetragon** | Công cụ an ninh runtime dựa trên eBPF của dự án Cilium. Pulse dùng nó làm **nguồn sự kiện cho RCA** (exec, fork, file, mạng), không dùng để phát hiện. |
| **Falco** | Công cụ phát hiện bằng luật trên luồng syscall. Đồ án dùng bộ **event-generator** của Falco làm một loại tấn công mô phỏng độc lập. |
| **Prometheus, Alertmanager, Grafana** | Prometheus thu metric. Alertmanager nhận cảnh báo và chuyển cho người trực. Grafana vẽ dashboard. Pulse **đẩy thẳng** cảnh báo vào Alertmanager (API v2), không chờ Prometheus kéo theo chu kỳ, vì chu kỳ kéo thêm tới hàng chục giây. |

### 2.3 Mô hình

| Khái niệm | Giải thích |
|---|---|
| **Token** | Một lần syscall đã mã hoá, theo thứ tự ưu tiên của bảng chữ `select1f`: (1) **mã lỗi**, nếu syscall nằm trong 27 syscall được giữ mã lỗi và trả về lỗi, ví dụ `openat!2` (ENOENT); (2) **mở file thành công**: `tên:chế độ:thư mục đầu`, ví dụ `openat:r:/etc`; (3) **đọc ghi thành công**: `tên#b` với b = min(15, ⌊log₂ số byte⌋), ví dụ `read#12` cho 4.096 byte; (4) **còn lại**: chỉ tên, ví dụ `getpid`. Trong kernel, token là số 32 bit: số syscall ở bit 23–31, loại token ở bit 21–22, chi tiết ở các bit còn lại; thư mục đầu được băm FNV-1a. |
| **Bảng chữ `probe1f`** | Mô phỏng trên dataset đúng thứ tự token mà probe phát. Syscall không cần giá trị trả về phát token lúc **vào**, nên token của lời gọi chặn lâu (ví dụ `epoll_wait`) đến sớm hơn. Cho cùng kết quả với `select1f` trên development. |
| **4-gram** | Chuỗi 4 token liên tiếp **của cùng một thread**. Mỗi thread giữ 4 token gần nhất. Lịch sử không bị cắt ở biên cửa sổ. |
| **Cửa sổ** | 0,5 s. Kernel đếm số lần mỗi (cgroup, cửa sổ, 4-gram) xuất hiện. Mỗi cửa sổ của một container được chấm một điểm. |
| **Mô hình ngôn ngữ n-gram** | Ước lượng xác suất token tiếp theo khi biết 3 token trước nó (`P(t_i | t_{i-3}, t_{i-2}, t_{i-1})`), huấn luyện bằng cách **đếm** trên normal. Không có mạng nơ-ron hay gradient. |
| **Làm mượt Witten–Bell** | Dành một phần xác suất cho điều chưa thấy, theo số token **khác nhau** từng theo sau một ngữ cảnh. Nhờ vậy một 4-gram chưa thấy nhưng gồm các bước quen vẫn có xác suất vừa phải, còn 4-gram có token lạ thì xác suất rất nhỏ. |
| **Độ bất ngờ** | `−ln P`. Sự kiện càng khó xảy ra dưới mô hình normal thì càng bất ngờ. |
| **Điểm cửa sổ (top-K)** | Trung bình K độ bất ngờ lớn nhất trong cửa sổ. Lấy các giá trị lớn nhất để vài sự kiện lạ không bị loãng giữa hàng nghìn sự kiện quen; lấy nhiều hơn 1 để một sự kiện hiếm đơn lẻ không đủ làm báo. Hệ thống cuối dùng K = 3. |
| **Khối cực đại** | Đơn vị normal để đặt ngưỡng: một bản ghi trên dataset, một khối 60 s của một container trên cụm. Lấy điểm cửa sổ lớn nhất của mỗi khối. |
| **Phân bố Gumbel, α′** | Mô tả phân bố của các cực đại. Ngưỡng τ là mức mà một khối normal chỉ vượt với xác suất α′. Kiểm định bác giả thiết Gumbel trên cả dataset lẫn cụm, nên α′ là **núm chỉnh**, không phải tỉ lệ báo nhầm được bảo đảm. |
| **Cross-fit, điểm giữ ra** | Nếu chấm normal bằng chính mô hình đã huấn luyện trên nó, điểm thấp hơn thực tế và ngưỡng sẽ quá thấp. Vì vậy dữ liệu huấn luyện chia 5 phần: mỗi phần được chấm bằng mô hình huấn luyện trên 4 phần còn lại. Trên cụm, mỗi phần là các đoạn 30 phút liền nhau. Mô hình dùng thật được huấn luyện trên toàn bộ dữ liệu. |
| **Trim** | Bỏ 0,5 % cực đại cao nhất trước khi khớp Gumbel, vì vài khối giữ ra có sự kiện hiếm thật làm phình phân bố. |
| **Workload model** | Mô hình n-gram của một workload với bộ tham số của hệ thống cuối: điểm là trung bình 3 độ bất ngờ lớn nhất, bỏ 0,5 % cực đại cao nhất, α′ = 0,0003. |
| **Native / session** | Hai luồng process trong một container. **Native**: cây process của chính workload. **Session**: process vào qua runtime exec (`kubectl exec`) và mọi process con của nó. |
| **Thẻ dòng dõi** | Probe gắn thẻ native hoặc session cho mỗi thread, chép từ cha sang con lúc fork. Nhờ đó cửa sổ được tách thành hai phần ngay trong kernel. |
| **Danh tính chương trình** | Khi một thread của luồng session `execve` thành công, probe băm tên lệnh (15 ký tự) và thread con thừa hưởng nó. Cảnh báo session vì vậy ghi được tên chương trình có sự kiện bất ngờ nhất. |
| **Split scoring** (chấm tách luồng) | Cách chấm của hệ thống cuối. Phần native của cửa sổ được chấm bằng workload model; phần session bằng **exec-session model**. Một trong hai vượt ngưỡng là báo. |
| **Exec-session model** | Một mô hình chung cho phần session của mọi workload, huấn luyện trên các phiên exec trong normal, ở α′ = 0,00015. |
| **Noisy-workload threshold** (ngưỡng cho workload ồn) | Sau khi huấn luyện, đo **mức vượt** của từng workload: tỉ lệ khối 60 s giữ ra (cross-fit) có điểm vượt ngưỡng của chính workload đó. Workload có mức vượt cao hơn mức vượt gộp của cả 21 workload thì α′ của phần native được nhân với (mức vượt gộp / mức vượt của workload): ngưỡng cao hơn, ít báo hơn. Workload khác giữ nguyên α′. Trong hệ thống cuối, 9/21 workload bị hạ, hệ số 0,71–0,96 (Kafka, RabbitMQ, Redis, MinIO, order, payment, inventory). Mục đích: vài workload ồn không chiếm phần lớn gánh cảnh báo. |

### 2.4 Lượt chạy và dữ liệu

| Khái niệm | Giải thích |
|---|---|
| **Normal** | Dữ liệu khi cụm chạy bình thường, không có tấn công. Mô hình chỉ được huấn luyện trên normal. |
| **Capture (lượt thu normal)** | Một lượt chạy probe và worker **không có mô hình** và không có campaign, chỉ có tải normal; nó ghi token để huấn luyện. Ví dụ `pulse-token-capture-diurnal2-1124` (2 ngày theo giờ, có lệnh vận hành định kỳ). |
| **Fit** | Bước huấn luyện mô hình từ một hoặc nhiều capture. Kết quả là bộ workload model (kèm SHA-256 và ngưỡng từng workload), exec-session model và các α′ của noisy-workload threshold. |
| **Lượt live** | Một lượt chạy có mô hình đã khoá, cảnh báo thật đi tới Alertmanager, và campaign tấn công. Kéo dài 24–50 giờ. Ví dụ `pulse-live-diurnal-final-1128`. |
| **Blind** | Mọi lượt live trong đồ án đều blind: mô hình và ngưỡng khoá (ghi hash vào `CONFIG.json`) trước khi lượt bắt đầu, không đổi trong lượt, và kết quả của lượt không được dùng để chỉnh lại chính lượt đó. Khác với một lần chạy thử (chỉnh tham số rồi chạy lại tới khi số đẹp), số của lượt blind đo trên dữ liệu mô hình chưa thấy, nên dùng được để kết luận. |
| **Snapshot runtime** | Bản sao code của một commit đã push, đặt trên NFS ở `runtime-<commit>-<ngày>/source`. Lượt chạy chạy từ snapshot, không chạy từ checkout git, nên code của lượt không đổi được giữa chừng. |
| **`CONFIG.json`** | Cấu hình bất biến của một lượt, dựng ở bước plan. Chứa: mô hình đã khoá của từng workload (đường dẫn, SHA-256, **ngưỡng τ sau huấn luyện**, K); cấu hình split scoring (ngưỡng phần native và phần session, hệ số α′ của noisy-workload threshold); hash của probe, proof và fixture; lịch tải; lịch trial đã xáo bằng seed; cấu hình từng worker. |
| **Segment** | Dữ liệu của worker được cắt thành đoạn 30 phút, mỗi đoạn được **niêm phong** bằng SHA-256 khi đóng. |
| **`decisions.jsonl`, `tokens.jsonl`** | Quyết định của từng cửa sổ (điểm, ngưỡng, có báo hay không, luồng gây báo, tên chương trình), và cửa sổ token để huấn luyện hoặc phân tích lại. |
| **Pha chọn** | 90 phút đầu của mỗi lượt live, chỉ có tải normal chạy qua mọi chế độ. Trong pha này RCA ghi danh sách binary mà mỗi workload chạy bình thường (**baseline binary**). Hết pha, danh sách bị **đóng băng**: không thêm binary nào nữa. Đóng băng để binary của tấn công chạy sau đó không lọt vào baseline; binary xuất hiện lần đầu sau mốc này được cộng 4 điểm nghi phạm (mục 6.1). Tấn công chỉ bắt đầu sau mốc này 120 s. |
| **Đuôi normal** | Đoạn cuối lượt live, sau khi campaign xong, chỉ có tải normal. Ở lượt cuối, đuôi dài khoảng 12,8 giờ (30/11 06:35 → 19:23), tức 850,2 replica-giờ. Gánh cảnh báo được đo trên đoạn này. |

### 2.5 Tải normal: chế độ tải và diurnal

Tải normal do bốn Deployment phát trong `production`:

| Deployment | Vai trò |
|---|---|
| `aims-sentinel-loadgen` | Lưu lượng đông–tây giữa các service |
| `aims-sentinel-ingress-loadgen` | Request từ ngoài vào qua Istio ingress và frontend. Pod này đứng ngoài ambient mesh để giống client bên ngoài. |
| `aims-sentinel-readmix-loadgen` | Request chỉ đọc với hỗn hợp khác. Chỉ bật ở `toolmix` và `burst`, để biết chính xác lúc phân phối tải đổi. |
| `aims-sentinel-dependency-loadgen` | Lưu lượng an toàn tới các thành phần dữ liệu (không ghi DB, không publish, không upload) |

**Chế độ tải:** đổi số replica và nhịp của bộ phát tải:

| Chế độ | Replica (base / readmix / dependency) | Nghỉ giữa vòng | Nhịp ingress / frontend | Ý nghĩa |
|---|---|---|---|---|
| `night` | 1 / 0 / 1 | 4 s | 1,00 / 1,20 s | Đêm vắng, chỉ vài người dùng và job nền |
| `recovery` | 1 / 0 / 1 | 2 s | 0,44 / 0,40 s | Tải đang tăng hoặc giảm |
| `steady` | 1 / 0 / 1 | 1 s | 0,22 / 0,30 s | Tải ổn định |
| `toolmix` | 2 / 4 / 2 | 1 s | 0,22 / 0,30 s | Giờ hành chính: công cụ báo cáo, bảo trì |
| `peak` | 4 / 2 / 3 | 0,25 s | 0,08 / 0,12 s | Cao điểm kéo dài |
| `burst` | 6 / 2 / 3 | 0 s | 0,04 / 0,06 s | Đợt dồn ngắn (đăng nhập đồng loạt, flash sale) |
| `idle` | 0 / 0 / 0 | | | Không tải (chỉ dùng thử) |

**Diurnal** ("theo giờ trong ngày") đặt các chế độ theo giờ Việt Nam như một cửa hàng thật:

| Giờ | Chế độ | | Giờ | Chế độ |
|---|---|---|---|---|
| 00:00 | night | | 11:30 | peak (trưa) |
| 02:00 | toolmix (bảo trì đêm, 30 phút) | | 13:00 | steady |
| 02:30 | night | | 14:30 | toolmix (báo cáo chiều, 1 giờ) |
| 05:30 | recovery | | 15:30 | steady |
| 07:00 | steady | | 19:00 | peak (cao điểm tối) |
| 08:00 | peak (cao điểm sáng) | | 20:00 | burst (flash sale, 15 phút) |
| 08:30 | burst (đăng nhập đầu ngày, 10 phút) | | 20:15 | peak |
| 08:40 | peak | | 21:30 | recovery |
| 10:00 | toolmix (giờ hành chính) | | 23:00 | night |

- Mỗi ranh giới trừ 00:00 lệch ngẫu nhiên tới ±10 phút mỗi ngày, theo seed ghi trong `CONFIG.json`, nên hai ngày của cùng lượt không giống hệt nhau.
- **Vì sao cần.** Diurnal buộc mô hình được huấn luyện và được đo trên mọi chế độ tải, và kết quả được báo theo từng chế độ.
- Lượt dùng diurnal phải dài ít nhất 24 giờ.
- **Hồ sơ "ngày sale"** (`TRAFFIC_PROFILE=sale`) có 12 đợt burst 10–15 phút. Nó dùng cho capture `pulse-token-capture-sale-1127` (8 giờ) và hai lượt kiểm RCA, để mô hình thấy đủ dữ liệu burst.

**Lệnh vận hành định kỳ:** trong capture của cụm mới, khoảng mỗi 10 phút một lệnh trong tập `find`, `grep`, `sleep`, `stat`, `wc` chạy qua `kubectl exec` ở một container ngẫu nhiên, như người vận hành kiểm tra định kỳ.

### 2.6 Campaign và trial

| Khái niệm | Giải thích |
|---|---|
| **Campaign** | Chương trình chạy trên master, thực hiện lịch trial của `CONFIG.json` trên pod thật. Nó ghi mỗi khoảng thời gian cùng nhãn vào `INTERVALS.jsonl`, và **không đọc quyết định của detector**, nên không thể chỉnh theo kết quả. |
| **Trial (cặp trial)** | Một lần thử nhắm một replica. Gồm các đoạn 15 s nối tiếp trên cùng container: control idle, rồi các bước khác theo thứ tự xáo bằng seed. |
| **Control idle** | Đoạn 17 s **không làm gì** trên container của trial. Như mọi đoạn khác, chỉ 15 s đầu được chấm; 2 s dư để process của bước sau không rơi vào 15 s đó. Container có bị báo trong đoạn này không là thước đo báo nhầm trực tiếp nhất. Nhãn `expected_normal/control`. |
| **Binary vô hại** | Đối chứng: một binary chỉ gọi `getpid` rồi `clock_nanosleep` lặp lại, chạy qua **cùng đường `kubectl exec`** với tấn công. Đoạn này đo phần tín hiệu chỉ do có một process mới vào container. Nhãn `expected_normal/benign_exec`. |
| **Lệnh quản trị** | Một lệnh thật chạy qua `kubectl exec`. Lượt cuối dùng 10 tool: `sleep`, `find`, `stat`, `grep`, `wc`, `hostname`, `head`, `printenv`, `whoami`, `ls_tmp`. Năm lệnh đầu cũng là lệnh vận hành định kỳ có trong dữ liệu huấn luyện (capture 1124); năm lệnh sau là lệnh giữ ra. Lệnh mà image không có thì không tính. Nhãn `expected_normal/admin_exec`. |
| **Tấn công fixture** | Một trong 5 kịch bản do đồ án viết. Mọi thao tác chỉ ảnh hưởng chính process, hoặc chắc chắn thất bại trước khi đổi trạng thái host. Nhãn `attack`. |
| **5 kịch bản** | `child_ptrace_handshake`: process con gọi `ptrace(PTRACE_TRACEME)`. `invalid_setns_burst`: `setns` với fd −1. `execveat_resolution_probe`: `execveat` tới file không tồn tại. `anonymous_mprotect_churn`: đổi qua lại quyền đọc và đọc–ghi của một trang nhớ ẩn danh. `seccomp_api_probe`: `seccomp` với thao tác không hợp lệ.<br>**Ý tưởng:** mỗi kịch bản là bước đầu của một nhóm kỹ thuật tấn công từ trong container: chèn hoặc gỡ lỗi process khác (`ptrace`), nhảy namespace để thoát container (`setns`), exec bất thường (`execveat`), chuẩn bị vùng nhớ cho shellcode (`mprotect`), dò bộ lọc seccomp (`seccomp`). Mỗi thao tác chắc chắn thất bại hoặc chỉ ảnh hưởng chính process, nên chạy được trên cụm thật.<br>**Đủ chưa:** năm kịch bản tự viết không đại diện hết tấn công thật. Vì vậy đồ án đo thêm LOTL, event-generator của Falco (không do đồ án viết), exploit thật của LID-DS 2021 trên dataset (mục 9.1) và chạy live trên cụm (mục 9.7). |
| **Tốc độ** | Số lần lặp thao tác tấn công mỗi giây: 0,1; 0,5; 1; 3; 6; 12; 24. Tốc độ cao cho mỗi cửa sổ 0,5 s nhiều sự kiện lạ. Tốc độ thấp mô phỏng **kẻ tấn công chậm**, rải thao tác để mỗi cửa sổ chỉ có rất ít hoặc không có sự kiện lạ. Đo cả dải cho biết mô hình còn bắt được tấn công chậm không, không chỉ tấn công dồn dập. |
| **Tập chính** | Trial ở 6, 12 và 24 lần/s, dùng cho bốn kỳ vọng. Tốc độ thấp hơn đo kẻ tấn công chậm (giả thuyết H7). |
| **Bật–tắt** | Tấn công 12 lần/s chạy rồi nghỉ xen kẽ theo chu kỳ 10 s (`ON_OFF=10`). |
| **Pha loãng (PAD)** | Sau mỗi thao tác tấn công, fixture chèn 30 hoặc 300 cặp syscall quen (`getpid` + `sched_yield`), để thử xem tín hiệu tấn công có bị loãng không. **PAD 300** là 300 cặp sau mỗi thao tác, tức syscall của tấn công chỉ còn chưa tới 1 % số syscall của process. |
| **LOTL (living off the land)** | Tấn công chỉ dùng tool có sẵn trong image (`sh`, `cat`, `ls`): đọc token service account, `/proc`, socket và tài khoản, ghi rồi xoá một file trong `/tmp`. Nhãn `attack_lotl`. |
| **Event-generator** | Bộ mô phỏng hành vi mà dự án Falco công bố (`event-generator-0.13.0-static`, https://github.com/falcosecurity/event-generator): đọc file nhạy cảm, ghi dưới `/etc`, xoá dữ liệu hàng loạt… Mỗi trial một hành động. Hành động bị bỏ qua vì image thiếu công cụ thì không tính. Đây là tấn công **không do đồ án viết**. Nhãn `attack_eventgen`. |

Lượt cuối có 945 cặp trial: 21 workload × 5 kịch bản × 9 dạng. Chín dạng là: bảy tốc độ (0,1; 0,5; 1; 3; 6; 12; 24 lần/s), PAD 300 ở 12 lần/s, và bật–tắt 10 s ở 12 lần/s. Mỗi dạng 105 cặp (đếm từ lịch trial trong `CONFIG.json` của lượt).

**Một trial được tính là phát hiện** khi có một cửa sổ báo của **cùng container** nằm trong [mốc bắt đầu, mốc bắt đầu + 15 s] của đoạn đó. 15 s là độ dài một đoạn: fixture chạy đúng 15 s, nên cửa sổ báo trong khoảng này là báo về chính đoạn đó, không phải đoạn kế tiếp. Mốc kernel của tấn công lấy từ sự kiện `execve` của Tetragon.

**Vì sao tin được nhãn:**
- campaign không đọc quyết định;
- chấm lại offline 155.845 cửa sổ trong các khoảng trial bằng cùng mô hình cho đúng điểm live (chênh lớn nhất 0). Điểm bằng nhau tuyệt đối vì cách chấm là tất định: cùng bảng đếm 4-gram và cùng mô hình thì cùng điểm. Vậy worker live không bỏ sót hay chấm sai cửa sổ nào vì tải hay trễ;
- 308/311 trial chính bị báo trên chính cửa sổ riêng của tấn công, không chỉ lúc khởi chạy process.

### 2.7 Chỉ số

| Chỉ số | Định nghĩa |
|---|---|
| **Recall** | Tỉ lệ trial tấn công có cửa sổ báo trong 15 s của đoạn tấn công. Trên dataset: tỉ lệ bản ghi tấn công có cảnh báo kết thúc sau thời điểm exploit đầu tiên mà dataset ghi lại. |
| **Control dương** | Tỉ lệ đoạn control idle có cửa sổ báo. |
| **Precision 1:1** (trên cụm) | TP / (TP + control dương). Mỗi trial có đúng một đoạn tấn công và một đoạn control, nên tỉ lệ là 1:1. Binary vô hại và lệnh quản trị báo riêng. Nếu tính chúng là mẫu âm thì precision giảm mạnh (mục 10). |
| **Precision theo tỉ lệ của dataset** | Trên LID-DS, tính với đúng tỉ lệ bản ghi tấn công và normal của tập test. Precision phụ thuộc mạnh vào tỉ lệ tấn công thật [@arp2022], nên đồ án luôn báo kèm gánh cảnh báo. |
| **Báo nhầm trên dataset** | Một bản ghi normal có bất kỳ cảnh báo nào. |
| **Độ trễ** | Ba mốc: (1) từ sự kiện kernel đầu tiên của tấn công tới **cuối cửa sổ báo** đầu tiên; (2) thời gian worker chấm cửa sổ (sau khi cửa sổ đóng); (3) từ sự kiện kernel tới lúc **Alertmanager nhận** cảnh báo. Báo theo p50 và p95. |
| **Đợt cảnh báo** | Các cửa sổ báo liên tiếp của cùng container gộp thành một đợt. Đợt kết thúc khi container có một **khoảng im**, tức một quãng liền không có cửa sổ báo nào: bridge dùng khoảng im 3 s; khi đếm gánh cảnh báo, đồ án dùng 15 s. |
| **Replica-giờ** | Một giờ dữ liệu đã chấm của một container. Worker ghi một dòng `container-window` cho mỗi container mỗi 0,5 s để làm mẫu số. |
| **Gánh cảnh báo** | Số đợt cảnh báo trên mỗi replica-giờ normal, đo trên đuôi normal. Càng thấp càng tốt. Đây là thước đo người trực phải đọc bao nhiêu cảnh báo khi không có tấn công. |
| **Benign trigger** | Cảnh báo đúng về một sự kiện có thật nhưng hợp lệ [@alahmadi2022]. Binary vô hại và lệnh quản trị bị gắn cờ thuộc dạng này. |

### 2.8 Cách làm nghiên cứu

| Khái niệm | Giải thích |
|---|---|
| **Development / official** | Dữ liệu dataset được chia theo seed. **Development** dùng để chọn thiết kế. **Official** chỉ dùng để xác nhận một lần. Chỉ kết quả trên dữ liệu chưa dùng để chỉnh (official, lượt live) mới dùng để kết luận. |
| **Protocol, đăng ký trước** | **Protocol** là một file JSON viết **trước** mỗi phân tích chính và mỗi lượt live. Nó ghi: câu hỏi cần trả lời; kỳ vọng và mức đạt; cách tính từng chỉ số (ví dụ khi nào một trial được tính là bắt); dữ liệu nào được dùng; script phân tích sẽ chạy. File được commit vào git và băm SHA-256 **trước khi đọc dữ liệu liên quan** (đăng ký trước), nên cách đo không đổi được sau khi thấy kết quả. |
| **Giả thuyết H0…H10** | Các kỳ vọng có mức đạt trong protocol của lượt cuối. H0: bốn kỳ vọng trên tập chính (6, 12, 24 lần/s). H3: recall ≥ 95 % khi pha loãng PAD 300. H7: recall ≥ 95 % ở mỗi tốc độ chậm 0,5 và 0,1 lần/s. H8: recall ≥ 95 % khi bật–tắt 10 s. H9: recall ≥ 95 % trong mỗi chế độ tải có ít nhất 30 trial. H10: gánh cảnh báo của mỗi chế độ tải không quá 3 lần gánh gộp. |
| **Biên nhận** | Kết quả máy sinh (JSON) chép vào thư mục biên nhận `validation-evidence/` theo ngày của repo, kèm README ghi cách sinh ra và dữ liệu gốc. File đã niêm phong không được sửa. |
| **Kiểm toán** | Một script kiểm toán tính lại mọi số chủ chốt của đồ án từ biên nhận. Sửa một câu có số mà không cập nhật kiểm toán thì test thất bại. |

### 2.9 Cảnh báo và RCA

| Khái niệm | Giải thích |
|---|---|
| **Bridge** | Dịch vụ trên master. Bám luồng decision trên đĩa local của ba worker qua SSH. Decision báo đầu tiên của một container mở đợt và được đẩy **ngay** vào Alertmanager (route `group_wait` 0 s); các decision sau trong đợt chỉ làm mới cùng cảnh báo, đợt đóng khi container im 3 s. Đợt lỗi được giữ trên đĩa và thử lại tới 1 giờ. Có `/metrics` cho Prometheus và trang case ở cổng 9478. |
| **Hai mức cảnh báo** | Mọi đợt gửi ở mức **info**. Đợt không thuộc phiên exec, hoặc container có cảnh báo phiên khác trong 5 s trước, gửi thêm ở mức **critical**. |
| **RCA** | Root Cause Analysis, truy nguyên nguyên nhân. Dựng cây bằng chứng process quanh mỗi cảnh báo từ sự kiện Tetragon, để trả lời: process nào đang chạy, nó làm gì, process nào nên điều tra trước. |
| **Case** | Một hồ sơ điều tra. Mọi cảnh báo của cùng container trong 300 s vào một case. Nếu trong khoảng đó container chạy một binary mới thì mở case tiếp nối. |
| **Nghi phạm, hạng 1** | Process được xếp hạng bằng một bảng điểm có lý do rõ ràng (mục 6.1). "Hạng 1" là tỉ lệ case mà binary tấn công đứng đầu danh sách. |
| **Ring sự kiện** | Vùng đệm trong bộ nhớ chứa sự kiện Tetragon gần nhất (60 s, tối đa 400.000 sự kiện; lượt cuối dùng bản cũ 180 s, 120.000 sự kiện). Case lấy sự kiện từ 30 s trước tới 5 s sau cảnh báo: 30 s phủ cả đoạn 15 s của bước tấn công và process cha khởi chạy trước nó. |

## 3. Ý tưởng đến từ đâu (tài liệu tham khảo)

Mô hình của Pulse là một **tổ hợp**: không bài nào đề xuất nguyên khối. Bảng dưới ghi mỗi ý tưởng lấy từ đâu và Pulse dùng nó thế nào.

### 3.1 Ý tưởng có nguồn

| Ý tưởng trong Pulse | Nguồn | Nguồn nói gì | Pulse dùng thế nào |
|---|---|---|---|
| Chuỗi syscall ngắn là "bản ngã" của process; chuỗi lạ là bất thường | Forrest và cộng sự 1996 (STIDE) [@forrest1996] | Tập các chuỗi syscall ngắn liên tiếp định nghĩa "self"; phát hiện xâm nhập vào sendmail, lpr | 4-gram token theo thread là đơn vị quan sát; STIDE cũng là baseline duy nhất trên đủ 15 kịch bản LID-DS 2021 |
| So nhiều mô hình chuỗi syscall | Warrender, Forrest, Pearlmutter 1999 [@warrender1999] | STIDE, luật, HMM: không mô hình nào vượt hẳn | Lý do giữ n-gram đơn giản; LSTM lớn trên development cũng không hơn |
| Coi chuỗi syscall như ngôn ngữ, báo khi xác suất thấp | Kim và cộng sự 2016 (LSTM) [@kim2016] | Mô hình ngôn ngữ LSTM trên syscall cùng ensemble ngưỡng | Điểm là độ bất ngờ −ln P dưới mô hình của normal |
| n-gram so với mô hình ngôn ngữ lớn hơn | Fournier và cộng sự 2023 [@fournier2023] | So n-gram, LSTM, Transformer cho phát hiện điều mới trong trace syscall | Chọn n-gram; đo lại bằng LSTM trên development |
| Làm mượt cho điều chưa thấy | Witten & Bell 1991 [@witten1991] | Phần xác suất dành cho ký hiệu mới tỉ lệ với số ký hiệu khác nhau đã theo sau ngữ cảnh | Làm mượt Witten–Bell nội suy cho 4-gram |
| So sánh các phương pháp làm mượt | Chen & Goodman 1999 [@chen1999] | Nghiên cứu thực nghiệm các kiểu làm mượt n-gram | Dạng nội suy; Kneser–Ney cũng đã thử và không tốt hơn |
| Tham số syscall mang thông tin | CHIDS (El Khairi và cộng sự 2022) [@elkhairi2022]; Zhou và cộng sự 2026 [@zhou2026] | Syscall kèm tham số và ngữ cảnh tách hành vi tốt hơn tên syscall | Token mang mã lỗi, chế độ mở, thư mục đầu, cỡ đọc ghi |
| Server có pha khởi tạo và pha phục vụ | Ghavamnia và cộng sự 2020 (Temporal specialization) [@ghavamnia2020b] | Hai pha cần hai tập syscall khác nhau | Nền cho việc ứng dụng ổn định dùng ít syscall theo chuỗi lặp lại (chương Nền tảng). Liên hệ với burst lúc khởi chạy process (mục 9.4) là nhận xét của tài liệu này |
| Đặt ngưỡng bằng lý thuyết cực trị | Siffer và cộng sự 2017 (SPOT) [@siffer2017]; Coles 2001 [@coles2001] | Ngưỡng trên đuôi phân bố mà không cần giả thiết phân bố gốc; Gumbel là trường hợp đuôi mũ | Ngưỡng Gumbel khớp theo moment trên cực đại khối |
| Điểm giữ ra để đặt ngưỡng | Barber và cộng sự 2021 (jackknife+, CV+) [@barber2021] | Điểm giữ ra cho khoảng dự đoán có bảo đảm | Cross-fit 5 fold; Pulse **không** thừa hưởng bảo đảm vì cửa sổ cùng container không hoán đổi được |
| Không tính số thực trong eBPF | Osaki và cộng sự 2024 [@osaki2024] | eBPF không có dấu phẩy động | Kernel chỉ dựng token và đếm; xác suất tính ở user space |
| Thu syscall từ kernel host cho container | Abed và cộng sự 2016 (BoSC) [@abed2016] | Túi tần suất syscall theo epoch, MySQL trong container: phát hiện 100 %, FPR khoảng 2 % | Công trình liên quan. Số của bài đo offline trên một container MySQL nên không so trực tiếp được. Pulse khác ở: chuỗi token theo thread, mang tham số và giá trị trả về, thay vì túi tần suất; chạy live trên 21 workload; đo độ trễ tới người nhận và gánh cảnh báo |
| Cửa sổ trên syscall của container | Castanhel và cộng sự 2020 [@castanhel2020] | Cửa sổ nhỏ đã cho F1 chấp nhận được | Công trình liên quan. Cửa sổ 0,5 s của Pulse chọn theo mục tiêu độ trễ (mục 5.4), không theo bài này |
| So sánh các replica | ReplicaWatcher (El Khairi và cộng sự 2024) [@elkhairi2024] | Phát hiện bằng cách so các replica, không cần huấn luyện; precision 91,08 %, recall 98,35 % | Công trình liên quan. Pulse không so các replica với nhau mà huấn luyện một mô hình chung cho mọi replica của workload |
| Dataset có exploit thật | Grimmer và cộng sự 2022 (LID-DS 2021) [@grimmer2022] | 15 kịch bản lỗ hổng thật, có tham số và giá trị trả về | Dataset đánh giá chính (mục 9.1, 9.2) |
| Kịch bản thoát container | CB-DS của CHIDS (El Khairi và cộng sự 2022) [@elkhairi2022] | 9 kịch bản thoát container trên E-shop | Dataset đánh giá thứ hai |
| Né tránh bằng chuỗi giả | Wagner & Soto 2002 [@wagner2002]; Tan và cộng sự 2002 [@tan2002]; Goyal và cộng sự 2023 [@goyal2023] | Chèn syscall vô tác dụng cho khớp normal; detector chỉ thấy chuỗi lạ khi cửa sổ đủ dài; né IDS provenance | Thử pha loãng PAD 30/300; ghi giới hạn kẻ tấn công thích nghi |
| Thu hẹp bề mặt bằng seccomp | Confine (Ghavamnia và cộng sự 2020) [@ghavamnia2020a] | Sinh hồ sơ seccomp từ image | Hướng bổ sung; probe vẫn thấy syscall bị seccomp chặn qua `fexit/__seccomp_filter` |
| Báo nhầm thực chất là "benign trigger" | Alahmadi và cộng sự 2022 [@alahmadi2022] | Khảo sát người làm SOC | Tách binary vô hại và lệnh quản trị khỏi báo nhầm |
| Giảm báo nhầm bằng tần suất lịch sử | NoDoze (Hassan và cộng sự 2019) [@hassan2019] | Chấm bất thường của cạnh đồ thị phụ thuộc theo tần suất lịch sử, giảm 84 % báo nhầm trên 364 alert | Công trình liên quan về gánh cảnh báo. Xếp hạng của RCA dùng bảng điểm có lý do, không dùng tần suất lịch sử |
| Bốn tiêu chí cho IDS provenance | Kairos (Cheng và cộng sự 2023) [@cheng2023] | Phạm vi, không cần biết trước tấn công, kịp thời, tái dựng | Khung đánh giá RCA |
| Đo quy kết bằng công sức điều tra | ORTHRUS (Jiang và cộng sự 2025) [@jiang2025] | Chất lượng quy kết theo công sức analyst | Thứ hạng nghi phạm, tỉ lệ thực thể tấn công trong cây |
| Luật runtime trên Kubernetes | Syairozi & Arizal 2025 [@syairozi2025] | Falco, Tetragon: phát hiện khoảng 1,12–1,18 s | Mốc so sánh độ trễ của luật |
| Triage bằng LLM | CORTEX (Wei và cộng sự 2025) [@wei2025] | Trung vị 152,4 s mỗi cảnh báo | Lý do không đặt LLM trên đường cảnh báo |
| Huấn luyện liên kết (federated) eBPF nhiều cụm | FedMon (Zehra và cộng sự 2025) [@zehra2025] | VAE + Isolation Forest | Công trình liên quan |
| Transformer trên syscall gom nhóm | Bortolini và cộng sự 2025 [@bortolini2025] | F1 0,90 | Công trình liên quan |

### 3.2 Phần không lấy từ nguồn nào

Chọn bằng thực nghiệm trên development và CB-DS:
- bảng chữ token theo đúng thông tin mà probe thu được (`select1f`);
- điểm là trung bình K giá trị lớn nhất;
- khớp Gumbel theo moment và bỏ phần cực đại cao nhất;
- mức α′;
- quy tắc một cửa sổ là đủ để báo;
- split scoring: tách native/session bằng thẻ dòng dõi trong kernel, và exec-session model cho phần session;
- noisy-workload threshold: α′ riêng cho workload ồn;
- đối chứng binary vô hại và lệnh quản trị trong mỗi trial;
- đo gánh cảnh báo theo chế độ tải.

## 4. Kiến trúc hệ thống

Hình 1 là kiến trúc tổng thể của hệ thống.


| Thành phần | Chạy ở đâu | Làm gì |
|---|---|---|
| Probe eBPF | kernel mỗi worker | Lọc cgroup, dựng token, đếm 4-gram theo thread, gắn thẻ dòng dõi và tên chương trình |
| Loader | user space mỗi worker | Attach, nạp allow-list, mỗi 0,5 s đọc map theo lô, xoá cửa sổ đã đóng, in frame JSON |
| Resolver | unit thường trực mỗi worker | cgroup → pod → workload, mỗi 15 s |
| ML: tính mức độ bất thường | unit theo lượt mỗi worker, giới hạn 3 core, 3 GB | Kiểm frame, gắn workload, chấm bằng mô hình đã khoá, ghi decision |
| Alert bridge | master | Đợt, Alertmanager, `/metrics`, trang case (9478) |
| RCA | master | Case, nghi phạm, cây bằng chứng |
| Tetragon policy | DaemonSet Tetragon | Sự kiện runtime, fork, flow, exec-provenance trong `production` |
| Campaign | master, chỉ khi đánh giá | Thực hiện lịch trial |
| Traffic | master | Áp chế độ tải theo lịch |
| Planner + launcher | master | Dựng `CONFIG.json`, cài unit |
| Dashboard, luật cảnh báo | kube-prometheus-stack | Dashboard Grafana (uid `sentinel-pulse-alerts`), luật Prometheus |

### 4.1 Đường đi của một syscall

1. Process trong container gọi `openat`. `raw_tp/sys_enter` chạy, tra cgroup của task trong allow-list. Process ngoài allow-list thoát sau một lần tra map.
2. `openat` cần giá trị trả về, nên probe chờ `raw_tp/sys_exit`. Ở đó nó lấy fd vừa mở, đi ngược cây dentry tới gốc của container (tối đa 64 bước qua `bpf_loop`), băm thư mục đầu, dựng token `openat:r:/etc`.
3. Syscall bị seccomp chặn không bao giờ tới `sys_exit`, nên `fexit/__seccomp_filter` phát tên của nó. Mỗi syscall vì vậy cho đúng một token.
4. Token đẩy vào 4 ô lịch sử của thread. 4-gram (3 token trước + token này) được cộng 1 vào map với khoá (cgroup, cửa sổ 0,5 s, 4 token, thẻ dòng dõi native/session, mã chương trình).
5. Cứ 0,5 s loader đọc map theo lô, lấy các cửa sổ đã đóng, xoá chúng, in ra stdout một dòng JSON cho mỗi (cgroup, cửa sổ).
6. Worker đọc dòng đó, gắn workload từ metadata của resolver, chấm phần native và phần session, ghi decision vào đĩa local và NFS.
7. Bridge thấy decision vượt ngưỡng, mở hoặc nối đợt, đẩy vào Alertmanager.
8. RCA nhận cảnh báo từ Alertmanager, lấy sự kiện Tetragon 30 s trước đó, dựng case.

### 4.2 Ghi dữ liệu ngoài vòng chấm

NFS có lúc chậm nhiều giây, nên vòng chấm không bao giờ chờ NFS:
- mỗi file chia sẻ ghi qua một hàng đợi và thread riêng, `fdatasync` mỗi 30 s;
- decision có bản trên đĩa local của worker cho bridge, RCA và campaign đọc;
- segment 30 phút được niêm phong bằng SHA-256.

Token để phân tích chiếm khoảng 17–23 GB mỗi worker mỗi ngày (đo trên cụm cũ). Đây là chi phí của việc đánh giá; worker phát hiện chỉ cần mô hình và cửa sổ hiện tại.

## 5. Mô hình phát hiện, chi tiết

Bản chấm trên cụm và bản chấm trên dataset cho cùng xác suất tới sai số 10⁻¹², có test kiểm.

### 5.1 Vì sao chọn thiết kế này

Ba quan sát trên development của LID-DS 2021:
1. **Thông tin phân biệt nằm ở tham số và giá trị trả về.** Nhiều exploit giữ nguyên tập syscall và chỉ đổi đường dẫn, số byte, mã lỗi. Token chỉ là tên syscall bắt 89,5 % bản ghi tấn công development; token mang cỡ đọc ghi, chế độ mở và thư mục bắt 97,4 %.
2. **Thứ tự trong thread mang tín hiệu.** Thứ tự mở, đọc, đóng chỉ có nghĩa trong cùng thread, nên mô hình được huấn luyện trên chuỗi theo thread.
3. **Nhiều exploit chỉ lộ trong một cửa sổ, và lộ sớm.** Vì vậy một cửa sổ vượt ngưỡng là đủ để báo.

### 5.2 Xác suất

Gọi c(h, w) là số lần token w theo sau ngữ cảnh h, c(h) = Σ_w c(h, w), T(h) là số token **khác nhau** từng theo sau h.

**Mức nền** (xử lý cả token chưa thấy), với ν(w) là tên syscall của w, N là tổng số sự kiện, V là số tên khác nhau, V_ν là số token khác nhau của tên ν:

```
P0(w) = (c(ν) + 1/2) / (N + 1/2·(V + 1))  ×  (c(ν, w) + 1/2) / (c(ν) + 1/2·(V_ν + 1))
```

- Thừa số thứ hai là xác suất của biến thể (mã lỗi, cỡ, thư mục) khi đã biết tên.
- Nếu chính tên syscall chưa từng thấy, thừa số thứ hai được thay bằng trung bình xác suất "biến thể chưa thấy" trên mọi tên đã biết.
- Nhờ vậy một `openat!13` chưa thấy vẫn có xác suất cao hơn nhiều so với một syscall chưa từng gọi như `ptrace`.
- Hai xác suất này không cho ngang nhau là có chủ ý. `openat` được gọi hàng nghìn lần trong normal và đã có nhiều mã lỗi khác nhau, nên một mã lỗi mới của nó là chuyện dễ xảy ra. `ptrace` chưa từng được gọi trong workload, nên lần gọi đầu tiên là dấu hiệu mạnh hơn nhiều (dò hoặc chèn vào process khác). Cho hai trường hợp cùng xác suất thì mô hình mất đúng tín hiệu này.

**Witten–Bell nội suy**, với h_k là k token ngay trước w, k = 1, 2, 3, và P_0 là mức nền ở trên:

```
P_k(w | h_k) = (c(h_k, w) + T(h_k) · P_{k-1}(w | h_{k-1})) / (c(h_k) + T(h_k))
```

P_k = P_{k−1} nếu h_k chưa từng thấy. Xác suất dùng để chấm là P_3. Mức nền có được dùng: P_1 nội suy với P_0, P_2 với P_1, P_3 với P_2, nên mọi xác suất đều chứa một phần của P_0, và một token chưa thấy vẫn có xác suất khác 0.

### 5.3 Điểm, ngưỡng, quyết định

Ngưỡng τ của từng workload ghi trong bộ mô hình của fit và được chép vào `CONFIG.json` của lượt chạy. Điểm và quyết định của mỗi cửa sổ ghi vào `decisions.jsonl`.

- **Điểm:** `s(W) = (1/K) Σ (K sự kiện bất ngờ nhất của W) −ln P_3(e)`, mỗi gram tính theo số lần xuất hiện; K = 3. Cửa sổ ít hơn K sự kiện thì lấy trung bình mọi sự kiện; cửa sổ rỗng có s = 0.
- **Ngưỡng:**
  1. Cross-fit 5 fold lấy điểm giữ ra. Dataset: fold = sha256(tên bản ghi) mod 5. Cụm: các đoạn 30 phút chia lần lượt vào 5 fold.
  2. Lấy cực đại mỗi khối (bản ghi, hoặc 60 s của một container).
  3. Bỏ 0,5 % cực đại cao nhất.
  4. Khớp Gumbel theo moment: β = (√6/π)·σ_M, μ = M̄ − 0,5772·β.
  5. τ = μ − β·ln(−ln(1 − α′)), α′ = 0,0003.
  - Viết cách khác: τ = M̄ + 5,87·σ_M.
- **Quyết định:** s(W) > τ là báo; thời điểm báo là cuối cửa sổ.

Mô hình đo độ lạ và mật độ của độ lạ, không đo ý đồ.

### 5.4 Tham số và nguồn gốc

| Tham số | Giá trị | Chọn thế nào |
|---|---|---|
| Độ dài gram | 4 | Development; LSTM lớn không hơn |
| Cửa sổ | 0,5 s | Cố định từ đầu, theo mục tiêu độ trễ. Cửa sổ quyết định phần trễ tối thiểu, vì báo ở cuối cửa sổ. Với 0,5 s, p95 từ kernel tới Alertmanager là 0,75 s, đã dưới mục tiêu 2 s. Cửa sổ 0,1 hoặc 0,2 s làm được nhưng chưa đo: chỉ bớt tối đa 0,3–0,4 s, trong khi mỗi cửa sổ có ít sự kiện hơn (điểm top-3 dao động hơn, phải huấn luyện và đặt ngưỡng lại) và loader phải rút map 5–10 lần mỗi giây |
| K | 3 | LID-DS 2021 development (so 1, 3, 5, 10, 20), rồi LID-DS 2019 development; K = 3 bắt được Heartbleed của LID-DS 2019 |
| Bảng chữ | `select1f` | Development có nhãn tấn công |
| Nhóm cỡ đọc ghi | 16 (log₂) | Development |
| α′ | 0,0003 | Development, theo báo nhầm đo được |
| Fold, phần bỏ | 5; 0,5 % | Development và CB-DS |
| Khối cực đại trên cụm | 60 s | Cố định trong protocol, trước khi có dữ liệu cụm |
| Đoạn cross-fit trên cụm | 30 phút | Cố định trước khi tính ngưỡng trên cụm |
| α′ của exec-session model | 0,00015 | Đăng ký trước khi tính trên dữ liệu cụm |

Quanh bộ tham số đang dùng kết quả phẳng; chỉ hỏng ở các cực (trung bình 1 hoặc 20 giá trị, gram dài 2 hoặc 6).

### 5.5 Khác nhau giữa LID-DS và cụm

- **Đơn vị huấn luyện:** LID-DS có một mô hình mỗi kịch bản (huấn luyện trên training + validation); cụm có một mô hình mỗi workload (huấn luyện trên normal của cụm).
- **Đơn vị cực đại:** bản ghi trên LID-DS, khối 60 s trên cụm.
- **Thứ tự token:** khác như mô tả ở `probe1f`.
- **Kích thước:** bộ mô hình cuối có 21 workload model, 2,0 MB.

## 6. Truy nguyên nguyên nhân (RCA) và đường cảnh báo

### 6.1 RCA

- **Nguồn sự kiện:** ba policy Tetragon chỉ quan sát `production`:
  - `runtime`: file nhạy cảm, credential, kết nối, namespace, ptrace;
  - `fork`;
  - `flow`: lần gửi trên socket đã mở, lấy mẫu 1 lần mỗi process mỗi 10 s.
- **Ghép:** theo node, Pod UID, container và thời gian. Process định danh bằng `exec_id`, vì PID bị tái sử dụng.
- **Gom case:** 300 s mỗi container. Binary mới thì mở case tiếp nối; "mới" là không chạy trong 300 s trước case trước, tra trong nhật ký exec 15 phút.
- **Bảng điểm nghi phạm:**

| Lý do | Điểm |
|---|---|
| Binary thấy lần đầu trong workload sau mốc đóng băng baseline | 4 |
| Thao tác credential, namespace, mount, ptrace | 3 mỗi lần, tối đa 9 |
| Binary chưa từng ghi nhận | 2 |
| Exec trong cửa sổ cảnh báo | 2 |
| Syscall thất bại | 1 mỗi lần, tối đa 3 |
| Là cha của một nghi phạm khác | 1 |

Thêm ba quy tắc:
- `setuid`/`setgid` hạ quyền ngay lúc khởi động không tính;
- `containerd-shim`, `runc` không được xếp hạng;
- khi bằng điểm, process khởi chạy gần cảnh báo nhất đứng trước.

Quy tắc ưu tiên tên chương trình (`rca-attribution-v1`, thêm sau lượt cuối): cảnh báo session ghi tên chương trình có sự kiện bất ngờ nhất (danh tính chương trình, mục 2.3). Process nào có đúng tên đó được xếp hạng 1, bất kể điểm của các process khác.

Cây bằng chứng cho thấy liên quan theo định danh và thời gian, **không chứng minh nhân quả**.

### 6.2 Đường cảnh báo

Worker ghi decision → bridge bám luồng qua SSH (xoay vòng mỗi giờ) → đợt đóng khi container im 3 s → Alertmanager API v2 → RCA dựng case từ đúng cảnh báo đã nhận, nên mã đợt và mã case là một.

Có hai cách đưa cảnh báo tới Alertmanager:
- **Đường kéo (pull):** worker xuất metric; Prometheus đọc (scrape) metric theo chu kỳ, luật cảnh báo được đánh giá theo chu kỳ, rồi Prometheus mới gửi cho Alertmanager. Mỗi chu kỳ cộng thêm độ trễ.
- **Đường đẩy (push):** bridge gửi cảnh báo thẳng vào API của Alertmanager ngay khi đọc được decision báo.

Pulse dùng đường đẩy. Đo trên cụm cũ: đường kéo với chu kỳ ngắn (đường kéo nhanh) có p50 5,29 s, với chu kỳ mặc định p50 60,3 s; đường đẩy p50 0,51 s.

## 7. Dữ liệu

| Dữ liệu | Nội dung | Dùng để |
|---|---|---|
| **LID-DS 2021** [@grimmer2022] | 15 kịch bản lỗ hổng thật. Mỗi kịch bản có ba vai container: kẻ tấn công, nạn nhân, người dùng. Syscall kèm tham số và giá trị trả về. Chia sẵn training, validation, test normal, test có tấn công; file `.json` của mỗi bản ghi có `exploit` (true/false) và `time.exploit` | Development (30 % test: 544 tấn công, 3.403 normal) và official (70 %: 1.271 tấn công, 7.938 normal), chia theo seed của protocol |
| **CB-DS** (CHIDS) [@elkhairi2022] | 1.700 bản ghi normal của container E-shop; 9 kịch bản thoát container, mỗi kịch bản 99 bản ghi. Normal chia 210 training, 60 validation, còn lại test (1.410 có cửa sổ). Không có thời điểm exploit | Đánh giá; tính phát hiện khi có bất kỳ cửa sổ nào báo, không đo độ trễ |
| **LID-DS 2019** | 10 kịch bản, bố cục khác (được chuyển sang bố cục 2021) | Bằng chứng trên dataset thứ hai: 30 % development, 70 % chấm một lần |
| **Capture của cụm** | Cụm cũ, dùng cho fit cuối: `pulse-token-capture-diurnal-1121` (24 h diurnal, 22 GB), `pulse-token-capture-diurnal2-1124` (48 h diurnal + lệnh định kỳ, 53 GB), `pulse-token-capture-sale-1127` (8 h ngày sale, 9,8 GB). Cụm mới: `pulse-token-capture-diurnal-newcluster-1206` (24 h diurnal + lệnh định kỳ) | Huấn luyện mô hình cụm |
| **Lượt live** | Mục 9.3; lượt cuối 63 GB | Đánh giá blind trên cụm, và đuôi normal để huấn luyện tiếp |

**Nhãn trên LID-DS:**
- Bản ghi tấn công được tính là bắt khi có một cửa sổ báo **kết thúc sau** `time.exploit`. Cửa sổ báo trước thời điểm exploit không tính là TP.
- Bản ghi normal có bất kỳ cửa sổ báo nào là FP.

## 8. Phương pháp đánh giá

1. **Chọn trên development** của dataset: bảng chữ, tham số, ngưỡng.
2. **Xác nhận một lần trên official**, theo protocol đã đăng ký.
3. **Huấn luyện mô hình cụm** từ capture normal, băm bằng SHA-256.
4. **Chạy live blind 24–50 giờ** với campaign, protocol đăng ký trước khi lượt bắt đầu.
5. **Phân tích** theo đúng code trong protocol, chép biên nhận vào repo.
6. **Kiểm toán** mọi số bằng script kiểm toán.

Protocol chính của hệ thống cuối:

| Protocol | Dùng cho |
|---|---|
| Hai protocol của LID-DS 2021 và LID-DS 2019 | Chia development/official và chọn bộ tham số của workload model |
| `token-design-study-v1` | Nghiên cứu thiết kế (mục 9.2) |
| `pulse-live-diurnal-final-v1` | Lượt live cuối |
| `load-diurnal-v1`, `session-stream-v1`, `burst-round-v1`, `exec-identity-v1` | Tải diurnal, split scoring, dữ liệu burst, lệnh vận hành định kỳ |
| `token-probe-overhead-v1`, `app-overhead-v1`, `map-capacity-v1`, `load-cost-v1` | Chi phí |
| `rca-tree-quality-v1`, `rca-attribution-v1`, `rca-ring-check-v1`, `rca-stream-throughput-v1` | RCA |
| `new-cluster-normal-capture-v1` | Lượt thu normal và fit trên cụm mới |

