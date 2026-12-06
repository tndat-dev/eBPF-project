## 1. Bài toán, mục đích và câu hỏi nghiên cứu

### 1.1 Bối cảnh

Kubernetes chạy container của nhiều ứng dụng trên cùng một kernel Linux. Một container bị chiếm quyền có thể dò kernel, đổi namespace, chạy binary lạ, hay theo dõi process khác. Một exploit đi qua ứng dụng có thể đọc file ngoài thư mục quen hoặc ghi dữ liệu bất thường. Mọi hành vi đó phải đi qua **syscall**, nên syscall là điểm quan sát chung cho tấn công ở tầng process (`thesis/chapters/introduction.tex`).

Hiện có hai hướng giám sát:

| Hướng | Cách làm | Mạnh | Yếu |
|---|---|---|---|
| Luật runtime (Falco, Tetragon) | So sự kiện với mẫu đã viết sẵn | Nhanh, dễ giải thích | Chỉ bắt hành vi mà người viết luật đã lường trước |
| Phát hiện bất thường từ syscall | Học hành vi bình thường, báo khi lệch | Bắt cả hành vi chưa có luật | Nhiều báo nhầm; ít được đo khi vận hành thật |

Hướng thứ hai có từ năm 1996 (Forrest và cộng sự). Đồ án chỉ ra ba khoảng trống khi đưa hướng này vào vận hành:

1. **Phần lớn công trình đánh giá offline**, trên trace ghi sẵn có đủ tham số. Chưa biết mô hình còn đúng không khi chỉ có thông tin mà một probe chi phí thấp thu được trên cụm, và chưa ai đo độ trễ từ kernel tới người nhận cảnh báo.
2. **Hiếm công trình đo gánh cảnh báo** trên tải thật kéo dài nhiều giờ. Gánh này mới quyết định người vận hành có dùng hệ thống hay không.
3. **Gần như không có đối chứng là một process vô hại mới** chạy cùng đường exec với tấn công. Thiếu nó, không biết detector bắt ác ý hay chỉ bắt sự mới lạ.

### 1.2 Mục đích

Xây và đánh giá live một hệ thống phát hiện bất thường runtime cho container, gọi là **Sentinel Pulse**:

- thu syscall bằng eBPF;
- học hành vi bình thường của từng workload bằng một mô hình ngôn ngữ trên token syscall, **chỉ từ dữ liệu bình thường**, không dùng nhãn tấn công, để bắt được cả tấn công chưa biết;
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
- **gánh cảnh báo** trên normal, ngân sách tham chiếu 0,1 đợt/replica-giờ;
- **tỉ lệ process vô hại mới bị gắn cờ**.

### 1.4 Sáu câu hỏi nghiên cứu

| RQ | Câu hỏi | Trả lời ở |
|---|---|---|
| RQ1 | Mô hình học từ normal, chỉ dùng thông tin probe eBPF thu được, có bắt được exploit thật của dataset công khai với recall và precision trên 95 % không? | mục 9.1 |
| RQ2 | Lựa chọn thiết kế nào mang kết quả (loại thông tin, syscall có hook, tham số, cách đặt ngưỡng)? Mô hình có hơn một luật đếm chuỗi chưa thấy không? | mục 9.2 |
| RQ3 | Trên cụm thật, mô hình có đạt bốn kỳ vọng không, gánh cảnh báo bao nhiêu? | mục 9.3 |
| RQ4 | Mô hình tách được tấn công khỏi một process vô hại mới đến đâu? | mục 9.4 |
| RQ5 | Probe và worker tốn bao nhiêu? | mục 9.5 |
| RQ6 | Cảnh báo tới người nhận nhanh đến đâu; RCA có chỉ ra process gây cảnh báo không? | mục 9.6 |

## 2. Khái niệm cơ bản

Mỗi khái niệm có: nghĩa, vì sao cần, và nằm ở đâu trong code hoặc dữ liệu.

### 2.1 Kernel và eBPF

| Khái niệm | Giải thích |
|---|---|
| **Syscall** (lời gọi hệ thống) | Cách process nhờ kernel làm việc: mở file (`openat`), đọc (`read`), tạo process (`clone`, `execve`), đổi namespace (`setns`), kết nối mạng (`connect`). Kernel 6.8 x86-64 của cụm cũ có 373 ID syscall. Một ứng dụng ổn định chỉ dùng một phần nhỏ, theo những chuỗi lặp lại. |
| **eBPF** | Cơ chế nạp chương trình nhỏ vào kernel đang chạy. **Verifier** của kernel kiểm trước rằng chương trình kết thúc và chỉ truy cập bộ nhớ hợp lệ. Chương trình gắn vào một điểm móc (hook) và ghi kết quả vào **map** (bảng khoá–giá trị mà user space đọc được). eBPF không có số thực dấu phẩy động, nên mọi phép tính xác suất của Pulse nằm ở user space. |
| **Raw tracepoint `sys_enter` / `sys_exit`** | Hai hook chạy trước và sau **mọi** syscall của node. Ở `sys_exit` có giá trị trả về (mã lỗi, số byte). Vì chạy cho mọi syscall, container không được theo dõi cũng trả một phần chi phí. |
| **BTF, CO-RE** | Thông tin kiểu của kernel. Nhờ nó, probe đọc được `struct file` và cây dentry mà không phải biên dịch lại cho từng kernel. `vmlinux.h` sinh từ `/sys/kernel/btf/vmlinux` lúc build. |
| **cgroup** | Nhóm tài nguyên của kernel. Mỗi container có một cgroup riêng, nên ID cgroup xác định duy nhất container trên node. Probe lọc theo ID này. |
| **Probe** | Phần eBPF của Pulse (`sentinel_pulse/ebpf/pulse_counter.bpf.c`, `pulse_tokens.bpf.h`). Biến mỗi syscall của container được theo dõi thành một token 32 bit và đếm 4-gram theo thread. Có bốn chương trình BPF: `raw_tp/sys_enter`, `raw_tp/sys_exit`, `fexit/__seccomp_filter`, `raw_tp/sched_process_fork`. |
| **Loader** | Chương trình C ở user space (`pulse_counter_loader.c`). Nó attach probe, nạp allow-list cgroup vào map `pulse_cgroups` (đọc file mỗi 500 ms), và mỗi 0,5 s rút các cửa sổ đã đóng khỏi map thành một dòng JSON (frame). |
| **Build probe** | Một thư mục chứa object eBPF, loader, fixture và benchmark, tạo bằng `make tokens`. Tên build mang commit, ví dụ `pulse-tokens-prog-bee57bf` của lượt cuối. |
| **Proof probe** | Bằng chứng rằng một build chạy đúng **trên đúng kernel đó**. Script `scripts/token_probe_proof.py` chạy một fixture trong cgroup cô lập rồi kiểm: mỗi syscall cho đúng một token, token mẫu đúng giá trị mong đợi, đường seccomp đúng, không rơi sự kiện. `scripts/lineage_probe_proof.py` kiểm thẻ dòng dõi (8 kiểm tra trên pod thật). Proof ghi SHA-256 của object, loader và phiên bản kernel. **Worker từ chối chạy** nếu kernel, object hay proof không khớp. Vì vậy đổi kernel (cụm mới chạy 7.0) là phải build và proof lại. |
| **Resolver** | Unit `sentinel-pulse-resolver.service` trên mỗi worker (`sentinel_pulse/collector/cgroup_resolver.py`). Cứ 15 s nó hỏi container runtime (`crictl`), không cần quyền Kubernetes API, để biết pod nào của namespace `production` đang chạy trên node. Nó ghi hai file: allow-list cgroup (`/run/sentinel-pulse/allowed-cgroups`) và metadata cgroup → pod, container, workload (`/run/sentinel-pulse/cgroups.json`). Pod tạo tải, runner tấn công và chính Pulse bị loại. |

### 2.2 Kubernetes và công cụ quanh nó

| Khái niệm | Giải thích |
|---|---|
| **Pod, controller, replica** | Pod là đơn vị chạy (một hoặc vài container). Controller (Deployment, StatefulSet, Argo Rollout) tạo nhiều pod giống nhau gọi là **replica**, trải trên nhiều node. |
| **Workload** | Cặp (controller, tên container), ví dụ `production/aims-redis:aims-redis`. Các replica cùng image và code, nên Pulse học **một mô hình cho mỗi workload**, dùng chung cho mọi replica. Cụm cũ có 21 workload trong `production`. |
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
| **Mô hình ngôn ngữ n-gram** | Ước lượng xác suất token tiếp theo khi biết 3 token trước nó (`P(t_i | t_{i-3}, t_{i-2}, t_{i-1})`), học bằng cách **đếm** trên normal. Không có mạng nơ-ron hay gradient. |
| **Làm mượt Witten–Bell** | Dành một phần xác suất cho điều chưa thấy, theo số token **khác nhau** từng theo sau một ngữ cảnh. Nhờ vậy một 4-gram chưa thấy nhưng gồm các bước quen vẫn có xác suất vừa phải, còn 4-gram có token lạ thì xác suất rất nhỏ. |
| **Độ bất ngờ** | `−ln P`. Sự kiện càng khó xảy ra dưới mô hình normal thì càng bất ngờ. |
| **Điểm cửa sổ (top-K)** | Trung bình K độ bất ngờ lớn nhất trong cửa sổ. Lấy các giá trị lớn nhất để vài sự kiện lạ không bị loãng giữa hàng nghìn sự kiện quen; lấy nhiều hơn 1 để một sự kiện hiếm đơn lẻ không đủ làm báo. Hệ thống cuối dùng K = 3. |
| **Khối cực đại** | Đơn vị normal để đặt ngưỡng: một bản ghi trên dataset, một khối 60 s của một container trên cụm. Lấy điểm cửa sổ lớn nhất của mỗi khối. |
| **Phân bố Gumbel, α′** | Mô tả phân bố của các cực đại. Ngưỡng τ là mức mà một khối normal chỉ vượt với xác suất α′. Kiểm định bác giả thiết Gumbel trên cả dataset lẫn cụm, nên α′ là **núm chỉnh**, không phải tỉ lệ báo nhầm được bảo đảm. |
| **Cross-fit, điểm giữ ra** | Nếu chấm normal bằng chính mô hình đã học nó, điểm thấp hơn thực tế và ngưỡng sẽ quá thấp. Vì vậy dữ liệu học chia 5 phần: mỗi phần được chấm bằng mô hình học từ 4 phần còn lại. Trên cụm, mỗi phần là các đoạn 30 phút liền nhau. Mô hình dùng thật học trên toàn bộ dữ liệu. |
| **Trim** | Bỏ 0,5 % cực đại cao nhất trước khi khớp Gumbel, vì vài khối giữ ra có sự kiện hiếm thật làm phình phân bố. |
| **v5, t3** | Hai cấu hình tham số. **v5**: top 10, bỏ 1 %, α′ = 0,00018 (protocol `lidds-ml-v5`). **t3** (hệ thống cuối): top 3, bỏ 0,5 %, α′ = 0,0003, chọn ở amendment 1 của `lidds2019-development-v1`. |
| **Native / session** | Hai luồng process trong một container. **Native**: cây process của chính workload. **Session**: process vào qua runtime exec (`kubectl exec`) và mọi process con của nó. |
| **Thẻ dòng dõi** | Probe gắn thẻ native hoặc session cho mỗi thread, chép từ cha sang con lúc fork. Nhờ đó cửa sổ được tách thành hai phần ngay trong kernel. |
| **Danh tính chương trình** | Từ lượt cuối, khi một thread của luồng session `execve` thành công, probe băm tên lệnh (15 ký tự) và thread con thừa hưởng nó. Cảnh báo session vì vậy ghi được tên chương trình có sự kiện bất ngờ nhất. |
| **S1a** | Hệ thống của đường cảnh báo cuối. Phần native được chấm bằng mô hình t3 của workload; phần session bằng **một mô hình session gộp** cho mọi workload, ở α′ = 0,00015. Một trong hai vượt ngưỡng là báo. |
| **A6** | Mỗi workload có α′ riêng, bằng α′ × min(1, mức vượt gộp / mức vượt của workload), tức chỉ hạ mức báo cho workload ồn. |
| **S0, B2** | Hai hệ đối chứng chấm offline. **S0**: t3 chấm cả cửa sổ, không tách luồng. **B2**: mỗi chương trình trong phiên exec có mô hình session riêng. Không hệ nào nằm trên đường cảnh báo. |
| **Mô hình đếm (cây và support)** | Phiên bản đầu của Pulse: vector số lần gọi từng syscall mỗi 0,5 s, chấm bằng rừng ExtraTrees và một nhánh "support". Đã thay hẳn bằng mô hình token (mục 9.2). |

### 2.4 Lượt chạy và dữ liệu

| Khái niệm | Giải thích |
|---|---|
| **Normal** | Dữ liệu khi cụm chạy bình thường, không có tấn công. Mô hình chỉ học từ normal. |
| **Capture (lượt thu normal)** | Một lượt chạy probe và worker **không có mô hình** và không có campaign, chỉ có tải normal; nó ghi token để học. `scripts/launch_run.sh` không có `TOKEN_MODELS` là capture. Ví dụ `pulse-token-capture-diurnal2-1124` (2 ngày theo giờ, có lệnh vận hành định kỳ). |
| **Fit** | Bước học mô hình từ một hoặc nhiều capture: `scripts/analysis/token_branch_fit.py`, gói trong `scripts/fit_final_models.sh`. Kết quả là `MODELS.json` (đường dẫn, SHA-256, ngưỡng từng workload) và `SESSION-S1a-A6.json`. Ví dụ `pulse-live-burst-fit-1128`. |
| **Lượt live** | Một lượt chạy có mô hình đã khoá, cảnh báo thật đi tới Alertmanager, và campaign tấn công. Kéo dài 24–50 giờ. Ví dụ `pulse-live-diurnal-final-1128`. |
| **Blind** | Lượt live không dùng để chỉnh gì. Mô hình và ngưỡng khoá trước khi lượt bắt đầu, không đổi trong lượt. |
| **Snapshot runtime** | Bản sao code của một commit đã push, đặt trên NFS ở `runtime-<commit>-<ngày>/source`. Lượt chạy chạy từ snapshot, không chạy từ checkout git, nên code của lượt không đổi được giữa chừng. |
| **`CONFIG.json`** | Cấu hình bất biến của một lượt, do `sentinel_pulse/pipeline/plan_run.py` dựng. Chứa hash của mô hình, probe, proof và fixture, lịch tải, lịch trial đã xáo bằng seed, cấu hình từng worker. |
| **Segment** | Dữ liệu của worker được cắt thành đoạn 30 phút, mỗi đoạn được **niêm phong** bằng SHA-256 khi đóng. |
| **`decisions.jsonl`, `tokens.jsonl`** | Quyết định của từng cửa sổ (điểm, ngưỡng, luồng gây báo, tên chương trình), và cửa sổ token để học hoặc phân tích lại. |
| **Pha chọn** | 90 phút đầu của mỗi lượt live: tải normal chạy qua mọi chế độ, baseline binary của RCA được dựng rồi đóng băng. Tấn công chỉ bắt đầu sau mốc này 120 s (`attack_not_before`). |
| **Đuôi normal** | Đoạn cuối lượt live không còn campaign. Gánh cảnh báo được đo trên đoạn này. |

### 2.5 Tải normal: chế độ tải và diurnal

Tải normal do bốn Deployment phát trong `production` (`testbed/k8s/aims-sentinel-loadgen.yaml`):

| Deployment | Vai trò |
|---|---|
| `aims-sentinel-loadgen` | Lưu lượng đông–tây giữa các service |
| `aims-sentinel-ingress-loadgen` | Request từ ngoài vào qua Istio ingress và frontend. Pod này đứng ngoài ambient mesh để giống client bên ngoài. |
| `aims-sentinel-readmix-loadgen` | Request chỉ đọc với hỗn hợp khác. Chỉ bật ở `toolmix` và `burst`, để biết chính xác lúc phân phối tải đổi. |
| `aims-sentinel-dependency-loadgen` | Lưu lượng an toàn tới các thành phần dữ liệu (không ghi DB, không publish, không upload) |

`testbed/k8s/production-loadgens.yaml` có thêm `loadgen`, `redis-loadgen` và `postgres-loadgen`.

**Chế độ tải** (`testbed/traffic/set_aims_traffic_regime.sh <chế độ>`) đổi số replica và nhịp của bộ phát tải:

| Chế độ | Replica (base / readmix / dependency) | Nghỉ giữa vòng | Nhịp ingress / frontend | Ý nghĩa |
|---|---|---|---|---|
| `night` | 1 / 0 / 1 | 4 s | 1,00 / 1,20 s | Đêm vắng, chỉ vài người dùng và job nền |
| `recovery` | 1 / 0 / 1 | 2 s | 0,44 / 0,40 s | Tải đang tăng hoặc giảm |
| `steady` | 1 / 0 / 1 | 1 s | 0,22 / 0,30 s | Tải ổn định |
| `toolmix` | 2 / 4 / 2 | 1 s | 0,22 / 0,30 s | Giờ hành chính: công cụ báo cáo, bảo trì |
| `peak` | 4 / 2 / 3 | 0,25 s | 0,08 / 0,12 s | Cao điểm kéo dài |
| `burst` | 6 / 2 / 3 | 0 s | 0,04 / 0,06 s | Đợt dồn ngắn (đăng nhập đồng loạt, flash sale) |
| `idle` | 0 / 0 / 0 | | | Không tải (chỉ dùng thử) |

**Diurnal** ("theo giờ trong ngày", protocol `load-diurnal-v1`, code `sentinel_pulse/pipeline/traffic_profile.py`) đặt các chế độ theo giờ Việt Nam như một cửa hàng thật:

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
- **Vì sao cần.** Mọi lượt trước 21/11 chỉ chạy năm chế độ trong 90 phút đầu rồi giữ `steady` tới hết, nên mô hình được học và đo gần như trên một chế độ tải. Diurnal buộc mô hình học và được đo trên mọi chế độ, và kết quả được báo theo từng chế độ.
- Lượt dùng diurnal phải dài ít nhất 24 giờ.
- **Hồ sơ "ngày sale"** (`TRAFFIC_PROFILE=sale`) có 12 đợt burst 10–15 phút. Nó dùng cho capture `pulse-token-capture-sale-1127` (8 giờ) và hai lượt kiểm RCA, để mô hình thấy đủ dữ liệu burst.

**Lệnh vận hành định kỳ** (`scripts/routine_operations.py`, protocol `exec-identity-v1`): trong capture 1124, khoảng mỗi 10 phút một lệnh trong tập `find`, `grep`, `sleep`, `stat`, `wc` chạy qua `kubectl exec` ở một container ngẫu nhiên, như người vận hành kiểm tra định kỳ.

### 2.6 Campaign và trial

| Khái niệm | Giải thích |
|---|---|
| **Campaign** | Chương trình chạy trên master (`sentinel_pulse/attack/campaign.py`) thực hiện lịch trial của `CONFIG.json` trên pod thật. Nó ghi mỗi khoảng thời gian cùng nhãn vào `INTERVALS.jsonl`, và **không đọc quyết định của detector**, nên không thể chỉnh theo kết quả. |
| **Trial (cặp trial)** | Một lần thử nhắm một replica. Gồm các đoạn 15 s nối tiếp trên cùng container: control idle, rồi các bước khác theo thứ tự xáo bằng seed. |
| **Control idle** | 15 s (lượt thứ tư trở đi 17 s) **không làm gì** trên container của trial. Container có bị báo trong đoạn này không là thước đo báo nhầm trực tiếp nhất. Nhãn `expected_normal/control`. |
| **Binary vô hại** | Đối chứng: một binary chỉ gọi `getpid` rồi `clock_nanosleep` lặp lại, chạy qua **cùng đường `kubectl exec`** với tấn công. Đoạn này đo phần tín hiệu chỉ do có một process mới vào container. Nhãn `expected_normal/benign_exec`. |
| **Lệnh quản trị** | Từ lượt v5, một lệnh thật chạy qua `kubectl exec`. Lượt v5 dùng `ls`, `cat`, `ps`, `env`, `id`, `sh`, `python`, `date`, `uname`, `df`. Từ lượt v6 dùng bộ `v6` gồm 10 tool chưa lượt nào dùng: `sleep`, `find`, `stat`, `grep`, `wc`, `hostname`, `head`, `printenv`, `whoami`, `ls_tmp`. Năm lệnh đầu cũng là lệnh vận hành định kỳ đã học trong capture 1124; năm lệnh sau là lệnh giữ ra. Lệnh mà image không có thì không tính. Nhãn `expected_normal/admin_exec`. |
| **Tấn công fixture** | Một trong 5 kịch bản do đồ án viết (`testbed/attack/runtime_attack_with_benign_control.c`). Mọi thao tác chỉ ảnh hưởng chính process, hoặc chắc chắn thất bại trước khi đổi trạng thái host. Nhãn `attack`. |
| **5 kịch bản** | `child_ptrace_handshake`: process con gọi `ptrace(PTRACE_TRACEME)`. `invalid_setns_burst`: `setns` với fd −1. `execveat_resolution_probe`: `execveat` tới file không tồn tại. `anonymous_mprotect_churn`: đổi qua lại quyền đọc và đọc–ghi của một trang nhớ ẩn danh. `seccomp_api_probe`: `seccomp` với thao tác không hợp lệ. |
| **Tốc độ** | Số lần lặp thao tác tấn công mỗi giây: 1, 3, 6, 12, 24; từ lượt thứ tư thêm 0,1 và 0,5. |
| **Tập chính** | Trial ở 6, 12 và 24 lần/s, dùng cho bốn kỳ vọng. Tốc độ thấp hơn đo kẻ tấn công chậm. |
| **Bật–tắt** | Tấn công 12 lần/s chạy rồi nghỉ xen kẽ theo chu kỳ 10 s (`ON_OFF=10`). |
| **Pha loãng (PAD)** | Sau mỗi thao tác tấn công, fixture chèn 30 hoặc 300 cặp syscall quen (`getpid` + `sched_yield`), để thử xem tín hiệu tấn công có bị loãng không. |
| **LOTL (living off the land)** | Tấn công chỉ dùng tool có sẵn trong image (`sh`, `cat`, `ls`): đọc token service account, `/proc`, socket và tài khoản, ghi rồi xoá một file trong `/tmp`. Nhãn `attack_lotl`. |
| **Event-generator** | Bộ mô phỏng hành vi mà dự án Falco công bố (`event-generator-0.13.0-static`): đọc file nhạy cảm, ghi dưới `/etc`, xoá dữ liệu hàng loạt… Mỗi trial một hành động. Hành động bị bỏ qua vì image thiếu công cụ thì không tính. Đây là tấn công **không do đồ án viết**. Nhãn `attack_eventgen`. |

Lượt cuối có 945 cặp trial: 21 workload × 5 kịch bản × 9 dạng. Bảy tốc độ (0,1; 0,5; 1; 3; 6; 12; 24 lần/s) mỗi tốc độ 105 cặp, thêm 105 cặp PAD 300 và 105 cặp bật–tắt 10 s, đều ở 12 lần/s (đếm từ `schedule` của `validation-evidence/results-20261201/pulse-live-diurnal-final-1128/CONFIG.json`).

**Một trial được tính là phát hiện** khi có một cửa sổ báo của **cùng container** nằm trong [mốc bắt đầu, mốc bắt đầu + 15 s] của đoạn đó (`scripts/analysis/live_results.py`). Mốc kernel của tấn công lấy từ sự kiện `execve` của Tetragon.

**Vì sao tin được nhãn:**
- campaign không đọc quyết định;
- chấm lại offline các cửa sổ trong khoảng trial cho đúng điểm live (chênh lớn nhất 0);
- 308/311 trial chính bị báo trên chính cửa sổ riêng của tấn công, không chỉ lúc khởi chạy process (`live-attribution.json.gz`).

### 2.7 Chỉ số

| Chỉ số | Định nghĩa |
|---|---|
| **Recall** | Tỉ lệ trial tấn công có cửa sổ báo trong 15 s của đoạn tấn công. Trên dataset: tỉ lệ bản ghi tấn công có cảnh báo kết thúc sau thời điểm exploit đầu tiên mà dataset ghi lại. |
| **Control dương** | Tỉ lệ đoạn control idle có cửa sổ báo. |
| **Precision 1:1** (trên cụm) | TP / (TP + control dương). Mỗi trial có đúng một đoạn tấn công và một đoạn control, nên tỉ lệ là 1:1. Binary vô hại và lệnh quản trị báo riêng. Nếu tính chúng là mẫu âm thì precision giảm mạnh (mục 10). |
| **Precision theo tỉ lệ của dataset** | Trên LID-DS, tính với đúng tỉ lệ bản ghi tấn công và normal của tập test. Precision phụ thuộc mạnh vào tỉ lệ tấn công thật (Arp và cộng sự 2022), nên đồ án luôn báo kèm gánh cảnh báo. |
| **Báo nhầm trên dataset** | Một bản ghi normal có bất kỳ cảnh báo nào. |
| **Độ trễ** | Ba mốc: (1) từ sự kiện kernel đầu tiên của tấn công tới **cuối cửa sổ báo** đầu tiên; (2) thời gian worker chấm cửa sổ (sau khi cửa sổ đóng); (3) từ sự kiện kernel tới lúc **Alertmanager nhận** cảnh báo. Báo theo p50 và p95. |
| **Đợt cảnh báo** | Các cửa sổ báo của cùng container cách nhau dưới 15 s, gộp thành một. Bridge gộp với khoảng im 3 s; gánh trong đồ án gộp theo 15 s. |
| **Replica-giờ** | Một giờ dữ liệu đã chấm của một container. Worker ghi một dòng `container-window` cho mỗi container mỗi 0,5 s để làm mẫu số. |
| **Gánh cảnh báo** | Số đợt cảnh báo trên mỗi replica-giờ normal, đo trên đuôi normal. Ngân sách tham chiếu 0,1. Đây là thước đo người trực phải đọc bao nhiêu cảnh báo khi không có tấn công. |
| **Benign trigger** | Cảnh báo đúng về một sự kiện có thật nhưng hợp lệ (Alahmadi và cộng sự 2022). Binary vô hại và lệnh quản trị bị gắn cờ thuộc dạng này. |

### 2.8 Cách làm nghiên cứu

| Khái niệm | Giải thích |
|---|---|
| **Development / official** | Dữ liệu dataset được chia theo seed. **Development** dùng để chọn thiết kế. **Official** chỉ dùng để xác nhận một lần. Chỉ kết quả trên dữ liệu chưa dùng để chỉnh (official, lượt live) mới dùng để kết luận. |
| **Đăng ký trước** | Mỗi phân tích chính và mỗi lượt live có một **protocol** JSON (`sentinel_pulse/protocol/*.json`), commit vào git và băm SHA-256 **trước khi đọc dữ liệu liên quan**. Protocol ghi kỳ vọng, định nghĩa chỉ số, luật chọn và code phân tích. |
| **Amendment** | Sửa đổi protocol sau khi đăng ký. Ghi giờ (lấy từ đồng hồ) và lý do, không sửa protocol gốc. |
| **Giả thuyết H0…H10** | Các mệnh đề đo được trong protocol, ví dụ H0 = bốn kỳ vọng trên tập chính, H7 = hai tốc độ chậm ≥ 95 %. |
| **Biên nhận** | Kết quả máy sinh (JSON) chép vào `validation-evidence/results-<ngày>/<tên>/`, kèm README ghi script sinh ra và dữ liệu gốc. File đã niêm phong không được sửa. |
| **Kiểm toán** | `python3 scripts/audit/headline_numbers.py` tính lại mọi số chủ chốt của đồ án từ biên nhận (`docs/AUDIT.md`). Sửa một câu có số mà không cập nhật kiểm toán thì test thất bại. |

### 2.9 Cảnh báo và RCA

| Khái niệm | Giải thích |
|---|---|
| **Bridge** | `sentinel_pulse/ops/alert_bridge.py` trên master. Bám luồng decision trên đĩa local của ba worker qua SSH, gom thành đợt, đẩy vào Alertmanager. Đợt lỗi được giữ trên đĩa và thử lại tới 1 giờ. Có `/metrics` cho Prometheus và trang case ở cổng 9478. |
| **Hai mức cảnh báo** | Từ 03/12, sau lượt cuối (`sentinel_pulse/ops/levels.py`). Mọi đợt gửi ở mức **info**. Đợt không thuộc phiên exec, hoặc container có cảnh báo phiên khác trong 5 s trước, gửi thêm ở mức **critical**. |
| **RCA** | Truy nguyên nguyên nhân (`sentinel_pulse/rca/`). Dựng cây bằng chứng process quanh mỗi cảnh báo từ sự kiện Tetragon, để trả lời: process nào đang chạy, nó làm gì, process nào nên điều tra trước. |
| **Case** | Một hồ sơ điều tra. Mọi cảnh báo của cùng container trong 300 s vào một case. Nếu trong khoảng đó container chạy một binary mới thì mở case tiếp nối. |
| **Nghi phạm, hạng 1** | Process được xếp hạng bằng một bảng điểm có lý do rõ ràng (mục 6.1). "Hạng 1" là tỉ lệ case mà binary tấn công đứng đầu danh sách. |
| **Ring sự kiện** | Vùng đệm trong bộ nhớ chứa sự kiện Tetragon gần nhất (60 s, tối đa 400.000 sự kiện; lượt cuối dùng bản cũ 180 s, 120.000 sự kiện). Case lấy 30 s trước cảnh báo. |

## 3. Ý tưởng đến từ đâu (tài liệu tham khảo)

Mô hình của Pulse là một **tổ hợp**: không bài nào đề xuất nguyên khối (`thesis/chapters/design.tex`). Bảng dưới ghi mỗi ý tưởng lấy từ đâu và Pulse dùng nó thế nào.

### 3.1 Ý tưởng có nguồn

| Ý tưởng trong Pulse | Nguồn | Nguồn nói gì | Pulse dùng thế nào |
|---|---|---|---|
| Chuỗi syscall ngắn là "bản ngã" của process; chuỗi lạ là bất thường | Forrest và cộng sự 1996 (STIDE) | Tập các chuỗi syscall ngắn liên tiếp định nghĩa "self"; phát hiện xâm nhập vào sendmail, lpr | 4-gram token theo thread là đơn vị quan sát; STIDE cũng là baseline duy nhất trên đủ 15 kịch bản LID-DS 2021 |
| So nhiều mô hình chuỗi syscall | Warrender, Forrest, Pearlmutter 1999 | STIDE, luật, HMM: không mô hình nào vượt hẳn | Lý do giữ n-gram đơn giản; LSTM lớn trên development cũng không hơn |
| Coi chuỗi syscall như ngôn ngữ, báo khi xác suất thấp | Kim và cộng sự 2016 (LSTM) | Mô hình ngôn ngữ LSTM trên syscall cùng ensemble ngưỡng | Điểm là độ bất ngờ −ln P dưới mô hình của normal |
| n-gram so với mô hình ngôn ngữ lớn hơn | Fournier và cộng sự 2023 | So n-gram, LSTM, Transformer cho phát hiện điều mới trong trace syscall | Chọn n-gram; đo lại bằng LSTM trên development |
| Làm mượt cho điều chưa thấy | Witten & Bell 1991 | Phần xác suất dành cho ký hiệu mới tỉ lệ với số ký hiệu khác nhau đã theo sau ngữ cảnh | Làm mượt Witten–Bell nội suy cho 4-gram |
| So sánh các phương pháp làm mượt | Chen & Goodman 1999 | Nghiên cứu thực nghiệm các kiểu làm mượt n-gram | Dạng nội suy; Kneser–Ney cũng đã thử (A5) và không nhận |
| Tham số syscall mang thông tin | CHIDS (El Khairi và cộng sự 2022); Zhou và cộng sự 2026 | Syscall kèm tham số và ngữ cảnh tách hành vi tốt hơn tên syscall | Token mang mã lỗi, chế độ mở, thư mục đầu, cỡ đọc ghi |
| Server có pha khởi tạo và pha phục vụ | Ghavamnia và cộng sự 2020 (Temporal specialization) | Hai pha cần hai tập syscall khác nhau | Nền cho việc ứng dụng ổn định dùng ít syscall theo chuỗi lặp lại (chương Nền tảng). Liên hệ với burst lúc khởi chạy process (mục 9.4) là nhận xét của tài liệu này |
| Đặt ngưỡng bằng lý thuyết cực trị | Siffer và cộng sự 2017 (SPOT); Coles 2001 | Ngưỡng trên đuôi phân bố mà không cần giả thiết phân bố gốc; Gumbel là trường hợp đuôi mũ | Ngưỡng Gumbel khớp theo moment trên cực đại khối |
| Điểm giữ ra để đặt ngưỡng | Barber và cộng sự 2021 (jackknife+, CV+) | Điểm giữ ra cho khoảng dự đoán có bảo đảm | Cross-fit 5 fold; Pulse **không** thừa hưởng bảo đảm vì cửa sổ cùng container không hoán đổi được |
| Không tính số thực trong eBPF | Osaki và cộng sự 2024 | eBPF không có dấu phẩy động | Kernel chỉ dựng token và đếm; xác suất tính ở user space |
| Thu syscall từ kernel host cho container | Abed và cộng sự 2016 (BoSC) | Túi tần suất syscall theo epoch, MySQL trong container: phát hiện 100 %, FPR khoảng 2 % | Công trình liên quan. Mô hình đếm ban đầu của Pulse cùng loại biểu diễn (tần suất), đã thay bằng token |
| Cửa sổ trên syscall của container | Castanhel và cộng sự 2020 | Cửa sổ nhỏ đã cho F1 chấp nhận được | Công trình liên quan. Cửa sổ 0,5 s của Pulse chọn theo mục tiêu độ trễ, không theo bài này |
| So sánh các replica | ReplicaWatcher (El Khairi và cộng sự 2024) | Phát hiện bằng cách so các replica, không cần huấn luyện; precision 91,08 %, recall 98,35 % | Công trình liên quan. Pulse không so các replica với nhau mà học một mô hình chung cho mọi replica của workload |
| Rừng cây ngẫu nhiên | Geurts và cộng sự 2006 (ExtraTrees) | Extremely randomized trees | Mô hình đếm ban đầu (đã bỏ) |
| Dataset có exploit thật | Grimmer và cộng sự 2022 (LID-DS 2021) | 15 kịch bản lỗ hổng thật, có tham số và giá trị trả về | Dataset đánh giá chính (RQ1, RQ2) |
| Kịch bản thoát container | CB-DS của CHIDS (El Khairi và cộng sự 2022) | 9 kịch bản thoát container trên E-shop | Dataset đánh giá thứ hai |
| Né tránh bằng chuỗi giả | Wagner & Soto 2002; Tan và cộng sự 2002; Goyal và cộng sự 2023 | Chèn syscall vô tác dụng cho khớp normal; detector chỉ thấy chuỗi lạ khi cửa sổ đủ dài; né IDS provenance | Thử pha loãng PAD 30/300; ghi giới hạn kẻ tấn công thích nghi |
| Thu hẹp bề mặt bằng seccomp | Confine (Ghavamnia và cộng sự 2020) | Sinh hồ sơ seccomp từ image | Hướng bổ sung; probe vẫn thấy syscall bị seccomp chặn qua `fexit/__seccomp_filter` |
| Báo nhầm thực chất là "benign trigger" | Alahmadi và cộng sự 2022 | Khảo sát người làm SOC | Tách binary vô hại và lệnh quản trị khỏi báo nhầm |
| Giảm báo nhầm bằng tần suất lịch sử | NoDoze (Hassan và cộng sự 2019) | Chấm bất thường của cạnh đồ thị phụ thuộc theo tần suất lịch sử, giảm 84 % báo nhầm trên 364 alert | Công trình liên quan về gánh cảnh báo. Xếp hạng của RCA dùng bảng điểm có lý do, không dùng tần suất lịch sử |
| Bốn tiêu chí cho IDS provenance | Kairos (Cheng và cộng sự 2023) | Phạm vi, không cần biết trước tấn công, kịp thời, tái dựng | Khung đánh giá RCA |
| Đo quy kết bằng công sức điều tra | ORTHRUS (Jiang và cộng sự 2025) | Chất lượng quy kết theo công sức analyst | Thứ hạng nghi phạm, tỉ lệ thực thể tấn công trong cây |
| Sai lầm thường gặp của ML trong an ninh | Arp và cộng sự 2022 | Tỉ lệ nền, rò dữ liệu, đánh giá thiếu thực tế | Báo precision theo tỉ lệ thật, gánh cảnh báo, tách development/official |
| Luật runtime trên Kubernetes | Syairozi & Arizal 2025 | Falco, Tetragon: phát hiện khoảng 1,12–1,18 s | Mốc so sánh độ trễ của luật |
| Triage bằng LLM | CORTEX (Wei và cộng sự 2025) | Trung vị 152,4 s mỗi cảnh báo | Lý do không đặt LLM trên đường cảnh báo |
| Học liên kết eBPF nhiều cụm | FedMon (Zehra và cộng sự 2025) | VAE + Isolation Forest | Công trình liên quan |
| Transformer trên syscall gom nhóm | Bortolini và cộng sự 2025 | F1 0,90 | Công trình liên quan |

Các tài liệu về conformal và phát hiện điểm đổi (Vovk 2005, Bates 2021, Gibbs & Candès 2021, Barber 2023, Angelopoulos 2023, Bashari 2025, Page 1954, Lorden 1971, Moustakides 1986) dùng ở phần thảo luận về ngưỡng và tấn công chậm. Bài blog ARMO 2025 về `io_uring` dùng cho giới hạn né tránh. Mã nguồn event cache của Tetragon dùng để giải thích độ trễ sự kiện exec.

### 3.2 Phần là của đồ án (không lấy từ nguồn nào)

Chọn bằng thực nghiệm trên development và CB-DS:
- bảng chữ token theo đúng thông tin mà probe thu được (`select1f`);
- điểm là trung bình K giá trị lớn nhất;
- khớp Gumbel theo moment và bỏ phần cực đại cao nhất;
- mức α′;
- quy tắc một cửa sổ là đủ để báo;
- tách native/session bằng thẻ dòng dõi trong kernel (S1a), α′ theo workload (A6);
- đối chứng binary vô hại và lệnh quản trị trong mỗi trial;
- đo gánh cảnh báo theo chế độ tải.

Các bài trích dẫn không chứng minh những lựa chọn này là tối ưu.

### 3.3 Danh mục tài liệu

Đầy đủ trong `thesis/references.bib` (44 mục). Bản PDF và danh mục bài đọc: `references/` (`references/catalog.json`, `references/KNOWLEDGE_SYNTHESIS.md`). Paper dùng `paper/latex/references.bib`.

| Khoá | Tài liệu |
|---|---|
| forrest1996 | S. Forrest et al. A sense of self for Unix processes. IEEE S&P 1996. doi:10.1109/SECPRI.1996.502675 |
| warrender1999 | C. Warrender, S. Forrest, B. Pearlmutter. Detecting intrusions using system calls: alternative data models. IEEE S&P 1999 |
| kim2016 | G. Kim et al. LSTM-Based System-Call Language Modeling and Robust Ensemble Method for Designing Host-Based Intrusion Detection Systems. arXiv:1611.01726 |
| fournier2023 | Q. Fournier et al. Language Models for Novelty Detection in System Call Traces. arXiv:2309.02206 |
| witten1991 | I. H. Witten, T. C. Bell. The zero-frequency problem. IEEE Trans. Inf. Theory 1991. doi:10.1109/18.87000 |
| chen1999 | S. F. Chen, J. Goodman. An empirical study of smoothing techniques for language modeling. Computer Speech and Language 1999 |
| coles2001 | S. Coles. An Introduction to Statistical Modeling of Extreme Values. Springer 2001 |
| siffer2017 | A. Siffer et al. Anomaly Detection in Streams with Extreme Value Theory. KDD 2017. doi:10.1145/3097983.3098144 |
| barber2021 | R. F. Barber et al. Predictive inference with the jackknife+. Annals of Statistics 2021 |
| grimmer2022 | M. Grimmer et al. Extended Abstract: LID-DS 2021. CRITIS 2022 |
| elkhairi2022 | A. El Khairi et al. Contextualizing System Calls in Containers for Anomaly-Based Intrusion Detection (CHIDS, CB-DS). CCSW 2022 |
| elkhairi2024 | A. El Khairi et al. ReplicaWatcher: Training-less Anomaly Detection in Containerized Microservices. NDSS 2024 |
| abed2016 | A. S. Abed et al. Intrusion Detection System for Applications using Linux Containers. arXiv:1611.03056 |
| castanhel2020 | G. R. Castanhel et al. Sliding Window: The Impact of Trace Size in Anomaly Detection System for Containers. ERRC 2020 |
| zhou2026 | N. Zhou et al. An Abnormal File Access Detection Model for Containers Based on eBPF Listening. Mathematics 14(6) 2026 |
| zehra2025 | S. Zehra et al. FedMon: Federated eBPF Monitoring. arXiv:2510.10126 |
| bortolini2025 | D. Bortolini et al. Detecção Eficiente de Anomalias em Hosts usando Transformer. SBSeg 2025 |
| osaki2024 | A. Osaki et al. Dynamic Fixed-point Values in eBPF. AINTEC 2024 |
| ghavamnia2020a | S. Ghavamnia et al. Confine: Automated System Call Policy Generation for Container Attack Surface Reduction. RAID 2020 |
| ghavamnia2020b | S. Ghavamnia et al. Temporal System Call Specialization for Attack Surface Reduction. USENIX Security 2020 |
| wagner2002 | D. Wagner, P. Soto. Mimicry Attacks on Host-Based Intrusion Detection Systems. ACM CCS 2002 |
| tan2002 | K. M. C. Tan et al. Undermining an Anomaly-Based Intrusion Detection System Using Common Exploits. RAID 2002 |
| goyal2023 | A. Goyal et al. Sometimes, You Aren't What You Do: Mimicry Attacks against Provenance Graph HIDS. NDSS 2023 |
| alahmadi2022 | B. A. Alahmadi et al. 99% False Positives: A Qualitative Study of SOC Analysts' Perspectives on Security Alarms. USENIX Security 2022 |
| hassan2019 | W. U. Hassan et al. NoDoze: Combatting Threat Alert Fatigue with Automated Provenance Triage. NDSS 2019 |
| cheng2023 | Z. Cheng et al. Kairos: Practical Intrusion Detection and Investigation using Whole-system Provenance. arXiv:2308.05034 |
| jiang2025 | B. Jiang et al. ORTHRUS: Achieving High Quality of Attribution in Provenance-based IDS. USENIX Security 2025 |
| arp2022 | D. Arp et al. Dos and Don'ts of Machine Learning in Computer Security. USENIX Security 2022 |
| syairozi2025 | A. A. Syairozi, Arizal. Comparative Analysis of eBPF-Based Runtime Security Monitoring Tools on Kubernetes. 2025 |
| geurts2006 | P. Geurts et al. Extremely randomized trees. Machine Learning 2006 |
| wei2025 | B. Wei et al. CORTEX: Collaborative LLM Agents for High-Stakes Alert Triage. NeurIPS 2025 |

## 4. Kiến trúc hệ thống

Hình kiến trúc: `docs/architecture/sentinel-pulse-architecture.drawio` (xuất ra `docs/architecture/export/`). Trang 1 là toàn hệ thống, trang 2 là probe, trang 3 là worker và mô hình, trang 4 là quy trình đánh giá, trang 5 là học và dùng mô hình.

```
                       mỗi worker (k8s-worker1/3/4)                                   master .234
 ┌──────────────────────────────────────────────────────────────┐        ┌──────────────────────────────────────┐
 │ kernel: probe eBPF ── map 4-gram (cgroup, cửa sổ, 4 token)   │        │ alert bridge ── Alertmanager ── người│
 │            ▲ allow-list cgroup                                │        │      │ (đợt, info/critical)    trực  │
 │ resolver (crictl → cgroup → workload)                         │  SSH   │      ▼                               │
 │ loader: 0,5 s một frame ──► live_worker: chấm S1a + A6 ──────┼───────►│ RCA: case + cây bằng chứng (Tetragon)│
 │                              decisions (đĩa local + NFS)      │        │ campaign (chỉ khi đánh giá)          │
 │ Tetragon (exec, fork, file, mạng) ────────────────────────────┼───────►│ traffic: chế độ tải theo lịch        │
 └──────────────────────────────────────────────────────────────┘        └──────────────────────────────────────┘
                     NFS .233: /mnt/sentinel-pulse-archive (CONFIG, segment, token, decision, mô hình, snapshot)
```

| Thành phần | Chạy ở đâu | Làm gì | Code |
|---|---|---|---|
| Probe eBPF | kernel mỗi worker | Lọc cgroup, dựng token, đếm 4-gram theo thread, gắn thẻ dòng dõi và tên chương trình | `sentinel_pulse/ebpf/pulse_counter.bpf.c`, `pulse_tokens.bpf.h` |
| Loader | user space mỗi worker | Attach, nạp allow-list, mỗi 0,5 s đọc map theo lô, xoá cửa sổ đã đóng, in frame JSON | `sentinel_pulse/ebpf/pulse_counter_loader.c` |
| Resolver | unit thường trực mỗi worker | cgroup → pod → workload, mỗi 15 s | `sentinel_pulse/collector/cgroup_resolver.py`, `sentinel_pulse/systemd/sentinel-pulse-resolver.service` |
| Worker chấm điểm | unit theo lượt mỗi worker, giới hạn 3 core, 3 GB | Kiểm hợp đồng frame, gắn metadata, chấm, ghi decision | `sentinel_pulse/pipeline/live_worker.py`, `sentinel_pulse/detector/token_model.py` |
| Alert bridge | master | Đợt, Alertmanager, `/metrics`, trang case (9478) | `sentinel_pulse/ops/alert_bridge.py`, `scripts/alert_bridge.sh`, `sentinel_pulse/ops/levels.py` |
| RCA | master | Case, nghi phạm, cây bằng chứng | `sentinel_pulse/rca/service.py`, `sentinel_pulse/ops/rca_view.py` |
| Tetragon policy | DaemonSet Tetragon | Sự kiện runtime, fork, flow, exec-provenance trong `production` | `sentinel_pulse/k8s/tetragon-rca-runtime-policy.yaml`, `tetragon-rca-flow-policy.yaml`, `testbed/k8s/tetragon-sentinel-pulse-exec-provenance.yaml` |
| Campaign | master, chỉ khi đánh giá | Thực hiện lịch trial | `sentinel_pulse/attack/campaign.py` |
| Traffic | master | Áp chế độ tải theo lịch | `sentinel_pulse/pipeline/traffic_profile.py`, `testbed/traffic/set_aims_traffic_regime.sh` |
| Planner, installer | master | Dựng `CONFIG.json`, cài unit | `sentinel_pulse/pipeline/plan_run.py`, `sentinel_pulse/pipeline/install_services.py` |
| Dashboard, luật cảnh báo | kube-prometheus-stack | Dashboard Pulse (uid `sentinel-pulse-alerts`), luật Prometheus | `testbed/k8s/monitoring/`, `scripts/ops/build_pulse_dashboard.py` |

### 4.1 Đường đi của một syscall

1. Process trong container gọi `openat`. `raw_tp/sys_enter` chạy, tra cgroup của task trong allow-list. Process ngoài allow-list thoát sau một lần tra map.
2. `openat` cần giá trị trả về, nên probe chờ `raw_tp/sys_exit`. Ở đó nó lấy fd vừa mở, đi ngược cây dentry tới gốc của container (tối đa 64 bước qua `bpf_loop`), băm thư mục đầu, dựng token `openat:r:/etc`.
3. Syscall bị seccomp chặn không bao giờ tới `sys_exit`, nên `fexit/__seccomp_filter` phát tên của nó. Mỗi syscall vì vậy cho đúng một token.
4. Token đẩy vào 4 ô lịch sử của thread. 4-gram (3 token trước + token này) được cộng 1 vào map với khoá (cgroup, cửa sổ 0,5 s, 4 token, thẻ dòng dõi, mã chương trình).
5. Cứ 0,5 s loader đọc map theo lô, lấy các cửa sổ đã đóng, xoá chúng, in một dòng JSON cho mỗi (cgroup, cửa sổ).
6. Worker đọc dòng đó, gắn workload từ metadata của resolver, chấm phần native và phần session, ghi decision vào đĩa local và NFS.
7. Bridge thấy decision vượt ngưỡng, mở hoặc nối đợt, đẩy vào Alertmanager.
8. RCA nhận cảnh báo từ Alertmanager, lấy sự kiện Tetragon 30 s trước đó, dựng case.

Đường đọc code theo một syscall, tới từng hàm: `notes/CODE_READING_GUIDE.md`. Bản đồ code: `sentinel_pulse/README.md`.

### 4.2 Ghi dữ liệu ngoài vòng chấm

NFS có lúc chậm nhiều giây, nên vòng chấm không bao giờ chờ NFS:
- mỗi file chia sẻ ghi qua một hàng đợi và thread riêng, `fdatasync` mỗi 30 s;
- decision có bản trên đĩa local (`/var/lib/sentinel-pulse-live/<run>`) cho bridge, RCA và campaign đọc;
- segment 30 phút được niêm phong bằng SHA-256.

Token để phân tích chiếm 16,7–22,6 GB mỗi worker mỗi ngày (lượt v4). Đây là chi phí của việc đánh giá; worker phát hiện chỉ cần mô hình và cửa sổ hiện tại.

## 5. Mô hình phát hiện, chi tiết

Nguồn: `thesis/chapters/design.tex` mục "Mô hình ML". Code: `sentinel_pulse/detector/token_model.py` trên cụm, `scripts/analysis/lidds_token_lm.py` trên dataset. Hai bản cho cùng xác suất tới sai số 10⁻¹², có test kiểm.

### 5.1 Vì sao chọn thiết kế này

Ba quan sát trên development của LID-DS 2021:
1. **Thông tin phân biệt nằm ở tham số và giá trị trả về.** Nhiều exploit giữ nguyên tập syscall và chỉ đổi đường dẫn, số byte, mã lỗi. Token chỉ là tên syscall bắt 89,5 % bản ghi tấn công development; token mang cỡ đọc ghi, chế độ mở và thư mục bắt 97,4 %.
2. **Thứ tự trong thread mang tín hiệu.** Thứ tự mở, đọc, đóng chỉ có nghĩa trong cùng thread, nên mô hình học chuỗi theo thread.
3. **Nhiều exploit chỉ lộ trong một cửa sổ, và lộ sớm.** Vì vậy một cửa sổ vượt ngưỡng là đủ để báo.

**Vì sao bỏ mô hình đếm.**
- Trên LID-DS 2021 toàn bộ test, mô hình đếm chỉ bắt 1.154/1.815 (63,6 %), p95 4,13 s.
- Trên official cùng cách đặt ngưỡng: đếm 662/1.271 (52,1 %, p95 13,15 s); token 1.238/1.271 (p95 1,47 s).
- Trên cụm (lượt v4), đếm bắt 133/315, không bắt trial nào mà token bỏ sót.

### 5.2 Xác suất

Gọi c(h, w) là số lần token w theo sau ngữ cảnh h, c(h) = Σ_w c(h, w), T(h) là số token **khác nhau** từng theo sau h.

**Mức nền** (xử lý cả token chưa thấy), với ν(w) là tên syscall của w, N là tổng số sự kiện, V là số tên khác nhau, V_ν là số token khác nhau của tên ν:

```
P0(w) = (c(ν) + ½) / (N + ½(V + 1))  ×  (c(ν, w) + ½) / (c(ν) + ½(V_ν + 1))
```

- Thừa số thứ hai là xác suất của biến thể (mã lỗi, cỡ, thư mục) khi đã biết tên.
- Nếu chính tên syscall chưa từng thấy, thừa số thứ hai được thay bằng trung bình xác suất "biến thể chưa thấy" trên mọi tên đã biết.
- Nhờ vậy một `openat!13` chưa thấy vẫn có xác suất cao hơn nhiều so với một syscall chưa từng gọi như `ptrace`.

**Witten–Bell nội suy**, với h_k là k token ngay trước w, k = 1, 2, 3:

```
P_k(w | h_k) = (c(h_k, w) + T(h_k) · P_{k-1}(w | h_{k-1})) / (c(h_k) + T(h_k))
```

P_k = P_{k−1} nếu h_k chưa từng thấy. Xác suất dùng để chấm là P_3.

### 5.3 Điểm, ngưỡng, quyết định

- **Điểm:** `s(W) = (1/K) Σ (K sự kiện bất ngờ nhất của W) −ln P_3(e)`, mỗi gram tính theo số lần xuất hiện; K = 3 với t3. Cửa sổ ít hơn K sự kiện thì lấy trung bình mọi sự kiện; cửa sổ rỗng có s = 0.
- **Ngưỡng:**
  1. Cross-fit 5 fold lấy điểm giữ ra. Dataset: fold = sha256(tên bản ghi) mod 5. Cụm: các đoạn 30 phút chia lần lượt vào 5 fold.
  2. Lấy cực đại mỗi khối (bản ghi, hoặc 60 s của một container).
  3. Bỏ 0,5 % cực đại cao nhất.
  4. Khớp Gumbel theo moment: β = (√6/π)·σ_M, μ = M̄ − 0,5772·β.
  5. τ = μ − β·ln(−ln(1 − α′)), α′ = 0,0003.
  - Viết cách khác: τ = M̄ + 5,87·σ_M.
- **Quyết định:** s(W) > τ là báo; thời điểm báo là cuối cửa sổ.

**Ví dụ thật** (cấu hình v5, K = 10; lượt v4, binary vô hại trong container RabbitMQ, 5,2 s sau khi chạy):
- Cửa sổ có 89 sự kiện.
- Gram (`getpid`, `clock_nanosleep`, `getpid`, `clock_nanosleep`) xuất hiện 6 lần với −ln P_3 = 34,0, vì chưa từng có trong normal của RabbitMQ. Gram tiếp theo xuất hiện 6 lần với 7,0.
- s = (6 × 34,0 + 4 × 7,0)/10 = 23,2, trên ngưỡng 13,4 của workload, nên cửa sổ bị báo.
- Cùng binary trong `order-service` chỉ có 3 lần gram đó (26,7), nên s = 11,3, dưới ngưỡng 13,3.
- Mô hình đo độ lạ và mật độ của độ lạ, không đo ý đồ.

### 5.4 Tham số và nguồn gốc

| Tham số | Giá trị | Chọn thế nào |
|---|---|---|
| Độ dài gram | 4 | Development; LSTM lớn không hơn |
| Cửa sổ | 0,5 s | Cố định từ đầu, theo mục tiêu độ trễ |
| K | 3 (v5: 10) | LID-DS 2021 development (so 1, 3, 5, 10, 20), rồi LID-DS 2019 development; K = 3 bắt được Heartbleed của LID-DS 2019 |
| Bảng chữ | `select1f` | Development có nhãn tấn công |
| Nhóm cỡ đọc ghi | 16 (log₂) | Development |
| α′ | 0,0003 (v5: 0,00018) | Development, theo báo nhầm đo được |
| Fold, phần bỏ | 5; 0,5 % (v5: 1 %) | Development và CB-DS |
| Khối cực đại trên cụm | 60 s | Cố định trước khi có dữ liệu cụm (`pulse-live-v3-v1`) |
| Đoạn cross-fit trên cụm | 30 phút | Cố định trước khi tính ngưỡng trên cụm |
| α′ phần session | 0,00015 | `session-stream-v1` amendment 2 |

Quanh bộ tham số đang dùng kết quả phẳng; chỉ hỏng ở các cực (trung bình 1 hoặc 20 giá trị, gram dài 2 hoặc 6).

### 5.5 Khác nhau giữa LID-DS và cụm

- **Đơn vị học:** LID-DS có một mô hình mỗi kịch bản (học từ training + validation); cụm có một mô hình mỗi workload (học từ normal của cụm).
- **Đơn vị cực đại:** bản ghi trên LID-DS, khối 60 s trên cụm.
- **Thứ tự token:** khác như mô tả ở `probe1f`.
- **Kích thước:** bộ mô hình cuối có 21 mô hình workload, 2,0 MB. Chỉ mục và SHA-256: `validation-evidence/results-20261128/burst-round/token-MODELS.json`, `SESSION-S1a-A6.json`.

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

Sau lượt cuối thêm: nghi phạm cùng tên với chương trình gây cảnh báo đứng trước mọi process khác (`rca-attribution-v1`).

Cây bằng chứng cho thấy liên quan theo định danh và thời gian, **không chứng minh nhân quả**.

### 6.2 Đường cảnh báo

Worker ghi decision → bridge bám luồng qua SSH (xoay vòng mỗi giờ) → đợt đóng khi container im 3 s → Alertmanager API v2 → RCA dựng case từ đúng cảnh báo đã nhận, nên mã đợt và mã case là một.

Pulse không dùng đường Prometheus kéo theo chu kỳ. Ở lượt v5, đường kéo chu kỳ nhanh có p50 5,29 s; chu kỳ mặc định có p50 60,3 s và chỉ kịp ở 143/522 trial. Đường đẩy có p50 0,51 s.

## 7. Dữ liệu

| Dữ liệu | Nội dung | Dùng để | Ở đâu |
|---|---|---|---|
| **LID-DS 2021** (Grimmer và cộng sự 2022) | 15 kịch bản lỗ hổng thật. Mỗi kịch bản có ba vai container: kẻ tấn công, nạn nhân, người dùng. Syscall kèm tham số và giá trị trả về. Chia sẵn training, validation, test normal, test có tấn công; file `.json` của mỗi bản ghi có `exploit` và `time.exploit` | Development (30 % test: 544 tấn công, 3.403 normal) và official (70 %: 1.271 tấn công, 7.938 normal), chia theo seed của protocol | Công khai (tải bằng `scripts/lidds_fetch.py`). Bản trên .234 đã mất cùng VM |
| **CB-DS** (CHIDS, 2022) | 1.700 bản ghi normal của container E-shop; 9 kịch bản thoát container, mỗi kịch bản 99 bản ghi. Normal chia 210 training, 60 validation, còn lại test (1.410 có cửa sổ). Không có thời điểm exploit | Đánh giá; tính phát hiện khi có bất kỳ cửa sổ nào báo, không đo độ trễ | Công khai; bản sao trong `/home/tndat/lab-backup-20261204/k8s-master-234/var-tmp-outputs.tgz` |
| **LID-DS 2019** | 10 kịch bản, bố cục khác (chuyển sang bố cục 2021 bằng `sentinel_pulse/lidds/lidds2019.py`) | Bằng chứng trên dataset thứ hai: 30 % development, 70 % chấm một lần | Công khai; phải tải lại |
| **Capture của cụm** | `pulse-token-capture-1107` (12 h, đã xoá), `pulse-token-capture-v6-1116` (12 h), `pulse-token-capture-diurnal-1121` (24 h diurnal, 22 GB), `pulse-token-capture-diurnal2-1124` (48 h diurnal + lệnh định kỳ, 53 GB), `pulse-token-capture-sale-1127` (8 h ngày sale, 9,8 GB) | Học mô hình cụm | NFS `.233` |
| **Lượt live** | Mục 9.3; lượt cuối 63 GB | Đánh giá blind trên cụm, và đuôi normal để học tiếp | NFS `.233` |

**Nhãn trên LID-DS** (`scripts/analysis/lidds_scoring.py`, hàm `rows()`):
- Bản ghi tấn công được tính là bắt khi có một cửa sổ báo **kết thúc sau** `time.exploit`. Cửa sổ báo trước thời điểm exploit không tính là TP.
- Bản ghi normal có bất kỳ cửa sổ báo nào là FP.

## 8. Phương pháp đánh giá

Hình quy trình: trang 4 của file drawio.

1. **Chọn trên development** của dataset: bảng chữ, tham số, ngưỡng.
2. **Xác nhận một lần trên official**, theo protocol đã đăng ký.
3. **Học mô hình cụm** từ capture normal, khoá bằng SHA-256.
4. **Chạy live blind 24–50 giờ** với campaign, protocol đăng ký trước khi lượt bắt đầu.
5. **Phân tích** theo đúng code trong protocol, chép biên nhận vào repo.
6. **Kiểm toán** mọi số bằng `scripts/audit/headline_numbers.py`.

Protocol chính:

| Protocol | Dùng cho |
|---|---|
| `lidds-ml-v5` (+ 3 amendment) | Dataset và lượt live v5 |
| `lidds2019-development-v1` (+ amendment 1) | Chọn t3 |
| `token-design-study-v1` | RQ2 |
| `pulse-live-v3-v1`, `pulse-live-v6-v1`, `pulse-live-final-v1`, `pulse-live-diurnal-final-v1` | Các lượt live |
| `load-diurnal-v1`, `session-stream-v1`, `improvement-round-2`, `burst-round-v1`, `exec-identity-v1` | Các bước sau lượt thứ tư |
| `token-probe-overhead-v1`, `app-overhead-v1`, `map-capacity-v1`, `load-cost-v1` | Chi phí |
| `rca-tree-quality-v1`, `rca-attribution-v1`, `rca-ring-check-v1`, `rca-stream-throughput-v1` | RCA |
| `rule-intent-v1`, `exec-rule-baseline-v1` | So với luật |

Không job nặng nào chạy cùng lúc với lượt live, để điều kiện đo không đổi.
