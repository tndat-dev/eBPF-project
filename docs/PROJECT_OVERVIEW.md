# Sentinel Pulse: tài liệu chi tiết của đồ án

Cập nhật 06/12/2026. Tài liệu viết cho người chưa biết gì về đồ án. Nó gồm:

- bài toán và mục đích;
- mọi khái niệm dùng trong đồ án;
- ý tưởng lấy từ bài báo nào, và phần nào là của đồ án;
- kiến trúc và mô hình tới mức công thức;
- dữ liệu và lịch sử các lượt chạy;
- kết quả và giới hạn;
- công nghệ dùng để deploy ứng dụng AIMS;
- các lệnh đã chạy, từ dựng cụm tới con số cuối cùng.

**Nguồn.** Mọi con số lấy từ biên nhận trong `validation-evidence/` hoặc từ bản LaTeX của đồ án (`thesis/chapters/*.tex`); không con số nào chỉ có ở đây. Mỗi mục ghi file nguồn để kiểm lại.

**Phạm vi.**
- Mọi kết quả đo trên **cụm cũ**, đã xoá ngày 04/12/2026.
- Cụm mới dựng 06/12 chưa chạy Pulse. Phần về nó (mục 13) chưa cập nhật thêm; lệnh dựng cụm mới ở [CLUSTER_REBUILD_COMMANDS.md](CLUSTER_REBUILD_COMMANDS.md).

Mục lục:
1. Bài toán, mục đích và câu hỏi nghiên cứu
2. Khái niệm cơ bản
3. Ý tưởng đến từ đâu (tài liệu tham khảo)
4. Kiến trúc hệ thống
5. Mô hình phát hiện, chi tiết
6. Truy nguyên nguyên nhân (RCA) và đường cảnh báo
7. Dữ liệu
8. Phương pháp đánh giá
9. Lịch sử thực nghiệm và kết quả từng bước
10. Kết quả cuối và giới hạn
11. Cụm cũ và công nghệ deploy AIMS
12. Các lệnh đã chạy, từ dựng cụm tới kết quả
13. Cụm mới: việc cần làm trước khi chạy Pulse (chưa cập nhật)
14. Dữ liệu và bản sao lưu
15. Cấu trúc repo

---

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
| RQ3 | Trên cụm thật, mô hình có đạt bốn kỳ vọng không, gánh cảnh báo bao nhiêu? | mục 9.3–9.6 |
| RQ4 | Mô hình tách được tấn công khỏi một process vô hại mới đến đâu? | mục 9.7 |
| RQ5 | Probe và worker tốn bao nhiêu? | mục 9.8 |
| RQ6 | Cảnh báo tới người nhận nhanh đến đâu; RCA có chỉ ra process gây cảnh báo không? | mục 9.9 |

---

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
| **Precision 1:1** (trên cụm) | TP / (TP + control dương). Mỗi trial có đúng một đoạn tấn công và một đoạn control, nên tỉ lệ là 1:1. Binary vô hại và lệnh quản trị báo riêng. Nếu tính chúng là mẫu âm thì precision giảm mạnh (mục 10.3). |
| **Precision theo tỉ lệ của dataset** | Trên LID-DS, tính với đúng tỉ lệ bản ghi tấn công và normal của tập test. Precision phụ thuộc mạnh vào tỉ lệ tấn công thật (Arp và cộng sự 2022), nên đồ án luôn báo kèm gánh cảnh báo. |
| **Báo nhầm trên dataset** | Một bản ghi normal có bất kỳ cảnh báo nào. |
| **Độ trễ** | Ba mốc: (1) từ sự kiện kernel đầu tiên của tấn công tới **cuối cửa sổ báo** đầu tiên; (2) thời gian worker chấm cửa sổ (sau khi cửa sổ đóng); (3) từ sự kiện kernel tới lúc **Alertmanager nhận** cảnh báo. Báo theo p50 và p95. |
| **Đợt cảnh báo** | Các cửa sổ báo của cùng container cách nhau dưới 15 s, gộp thành một. Bridge gộp với khoảng im 3 s; gánh trong đồ án gộp theo 15 s. |
| **Replica-giờ** | Một giờ dữ liệu đã chấm của một container. Worker ghi một dòng `container-window` cho mỗi container mỗi 0,5 s để làm mẫu số. |
| **Gánh cảnh báo** | Số đợt cảnh báo trên mỗi replica-giờ normal, đo trên đuôi normal. Ngân sách tham chiếu 0,1. Đây là thước đo người trực phải đọc bao nhiêu cảnh báo khi không có tấn công. |
| **Benign trigger** | Cảnh báo đúng về một sự kiện có thật nhưng hợp lệ (Alahmadi và cộng sự 2022). Binary vô hại và lệnh quản trị bị gắn cờ thuộc dạng này. |
| **Khoảng Wilson** | Khoảng tin cậy 95 % cho tỉ lệ nhị thức (recall, precision, control); ổn định khi tỉ lệ gần 0 hoặc 1. |
| **Bootstrap theo cụm** | Khoảng tin cậy cho gánh cảnh báo: lấy mẫu lại theo workload 10.000 lần. |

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

---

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
| Server có pha khởi tạo và pha phục vụ | Ghavamnia và cộng sự 2020 (Temporal specialization) | Hai pha cần hai tập syscall khác nhau | Nền cho việc ứng dụng ổn định dùng ít syscall theo chuỗi lặp lại (chương Nền tảng). Liên hệ với burst lúc khởi chạy process (mục 9.7) là nhận xét của tài liệu này |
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
| Thống kê | Wilson 1927; Efron & Tibshirani 1993 | Khoảng Wilson; bootstrap | Khoảng tin cậy của mọi tỉ lệ và gánh |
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
| wilson1927 | E. B. Wilson. Probable Inference, the Law of Succession, and Statistical Inference. JASA 1927 |
| efron1993 | B. Efron, R. J. Tibshirani. An Introduction to the Bootstrap. 1993 |
| wei2025 | B. Wei et al. CORTEX: Collaborative LLM Agents for High-Stakes Alert Triage. NeurIPS 2025 |

---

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

---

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

---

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

---

## 7. Dữ liệu

| Dữ liệu | Nội dung | Dùng để | Ở đâu |
|---|---|---|---|
| **LID-DS 2021** (Grimmer và cộng sự 2022) | 15 kịch bản lỗ hổng thật. Mỗi kịch bản có ba vai container: kẻ tấn công, nạn nhân, người dùng. Syscall kèm tham số và giá trị trả về. Chia sẵn training, validation, test normal, test có tấn công; file `.json` của mỗi bản ghi có `exploit` và `time.exploit` | Development (30 % test: 544 tấn công, 3.403 normal) và official (70 %: 1.271 tấn công, 7.938 normal), chia theo seed của protocol | Công khai (tải bằng `scripts/lidds_fetch.py`). Bản trên .234 đã mất cùng VM |
| **CB-DS** (CHIDS, 2022) | 1.700 bản ghi normal của container E-shop; 9 kịch bản thoát container, mỗi kịch bản 99 bản ghi. Normal chia 210 training, 60 validation, còn lại test (1.410 có cửa sổ). Không có thời điểm exploit | Đánh giá; tính phát hiện khi có bất kỳ cửa sổ nào báo, không đo độ trễ | Công khai; bản sao trong `/home/tndat/lab-backup-20261204/k8s-master-234/var-tmp-outputs.tgz` |
| **LID-DS 2019** | 10 kịch bản, bố cục khác (chuyển sang bố cục 2021 bằng `sentinel_pulse/lidds/lidds2019.py`) | Bằng chứng trên dataset thứ hai: 30 % development, 70 % chấm một lần | Công khai; phải tải lại |
| **Capture của cụm** | `pulse-token-capture-1107` (12 h, đã xoá), `pulse-token-capture-v6-1116` (12 h), `pulse-token-capture-diurnal-1121` (24 h diurnal, 22 GB), `pulse-token-capture-diurnal2-1124` (48 h diurnal + lệnh định kỳ, 53 GB), `pulse-token-capture-sale-1127` (8 h ngày sale, 9,8 GB) | Học mô hình cụm | NFS `.233` |
| **Lượt live** | Mục 9.3–9.6; lượt cuối 63 GB | Đánh giá blind trên cụm, và đuôi normal để học tiếp | NFS `.233` |

**Nhãn trên LID-DS** (`scripts/analysis/lidds_scoring.py`, hàm `rows()`):
- Bản ghi tấn công được tính là bắt khi có một cửa sổ báo **kết thúc sau** `time.exploit`. Cửa sổ báo trước thời điểm exploit không tính là TP.
- Bản ghi normal có bất kỳ cửa sổ báo nào là FP.

---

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

---

## 9. Lịch sử thực nghiệm và kết quả từng bước

### 9.0 Dòng thời gian (2026)

| Ngày | Lượt hoặc bước | Ghi chú |
|---|---|---|
| 07/11 | `pulse-token-capture-1107` | 12 h normal |
| 09–10/11 | `pulse-live-v4-1109` | Lượt live token đầu, 24 h, v5 |
| 11–12/11 | `pulse-live-v5-1110` | 24 h, học thêm normal, thêm lệnh quản trị, cảnh báo qua Alertmanager và RCA |
| 13/11 | Thẻ dòng dõi vào probe | Telemetry, chưa vào đường cảnh báo |
| 16/11 | `pulse-token-capture-v6-1116` | Sau khi đổi cấu hình cả 6 VM |
| 17–18/11 | `pulse-live-v6-1117` | 26 h, PAD, LOTL, lệnh quản trị mới |
| 18/11 | `pulse-live-v7-fit-1118` | Fit t3 |
| 19–21/11 | `pulse-live-final-1119` | Lượt thứ tư, 45 h, t3, tốc độ chậm, bật–tắt, event-generator |
| 21–22/11 | `pulse-token-capture-diurnal-1121` | 24 h diurnal |
| 23–24/11 | Nhánh session (S1a), vòng cải thiện 2 (A6) | Offline |
| 24–26/11 | `pulse-token-capture-diurnal2-1124` | 48 h diurnal, probe `pulse-tokens-prog-bee57bf` |
| 27/11 | `pulse-token-capture-sale-1127` | 8 h ngày sale |
| 28/11 | `pulse-live-burst-fit-1128` | Fit cuối |
| 28–30/11 | **`pulse-live-diurnal-final-1128`** | Lượt live cuối, 50 h |
| 01–03/12 | `pulse-live-b3-audit-1201`, `pulse-live-rca-ring-1202`, `pulse-live-rca-stream-1203`, `pulse-rca-rehearsal-1203` | Kiểm RCA, B3 |
| 03/12 | Hai mức cảnh báo, luật exec E0/E1/E2 | Offline trên lượt cuối |
| 04/12 | `load-cost-1204` | Chi phí theo mức tải; cụm bị xoá chiều cùng ngày |

### 9.1 RQ1: LID-DS 2021, CB-DS, LID-DS 2019

LID-DS 2021 official (`thesis/chapters/evaluation.tex`, bảng `tab:lidds-ml`):

| Chỉ số | Kỳ vọng | v5 [CI 95 %] | **t3 (hệ thống cuối)** [CI 95 %] |
|---|---|---|---|
| Recall | ≥ 95 % | 97,40 % (1.238/1.271) [96,38; 98,15] | **97,25 % (1.236/1.271)** [96,19; 98,01] |
| Bản ghi normal bị báo nhầm | báo kèm | 0,33 % (26/7.938) | **0,19 % (15/7.938)** [0,11; 0,31] |
| Precision theo tỉ lệ dataset | ≥ 95 % | 97,9 % | **98,8 %** |
| p50 / p95 | p95 ≤ 3 s | 0,39 / 1,47 s | 0,40 / **1,54 s** |

Ma trận nhầm lẫn của t3 trên official:

| | Báo | Không báo |
|---|---|---|
| Bản ghi tấn công | TP 1.236 | FN 35 |
| Bản ghi normal | FP 15 | TN 7.923 |

- 13/15 kịch bản đạt 100 %; ZipSlip 81/83; Juice-Shop 52/85 (61,2 %).
- 28 trong 33 bản ghi Juice-Shop bị lọt không có dấu vết ở mọi tín hiệu đã thử, nên trần của các tín hiệu đó là 97,8 %.
- So với số đã công bố: STIDE do tác giả dataset báo tỉ lệ phát hiện trung bình theo kịch bản 0,59; tính cùng cách, mô hình token đạt 0,97.
- Tỉ lệ nền: với đúng recall và báo nhầm của t3, precision còn 83,9 % khi tấn công chiếm 1 % số bản ghi và 34,0 % khi chiếm 0,1 %.
- **CB-DS:** 891/891, 3/1.410 bản ghi normal bị báo nhầm (0,21 %).
- **LID-DS 2019** (t3, 70 % chấm một lần): 817/841 (97,15 %) với dung sai nhãn 1 s (582/841 khi không có dung sai), 0,46 % báo nhầm, p95 10,95 s (không đạt 3 s).

### 9.2 RQ2: lựa chọn thiết kế

- **Cỡ đọc ghi lúc trả về** mang nhiều thông tin nhất. Bỏ nó làm mất 37/544 bản ghi tấn công development.
- **Chỉ 5 trong 39 syscall có hook là cần.** Trên official, tập 5 syscall cho cùng 1.238 phát hiện với 17 thay vì 26 báo nhầm.
- **Gumbel** không đúng như một phân bố, nhưng là quy tắc ngưỡng tốt nhất trong các quy tắc chỉ dùng normal đã thử (Gumbel MLE, GEV, phân bố chuẩn, cực đại giữ ra lớn nhất).
- **Mô hình so với luật đếm 4-gram chưa thấy:** ở báo nhầm thấp mô hình hơn 86 bản ghi (530 so với 444 khi cho phép 6 báo nhầm); gần ngang khi nới ngân sách (531 so với 526 ở 34). Với tấn công chỉ dùng chuỗi đã thấy, cả hai đều mù.
- **Thêm nhánh tần suất:** không thêm phát hiện (530 → 530, 891 → 891), chỉ thêm báo nhầm, nên không nhận.

### 9.3 Lượt v4 và v5 (09–12/11, cấu hình v5)

| Chỉ số | Lượt 1109 | Lượt v5-1110 |
|---|---|---|
| Recall tập chính | 315/315 | 314/314 |
| Precision | 99,06 % | 100 % |
| Control dương | 3/315 | 0/314 |
| p95 kernel → cuối cửa sổ báo | 0,49 s | 0,49 s |
| Binary vô hại bị gắn cờ | 313/315 | 314/314 |
| Lệnh quản trị bị gắn cờ | (chưa có) | 255/261 |
| Gánh (đợt/replica-giờ) | 0,41 | 0,17 |

- Ngưỡng không giữ mức thiết kế: 0,299 % khối 60 s giữ ra vượt ngưỡng, gấp 16,6 lần mức 0,018 %.
- Ở lượt v5, trong 3,5 phút host ảo hoá nghẽn (11/11 13:47–13:51), cả ba worker ghi lệch nhịp cùng lúc; bỏ hai cặp trial trong khoảng đó không đổi tỉ lệ nào.

### 9.4 Lượt v6 (17–18/11)

- Học lại sau khi đổi cấu hình cụm. 735 trial: 525 cơ bản và 210 pha loãng.
- Tập chính 315/315, control 1/315, p95 0,45 s.
- PAD 30 và PAD 300: 105/105 mỗi mức. LOTL 314/315.
- Lệnh quản trị chưa từng thấy bị gắn cờ 275/284.

### 9.5 Lượt thứ tư `pulse-live-final-1119` (19–21/11, t3, 45 h)

- Tập chính 296/296, control 0/296, p95 0,46 s.
- Mọi tốc độ 694/694; 0,5 và 0,1 lần/s: 100/100 và 99/99.
- Bật–tắt 96/96. PAD 300 95/95.
- LOTL 666/666; event-generator 549/556.
- Gánh 0,36 đợt/replica-giờ.
- Nhánh đếm chạy shadow cùng lượt chỉ bắt 127/296.

### 9.6 Sau lượt thứ tư, và lượt cuối

Lượt 1119 để lộ hai chỗ chưa đo được:
- mô hình chỉ học và được đo trên tải `steady`;
- gần hết gánh đến từ process mới.

Các bước sau đều có protocol riêng và chạy offline:

1. **Diurnal** (`load-diurnal-v1`). Capture 24 h diurnal cho thấy mô hình học trên tải steady bị quá tải ở burst: 4,70 % khối 60 s vượt ngưỡng ở burst, so với 0,50–0,66 % ở chế độ thường.
2. **Nhánh session** (S1a, `session-stream-v1`). Chấm lại lượt 1119: recall giữ nguyên, gánh 0,362 → 0,273.
3. **Vòng cải thiện 2.**
   - A2 bỏ futex: không nhận.
   - A3 mỗi gram một lần: không nhận.
   - A4 đòi hai cửa sổ liên tiếp: không nhận.
   - A5 Kneser–Ney: không nhận.
   - **A6 được nhận.**
   - B1 học thêm lệnh vận hành: không nhận.
4. **Dữ liệu học ba ngày và vòng burst** (`burst-round-v1`).
   - Thêm capture 1124 và capture ngày sale: burst giảm từ 2,44 % xuống 1,71 %.
   - Cái giá: LOTL trên khoảng của lượt 1119 giảm 666 → 634/666, vì học thao tác vận hành như normal làm giảm cả khả năng bắt tấn công dùng đúng các công cụ đó.

**Lượt cuối `pulse-live-diurnal-final-1128`**:
- 28/11 17:23 → 30/11 19:23 (+07), 180.000 s, protocol `pulse-live-diurnal-final-v1`;
- S1a + A6, fit `pulse-live-burst-fit-1128`, probe `pulse-tokens-prog-bee57bf`, snapshot `runtime-da78519-20261128`, diurnal suốt lượt;
- biên nhận `validation-evidence/results-20261201/pulse-live-diurnal-final-1128/README.md`.

| Giả thuyết | Kết quả |
|---|---|
| H0 tập chính | 311/311 [98,8; 100], control 0/311, precision 100 %, p95 0,48 s |
| H3 PAD 300 | 104/104 |
| H7 tốc độ chậm | 0,1/s 105/105; 0,5/s 103/103 |
| H8 bật–tắt 10 s | 103/103 (control 1/103) |
| H9 recall theo chế độ tải | 100 % ở night 100/100, peak 67/67, steady 60/60, recovery 43/43, toolmix 35/35 (burst 6/6, dưới 30 nên không xét) |
| H10 gánh theo chế độ | Gộp 0,350; cao nhất burst 0,72 (2,07 lần), dưới mức 3 lần |

Sức khoẻ của lượt:
- mỗi worker chạy đủ 180.000 s;
- `insert_fail` = 0, tức map không đầy;
- 23,7 triệu cửa sổ được chấm, p95 0,32 s sau khi đóng;
- 945/945 cặp trial chạy hết, không cặp nào dừng giữa chừng.

### 9.7 RQ4: process vô hại mới

- **Binary vô hại bị gắn cờ gần như luôn:** 728/728 ở lượt cuối. Lệnh quản trị 490/662 (74 %).
- **Nguồn gốc** (phân rã trên lượt 1109):
  - burst dựng process lúc khởi chạy (`mprotect`, `prlimit64`, `arch_prctl`, `brk`, `seccomp`, `setuid`…), chỉ bị báo trong giây đầu ở 46 % số lần;
  - chính vòng `getpid`/`clock_nanosleep` của binary, chưa từng có trong normal.
- **Đã thử và loại:**
  - gate mô hình gộp, bỏ qua 1–2 s sau `execve`: phá kết quả dataset;
  - học thêm lệnh quản trị (B): lệnh giữ ra vẫn bị gắn cờ 82,5 %, recall giảm;
  - luật sau mô hình bỏ tool của image: xoá cả tấn công LOTL;
  - luật danh mục ý đồ: control idle 461/694;
  - mô hình theo chương trình (B2): gánh 0,350 → 0,787.
- **Chỉ phần native:** lệnh quản trị 0/662, binary vô hại 0/728, nhưng cũng 0/728 tấn công, vì tấn công vào qua exec nên thuộc luồng session.
- **Luật tên chương trình trong phiên exec** (`exec-rule-baseline-v1`, không thêm vào hệ thống), trên tập chính:

| | Đường cảnh báo (S1a + A6) | E1 (chương trình chưa học của workload) | E0 (mọi phiên exec) |
|---|---|---|---|
| Tấn công | 311/311 | 306/311 | 311/311 |
| Control idle | 0/311 | 0/311 | 191/311 |
| Lệnh quản trị | 209/282 | 156/282 | 282/282 |
| Gánh | 0,349 | 0 | 1,44 |

Recall trên cụm vì vậy là bằng chứng **yếu** cho việc cần mô hình: với tấn công vào qua exec, một tên chương trình lạ đã đủ ở hầu hết trial. Bằng chứng chính cho mô hình là LID-DS, nơi exploit đi qua chính process của dịch vụ.

### 9.8 RQ5: chi phí

- **Microbenchmark** (`token-probe-overhead-v1`), container được theo dõi:
  - mỗi syscall đơn giản thêm 0,4–0,5 µs;
  - `open` + `close` thêm 1,8–2,1 µs;
  - container **không** được theo dõi vẫn thêm 0,2–0,3 µs mỗi syscall.
- **Thẻ dòng dõi:** không có chi phí đo được.
- **Map 4-gram** (262.144 mục): không rơi gram tới 300.000 syscall/s trên một cgroup. Cửa sổ nặng nhất của tải thật chỉ 6.901 gram, cách giới hạn khoảng 20 lần.
- **Request của ứng dụng thật** (8 req/s, 12 vòng tắt/bật): p50 +10,5 ms, p95 +15,9 ms (+5,7 %).
- **Toàn bộ worker theo mức tải** (`load-cost-v1`, 04/12, `validation-evidence/results-20261204/load-cost/README.md`):
  - worker 0,29–0,39 core mỗi node;
  - chấm p95 0,25–0,28 s;
  - ở 8 req/s, p95 của `/` thêm 0,8 ms và `/api/products/` thêm 50 ms;
  - không mức tải nào thêm dưới 5 %; 24 req/s bão hoà.

### 9.9 RQ6: đường tới người nhận và RCA

| Lượt | Kernel → Alertmanager p95 | Tấn công có case riêng | Binary tấn công hạng 1 |
|---|---|---|---|
| v5 | 0,68 s | 467/522 | 99,4 % (tấn công luôn chạy sau) |
| v6 | 1,53 s | 711/735 | 75,9 % (thứ tự xáo, hai tấn công mỗi trial) |
| Thứ tư | 3,04 s (lỗi chỉ mục case của bridge, đã sửa 21/11) | 766/809 | 68,8 % (ba tấn công mỗi trial) |
| Cuối | **0,75 s** | 846/935 | 65,0 % (top 5: 86,4 %) |

- Ở lượt cuối, case thiếu bằng chứng dồn vào peak và burst: ring 120.000 sự kiện đầy và xoá sự kiện exec.
- Hai lượt kiểm ngắn sau đó sửa được:
  - `rca-ring-1202`: 53/69 case peak/burst thiếu binary tấn công;
  - `rca-stream-1203`: 0/32, sau khi sửa bộ đọc (pipe 1 MB, mỗi luồng một process phân tích);
  - đặt `requests.cpu: 2` cho Tetragon.
- Xếp nghi phạm theo tên chương trình của cảnh báo đưa hạng 1 lên 780/780 case có binary tấn công.

---

## 10. Kết quả cuối và giới hạn

### 10.1 Một câu

Một mô hình ngôn ngữ đơn giản trên token syscall, học chỉ từ normal, bắt được exploit thật của dataset công khai (97,25 % trên LID-DS 2021 official) và mọi tấn công trên cụm (728/728) với độ trễ dưới 1 giây, bằng một probe eBPF đủ rẻ để chạy liên tục. Mô hình chưa phân biệt được ác ý với một process vô hại mới, và gánh cảnh báo còn gấp khoảng 3,5 lần ngân sách.

### 10.2 Lượt cuối, mọi tốc độ

| Tập | Bị báo |
|---|---|
| Tấn công fixture | 728/728 |
| Control idle | 0/728 |
| LOTL | 695/728 (95,5 %) |
| Event-generator | 546/550 |
| Binary vô hại | 728/728 |
| Lệnh quản trị | 490/662 |

### 10.3 Precision tuỳ cách tính mẫu âm

- **Chỉ control làm mẫu âm** (theo định nghĩa đã đăng ký): 100 %.
- **Tính cả binary vô hại và lệnh quản trị là mẫu âm:** khoảng 37 %. Đây là phép tính bổ sung, không phải số đăng ký. Nó cho thấy giới hạn chính: mỗi lần có người chạy một chương trình vào container, mô hình gần như chắc chắn báo.

### 10.4 Giới hạn

- Phát hiện **sự mới lạ, không phải ác ý**.
- Gánh 0,35 đợt/replica-giờ, trên ngân sách 0,1.
- Tấn công trên cụm là fixture tự viết, vào qua `kubectl exec`; không có exploit thật vào process của dịch vụ trên cụm. Đây là quyết định của chủ đồ án: không đưa image có lỗ hổng hay exploit lên cụm.
- Một cụm, một ứng dụng.
- Kẻ tấn công thích nghi, chỉ dùng chuỗi đã thấy, nằm ngoài phạm vi.
- Map đầy là một đường né.
- α′ không phải tỉ lệ báo nhầm được bảo đảm.

Chi tiết: `thesis/chapters/discussion.tex`.

---

## 11. Cụm cũ và công nghệ deploy AIMS

### 11.1 Hạ tầng

Một host ESXi 256 GB RAM, quản lý bằng vCenter; truy cập lab qua VPN. VM chạy Ubuntu 24.04 (24.04.4 lúc tắt), Kubernetes v1.34.10 dựng bằng kubeadm, containerd 2.2.

| VM | IP | Vai trò | Cấu hình lúc tắt (04/12) | Kernel |
|---|---|---|---|---|
| k8s-master.local | 10.1.16.234 | control-plane, etcd; chạy campaign, bridge, RCA, Alertmanager, phân tích | 16 vCPU, 35 GB | 6.8.0-147 |
| k8s-master2.local | 10.1.16.235 | control-plane, etcd | 16 vCPU, 35 GB | 6.8.0-151 |
| k8s-master3.local | 10.1.16.236 | control-plane, etcd | 16 vCPU, 35 GB | 6.8.0-151 |
| k8s-worker1.local | 10.1.16.237 | worker, Pulse | 16 vCPU, 35 GB | 6.8.0-138 |
| k8s-worker4.local | 10.1.16.238 | worker, Pulse | 16 vCPU, 35 GB | 6.8.0-138 |
| k8s-worker3.local | 10.1.16.239 | worker, Pulse | 16 vCPU, 35 GB | 6.8.0-138 |
| k8s-nfs | 10.1.16.233 | NFS server (ổ 800 GB, LV `sentinel_pulse_archive` 685 G mount `/srv/nfs`) | 8 vCPU, 32 GB | |

- Kernel trong bảng là bản đọc lúc tắt; `CONFIG.json` của lượt cuối không ghi phiên bản kernel. Đồ án ghi "Linux 6.8 x86-64".
- NFS `10.1.16.233:/sentinel-pulse` được mount tại `/mnt/sentinel-pulse-archive` trên master và worker.
- Người dùng lab: `dat`.

### 11.2 Ứng dụng AIMS

AIMS (An Internet Media Store) là cửa hàng bán sách, CD, DVD, báo, do nhóm môn ISD.20252-18 (HUST) xây dựng. Nguồn: `https://github.com/tndat-dev/An-Internet-Media-Store`, báo cáo `AIMS_KUBERNETES_DEPLOYMENT_REPORT.md` (chốt 16/09/2026) và `AIMS_DEPLOYMENT_REPORT.md`; bản ngày 04/12 nằm trong `/home/tndat/lab-backup-20261204/k8s-master-234/home-dat.tgz`.

| Service | Trách nhiệm | Dữ liệu chính | Bất đồng bộ |
|---|---|---|---|
| `api-gateway` | Điểm vào API, routing | Redis | Kafka |
| `auth-service` | Đăng nhập, quyền, OIDC | PostgreSQL | Kafka audit |
| `catalog-service` | Sản phẩm, metadata media | PostgreSQL | Kafka |
| `cart-service` | Giỏ hàng | Redis, PostgreSQL | Kafka |
| `order-service` | Vòng đời đơn hàng | PostgreSQL | Kafka |
| `payment-service` | Điều phối thanh toán | PostgreSQL | Kafka → RabbitMQ `payment.tasks` (manual ack, DLQ) |
| `inventory-service` | Tồn kho, giữ hàng | PostgreSQL | Kafka |
| `notification-service` | Email, thông báo | PostgreSQL | Kafka → RabbitMQ `notification.tasks` |
| `search-recommendation-service` | Tìm kiếm, gợi ý | PostgreSQL | Kafka |
| `security-telemetry-service` | Audit, đặc trưng bất thường | OpenSearch, Kafka | Topic security |

- Frontend Next.js, 10 microservice FastAPI. Mỗi service có source, Dockerfile, test và image `ghcr.io/tndat-dev/aims-*` ghim digest.
- Dữ liệu:
  - PostgreSQL (CloudNativePG, 3 instance);
  - Redis (3 replica + 3 Sentinel);
  - Kafka KRaft (3 broker/controller, Strimzi);
  - RabbitMQ (3);
  - MinIO (2 server × 2 volume);
  - OpenSearch (3 node).
- Lúc nghiệm thu (16/09): 10 Argo Rollout × 4 replica. Lúc chạy Pulse: 21 workload, khoảng 80 pod.

### 11.3 Công nghệ dùng để deploy AIMS

Tóm từ mục 4 của `AIMS_KUBERNETES_DEPLOYMENT_REPORT.md`:

| Lớp | Công nghệ | Vai trò trong AIMS |
|---|---|---|
| Cụm | Kubernetes dựng bằng **kubeadm**, runtime **containerd** | 3 control-plane để etcd chịu được mất một node (quorum) |
| Mạng | **Cilium** (eBPF CNI, native routing) + **Hubble** | Mạng pod, policy L3–L7, quan sát flow. Phải mở cổng HBONE 15008 cho Istio ambient |
| Service mesh | **Istio ambient** (ztunnel theo node, waypoint `aims-waypoint`), `PeerAuthentication STRICT`, Gateway API | mTLS mọi lưu lượng mà không cần sidecar; ingress gateway tách vai trò với waypoint |
| Hardening pod | **Pod Security Admission** `restricted`, **seccomp** `RuntimeDefault` (Localhost cho security-telemetry), **AppArmor** `aims-restricted`, bỏ mọi capability, **gVisor** (`runtimeClassName: sandbox`) cho payment và notification | Giảm bề mặt tấn công của container |
| CSDL | **CloudNativePG** | Bootstrap, replication, failover tự động; anti-affinity theo node |
| Cache | **Redis Operator** (Replication + Sentinel) | Cache, session; mật khẩu từ Vault |
| Sự kiện | **Kafka KRaft** qua **Strimzi** | Business event và security telemetry. Topic 6 partition, RF 3, min ISR 2; KafkaUser TLS + ACL |
| Hàng đợi | **RabbitMQ** (cluster operator + topology operator) | Task cần ack, retry, DLQ |
| Lưu trữ | **Longhorn** (2 replica), **nfs-subdir-external-provisioner** | Ổ khối cho stateful set; NFS cho dữ liệu khác |
| Object storage | **MinIO** operator | Bucket cho Velero và tệp ứng dụng |
| Bí mật | **Vault** HA Raft + **External Secrets Operator** + **cert-manager** | Vault là nguồn sự thật; ESO đồng bộ sang Secret; cert-manager cấp và xoay TLS |
| Định danh | **Keycloak** (OIDC) | Đăng nhập ứng dụng và API server |
| Chính sách | **Kyverno** (Enforce), **OPA Gatekeeper** (deny) | Chặn cấu hình pod sai, kiểm chữ ký image (Audit) |
| Chuỗi cung ứng | GitHub Actions CI, **Trivy**, kubesec, **Syft** (SBOM CycloneDX), SLSA provenance v1, **Cosign** keyless + **Rekor** | Build, quét, ký và xác minh image theo digest (SLSA Build L1) |
| Triển khai | **Argo CD** (GitOps pull), **Argo Rollouts** canary 20 % → 30 s → 50 % → 30 s → 100 %, `maxUnavailable=0` | Phát hành từng bước |
| Quan sát | **kube-prometheus-stack** (Prometheus, Alertmanager, Grafana), **Loki**, **Tempo**, **OpenTelemetry** operator, **OpenSearch** | Metric, log, trace, sự kiện an ninh |
| Runtime security | **Tetragon**, **Falco** | Tetragon là nguồn sự kiện của RCA; Falco giữ để luyện CKS và so sánh |
| Sao lưu | **Velero** vào MinIO, hằng ngày 02:00, giữ 720 h | Backup namespace `production` |

Một số sự cố mà báo cáo AIMS ghi:
- DiskPressure: ổ được nới lên 300 GiB, rồi `growpart /dev/sda 2` và `resize2fs /dev/sda2` online trên sáu node;
- CNPG failover;
- lỗi filesystem sau khi đổi topology;
- quyền broker Kafka;
- Istio ambient với Strimzi.

### 11.4 Helm release lúc tắt (04/12)

Lấy từ `lab-export-1204/cluster/helm/releases.json` trong `cluster-export.tgz`:

| Namespace | Release | Chart | App | Cập nhật lần cuối |
|---|---|---|---|---|
| kube-system | cilium | cilium-1.19.6 | 1.19.6 | 29/07 |
| istio-system | istio-base, istiod, ztunnel | base/istiod/ztunnel-1.29.2 | 1.29.2 | 29/07 |
| istio-system | istio-cni | cni-1.29.2 | 1.29.2 | 29/07 |
| istio-system, istio-ingress | istio-ingressgateway | istio-ingress / gateway-1.29.2 | 1.29.2 | 22/04 |
| longhorn-system | longhorn | longhorn-1.12.0 | v1.12.0 | 29/07 |
| nfs-provisioner | nfs-client | nfs-subdir-external-provisioner-4.0.18 | 4.0.2 | 29/07 |
| vault | vault | vault-0.34.0 | 2.0.3 | 09/11 |
| external-secrets | external-secrets | external-secrets-2.8.0 | v2.8.0 | 29/07 |
| cnpg-system | cloudnative-pg | cloudnative-pg-0.29.0 | 1.30.0 | 29/07 |
| redis-operator | redis-operator | redis-operator-0.25.0 | 0.25.0 | 29/07 |
| strimzi-system | strimzi | strimzi-kafka-operator-1.1.0 | 1.1.0 | 29/07 |
| rabbitmq | rabbitmq | rabbitmq-16.0.14 | 4.1.3 | 29/07 |
| minio-operator | minio-operator | operator-7.1.1 | v7.1.1 | 03/08 |
| opensearch | opensearch | opensearch-3.7.0 | 3.7.0 | 01/08 |
| kyverno | kyverno | kyverno-3.8.2 | v1.18.2 | 29/07 |
| gatekeeper-system | gatekeeper | gatekeeper-3.23.0 | v3.23.0 | 01/08 |
| kube-system | tetragon | tetragon-1.6.1 | 1.6.1 | 29/07 |
| falco | falco | falco-9.1.0 | 0.44.1 | 29/07 |
| monitoring | monitoring | kube-prometheus-stack-87.16.1 | v0.92.1 | 09/11 |
| observability | loki, tempo | loki-7.1.0, tempo-1.24.4 | 3.6.8, 2.9.0 | 29/07 |
| opentelemetry-operator | opentelemetry-operator | 0.120.0 | 0.156.0 | 29/07 |
| argocd | argocd | argo-cd-10.2.1 | v3.4.5 | 03/08 |
| argo-rollouts | argo-rollouts | argo-rollouts-2.41.1 | v1.9.1 | 03/08 |
| velero | velero | velero-12.1.0 | 1.18.1 | 29/07 |
| keycloak | keycloak | keycloakx-7.1.9 | 26.5.5 | 06/04 |
| kafka-ha, redis-ha | kafka-ha, redis-ha | kafka-32.4.3, redis-27.0.15 | 4.0.0, 8.8.0 | 15/07 |
| production | aims | aims-0.3.0 | 1.0.0 | 01/08 |

Cấu hình đáng chú ý:
- Cilium `routingMode: native`, `autoDirectNodeRoutes: true`, `ipv4NativeRoutingCIDR: 10.1.0.0/16`, `cni.exclusive: false`;
- Tetragon `requests.cpu: 2` từ 03/12 (`testbed/k8s/tetragon-cpu-request.yaml`);
- Vault có sidecar xoay audit log (`testbed/k8s/vault/audit-rotate-values.yaml`);
- Prometheus NodePort 32090, Grafana NodePort 32300 (plugin infinity).

---

## 12. Các lệnh đã chạy, từ dựng cụm tới kết quả

### 12.0 Nguồn của các lệnh

| Giai đoạn | Nguồn | Mức chính xác |
|---|---|---|
| Dựng cụm cũ (kubeadm, 04–07/2026) | Không còn log lệnh. `.bash_history` của .234 trong bản sao lưu chỉ giữ 2.000 lệnh cuối, từ giai đoạn tháng 9–10 | Chỉ có thứ tự và lệnh apply ghi trong báo cáo AIMS; lệnh Helm dựng lại từ danh sách release và values đã xuất |
| Deploy AIMS | `AIMS_KUBERNETES_DEPLOYMENT_REPORT.md` mục 5, `Programming/k8s/scripts/deploy-aims-platform.sh` | Lệnh đúng như báo cáo |
| Pulse: build, capture, fit, live, phân tích | Script trong repo (đầu mỗi file ghi cách gọi) và `CONFIG.json` của lượt | Biến môi trường của lượt cuối lấy từ `CONFIG.json` |
| Dataset | Script `scripts/lidds_*` | Đúng như script |
| Cụm mới | [CLUSTER_REBUILD_COMMANDS.md](CLUSTER_REBUILD_COMMANDS.md) | Trích từ log phiên dựng |

Quy ước:
- mọi lệnh nặng trên .234 chạy trong `systemd-run` có `MemoryMax` và `OOMPolicy=continue`;
- mật khẩu lab không ghi ở đây (`<mật khẩu lab>`).

### 12.1 Dựng cụm và nền tảng (cụm cũ)

Thứ tự khuyến nghị và đã dùng (mục 5.2 của báo cáo AIMS):

1. kubeadm và control-plane, containerd, Cilium;
2. Longhorn và StorageClass;
3. Istio base, CNI, istiod, ztunnel, gateway;
4. cert-manager, Vault, ESO;
5. operator CNPG, Redis, Strimzi, RabbitMQ, MinIO;
6. CR dữ liệu và messaging;
7. Kyverno, Gatekeeper, policy runtime;
8. quan sát và runtime security;
9. Helm chart AIMS và Argo Rollouts;
10. Velero và thử backup.

Lệnh Helm tương đương, dựng lại từ release đã xuất. Values thật của từng release nằm trong `cluster-export.tgz` (`helm get values -a`); `<values>` là file đó.

```bash
helm repo add cilium https://helm.cilium.io
helm repo add istio https://istio-release.storage.googleapis.com/charts
helm repo add longhorn https://charts.longhorn.io
helm repo add jetstack https://charts.jetstack.io
helm repo add hashicorp https://helm.releases.hashicorp.com
helm repo add external-secrets https://charts.external-secrets.io
helm repo add cnpg https://cloudnative-pg.github.io/charts
helm repo add redis-operator https://ot-container-kit.github.io/helm-charts/
helm repo add strimzi https://strimzi.io/charts/
helm repo add minio-operator https://operator.min.io
helm repo add kyverno https://kyverno.github.io/kyverno/
helm repo add gatekeeper https://open-policy-agent.github.io/gatekeeper/charts
helm repo add prometheus-community https://prometheus-community.github.io/helm-charts
helm repo add grafana https://grafana.github.io/helm-charts
helm repo add open-telemetry https://open-telemetry.github.io/opentelemetry-helm-charts
helm repo add opensearch https://opensearch-project.github.io/helm-charts/
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm repo add argo https://argoproj.github.io/argo-helm
helm repo add vmware-tanzu https://vmware-tanzu.github.io/helm-charts
helm repo add bitnami https://charts.bitnami.com/bitnami
helm repo add nfs-subdir-external-provisioner https://kubernetes-sigs.github.io/nfs-subdir-external-provisioner/
helm repo update

helm upgrade --install cilium cilium/cilium --version 1.19.6 -n kube-system -f <values>
helm upgrade --install longhorn longhorn/longhorn --version 1.12.0 -n longhorn-system --create-namespace -f <values>
helm upgrade --install nfs-client nfs-subdir-external-provisioner/nfs-subdir-external-provisioner --version 4.0.18 -n nfs-provisioner --create-namespace -f <values>
helm upgrade --install istio-base istio/base --version 1.29.2 -n istio-system --create-namespace -f <values>
helm upgrade --install istiod istio/istiod --version 1.29.2 -n istio-system -f <values>
helm upgrade --install istio-cni istio/cni --version 1.29.2 -n istio-system -f <values>
helm upgrade --install ztunnel istio/ztunnel --version 1.29.2 -n istio-system -f <values>
helm upgrade --install vault hashicorp/vault --version 0.34.0 -n vault --create-namespace -f <values>
helm upgrade --install external-secrets external-secrets/external-secrets --version 2.8.0 -n external-secrets --create-namespace -f <values>
helm upgrade --install cloudnative-pg cnpg/cloudnative-pg --version 0.29.0 -n cnpg-system --create-namespace -f <values>
helm upgrade --install redis-operator redis-operator/redis-operator --version 0.25.0 -n redis-operator --create-namespace -f <values>
helm upgrade --install strimzi strimzi/strimzi-kafka-operator --version 1.1.0 -n strimzi-system --create-namespace -f <values>
helm upgrade --install rabbitmq bitnami/rabbitmq --version 16.0.14 -n rabbitmq --create-namespace -f <values>
helm upgrade --install minio-operator minio-operator/operator --version 7.1.1 -n minio-operator --create-namespace -f <values>
helm upgrade --install kyverno kyverno/kyverno --version 3.8.2 -n kyverno --create-namespace -f <values>
helm upgrade --install gatekeeper gatekeeper/gatekeeper --version 3.23.0 -n gatekeeper-system --create-namespace -f <values>
helm upgrade --install tetragon cilium/tetragon --version 1.6.1 -n kube-system -f <values>
helm upgrade --install falco falcosecurity/falco --version 9.1.0 -n falco --create-namespace -f <values>
helm upgrade --install monitoring prometheus-community/kube-prometheus-stack --version 87.16.1 -n monitoring --create-namespace -f <values>
helm upgrade --install loki grafana/loki --version 7.1.0 -n observability --create-namespace -f <values>
helm upgrade --install tempo grafana/tempo --version 1.24.4 -n observability -f <values>
helm upgrade --install opentelemetry-operator open-telemetry/opentelemetry-operator --version 0.120.0 -n opentelemetry-operator --create-namespace -f <values>
helm upgrade --install opensearch opensearch/opensearch --version 3.7.0 -n opensearch --create-namespace -f <values>
helm upgrade --install argocd argo/argo-cd --version 10.2.1 -n argocd --create-namespace -f <values>
helm upgrade --install argo-rollouts argo/argo-rollouts --version 2.41.1 -n argo-rollouts --create-namespace -f <values>
helm upgrade --install velero vmware-tanzu/velero --version 12.1.0 -n velero --create-namespace -f <values>
```

Nới ổ khi gặp DiskPressure (báo cáo AIMS mục 6.1), sau khi hypervisor tăng `/dev/sda` lên 300 GiB, trên từng node:

```bash
sudo growpart /dev/sda 2 && sudo resize2fs /dev/sda2
```

### 12.2 Deploy AIMS

Lệnh apply chính (mục 5.2 của báo cáo AIMS), từ thư mục gốc repo AIMS:

```bash
kubectl apply --server-side --force-conflicts -f Programming/k8s/platform/00-foundation.yaml
kubectl apply --server-side --force-conflicts -f Programming/k8s/platform/10-data-messaging.yaml
kubectl apply -f Programming/k8s/platform/15-external-secrets.yaml
kubectl apply -f Programming/k8s/platform/20-policy-security.yaml
kubectl apply -f Programming/k8s/platform/21-gatekeeper-constraint.yaml
helm upgrade --install aims Programming/k8s/aims-chart -n production
```

Profile seccomp và AppArmor trên cả ba worker:

```bash
Programming/k8s/scripts/install-node-profiles.sh
```

Kiểm secret đã đồng bộ mà không in giá trị:

```bash
kubectl get clustersecretstore vault
kubectl get externalsecret -A
kubectl -n production get secret aims-runtime -o jsonpath='{.metadata.name}'
```

Kiểm và nghiệm thu:
- `Programming/k8s/scripts/verify-aims.sh`;
- `Programming/k8s/scripts/run-aims-acceptance.sh`;
- `Programming/k8s/scripts/velero-smoke-backup.sh`.

Các manifest nền còn lại trong `Programming/k8s/platform/`:
- `05-rbac.yaml`, `22-supply-chain-policy.yaml`, `25-kube-bench.yaml`;
- `30-observability.yaml`, `40-production-enforcement.yaml`;
- `50-backup.yaml`, `60-backup-schedule.yaml`.

### 12.3 Chuẩn bị Pulse trên cụm

**NFS** (trên master và mỗi worker): mount `10.1.16.233:/sentinel-pulse` vào `/mnt/sentinel-pulse-archive`, dạng automount systemd. Kiểm:

```bash
u=$(systemd-escape --path --suffix=automount /mnt/sentinel-pulse-archive)
sudo systemctl start "$u"; findmnt -T /mnt/sentinel-pulse-archive
```

**Code và môi trường** trên mỗi worker: `/opt/sentinel-pulse` giữ bin, policy, `venv` (resolver) và `runtime-venv` (worker). Gói Python ghim trong `sentinel_pulse/requirements-lock.txt`.

**Resolver** (mỗi worker):

```bash
sudo install -m 0644 sentinel_pulse/systemd/sentinel-pulse-resolver.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now sentinel-pulse-resolver.service
cat /run/sentinel-pulse/allowed-cgroups | wc -l      # số container production trên node
```

**Tetragon policy và tài nguyên:**

```bash
kubectl apply -f sentinel_pulse/k8s/tetragon-rca-runtime-policy.yaml     # runtime + fork
kubectl apply -f sentinel_pulse/k8s/tetragon-rca-flow-policy.yaml
kubectl apply -f testbed/k8s/tetragon-sentinel-pulse-exec-provenance.yaml
kubectl -n kube-system patch ds tetragon --type strategic --patch-file testbed/k8s/tetragon-cpu-request.yaml   # từ 03/12; helm upgrade sau đó sẽ bỏ patch này
```

**Bộ phát tải và giám sát:**

```bash
kubectl apply -f testbed/k8s/aims-sentinel-loadgen.yaml
kubectl apply -f testbed/k8s/production-loadgens.yaml
bash testbed/traffic/set_aims_traffic_regime.sh steady      # đặt tay một chế độ; lượt chạy tự áp theo lịch
kubectl apply -f testbed/k8s/monitoring/sentinel-pulse-alerting.yaml
kubectl apply -f testbed/k8s/monitoring/sentinel-pulse-infinity-datasource.yaml
python3 scripts/ops/build_pulse_dashboard.py --bridge http://10.1.16.234:9478 > testbed/k8s/monitoring/sentinel-pulse-dashboard.json
```

### 12.4 Build và proof probe (mỗi worker)

Cần `clang`, `bpftool`, `libbpf-dev` và BTF của kernel (`/sys/kernel/btf/vmlinux`).

```bash
cd sentinel_pulse/ebpf
make tokens TOKENS_BUILD_DIR=/home/dat/pulse-tokens-prog-bee57bf/build
sudo python3 scripts/token_probe_proof.py --build /home/dat/pulse-tokens-prog-bee57bf/build \
     --proof /home/dat/pulse-tokens-prog-bee57bf/proof --source-commit <commit bee57bf…>
sudo python3 scripts/lineage_probe_proof.py ...          # 8 kiểm tra thẻ dòng dõi trên pod thử
```

Proof của build `pulse-tokens-prog-bee57bf` đạt trên cả 3 worker ngày 24/11 (`notes/WORKLOG.md`). `CONFIG.json` của lượt cuối trỏ tới:
- `/home/dat/pulse-tokens-prog-bee57bf/build/pulse_counter_tokens_loader`;
- `.../build/pulse_counter_tokens.bpf.o`;
- `.../proof`.

### 12.5 Snapshot code của lượt

Sau khi push commit lên `main`, tạo một bản clone của commit đó trên NFS tại `/mnt/sentinel-pulse-archive/runtime-<commit>-<ngày>/source` (lượt cuối: `runtime-da78519-20261128`). Checkout làm việc trên các VM được đồng bộ bằng:

```bash
LAB_SSH_PASSWORD=<mật khẩu lab> bash scripts/sync_cluster_checkouts.sh
```

### 12.6 Capture normal

Trên .234, user `dat`, từ thư mục snapshot. Không đặt `TOKEN_MODELS` thì là capture; `traffic` chỉ chạy bộ sinh tải.

```bash
cd /mnt/sentinel-pulse-archive/runtime-<commit>-<ngày>/source
LAB_SSH_PASSWORD=<mật khẩu lab> RUN=pulse-token-capture-diurnal2-1124 SNAP=$PWD \
  TOKEN_BUILD=/home/dat/pulse-tokens-prog-bee57bf SECONDS_TOTAL=172800 TRAFFIC_PROFILE=diurnal K8S_EVENTS=1 \
  bash scripts/launch_run.sh plan
... bash scripts/launch_run.sh workers
... bash scripts/launch_run.sh traffic
# lệnh vận hành định kỳ chạy song song (exec-identity-v1):
python3 scripts/routine_operations.py --output /mnt/sentinel-pulse-archive/pulse-token-capture-diurnal2-1124/ROUTINE.jsonl \
  --seconds 172800 --seed 20261124
```

Capture 1124 chạy 24/11 18:56 → 26/11 18:56 (+07), diurnal seed 21400. Capture ngày sale dùng `TRAFFIC_PROFILE=sale`.

Nén frame thô để tiết kiệm NFS (đã làm với capture sale ngày 28/11, giữ niêm phong):

```bash
python3 scripts/compress_raw_frames.py ...
```

### 12.7 Fit mô hình

Trên .234, root; mỗi bước là một unit `systemd-run` có giới hạn bộ nhớ, tổng khoảng 9 giờ.

```bash
OUT=/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128 bash scripts/fit_final_models.sh
DRY=1 OUT=... bash scripts/fit_final_models.sh            # in lệnh, không chạy
```

Script:
1. chạy `scripts/analysis/token_branch_fit.py` cho mô hình t3 theo workload (`--top 3 --trim 0.005 --alpha 0.0003 --block 60 --folds 5 --fold-seconds 1800`);
2. chạy cùng script với `--part session --share 0.5` cho mô hình session gộp;
3. chạy với `--by-prog` cho mô hình theo chương trình (B2);
4. tính A6 bằng `scripts/analysis/improvement_round2.py a6`;
5. ghi `SESSION-S1a-A6.json` bằng `scripts/analysis/session_branch_config.py`.

Dữ liệu học:
- capture 1124 (train và validation);
- capture 1121;
- đuôi normal của lượt 1119;
- capture sale 1127.

### 12.8 Đăng ký protocol

Viết `sentinel_pulse/protocol/<tên>.json` (kỳ vọng, định nghĩa chỉ số, code phân tích), commit và push **trước** khi lượt bắt đầu. Lượt cuối: `pulse-live-diurnal-final-v1.json`, đăng ký 28/11 17:14 (+07), lượt bắt đầu 17:23.

### 12.9 Lượt live cuối

Biến môi trường suy ra từ `CONFIG.json` của lượt (945 cặp; tốc độ, PAD, bật–tắt, lệnh quản trị v6, LOTL, event-generator, diurnal):

```bash
cd /mnt/sentinel-pulse-archive/runtime-da78519-20261128/source
LAB_SSH_PASSWORD=<mật khẩu lab> RUN=pulse-live-diurnal-final-1128 SNAP=$PWD \
  TOKEN_BUILD=/home/dat/pulse-tokens-prog-bee57bf \
  TOKEN_MODELS=/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128/token/MODELS.json \
  TOKEN_SESSION=/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128/SESSION-S1a-A6.json \
  SECONDS_TOTAL=180000 ATTACK_RATES=0.1,0.5,1,3,6,12,24 ADMIN_COMMANDS=v6 RANDOM_ORDER=1 LOTL_ATTACK=1 \
  DILUTION_PADS=300 ON_OFF=10 EVENTGEN=/mnt/sentinel-pulse-archive/tools/event-generator-0.13.0-static \
  TRAFFIC_PROFILE=diurnal K8S_EVENTS=1 \
  bash scripts/launch_run.sh all          # plan → workers → rca → bridge → master
```

`launch_run.sh all` làm lần lượt:
- `plan`: `plan_run.py` dựng `CONFIG.json`, biên dịch fixture;
- `workers`: cài unit worker trên 3 node bằng `install_services.py --role worker`;
- `rca`: chờ worker chạy, cài unit `rca-<run>`;
- `bridge`: `scripts/alert_bridge.sh`;
- `master`: unit traffic và campaign.

Theo dõi:
- `STATUS.json` của từng worker trong `/mnt/sentinel-pulse-archive/<run>/workers/<node>/`;
- dashboard Grafana `sentinel-pulse-alerts`;
- trang case ở cổng 9478.

Không chạy job nặng cho tới khi lượt xong.

### 12.10 Phân tích và biên nhận

Trên .234, root:

```bash
RUN=pulse-live-diurnal-final-1128 FIT=/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128 \
  PROTOCOL=sentinel_pulse/protocol/pulse-live-diurnal-final-v1.json \
  PROG=/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128/session-prog \
  bash scripts/analyze_live_run.sh
```

Script:
1. chờ `TERMINAL.json` của 3 worker;
2. để bridge và RCA xả 10 phút;
3. dừng các unit của lượt;
4. chạy song song:
   - `live_results.py`: H0–H10 trên cảnh báo live;
   - `native_stream.py`;
   - `burden_context.py`, `burden_labels.py`;
   - `bridge_delivery.py`, `alert_delivery_latency.py`;
   - `session_stream.py`: S0, S1a, S1a + A6, B2 trên cùng cửa sổ;
   - `rca_coverage.py`, `rca_rank_diff.py`, `rca_tree_quality.py`.

Lượt cuối thực tế chạy chuỗi này dưới unit `final-analysis-1130` (log `chain.log` trong biên nhận). `scripts/analyze_live_run.sh` là bản gom lại cùng các bước. Kết quả chép vào `validation-evidence/results-20261201/pulse-live-diurnal-final-1128/`.

### 12.11 Dataset

```bash
python scripts/lidds_fetch.py <URL chia sẻ> list                       # liệt kê archive LID-DS
python scripts/lidds_fetch.py <URL chia sẻ> get <tên archive>...       # tải
# nghiên cứu thiết kế (RQ2), development:
systemd-run --unit=token-study --uid=dat -p MemoryMax=30G -p OOMPolicy=continue -p Nice=10 \
  env SRC=/var/tmp/lid-ds-2021/source-<sha> bash $SRC/scripts/lidds_token_study_run.sh
# ma trận cross-fit theo kịch bản:
SRC=/var/tmp/lid-ds-2021/source-<sha> bash scripts/lidds_token_crossfit_run.sh
# chấm official một lần theo protocol:
PART=official OUT=.../token-study-official STEPS="cache official" SPEC_FROM=.../q1.json bash scripts/lidds_token_study_run.sh
# LID-DS 2019 development và chấm một lần 70 %:
bash scripts/lidds2019_dev_run.sh
bash scripts/lidds2019_amendment1_run.sh
systemd-run --unit lidds2019-v2 -p MemoryMax=24G -p OOMPolicy=continue --uid=dat --gid=dat \
  env SRC=/home/dat/eBPF-project bash /home/dat/eBPF-project/scripts/lidds2019_token_run.sh
```

Chấm trên dataset dùng `scripts/analysis/lidds_token_lm.py` (mô hình) và `scripts/analysis/lidds_scoring.py` (nhãn và chỉ số).

### 12.12 Đo chi phí

```bash
# microbenchmark probe trên một worker, khi không có lượt chạy:
BENCH=.../syscall_bench LOADER=.../pulse_counter_tokens_loader OBJECT=.../pulse_counter_tokens.bpf.o \
  OUT=/var/tmp/overhead-ab/<node>.jsonl ROUNDS=5 bash scripts/overhead_ab.sh
python3 scripts/analysis/overhead_ab.py ...
# sức chứa map:
sudo python3 scripts/map_capacity_test.py --build <thư mục build> --out <thư mục kết quả> --levels 50000,100000,200000,300000,400000   # tải từ testbed/bench/gram_stress.c
# chi phí trên request của ứng dụng:
python3 scripts/app_overhead_ab.py ...
# chi phí toàn bộ worker theo mức tải (load-cost-v1):
LAB_SSH_PASSWORD=<mật khẩu lab> bash scripts/load_cost_run.sh all     # config → install → levels → cleanup
python3 scripts/analysis/load_cost.py ...
```

### 12.13 Kiểm số, test và tài liệu

```bash
python3 scripts/audit/headline_numbers.py --markdown docs/AUDIT.md
uv run --with pytest --with numpy --with scikit-learn --with scipy python -m pytest -q tests
cd thesis && tectonic main.tex            # đồ án
cd paper/latex && tectonic paper.tex      # bài báo USENIX Security '27
```

---

## 13. Cụm mới: việc cần làm trước khi chạy Pulse (chưa cập nhật)

1. **Sửa IP và hostname worker trong code**:
   `sentinel_pulse/pipeline/plan_run.py` (`WORKERS`), `scripts/launch_run.sh` (danh sách node), `scripts/app_overhead_ab.py`
   (`NODE_NAMES`), `scripts/ssh_lab.py`, `scripts/alert_bridge.sh`, `scripts/load_cost_run.sh`, `scripts/sync_cluster_checkouts.sh`,
   `scripts/ops/build_pulse_dashboard.py`, `testbed/k8s/monitoring/sentinel-pulse-alerting.yaml`,
   `testbed/k8s/monitoring/sentinel-pulse-infinity-datasource.yaml`. Kiểm bằng `rg '10\.1\.16\.|k8s-worker' sentinel_pulse scripts testbed`.
2. **Build và proof probe trên kernel 7.0** (`sentinel_pulse/ebpf/`), trên cả 3 worker.
3. **Cài Tetragon** và áp `sentinel_pulse/k8s/` (TracingPolicy RCA), `testbed/k8s/tetragon-sentinel-pulse-exec-provenance.yaml`,
   `testbed/k8s/tetragon-cpu-request.yaml`.
4. **Mount NFS** `10.1.16.233:/sentinel-pulse` vào `/mnt/sentinel-pulse-archive` trên master và 3 worker; cài resolver
   (`sentinel-pulse-resolver.service`) trên worker.
5. **Áp dashboard và luật cảnh báo Pulse** (`testbed/k8s/monitoring/`) vào kube-prometheus-stack mới; các bộ phát tải
   (`testbed/k8s/aims-sentinel-loadgen.yaml`, `testbed/k8s/production-loadgens.yaml`).
6. **Nới ổ worker** nếu chạy lượt dài có decision local.
7. **Học lại mô hình:** kernel, phiên bản nền tảng và ứng dụng đều khác, nên mô hình 1128 không dùng được. Thu normal ≥ 24 giờ (profile
   diurnal), `scripts/analysis/token_branch_fit.py`, rồi một lượt live đăng ký trước. Kết quả của cụm mới là một môi trường thứ hai, không
   thay số của cụm cũ.

Thứ tự dựng nền tảng AIMS (khi cần dựng lại lần nữa): `AIMS_KUBERNETES_DEPLOYMENT_REPORT.md` mục 5.2 trong repo
`https://github.com/tndat-dev/An-Internet-Media-Store`, và báo cáo dựng lại 06/12.

## 14. Dữ liệu và bản sao lưu

- **NFS `.233`** (`/srv/nfs/sentinel-pulse`, 378 GiB) giữ dữ liệu của cụm cũ: lượt cuối 1128, fit 1128, các lượt thu 1119/1121/1124/1127, các
  lượt sau 1128 (`pulse-live-b3-audit-1201`, `pulse-live-rca-ring-1202`, `pulse-live-rca-stream-1203`, `pulse-rca-rehearsal-1203`,
  `falco-logs-1203`), snapshot `runtime-*` của chúng, `pulse-live-v7-fit-1118`, `pulse-next-run-model`, `tools` (event-generator),
  `references`. Từ 06/12 cùng NFS này còn chứa PVC của AIMS trên cụm mới, nên không xoá hay dời thư mục dữ liệu cũ.
- **Bản sao lưu cụm cũ trên host** `/home/tndat/lab-backup-20261204/` (1,7 GB, ngoài repo):

| File | Nội dung |
|---|---|
| `k8s-master-234/cluster-export.tgz` | Helm (values, manifest, lịch sử của 34 release, danh sách repo), 274 loại tài nguyên k8s dạng YAML, secret tách riêng, danh sách node, pod, image |
| `k8s-master-234/etcd-snapshot-and-pki.tgz` | Snapshot etcd 04/12, `/etc/kubernetes/pki`, `admin.conf`, các bản sao lưu cụm cũ |
| `k8s-master-234/home-dat.tgz` | Home của .234 (gồm repo AIMS và `aims-deploy-20260729`), không có venv và cache |
| `k8s-master-234/var-tmp-outputs.tgz` | Kết quả phân tích trong `/var/tmp` của .234, CB-DS |
| `k8s-master-234/var-tmp-exploit-scripts.tgz` | 12 script và log verify-exploit cũ |
| `aims-data/aims-postgres-cnpg-pg_dumpall.sql.gz` | Dump toàn bộ PostgreSQL của AIMS (đã dùng để khôi phục trên cụm mới) |
| `nodes/etc-10.1.16.23x.tgz`, `nodes/info-10.1.16.23x.txt` | fstab, netplan, unit systemd, cấu hình kubelet và containerd, static pod; uname, lsblk, df của từng node cũ |
| `worker-23x/pulse-and-home.tgz` | `/opt/sentinel-pulse` (không venv), `sentinel-pulse-deploy`, `sentinel-pulse-stage`, probe `pulse-tokens-prog-bee57bf` (build cho 6.8), `aims-backend-prod-sim.tar` |

- **Không sao lưu:** LID-DS 2021/2019 (công khai, phải tải lại để chạy lại), các bản Velero trong MinIO và `/srv/longhorn-backup` (sao lưu
  của chính cụm cũ), venv.
- **Đường lab → host qua VPN** đo được khoảng 1 MB/s (200 MB trong 191 s, 04/12), nên dataset để lại trên `.233`. Mô hình, CONFIG và
  snapshot runtime (khoảng 1 GB) nên được chép về host làm bản dự phòng.
- Mọi số của đồ án vẫn kiểm được từ repo (`scripts/audit/headline_numbers.py`); tính lại từ dữ liệu thô hay học lại mô hình thì cần `.233`.

---

## 15. Cấu trúc repo

```
sentinel_pulse/        mã nguồn
  ebpf/                probe (pulse_counter.bpf.c, pulse_tokens.bpf.h), loader, Makefile, fixture seccomp
  collector/           resolver cgroup, đọc frame token
  detector/            mô hình token (token_model.py)
  pipeline/            planner (plan_run.py), worker (live_worker.py), cài unit (install_services.py), lịch tải
  attack/              campaign
  rca/                 dịch vụ RCA
  ops/                 alert bridge, hai mức cảnh báo, trang case
  lidds/               chuyển đổi LID-DS
  protocol/            protocol đăng ký trước (JSON) và amendment
  k8s/, systemd/       policy Tetragon, unit resolver
scripts/               job chạy trên cụm (*.sh, *.py), analysis/ (phân tích trên dữ liệu và biên nhận), audit/, ops/
validation-evidence/   biên nhận theo ngày (không sửa file đã niêm phong); REMOVED_CODE.md ghi code đã gỡ
testbed/               bộ phát tải, chế độ tải, policy Tetragon, fixture tấn công, microbenchmark, monitoring
tests/                 pytest
thesis/                đồ án LaTeX (cd thesis && tectonic main.tex)
paper/                 bài báo USENIX Security '27 (paper/latex)
docs/                  kiến trúc draw.io, báo cáo và slide từng buổi họp, AUDIT.md, tài liệu này, lệnh dựng cụm mới
notes/                 STATE.md (trạng thái), WORKLOG.md (nhật ký), CODE_READING_GUIDE.md (đọc code theo một syscall)
references/            danh mục và bản PDF bài báo
```

Đọc tiếp, theo thứ tự cho người mới:
1. tài liệu này;
2. `thesis/main.pdf` (chương 4–6);
3. `notes/CODE_READING_GUIDE.md`;
4. `sentinel_pulse/README.md`;
5. README biên nhận của lượt cuối;
6. `notes/STATE.md`.
