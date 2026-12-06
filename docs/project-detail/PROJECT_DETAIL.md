Hệ thống cuối, kết quả cuối, cụm hiện tại và các lệnh để dựng lại toàn bộ. Nội dung gồm:

- **Phần I. Tổng quan cho người mới:**
  - bài toán, mục đích và mọi khái niệm dùng trong đồ án;
  - ý tưởng lấy từ bài báo nào, và phần nào là của đồ án;
  - kiến trúc và mô hình, chi tiết tới công thức;
  - kết quả và giới hạn của hệ thống cuối.
- **Phần II. Toàn văn đồ án:** tóm tắt, từ viết tắt và tám chương, chuyển từ bản LaTeX (`thesis/chapters/*.tex`).
- **Phần III. Bài báo USENIX Security \'27:** phần riêng của bài báo so với đồ án.
- **Phần IV. Mã nguồn:**
  - bản đồ mã nguồn (`sentinel_pulse/README.md`);
  - hướng dẫn đọc code tới từng hàm (`notes/CODE_READING_GUIDE.md`).
- **Phần V. Cụm, lệnh và dữ liệu:**
  - cụm hiện tại và các công nghệ chạy AIMS;
  - các lệnh, theo thứ tự: dựng cụm → cài từng công nghệ → kiểm tra → chạy Pulse → lấy kết quả;
  - dữ liệu, bản sao lưu và cấu trúc repo.
- **Phụ lục:**
  - biên nhận của lượt live cuối;
  - trạng thái và các quyết định đang áp dụng.

Người mới nên đọc theo thứ tự: Phần I → Phần II (chương 4--6) → Phần IV → các phần còn lại.

**Nguồn.** Mọi con số lấy từ biên nhận trong `validation-evidence/` hoặc từ bản LaTeX của đồ án. Mỗi mục ghi file nguồn để kiểm lại. Kết quả của hệ thống được đo trên cụm cũ, nay đã xoá (04/12/2026). Cụm hiện tại dựng ngày 05--06/12 và khôi phục nền tảng ngày 06/12 (Phần V).

**Bí mật.** Mật khẩu, token và khoá không ghi trong tài liệu này. Lệnh cần mật khẩu ghi `<mật khẩu lab>`.


# Phần I. Tổng quan cho người mới {#phần-i-tổng-quan-cho-người-mới}

## 1. Bài toán, mục đích và câu hỏi nghiên cứu {#1-bài-toán-mục-đích-và-câu-hỏi-nghiên-cứu}

### 1.1 Bối cảnh {#11-bối-cảnh}

Kubernetes chạy container của nhiều ứng dụng trên cùng một kernel Linux. Một container bị chiếm quyền có thể dò kernel, đổi namespace, chạy binary lạ, hay theo dõi process khác. Một exploit đi qua ứng dụng có thể đọc file ngoài thư mục quen hoặc ghi dữ liệu bất thường. Mọi hành vi đó phải đi qua **syscall**, nên syscall là điểm quan sát chung cho tấn công ở tầng process (`thesis/chapters/introduction.tex`).

Hiện có hai hướng giám sát:

  Hướng                             Cách làm                                Mạnh                          Yếu
  --------------------------------- --------------------------------------- ----------------------------- ---------------------------------------------------
  Luật runtime (Falco, Tetragon)    So sự kiện với mẫu đã viết sẵn          Nhanh, dễ giải thích          Chỉ bắt hành vi mà người viết luật đã lường trước
  Phát hiện bất thường từ syscall   Học hành vi bình thường, báo khi lệch   Bắt cả hành vi chưa có luật   Nhiều báo nhầm; ít được đo khi vận hành thật

Hướng thứ hai có từ năm 1996 (Forrest và cộng sự). Đồ án chỉ ra ba khoảng trống khi đưa hướng này vào vận hành:

1.  **Phần lớn công trình đánh giá offline**, trên trace ghi sẵn có đủ tham số. Chưa biết mô hình còn đúng không khi chỉ có thông tin mà một probe chi phí thấp thu được trên cụm, và chưa ai đo độ trễ từ kernel tới người nhận cảnh báo.
2.  **Hiếm công trình đo gánh cảnh báo** trên tải thật kéo dài nhiều giờ. Gánh này mới quyết định người vận hành có dùng hệ thống hay không.
3.  **Gần như không có đối chứng là một process vô hại mới** chạy cùng đường exec với tấn công. Thiếu nó, không biết detector bắt ác ý hay chỉ bắt sự mới lạ.

### 1.2 Mục đích {#12-mục-đích}

Xây và đánh giá live một hệ thống phát hiện bất thường runtime cho container, gọi là **Sentinel Pulse**:

- thu syscall bằng eBPF;
- học hành vi bình thường của từng workload bằng một mô hình ngôn ngữ trên token syscall, **chỉ từ dữ liệu bình thường**, không dùng nhãn tấn công, để bắt được cả tấn công chưa biết;
- báo đủ nhanh để người vận hành kịp phản ứng.

Hệ thống chạy ở **chế độ shadow**: chỉ cảnh báo và dựng bằng chứng, không tự cách ly pod.

### 1.3 Bốn kỳ vọng, đặt trước mọi lượt đánh giá {#13-bốn-kỳ-vọng-đặt-trước-mọi-lượt-đánh-giá}

  Kỳ vọng                                Ngưỡng                            Vì sao đo
  -------------------------------------- --------------------------------- -------------------------------------------
  Recall                                 ≥ 95 %                            Bắt được gần hết tấn công
  Precision                              ≥ 95 %                            Phần lớn cảnh báo là thật
  Tỉ lệ control idle bị báo (trên cụm)   ≤ 5 %                             Container không làm gì thì không được báo
  p95 độ trễ kernel → cảnh báo           \< 2 s ưu tiên, ≤ 3 s chấp nhận   Kịp phản ứng (mục tiêu của chủ đồ án)

Đồ án còn báo kèm hai đại lượng, càng thấp càng tốt:

- **gánh cảnh báo** trên normal, ngân sách tham chiếu 0,1 đợt/replica-giờ;
- **tỉ lệ process vô hại mới bị gắn cờ**.

### 1.4 Sáu câu hỏi nghiên cứu {#14-sáu-câu-hỏi-nghiên-cứu}

  RQ    Câu hỏi                                                                                                                                                  Trả lời ở
  ----- -------------------------------------------------------------------------------------------------------------------------------------------------------- -----------
  RQ1   Mô hình học từ normal, chỉ dùng thông tin probe eBPF thu được, có bắt được exploit thật của dataset công khai với recall và precision trên 95 % không?   mục 9.1
  RQ2   Lựa chọn thiết kế nào mang kết quả (loại thông tin, syscall có hook, tham số, cách đặt ngưỡng)? Mô hình có hơn một luật đếm chuỗi chưa thấy không?       mục 9.2
  RQ3   Trên cụm thật, mô hình có đạt bốn kỳ vọng không, gánh cảnh báo bao nhiêu?                                                                                mục 9.3
  RQ4   Mô hình tách được tấn công khỏi một process vô hại mới đến đâu?                                                                                          mục 9.4
  RQ5   Probe và worker tốn bao nhiêu?                                                                                                                           mục 9.5
  RQ6   Cảnh báo tới người nhận nhanh đến đâu; RCA có chỉ ra process gây cảnh báo không?                                                                         mục 9.6

## 2. Khái niệm cơ bản {#2-khái-niệm-cơ-bản}

Mỗi khái niệm có: nghĩa, vì sao cần, và nằm ở đâu trong code hoặc dữ liệu.

### 2.1 Kernel và eBPF {#21-kernel-và-ebpf}

  Khái niệm                                     Giải thích
  --------------------------------------------- --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
  **Syscall** (lời gọi hệ thống)                Cách process nhờ kernel làm việc: mở file (`openat`), đọc (`read`), tạo process (`clone`, `execve`), đổi namespace (`setns`), kết nối mạng (`connect`). Kernel 6.8 x86-64 của cụm cũ có 373 ID syscall. Một ứng dụng ổn định chỉ dùng một phần nhỏ, theo những chuỗi lặp lại.
  **eBPF**                                      Cơ chế nạp chương trình nhỏ vào kernel đang chạy. **Verifier** của kernel kiểm trước rằng chương trình kết thúc và chỉ truy cập bộ nhớ hợp lệ. Chương trình gắn vào một điểm móc (hook) và ghi kết quả vào **map** (bảng khoá--giá trị mà user space đọc được). eBPF không có số thực dấu phẩy động, nên mọi phép tính xác suất của Pulse nằm ở user space.
  **Raw tracepoint `sys_enter` / `sys_exit`**   Hai hook chạy trước và sau **mọi** syscall của node. Ở `sys_exit` có giá trị trả về (mã lỗi, số byte). Vì chạy cho mọi syscall, container không được theo dõi cũng trả một phần chi phí.
  **BTF, CO-RE**                                Thông tin kiểu của kernel. Nhờ nó, probe đọc được `struct file` và cây dentry mà không phải biên dịch lại cho từng kernel. `vmlinux.h` sinh từ `/sys/kernel/btf/vmlinux` lúc build.
  **cgroup**                                    Nhóm tài nguyên của kernel. Mỗi container có một cgroup riêng, nên ID cgroup xác định duy nhất container trên node. Probe lọc theo ID này.
  **Probe**                                     Phần eBPF của Pulse (`sentinel_pulse/ebpf/pulse_counter.bpf.c`, `pulse_tokens.bpf.h`). Biến mỗi syscall của container được theo dõi thành một token 32 bit và đếm 4-gram theo thread. Có bốn chương trình BPF: `raw_tp/sys_enter`, `raw_tp/sys_exit`, `fexit/__seccomp_filter`, `raw_tp/sched_process_fork`.
  **Loader**                                    Chương trình C ở user space (`pulse_counter_loader.c`). Nó attach probe, nạp allow-list cgroup vào map `pulse_cgroups` (đọc file mỗi 500 ms), và mỗi 0,5 s rút các cửa sổ đã đóng khỏi map thành một dòng JSON (frame).
  **Build probe**                               Một thư mục chứa object eBPF, loader, fixture và benchmark, tạo bằng `make tokens`. Tên build mang commit, ví dụ `pulse-tokens-prog-bee57bf` của lượt cuối.
  **Proof probe**                               Bằng chứng rằng một build chạy đúng **trên đúng kernel đó**. Script `scripts/token_probe_proof.py` chạy một fixture trong cgroup cô lập rồi kiểm: mỗi syscall cho đúng một token, token mẫu đúng giá trị mong đợi, đường seccomp đúng, không rơi sự kiện. `scripts/lineage_probe_proof.py` kiểm thẻ dòng dõi (8 kiểm tra trên pod thật). Proof ghi SHA-256 của object, loader và phiên bản kernel. **Worker từ chối chạy** nếu kernel, object hay proof không khớp. Vì vậy đổi kernel (cụm mới chạy 7.0) là phải build và proof lại.
  **Resolver**                                  Unit `sentinel-pulse-resolver.service` trên mỗi worker (`sentinel_pulse/collector/cgroup_resolver.py`). Cứ 15 s nó hỏi container runtime (`crictl`), không cần quyền Kubernetes API, để biết pod nào của namespace `production` đang chạy trên node. Nó ghi hai file: allow-list cgroup (`/run/sentinel-pulse/allowed-cgroups`) và metadata cgroup → pod, container, workload (`/run/sentinel-pulse/cgroups.json`). Pod tạo tải, runner tấn công và chính Pulse bị loại.

### 2.2 Kubernetes và công cụ quanh nó {#22-kubernetes-và-công-cụ-quanh-nó}

  Khái niệm                               Giải thích
  --------------------------------------- ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
  **Pod, controller, replica**            Pod là đơn vị chạy (một hoặc vài container). Controller (Deployment, StatefulSet, Argo Rollout) tạo nhiều pod giống nhau gọi là **replica**, trải trên nhiều node.
  **Workload**                            Cặp (controller, tên container), ví dụ `production/aims-redis:aims-redis`. Các replica cùng image và code, nên Pulse học **một mô hình cho mỗi workload**, dùng chung cho mọi replica. Cụm cũ có 21 workload trong `production`.
  **Namespace `production`**              Nơi chạy ứng dụng AIMS. Đây là phạm vi được bảo vệ. Pod hạ tầng, pod tạo tải và master không được chấm điểm.
  **`kubectl exec`**                      Lệnh chạy một process mới bên trong container đang chạy. Mọi tấn công, lệnh quản trị và binary vô hại của campaign đi vào container qua đường này.
  **Tetragon**                            Công cụ an ninh runtime dựa trên eBPF của dự án Cilium. Pulse dùng nó làm **nguồn sự kiện cho RCA** (exec, fork, file, mạng), không dùng để phát hiện.
  **Falco**                               Công cụ phát hiện bằng luật trên luồng syscall. Đồ án dùng bộ **event-generator** của Falco làm một loại tấn công mô phỏng độc lập.
  **Prometheus, Alertmanager, Grafana**   Prometheus thu metric. Alertmanager nhận cảnh báo và chuyển cho người trực. Grafana vẽ dashboard. Pulse **đẩy thẳng** cảnh báo vào Alertmanager (API v2), không chờ Prometheus kéo theo chu kỳ, vì chu kỳ kéo thêm tới hàng chục giây.

### 2.3 Mô hình {#23-mô-hình}

  Khái niệm                          Giải thích
  ---------------------------------- -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
  **Token**                          Một lần syscall đã mã hoá, theo thứ tự ưu tiên của bảng chữ `select1f`: (1) **mã lỗi**, nếu syscall nằm trong 27 syscall được giữ mã lỗi và trả về lỗi, ví dụ `openat!2` (ENOENT); (2) **mở file thành công**: `tên:chế độ:thư mục đầu`, ví dụ `openat:r:/etc`; (3) **đọc ghi thành công**: `tên#b` với b = min(15, ⌊log₂ số byte⌋), ví dụ `read#12` cho 4.096 byte; (4) **còn lại**: chỉ tên, ví dụ `getpid`. Trong kernel, token là số 32 bit: số syscall ở bit 23--31, loại token ở bit 21--22, chi tiết ở các bit còn lại; thư mục đầu được băm FNV-1a.
  **Bảng chữ `probe1f`**             Mô phỏng trên dataset đúng thứ tự token mà probe phát. Syscall không cần giá trị trả về phát token lúc **vào**, nên token của lời gọi chặn lâu (ví dụ `epoll_wait`) đến sớm hơn. Cho cùng kết quả với `select1f` trên development.
  **4-gram**                         Chuỗi 4 token liên tiếp **của cùng một thread**. Mỗi thread giữ 4 token gần nhất. Lịch sử không bị cắt ở biên cửa sổ.
  **Cửa sổ**                         0,5 s. Kernel đếm số lần mỗi (cgroup, cửa sổ, 4-gram) xuất hiện. Mỗi cửa sổ của một container được chấm một điểm.
  **Mô hình ngôn ngữ n-gram**        Ước lượng xác suất token tiếp theo khi biết 3 token trước nó (\`P(t_i
  **Làm mượt Witten--Bell**          Dành một phần xác suất cho điều chưa thấy, theo số token **khác nhau** từng theo sau một ngữ cảnh. Nhờ vậy một 4-gram chưa thấy nhưng gồm các bước quen vẫn có xác suất vừa phải, còn 4-gram có token lạ thì xác suất rất nhỏ.
  **Độ bất ngờ**                     `−ln P`. Sự kiện càng khó xảy ra dưới mô hình normal thì càng bất ngờ.
  **Điểm cửa sổ (top-K)**            Trung bình K độ bất ngờ lớn nhất trong cửa sổ. Lấy các giá trị lớn nhất để vài sự kiện lạ không bị loãng giữa hàng nghìn sự kiện quen; lấy nhiều hơn 1 để một sự kiện hiếm đơn lẻ không đủ làm báo. Hệ thống cuối dùng K = 3.
  **Khối cực đại**                   Đơn vị normal để đặt ngưỡng: một bản ghi trên dataset, một khối 60 s của một container trên cụm. Lấy điểm cửa sổ lớn nhất của mỗi khối.
  **Phân bố Gumbel, α′**             Mô tả phân bố của các cực đại. Ngưỡng τ là mức mà một khối normal chỉ vượt với xác suất α′. Kiểm định bác giả thiết Gumbel trên cả dataset lẫn cụm, nên α′ là **núm chỉnh**, không phải tỉ lệ báo nhầm được bảo đảm.
  **Cross-fit, điểm giữ ra**         Nếu chấm normal bằng chính mô hình đã học nó, điểm thấp hơn thực tế và ngưỡng sẽ quá thấp. Vì vậy dữ liệu học chia 5 phần: mỗi phần được chấm bằng mô hình học từ 4 phần còn lại. Trên cụm, mỗi phần là các đoạn 30 phút liền nhau. Mô hình dùng thật học trên toàn bộ dữ liệu.
  **Trim**                           Bỏ 0,5 % cực đại cao nhất trước khi khớp Gumbel, vì vài khối giữ ra có sự kiện hiếm thật làm phình phân bố.
  **v5, t3**                         Hai cấu hình tham số. **v5**: top 10, bỏ 1 %, α′ = 0,00018 (protocol `lidds-ml-v5`). **t3** (hệ thống cuối): top 3, bỏ 0,5 %, α′ = 0,0003, chọn ở amendment 1 của `lidds2019-development-v1`.
  **Native / session**               Hai luồng process trong một container. **Native**: cây process của chính workload. **Session**: process vào qua runtime exec (`kubectl exec`) và mọi process con của nó.
  **Thẻ dòng dõi**                   Probe gắn thẻ native hoặc session cho mỗi thread, chép từ cha sang con lúc fork. Nhờ đó cửa sổ được tách thành hai phần ngay trong kernel.
  **Danh tính chương trình**         Từ lượt cuối, khi một thread của luồng session `execve` thành công, probe băm tên lệnh (15 ký tự) và thread con thừa hưởng nó. Cảnh báo session vì vậy ghi được tên chương trình có sự kiện bất ngờ nhất.
  **S1a**                            Hệ thống của đường cảnh báo cuối. Phần native được chấm bằng mô hình t3 của workload; phần session bằng **một mô hình session gộp** cho mọi workload, ở α′ = 0,00015. Một trong hai vượt ngưỡng là báo.
  **A6**                             Mỗi workload có α′ riêng, bằng α′ × min(1, mức vượt gộp / mức vượt của workload), tức chỉ hạ mức báo cho workload ồn.
  **S0, B2**                         Hai hệ đối chứng chấm offline. **S0**: t3 chấm cả cửa sổ, không tách luồng. **B2**: mỗi chương trình trong phiên exec có mô hình session riêng. Không hệ nào nằm trên đường cảnh báo.
  **Mô hình đếm (cây và support)**   Phiên bản đầu của Pulse: vector số lần gọi từng syscall mỗi 0,5 s, chấm bằng rừng ExtraTrees và một nhánh \"support\". Đã thay hẳn bằng mô hình token (mục 9.2).

### 2.4 Lượt chạy và dữ liệu {#24-lượt-chạy-và-dữ-liệu}

  Khái niệm                               Giải thích
  --------------------------------------- ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
  **Normal**                              Dữ liệu khi cụm chạy bình thường, không có tấn công. Mô hình chỉ học từ normal.
  **Capture (lượt thu normal)**           Một lượt chạy probe và worker **không có mô hình** và không có campaign, chỉ có tải normal; nó ghi token để học. `scripts/launch_run.sh` không có `TOKEN_MODELS` là capture. Ví dụ `pulse-token-capture-diurnal2-1124` (2 ngày theo giờ, có lệnh vận hành định kỳ).
  **Fit**                                 Bước học mô hình từ một hoặc nhiều capture: `scripts/analysis/token_branch_fit.py`, gói trong `scripts/fit_final_models.sh`. Kết quả là `MODELS.json` (đường dẫn, SHA-256, ngưỡng từng workload) và `SESSION-S1a-A6.json`. Ví dụ `pulse-live-burst-fit-1128`.
  **Lượt live**                           Một lượt chạy có mô hình đã khoá, cảnh báo thật đi tới Alertmanager, và campaign tấn công. Kéo dài 24--50 giờ. Ví dụ `pulse-live-diurnal-final-1128`.
  **Blind**                               Lượt live không dùng để chỉnh gì. Mô hình và ngưỡng khoá trước khi lượt bắt đầu, không đổi trong lượt.
  **Snapshot runtime**                    Bản sao code của một commit đã push, đặt trên NFS ở `runtime-<commit>-<ngày>/source`. Lượt chạy chạy từ snapshot, không chạy từ checkout git, nên code của lượt không đổi được giữa chừng.
  **`CONFIG.json`**                       Cấu hình bất biến của một lượt, do `sentinel_pulse/pipeline/plan_run.py` dựng. Chứa hash của mô hình, probe, proof và fixture, lịch tải, lịch trial đã xáo bằng seed, cấu hình từng worker.
  **Segment**                             Dữ liệu của worker được cắt thành đoạn 30 phút, mỗi đoạn được **niêm phong** bằng SHA-256 khi đóng.
  **`decisions.jsonl`, `tokens.jsonl`**   Quyết định của từng cửa sổ (điểm, ngưỡng, luồng gây báo, tên chương trình), và cửa sổ token để học hoặc phân tích lại.
  **Pha chọn**                            90 phút đầu của mỗi lượt live: tải normal chạy qua mọi chế độ, baseline binary của RCA được dựng rồi đóng băng. Tấn công chỉ bắt đầu sau mốc này 120 s (`attack_not_before`).
  **Đuôi normal**                         Đoạn cuối lượt live không còn campaign. Gánh cảnh báo được đo trên đoạn này.

### 2.5 Tải normal: chế độ tải và diurnal {#25-tải-normal-chế-độ-tải-và-diurnal}

Tải normal do bốn Deployment phát trong `production` (`testbed/k8s/aims-sentinel-loadgen.yaml`):

  Deployment                           Vai trò
  ------------------------------------ ----------------------------------------------------------------------------------------------------------------
  `aims-sentinel-loadgen`              Lưu lượng đông--tây giữa các service
  `aims-sentinel-ingress-loadgen`      Request từ ngoài vào qua Istio ingress và frontend. Pod này đứng ngoài ambient mesh để giống client bên ngoài.
  `aims-sentinel-readmix-loadgen`      Request chỉ đọc với hỗn hợp khác. Chỉ bật ở `toolmix` và `burst`, để biết chính xác lúc phân phối tải đổi.
  `aims-sentinel-dependency-loadgen`   Lưu lượng an toàn tới các thành phần dữ liệu (không ghi DB, không publish, không upload)

`testbed/k8s/production-loadgens.yaml` có thêm `loadgen`, `redis-loadgen` và `postgres-loadgen`.

**Chế độ tải** (`testbed/traffic/set_aims_traffic_regime.sh <chế độ>`) đổi số replica và nhịp của bộ phát tải:

  Chế độ       Replica (base / readmix / dependency)   Nghỉ giữa vòng   Nhịp ingress / frontend   Ý nghĩa
  ------------ --------------------------------------- ---------------- ------------------------- ------------------------------------------------
  `night`      1 / 0 / 1                               4 s              1,00 / 1,20 s             Đêm vắng, chỉ vài người dùng và job nền
  `recovery`   1 / 0 / 1                               2 s              0,44 / 0,40 s             Tải đang tăng hoặc giảm
  `steady`     1 / 0 / 1                               1 s              0,22 / 0,30 s             Tải ổn định
  `toolmix`    2 / 4 / 2                               1 s              0,22 / 0,30 s             Giờ hành chính: công cụ báo cáo, bảo trì
  `peak`       4 / 2 / 3                               0,25 s           0,08 / 0,12 s             Cao điểm kéo dài
  `burst`      6 / 2 / 3                               0 s              0,04 / 0,06 s             Đợt dồn ngắn (đăng nhập đồng loạt, flash sale)
  `idle`       0 / 0 / 0                                                                          Không tải (chỉ dùng thử)

**Diurnal** (\"theo giờ trong ngày\", protocol `load-diurnal-v1`, code `sentinel_pulse/pipeline/traffic_profile.py`) đặt các chế độ theo giờ Việt Nam như một cửa hàng thật:

  Giờ     Chế độ                                   Giờ     Chế độ
  ------- ------------------------------------- -- ------- --------------------------------
  00:00   night                                    11:30   peak (trưa)
  02:00   toolmix (bảo trì đêm, 30 phút)           13:00   steady
  02:30   night                                    14:30   toolmix (báo cáo chiều, 1 giờ)
  05:30   recovery                                 15:30   steady
  07:00   steady                                   19:00   peak (cao điểm tối)
  08:00   peak (cao điểm sáng)                     20:00   burst (flash sale, 15 phút)
  08:30   burst (đăng nhập đầu ngày, 10 phút)      20:15   peak
  08:40   peak                                     21:30   recovery
  10:00   toolmix (giờ hành chính)                 23:00   night

- Mỗi ranh giới trừ 00:00 lệch ngẫu nhiên tới ±10 phút mỗi ngày, theo seed ghi trong `CONFIG.json`, nên hai ngày của cùng lượt không giống hệt nhau.
- **Vì sao cần.** Mọi lượt trước 21/11 chỉ chạy năm chế độ trong 90 phút đầu rồi giữ `steady` tới hết, nên mô hình được học và đo gần như trên một chế độ tải. Diurnal buộc mô hình học và được đo trên mọi chế độ, và kết quả được báo theo từng chế độ.
- Lượt dùng diurnal phải dài ít nhất 24 giờ.
- **Hồ sơ \"ngày sale\"** (`TRAFFIC_PROFILE=sale`) có 12 đợt burst 10--15 phút. Nó dùng cho capture `pulse-token-capture-sale-1127` (8 giờ) và hai lượt kiểm RCA, để mô hình thấy đủ dữ liệu burst.

**Lệnh vận hành định kỳ** (`scripts/routine_operations.py`, protocol `exec-identity-v1`): trong capture 1124, khoảng mỗi 10 phút một lệnh trong tập `find`, `grep`, `sleep`, `stat`, `wc` chạy qua `kubectl exec` ở một container ngẫu nhiên, như người vận hành kiểm tra định kỳ.

### 2.6 Campaign và trial {#26-campaign-và-trial}

  Khái niệm                        Giải thích
  -------------------------------- ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
  **Campaign**                     Chương trình chạy trên master (`sentinel_pulse/attack/campaign.py`) thực hiện lịch trial của `CONFIG.json` trên pod thật. Nó ghi mỗi khoảng thời gian cùng nhãn vào `INTERVALS.jsonl`, và **không đọc quyết định của detector**, nên không thể chỉnh theo kết quả.
  **Trial (cặp trial)**            Một lần thử nhắm một replica. Gồm các đoạn 15 s nối tiếp trên cùng container: control idle, rồi các bước khác theo thứ tự xáo bằng seed.
  **Control idle**                 15 s (lượt thứ tư trở đi 17 s) **không làm gì** trên container của trial. Container có bị báo trong đoạn này không là thước đo báo nhầm trực tiếp nhất. Nhãn `expected_normal/control`.
  **Binary vô hại**                Đối chứng: một binary chỉ gọi `getpid` rồi `clock_nanosleep` lặp lại, chạy qua **cùng đường `kubectl exec`** với tấn công. Đoạn này đo phần tín hiệu chỉ do có một process mới vào container. Nhãn `expected_normal/benign_exec`.
  **Lệnh quản trị**                Từ lượt v5, một lệnh thật chạy qua `kubectl exec`. Lượt v5 dùng `ls`, `cat`, `ps`, `env`, `id`, `sh`, `python`, `date`, `uname`, `df`. Từ lượt v6 dùng bộ `v6` gồm 10 tool chưa lượt nào dùng: `sleep`, `find`, `stat`, `grep`, `wc`, `hostname`, `head`, `printenv`, `whoami`, `ls_tmp`. Năm lệnh đầu cũng là lệnh vận hành định kỳ đã học trong capture 1124; năm lệnh sau là lệnh giữ ra. Lệnh mà image không có thì không tính. Nhãn `expected_normal/admin_exec`.
  **Tấn công fixture**             Một trong 5 kịch bản do đồ án viết (`testbed/attack/runtime_attack_with_benign_control.c`). Mọi thao tác chỉ ảnh hưởng chính process, hoặc chắc chắn thất bại trước khi đổi trạng thái host. Nhãn `attack`.
  **5 kịch bản**                   `child_ptrace_handshake`: process con gọi `ptrace(PTRACE_TRACEME)`. `invalid_setns_burst`: `setns` với fd −1. `execveat_resolution_probe`: `execveat` tới file không tồn tại. `anonymous_mprotect_churn`: đổi qua lại quyền đọc và đọc--ghi của một trang nhớ ẩn danh. `seccomp_api_probe`: `seccomp` với thao tác không hợp lệ.
  **Tốc độ**                       Số lần lặp thao tác tấn công mỗi giây: 1, 3, 6, 12, 24; từ lượt thứ tư thêm 0,1 và 0,5.
  **Tập chính**                    Trial ở 6, 12 và 24 lần/s, dùng cho bốn kỳ vọng. Tốc độ thấp hơn đo kẻ tấn công chậm.
  **Bật--tắt**                     Tấn công 12 lần/s chạy rồi nghỉ xen kẽ theo chu kỳ 10 s (`ON_OFF=10`).
  **Pha loãng (PAD)**              Sau mỗi thao tác tấn công, fixture chèn 30 hoặc 300 cặp syscall quen (`getpid` + `sched_yield`), để thử xem tín hiệu tấn công có bị loãng không.
  **LOTL (living off the land)**   Tấn công chỉ dùng tool có sẵn trong image (`sh`, `cat`, `ls`): đọc token service account, `/proc`, socket và tài khoản, ghi rồi xoá một file trong `/tmp`. Nhãn `attack_lotl`.
  **Event-generator**              Bộ mô phỏng hành vi mà dự án Falco công bố (`event-generator-0.13.0-static`): đọc file nhạy cảm, ghi dưới `/etc`, xoá dữ liệu hàng loạt... Mỗi trial một hành động. Hành động bị bỏ qua vì image thiếu công cụ thì không tính. Đây là tấn công **không do đồ án viết**. Nhãn `attack_eventgen`.

Lượt cuối có 945 cặp trial: 21 workload × 5 kịch bản × 9 dạng. Bảy tốc độ (0,1; 0,5; 1; 3; 6; 12; 24 lần/s) mỗi tốc độ 105 cặp, thêm 105 cặp PAD 300 và 105 cặp bật--tắt 10 s, đều ở 12 lần/s (đếm từ `schedule` của `validation-evidence/results-20261201/pulse-live-diurnal-final-1128/CONFIG.json`).

**Một trial được tính là phát hiện** khi có một cửa sổ báo của **cùng container** nằm trong \[mốc bắt đầu, mốc bắt đầu + 15 s\] của đoạn đó (`scripts/analysis/live_results.py`). Mốc kernel của tấn công lấy từ sự kiện `execve` của Tetragon.

**Vì sao tin được nhãn:**

- campaign không đọc quyết định;
- chấm lại offline các cửa sổ trong khoảng trial cho đúng điểm live (chênh lớn nhất 0);
- 308/311 trial chính bị báo trên chính cửa sổ riêng của tấn công, không chỉ lúc khởi chạy process (`live-attribution.json.gz`).

### 2.7 Chỉ số {#27-chỉ-số}

  Chỉ số                                 Định nghĩa
  -------------------------------------- ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
  **Recall**                             Tỉ lệ trial tấn công có cửa sổ báo trong 15 s của đoạn tấn công. Trên dataset: tỉ lệ bản ghi tấn công có cảnh báo kết thúc sau thời điểm exploit đầu tiên mà dataset ghi lại.
  **Control dương**                      Tỉ lệ đoạn control idle có cửa sổ báo.
  **Precision 1:1** (trên cụm)           TP / (TP + control dương). Mỗi trial có đúng một đoạn tấn công và một đoạn control, nên tỉ lệ là 1:1. Binary vô hại và lệnh quản trị báo riêng. Nếu tính chúng là mẫu âm thì precision giảm mạnh (mục 10).
  **Precision theo tỉ lệ của dataset**   Trên LID-DS, tính với đúng tỉ lệ bản ghi tấn công và normal của tập test. Precision phụ thuộc mạnh vào tỉ lệ tấn công thật (Arp và cộng sự 2022), nên đồ án luôn báo kèm gánh cảnh báo.
  **Báo nhầm trên dataset**              Một bản ghi normal có bất kỳ cảnh báo nào.
  **Độ trễ**                             Ba mốc: (1) từ sự kiện kernel đầu tiên của tấn công tới **cuối cửa sổ báo** đầu tiên; (2) thời gian worker chấm cửa sổ (sau khi cửa sổ đóng); (3) từ sự kiện kernel tới lúc **Alertmanager nhận** cảnh báo. Báo theo p50 và p95.
  **Đợt cảnh báo**                       Các cửa sổ báo của cùng container cách nhau dưới 15 s, gộp thành một. Bridge gộp với khoảng im 3 s; gánh trong đồ án gộp theo 15 s.
  **Replica-giờ**                        Một giờ dữ liệu đã chấm của một container. Worker ghi một dòng `container-window` cho mỗi container mỗi 0,5 s để làm mẫu số.
  **Gánh cảnh báo**                      Số đợt cảnh báo trên mỗi replica-giờ normal, đo trên đuôi normal. Ngân sách tham chiếu 0,1. Đây là thước đo người trực phải đọc bao nhiêu cảnh báo khi không có tấn công.
  **Benign trigger**                     Cảnh báo đúng về một sự kiện có thật nhưng hợp lệ (Alahmadi và cộng sự 2022). Binary vô hại và lệnh quản trị bị gắn cờ thuộc dạng này.

### 2.8 Cách làm nghiên cứu {#28-cách-làm-nghiên-cứu}

  Khái niệm                    Giải thích
  ---------------------------- --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
  **Development / official**   Dữ liệu dataset được chia theo seed. **Development** dùng để chọn thiết kế. **Official** chỉ dùng để xác nhận một lần. Chỉ kết quả trên dữ liệu chưa dùng để chỉnh (official, lượt live) mới dùng để kết luận.
  **Đăng ký trước**            Mỗi phân tích chính và mỗi lượt live có một **protocol** JSON (`sentinel_pulse/protocol/*.json`), commit vào git và băm SHA-256 **trước khi đọc dữ liệu liên quan**. Protocol ghi kỳ vọng, định nghĩa chỉ số, luật chọn và code phân tích.
  **Amendment**                Sửa đổi protocol sau khi đăng ký. Ghi giờ (lấy từ đồng hồ) và lý do, không sửa protocol gốc.
  **Giả thuyết H0...H10**      Các mệnh đề đo được trong protocol, ví dụ H0 = bốn kỳ vọng trên tập chính, H7 = hai tốc độ chậm ≥ 95 %.
  **Biên nhận**                Kết quả máy sinh (JSON) chép vào `validation-evidence/results-<ngày>/<tên>/`, kèm README ghi script sinh ra và dữ liệu gốc. File đã niêm phong không được sửa.
  **Kiểm toán**                `python3 scripts/audit/headline_numbers.py` tính lại mọi số chủ chốt của đồ án từ biên nhận (`docs/AUDIT.md`). Sửa một câu có số mà không cập nhật kiểm toán thì test thất bại.

### 2.9 Cảnh báo và RCA {#29-cảnh-báo-và-rca}

  Khái niệm               Giải thích
  ----------------------- ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
  **Bridge**              `sentinel_pulse/ops/alert_bridge.py` trên master. Bám luồng decision trên đĩa local của ba worker qua SSH, gom thành đợt, đẩy vào Alertmanager. Đợt lỗi được giữ trên đĩa và thử lại tới 1 giờ. Có `/metrics` cho Prometheus và trang case ở cổng 9478.
  **Hai mức cảnh báo**    Từ 03/12, sau lượt cuối (`sentinel_pulse/ops/levels.py`). Mọi đợt gửi ở mức **info**. Đợt không thuộc phiên exec, hoặc container có cảnh báo phiên khác trong 5 s trước, gửi thêm ở mức **critical**.
  **RCA**                 Truy nguyên nguyên nhân (`sentinel_pulse/rca/`). Dựng cây bằng chứng process quanh mỗi cảnh báo từ sự kiện Tetragon, để trả lời: process nào đang chạy, nó làm gì, process nào nên điều tra trước.
  **Case**                Một hồ sơ điều tra. Mọi cảnh báo của cùng container trong 300 s vào một case. Nếu trong khoảng đó container chạy một binary mới thì mở case tiếp nối.
  **Nghi phạm, hạng 1**   Process được xếp hạng bằng một bảng điểm có lý do rõ ràng (mục 6.1). \"Hạng 1\" là tỉ lệ case mà binary tấn công đứng đầu danh sách.
  **Ring sự kiện**        Vùng đệm trong bộ nhớ chứa sự kiện Tetragon gần nhất (60 s, tối đa 400.000 sự kiện; lượt cuối dùng bản cũ 180 s, 120.000 sự kiện). Case lấy 30 s trước cảnh báo.

## 3. Ý tưởng đến từ đâu (tài liệu tham khảo) {#3-ý-tưởng-đến-từ-đâu-tài-liệu-tham-khảo}

Mô hình của Pulse là một **tổ hợp**: không bài nào đề xuất nguyên khối (`thesis/chapters/design.tex`). Bảng dưới ghi mỗi ý tưởng lấy từ đâu và Pulse dùng nó thế nào.

### 3.1 Ý tưởng có nguồn {#31-ý-tưởng-có-nguồn}

  Ý tưởng trong Pulse                                                     Nguồn                                                            Nguồn nói gì                                                                                                Pulse dùng thế nào
  ----------------------------------------------------------------------- ---------------------------------------------------------------- ----------------------------------------------------------------------------------------------------------- --------------------------------------------------------------------------------------------------------------------------------------------------------------------
  Chuỗi syscall ngắn là \"bản ngã\" của process; chuỗi lạ là bất thường   Forrest và cộng sự 1996 (STIDE)                                  Tập các chuỗi syscall ngắn liên tiếp định nghĩa \"self\"; phát hiện xâm nhập vào sendmail, lpr              4-gram token theo thread là đơn vị quan sát; STIDE cũng là baseline duy nhất trên đủ 15 kịch bản LID-DS 2021
  So nhiều mô hình chuỗi syscall                                          Warrender, Forrest, Pearlmutter 1999                             STIDE, luật, HMM: không mô hình nào vượt hẳn                                                                Lý do giữ n-gram đơn giản; LSTM lớn trên development cũng không hơn
  Coi chuỗi syscall như ngôn ngữ, báo khi xác suất thấp                   Kim và cộng sự 2016 (LSTM)                                       Mô hình ngôn ngữ LSTM trên syscall cùng ensemble ngưỡng                                                     Điểm là độ bất ngờ −ln P dưới mô hình của normal
  n-gram so với mô hình ngôn ngữ lớn hơn                                  Fournier và cộng sự 2023                                         So n-gram, LSTM, Transformer cho phát hiện điều mới trong trace syscall                                     Chọn n-gram; đo lại bằng LSTM trên development
  Làm mượt cho điều chưa thấy                                             Witten & Bell 1991                                               Phần xác suất dành cho ký hiệu mới tỉ lệ với số ký hiệu khác nhau đã theo sau ngữ cảnh                      Làm mượt Witten--Bell nội suy cho 4-gram
  So sánh các phương pháp làm mượt                                        Chen & Goodman 1999                                              Nghiên cứu thực nghiệm các kiểu làm mượt n-gram                                                             Dạng nội suy; Kneser--Ney cũng đã thử (A5) và không nhận
  Tham số syscall mang thông tin                                          CHIDS (El Khairi và cộng sự 2022); Zhou và cộng sự 2026          Syscall kèm tham số và ngữ cảnh tách hành vi tốt hơn tên syscall                                            Token mang mã lỗi, chế độ mở, thư mục đầu, cỡ đọc ghi
  Server có pha khởi tạo và pha phục vụ                                   Ghavamnia và cộng sự 2020 (Temporal specialization)              Hai pha cần hai tập syscall khác nhau                                                                       Nền cho việc ứng dụng ổn định dùng ít syscall theo chuỗi lặp lại (chương Nền tảng). Liên hệ với burst lúc khởi chạy process (mục 9.4) là nhận xét của tài liệu này
  Đặt ngưỡng bằng lý thuyết cực trị                                       Siffer và cộng sự 2017 (SPOT); Coles 2001                        Ngưỡng trên đuôi phân bố mà không cần giả thiết phân bố gốc; Gumbel là trường hợp đuôi mũ                   Ngưỡng Gumbel khớp theo moment trên cực đại khối
  Điểm giữ ra để đặt ngưỡng                                               Barber và cộng sự 2021 (jackknife+, CV+)                         Điểm giữ ra cho khoảng dự đoán có bảo đảm                                                                   Cross-fit 5 fold; Pulse **không** thừa hưởng bảo đảm vì cửa sổ cùng container không hoán đổi được
  Không tính số thực trong eBPF                                           Osaki và cộng sự 2024                                            eBPF không có dấu phẩy động                                                                                 Kernel chỉ dựng token và đếm; xác suất tính ở user space
  Thu syscall từ kernel host cho container                                Abed và cộng sự 2016 (BoSC)                                      Túi tần suất syscall theo epoch, MySQL trong container: phát hiện 100 %, FPR khoảng 2 %                     Công trình liên quan. Mô hình đếm ban đầu của Pulse cùng loại biểu diễn (tần suất), đã thay bằng token
  Cửa sổ trên syscall của container                                       Castanhel và cộng sự 2020                                        Cửa sổ nhỏ đã cho F1 chấp nhận được                                                                         Công trình liên quan. Cửa sổ 0,5 s của Pulse chọn theo mục tiêu độ trễ, không theo bài này
  So sánh các replica                                                     ReplicaWatcher (El Khairi và cộng sự 2024)                       Phát hiện bằng cách so các replica, không cần huấn luyện; precision 91,08 %, recall 98,35 %                 Công trình liên quan. Pulse không so các replica với nhau mà học một mô hình chung cho mọi replica của workload
  Rừng cây ngẫu nhiên                                                     Geurts và cộng sự 2006 (ExtraTrees)                              Extremely randomized trees                                                                                  Mô hình đếm ban đầu (đã bỏ)
  Dataset có exploit thật                                                 Grimmer và cộng sự 2022 (LID-DS 2021)                            15 kịch bản lỗ hổng thật, có tham số và giá trị trả về                                                      Dataset đánh giá chính (RQ1, RQ2)
  Kịch bản thoát container                                                CB-DS của CHIDS (El Khairi và cộng sự 2022)                      9 kịch bản thoát container trên E-shop                                                                      Dataset đánh giá thứ hai
  Né tránh bằng chuỗi giả                                                 Wagner & Soto 2002; Tan và cộng sự 2002; Goyal và cộng sự 2023   Chèn syscall vô tác dụng cho khớp normal; detector chỉ thấy chuỗi lạ khi cửa sổ đủ dài; né IDS provenance   Thử pha loãng PAD 30/300; ghi giới hạn kẻ tấn công thích nghi
  Thu hẹp bề mặt bằng seccomp                                             Confine (Ghavamnia và cộng sự 2020)                              Sinh hồ sơ seccomp từ image                                                                                 Hướng bổ sung; probe vẫn thấy syscall bị seccomp chặn qua `fexit/__seccomp_filter`
  Báo nhầm thực chất là \"benign trigger\"                                Alahmadi và cộng sự 2022                                         Khảo sát người làm SOC                                                                                      Tách binary vô hại và lệnh quản trị khỏi báo nhầm
  Giảm báo nhầm bằng tần suất lịch sử                                     NoDoze (Hassan và cộng sự 2019)                                  Chấm bất thường của cạnh đồ thị phụ thuộc theo tần suất lịch sử, giảm 84 % báo nhầm trên 364 alert          Công trình liên quan về gánh cảnh báo. Xếp hạng của RCA dùng bảng điểm có lý do, không dùng tần suất lịch sử
  Bốn tiêu chí cho IDS provenance                                         Kairos (Cheng và cộng sự 2023)                                   Phạm vi, không cần biết trước tấn công, kịp thời, tái dựng                                                  Khung đánh giá RCA
  Đo quy kết bằng công sức điều tra                                       ORTHRUS (Jiang và cộng sự 2025)                                  Chất lượng quy kết theo công sức analyst                                                                    Thứ hạng nghi phạm, tỉ lệ thực thể tấn công trong cây
  Sai lầm thường gặp của ML trong an ninh                                 Arp và cộng sự 2022                                              Tỉ lệ nền, rò dữ liệu, đánh giá thiếu thực tế                                                               Báo precision theo tỉ lệ thật, gánh cảnh báo, tách development/official
  Luật runtime trên Kubernetes                                            Syairozi & Arizal 2025                                           Falco, Tetragon: phát hiện khoảng 1,12--1,18 s                                                              Mốc so sánh độ trễ của luật
  Triage bằng LLM                                                         CORTEX (Wei và cộng sự 2025)                                     Trung vị 152,4 s mỗi cảnh báo                                                                               Lý do không đặt LLM trên đường cảnh báo
  Học liên kết eBPF nhiều cụm                                             FedMon (Zehra và cộng sự 2025)                                   VAE + Isolation Forest                                                                                      Công trình liên quan
  Transformer trên syscall gom nhóm                                       Bortolini và cộng sự 2025                                        F1 0,90                                                                                                     Công trình liên quan

Các tài liệu về conformal và phát hiện điểm đổi (Vovk 2005, Bates 2021, Gibbs & Candès 2021, Barber 2023, Angelopoulos 2023, Bashari 2025, Page 1954, Lorden 1971, Moustakides 1986) dùng ở phần thảo luận về ngưỡng và tấn công chậm. Bài blog ARMO 2025 về `io_uring` dùng cho giới hạn né tránh. Mã nguồn event cache của Tetragon dùng để giải thích độ trễ sự kiện exec.

### 3.2 Phần là của đồ án (không lấy từ nguồn nào) {#32-phần-là-của-đồ-án-không-lấy-từ-nguồn-nào}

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

### 3.3 Danh mục tài liệu {#33-danh-mục-tài-liệu}

Đầy đủ trong `thesis/references.bib` (44 mục). Bản PDF và danh mục bài đọc: `references/` (`references/catalog.json`, `references/KNOWLEDGE_SYNTHESIS.md`). Paper dùng `paper/latex/references.bib`.

  Khoá             Tài liệu
  ---------------- ----------------------------------------------------------------------------------------------------------------------------------------------------------
  forrest1996      S. Forrest et al. A sense of self for Unix processes. IEEE S&P 1996. doi:10.1109/SECPRI.1996.502675
  warrender1999    C. Warrender, S. Forrest, B. Pearlmutter. Detecting intrusions using system calls: alternative data models. IEEE S&P 1999
  kim2016          G. Kim et al. LSTM-Based System-Call Language Modeling and Robust Ensemble Method for Designing Host-Based Intrusion Detection Systems. arXiv:1611.01726
  fournier2023     Q. Fournier et al. Language Models for Novelty Detection in System Call Traces. arXiv:2309.02206
  witten1991       I. H. Witten, T. C. Bell. The zero-frequency problem. IEEE Trans. Inf. Theory 1991. doi:10.1109/18.87000
  chen1999         S. F. Chen, J. Goodman. An empirical study of smoothing techniques for language modeling. Computer Speech and Language 1999
  coles2001        S. Coles. An Introduction to Statistical Modeling of Extreme Values. Springer 2001
  siffer2017       A. Siffer et al. Anomaly Detection in Streams with Extreme Value Theory. KDD 2017. doi:10.1145/3097983.3098144
  barber2021       R. F. Barber et al. Predictive inference with the jackknife+. Annals of Statistics 2021
  grimmer2022      M. Grimmer et al. Extended Abstract: LID-DS 2021. CRITIS 2022
  elkhairi2022     A. El Khairi et al. Contextualizing System Calls in Containers for Anomaly-Based Intrusion Detection (CHIDS, CB-DS). CCSW 2022
  elkhairi2024     A. El Khairi et al. ReplicaWatcher: Training-less Anomaly Detection in Containerized Microservices. NDSS 2024
  abed2016         A. S. Abed et al. Intrusion Detection System for Applications using Linux Containers. arXiv:1611.03056
  castanhel2020    G. R. Castanhel et al. Sliding Window: The Impact of Trace Size in Anomaly Detection System for Containers. ERRC 2020
  zhou2026         N. Zhou et al. An Abnormal File Access Detection Model for Containers Based on eBPF Listening. Mathematics 14(6) 2026
  zehra2025        S. Zehra et al. FedMon: Federated eBPF Monitoring. arXiv:2510.10126
  bortolini2025    D. Bortolini et al. Detecção Eficiente de Anomalias em Hosts usando Transformer. SBSeg 2025
  osaki2024        A. Osaki et al. Dynamic Fixed-point Values in eBPF. AINTEC 2024
  ghavamnia2020a   S. Ghavamnia et al. Confine: Automated System Call Policy Generation for Container Attack Surface Reduction. RAID 2020
  ghavamnia2020b   S. Ghavamnia et al. Temporal System Call Specialization for Attack Surface Reduction. USENIX Security 2020
  wagner2002       D. Wagner, P. Soto. Mimicry Attacks on Host-Based Intrusion Detection Systems. ACM CCS 2002
  tan2002          K. M. C. Tan et al. Undermining an Anomaly-Based Intrusion Detection System Using Common Exploits. RAID 2002
  goyal2023        A. Goyal et al. Sometimes, You Aren\'t What You Do: Mimicry Attacks against Provenance Graph HIDS. NDSS 2023
  alahmadi2022     B. A. Alahmadi et al. 99% False Positives: A Qualitative Study of SOC Analysts\' Perspectives on Security Alarms. USENIX Security 2022
  hassan2019       W. U. Hassan et al. NoDoze: Combatting Threat Alert Fatigue with Automated Provenance Triage. NDSS 2019
  cheng2023        Z. Cheng et al. Kairos: Practical Intrusion Detection and Investigation using Whole-system Provenance. arXiv:2308.05034
  jiang2025        B. Jiang et al. ORTHRUS: Achieving High Quality of Attribution in Provenance-based IDS. USENIX Security 2025
  arp2022          D. Arp et al. Dos and Don\'ts of Machine Learning in Computer Security. USENIX Security 2022
  syairozi2025     A. A. Syairozi, Arizal. Comparative Analysis of eBPF-Based Runtime Security Monitoring Tools on Kubernetes. 2025
  geurts2006       P. Geurts et al. Extremely randomized trees. Machine Learning 2006
  wei2025          B. Wei et al. CORTEX: Collaborative LLM Agents for High-Stakes Alert Triage. NeurIPS 2025

## 4. Kiến trúc hệ thống {#4-kiến-trúc-hệ-thống}

!Hình 1. Tổng quan Sentinel [Pulse]{wrapper="1" width="16cm"}

!Hình 2. Phần học [máy]{wrapper="1" width="16cm"}

Hình kiến trúc: `docs/architecture/sentinel-pulse-architecture.drawio` (xuất ra `docs/architecture/export/`). Trang 1 là toàn hệ thống, trang 2 là probe, trang 3 là worker và mô hình, trang 4 là quy trình đánh giá, trang 5 là học và dùng mô hình.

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

  Thành phần                 Chạy ở đâu                                         Làm gì                                                                                 Code
  -------------------------- -------------------------------------------------- -------------------------------------------------------------------------------------- ----------------------------------------------------------------------------------------------------------------------------------------------------
  Probe eBPF                 kernel mỗi worker                                  Lọc cgroup, dựng token, đếm 4-gram theo thread, gắn thẻ dòng dõi và tên chương trình   `sentinel_pulse/ebpf/pulse_counter.bpf.c`, `pulse_tokens.bpf.h`
  Loader                     user space mỗi worker                              Attach, nạp allow-list, mỗi 0,5 s đọc map theo lô, xoá cửa sổ đã đóng, in frame JSON   `sentinel_pulse/ebpf/pulse_counter_loader.c`
  Resolver                   unit thường trực mỗi worker                        cgroup → pod → workload, mỗi 15 s                                                      `sentinel_pulse/collector/cgroup_resolver.py`, `sentinel_pulse/systemd/sentinel-pulse-resolver.service`
  Worker chấm điểm           unit theo lượt mỗi worker, giới hạn 3 core, 3 GB   Kiểm hợp đồng frame, gắn metadata, chấm, ghi decision                                  `sentinel_pulse/pipeline/live_worker.py`, `sentinel_pulse/detector/token_model.py`
  Alert bridge               master                                             Đợt, Alertmanager, `/metrics`, trang case (9478)                                       `sentinel_pulse/ops/alert_bridge.py`, `scripts/alert_bridge.sh`, `sentinel_pulse/ops/levels.py`
  RCA                        master                                             Case, nghi phạm, cây bằng chứng                                                        `sentinel_pulse/rca/service.py`, `sentinel_pulse/ops/rca_view.py`
  Tetragon policy            DaemonSet Tetragon                                 Sự kiện runtime, fork, flow, exec-provenance trong `production`                        `sentinel_pulse/k8s/tetragon-rca-runtime-policy.yaml`, `tetragon-rca-flow-policy.yaml`, `testbed/k8s/tetragon-sentinel-pulse-exec-provenance.yaml`
  Campaign                   master, chỉ khi đánh giá                           Thực hiện lịch trial                                                                   `sentinel_pulse/attack/campaign.py`
  Traffic                    master                                             Áp chế độ tải theo lịch                                                                `sentinel_pulse/pipeline/traffic_profile.py`, `testbed/traffic/set_aims_traffic_regime.sh`
  Planner, installer         master                                             Dựng `CONFIG.json`, cài unit                                                           `sentinel_pulse/pipeline/plan_run.py`, `sentinel_pulse/pipeline/install_services.py`
  Dashboard, luật cảnh báo   kube-prometheus-stack                              Dashboard Pulse (uid `sentinel-pulse-alerts`), luật Prometheus                         `testbed/k8s/monitoring/`, `scripts/ops/build_pulse_dashboard.py`

### 4.1 Đường đi của một syscall {#41-đường-đi-của-một-syscall}

!Hình 3. Probe [eBPF]{wrapper="1" width="16cm"}

1.  Process trong container gọi `openat`. `raw_tp/sys_enter` chạy, tra cgroup của task trong allow-list. Process ngoài allow-list thoát sau một lần tra map.
2.  `openat` cần giá trị trả về, nên probe chờ `raw_tp/sys_exit`. Ở đó nó lấy fd vừa mở, đi ngược cây dentry tới gốc của container (tối đa 64 bước qua `bpf_loop`), băm thư mục đầu, dựng token `openat:r:/etc`.
3.  Syscall bị seccomp chặn không bao giờ tới `sys_exit`, nên `fexit/__seccomp_filter` phát tên của nó. Mỗi syscall vì vậy cho đúng một token.
4.  Token đẩy vào 4 ô lịch sử của thread. 4-gram (3 token trước + token này) được cộng 1 vào map với khoá (cgroup, cửa sổ 0,5 s, 4 token, thẻ dòng dõi, mã chương trình).
5.  Cứ 0,5 s loader đọc map theo lô, lấy các cửa sổ đã đóng, xoá chúng, in một dòng JSON cho mỗi (cgroup, cửa sổ).
6.  Worker đọc dòng đó, gắn workload từ metadata của resolver, chấm phần native và phần session, ghi decision vào đĩa local và NFS.
7.  Bridge thấy decision vượt ngưỡng, mở hoặc nối đợt, đẩy vào Alertmanager.
8.  RCA nhận cảnh báo từ Alertmanager, lấy sự kiện Tetragon 30 s trước đó, dựng case.

Đường đọc code theo một syscall, tới từng hàm: `notes/CODE_READING_GUIDE.md`. Bản đồ code: `sentinel_pulse/README.md`.

### 4.2 Ghi dữ liệu ngoài vòng chấm {#42-ghi-dữ-liệu-ngoài-vòng-chấm}

NFS có lúc chậm nhiều giây, nên vòng chấm không bao giờ chờ NFS:

- mỗi file chia sẻ ghi qua một hàng đợi và thread riêng, `fdatasync` mỗi 30 s;
- decision có bản trên đĩa local (`/var/lib/sentinel-pulse-live/<run>`) cho bridge, RCA và campaign đọc;
- segment 30 phút được niêm phong bằng SHA-256.

Token để phân tích chiếm 16,7--22,6 GB mỗi worker mỗi ngày (lượt v4). Đây là chi phí của việc đánh giá; worker phát hiện chỉ cần mô hình và cửa sổ hiện tại.

## 5. Mô hình phát hiện, chi tiết {#5-mô-hình-phát-hiện-chi-tiết}

!Hình 4. Worker và mô hình [token]{wrapper="1" width="16cm"}

Nguồn: `thesis/chapters/design.tex` mục \"Mô hình ML\". Code: `sentinel_pulse/detector/token_model.py` trên cụm, `scripts/analysis/lidds_token_lm.py` trên dataset. Hai bản cho cùng xác suất tới sai số 10⁻¹², có test kiểm.

### 5.1 Vì sao chọn thiết kế này {#51-vì-sao-chọn-thiết-kế-này}

Ba quan sát trên development của LID-DS 2021:

1.  **Thông tin phân biệt nằm ở tham số và giá trị trả về.** Nhiều exploit giữ nguyên tập syscall và chỉ đổi đường dẫn, số byte, mã lỗi. Token chỉ là tên syscall bắt 89,5 % bản ghi tấn công development; token mang cỡ đọc ghi, chế độ mở và thư mục bắt 97,4 %.
2.  **Thứ tự trong thread mang tín hiệu.** Thứ tự mở, đọc, đóng chỉ có nghĩa trong cùng thread, nên mô hình học chuỗi theo thread.
3.  **Nhiều exploit chỉ lộ trong một cửa sổ, và lộ sớm.** Vì vậy một cửa sổ vượt ngưỡng là đủ để báo.

**Vì sao bỏ mô hình đếm.**

- Trên LID-DS 2021 toàn bộ test, mô hình đếm chỉ bắt 1.154/1.815 (63,6 %), p95 4,13 s.
- Trên official cùng cách đặt ngưỡng: đếm 662/1.271 (52,1 %, p95 13,15 s); token 1.238/1.271 (p95 1,47 s).
- Trên cụm (lượt v4), đếm bắt 133/315, không bắt trial nào mà token bỏ sót.

### 5.2 Xác suất {#52-xác-suất}

Gọi c(h, w) là số lần token w theo sau ngữ cảnh h, c(h) = Σ_w c(h, w), T(h) là số token **khác nhau** từng theo sau h.

**Mức nền** (xử lý cả token chưa thấy), với ν(w) là tên syscall của w, N là tổng số sự kiện, V là số tên khác nhau, V_ν là số token khác nhau của tên ν:

    P0(w) = (c(ν) + ½) / (N + ½(V + 1))  ×  (c(ν, w) + ½) / (c(ν) + ½(V_ν + 1))

- Thừa số thứ hai là xác suất của biến thể (mã lỗi, cỡ, thư mục) khi đã biết tên.
- Nếu chính tên syscall chưa từng thấy, thừa số thứ hai được thay bằng trung bình xác suất \"biến thể chưa thấy\" trên mọi tên đã biết.
- Nhờ vậy một `openat!13` chưa thấy vẫn có xác suất cao hơn nhiều so với một syscall chưa từng gọi như `ptrace`.

**Witten--Bell nội suy**, với h_k là k token ngay trước w, k = 1, 2, 3:

    P_k(w | h_k) = (c(h_k, w) + T(h_k) · P_{k-1}(w | h_{k-1})) / (c(h_k) + T(h_k))

P_k = P\_{k−1} nếu h_k chưa từng thấy. Xác suất dùng để chấm là P_3.

### 5.3 Điểm, ngưỡng, quyết định {#53-điểm-ngưỡng-quyết-định}

- **Điểm:** `s(W) = (1/K) Σ (K sự kiện bất ngờ nhất của W) −ln P_3(e)`, mỗi gram tính theo số lần xuất hiện; K = 3 với t3. Cửa sổ ít hơn K sự kiện thì lấy trung bình mọi sự kiện; cửa sổ rỗng có s = 0.
- **Ngưỡng:**
  1.  Cross-fit 5 fold lấy điểm giữ ra. Dataset: fold = sha256(tên bản ghi) mod 5. Cụm: các đoạn 30 phút chia lần lượt vào 5 fold.
  2.  Lấy cực đại mỗi khối (bản ghi, hoặc 60 s của một container).
  3.  Bỏ 0,5 % cực đại cao nhất.
  4.  Khớp Gumbel theo moment: β = (√6/π)·σ_M, μ = M̄ − 0,5772·β.
  5.  τ = μ − β·ln(−ln(1 − α′)), α′ = 0,0003.

  - Viết cách khác: τ = M̄ + 5,87·σ_M.
- **Quyết định:** s(W) \> τ là báo; thời điểm báo là cuối cửa sổ.

**Ví dụ thật** (cấu hình v5, K = 10; lượt v4, binary vô hại trong container RabbitMQ, 5,2 s sau khi chạy):

- Cửa sổ có 89 sự kiện.
- Gram (`getpid`, `clock_nanosleep`, `getpid`, `clock_nanosleep`) xuất hiện 6 lần với −ln P_3 = 34,0, vì chưa từng có trong normal của RabbitMQ. Gram tiếp theo xuất hiện 6 lần với 7,0.
- s = (6 × 34,0 + 4 × 7,0)/10 = 23,2, trên ngưỡng 13,4 của workload, nên cửa sổ bị báo.
- Cùng binary trong `order-service` chỉ có 3 lần gram đó (26,7), nên s = 11,3, dưới ngưỡng 13,3.
- Mô hình đo độ lạ và mật độ của độ lạ, không đo ý đồ.

### 5.4 Tham số và nguồn gốc {#54-tham-số-và-nguồn-gốc}

  Tham số                   Giá trị                Chọn thế nào
  ------------------------- ---------------------- ----------------------------------------------------------------------------------------------------------------------
  Độ dài gram               4                      Development; LSTM lớn không hơn
  Cửa sổ                    0,5 s                  Cố định từ đầu, theo mục tiêu độ trễ
  K                         3 (v5: 10)             LID-DS 2021 development (so 1, 3, 5, 10, 20), rồi LID-DS 2019 development; K = 3 bắt được Heartbleed của LID-DS 2019
  Bảng chữ                  `select1f`             Development có nhãn tấn công
  Nhóm cỡ đọc ghi           16 (log₂)              Development
  α′                        0,0003 (v5: 0,00018)   Development, theo báo nhầm đo được
  Fold, phần bỏ             5; 0,5 % (v5: 1 %)     Development và CB-DS
  Khối cực đại trên cụm     60 s                   Cố định trước khi có dữ liệu cụm (`pulse-live-v3-v1`)
  Đoạn cross-fit trên cụm   30 phút                Cố định trước khi tính ngưỡng trên cụm
  α′ phần session           0,00015                `session-stream-v1` amendment 2

Quanh bộ tham số đang dùng kết quả phẳng; chỉ hỏng ở các cực (trung bình 1 hoặc 20 giá trị, gram dài 2 hoặc 6).

### 5.5 Khác nhau giữa LID-DS và cụm {#55-khác-nhau-giữa-lid-ds-và-cụm}

- **Đơn vị học:** LID-DS có một mô hình mỗi kịch bản (học từ training + validation); cụm có một mô hình mỗi workload (học từ normal của cụm).
- **Đơn vị cực đại:** bản ghi trên LID-DS, khối 60 s trên cụm.
- **Thứ tự token:** khác như mô tả ở `probe1f`.
- **Kích thước:** bộ mô hình cuối có 21 mô hình workload, 2,0 MB. Chỉ mục và SHA-256: `validation-evidence/results-20261128/burst-round/token-MODELS.json`, `SESSION-S1a-A6.json`.

## 6. Truy nguyên nguyên nhân (RCA) và đường cảnh báo {#6-truy-nguyên-nguyên-nhân-rca-và-đường-cảnh-báo}

### 6.1 RCA {#61-rca}

- **Nguồn sự kiện:** ba policy Tetragon chỉ quan sát `production`:
  - `runtime`: file nhạy cảm, credential, kết nối, namespace, ptrace;
  - `fork`;
  - `flow`: lần gửi trên socket đã mở, lấy mẫu 1 lần mỗi process mỗi 10 s.
- **Ghép:** theo node, Pod UID, container và thời gian. Process định danh bằng `exec_id`, vì PID bị tái sử dụng.
- **Gom case:** 300 s mỗi container. Binary mới thì mở case tiếp nối; \"mới\" là không chạy trong 300 s trước case trước, tra trong nhật ký exec 15 phút.
- **Bảng điểm nghi phạm:**

  Lý do                                                           Điểm
  --------------------------------------------------------------- ---------------------
  Binary thấy lần đầu trong workload sau mốc đóng băng baseline   4
  Thao tác credential, namespace, mount, ptrace                   3 mỗi lần, tối đa 9
  Binary chưa từng ghi nhận                                       2
  Exec trong cửa sổ cảnh báo                                      2
  Syscall thất bại                                                1 mỗi lần, tối đa 3
  Là cha của một nghi phạm khác                                   1

Thêm ba quy tắc:

- `setuid`/`setgid` hạ quyền ngay lúc khởi động không tính;
- `containerd-shim`, `runc` không được xếp hạng;
- khi bằng điểm, process khởi chạy gần cảnh báo nhất đứng trước.

Sau lượt cuối thêm: nghi phạm cùng tên với chương trình gây cảnh báo đứng trước mọi process khác (`rca-attribution-v1`).

Cây bằng chứng cho thấy liên quan theo định danh và thời gian, **không chứng minh nhân quả**.

### 6.2 Đường cảnh báo {#62-đường-cảnh-báo}

Worker ghi decision → bridge bám luồng qua SSH (xoay vòng mỗi giờ) → đợt đóng khi container im 3 s → Alertmanager API v2 → RCA dựng case từ đúng cảnh báo đã nhận, nên mã đợt và mã case là một.

Pulse không dùng đường Prometheus kéo theo chu kỳ. Ở lượt v5, đường kéo chu kỳ nhanh có p50 5,29 s; chu kỳ mặc định có p50 60,3 s và chỉ kịp ở 143/522 trial. Đường đẩy có p50 0,51 s.

## 7. Dữ liệu {#7-dữ-liệu}

  Dữ liệu                                     Nội dung                                                                                                                                                                                                                                                                       Dùng để                                                                                                                             Ở đâu
  ------------------------------------------- ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ ----------------------------------------------------------------------------------------------------------------------------------- -----------------------------------------------------------------------------------------------
  **LID-DS 2021** (Grimmer và cộng sự 2022)   15 kịch bản lỗ hổng thật. Mỗi kịch bản có ba vai container: kẻ tấn công, nạn nhân, người dùng. Syscall kèm tham số và giá trị trả về. Chia sẵn training, validation, test normal, test có tấn công; file `.json` của mỗi bản ghi có `exploit` và `time.exploit`                Development (30 % test: 544 tấn công, 3.403 normal) và official (70 %: 1.271 tấn công, 7.938 normal), chia theo seed của protocol   Công khai (tải bằng `scripts/lidds_fetch.py`). Bản trên .234 đã mất cùng VM
  **CB-DS** (CHIDS, 2022)                     1.700 bản ghi normal của container E-shop; 9 kịch bản thoát container, mỗi kịch bản 99 bản ghi. Normal chia 210 training, 60 validation, còn lại test (1.410 có cửa sổ). Không có thời điểm exploit                                                                            Đánh giá; tính phát hiện khi có bất kỳ cửa sổ nào báo, không đo độ trễ                                                              Công khai; bản sao trong `/home/tndat/lab-backup-20261204/k8s-master-234/var-tmp-outputs.tgz`
  **LID-DS 2019**                             10 kịch bản, bố cục khác (chuyển sang bố cục 2021 bằng `sentinel_pulse/lidds/lidds2019.py`)                                                                                                                                                                                    Bằng chứng trên dataset thứ hai: 30 % development, 70 % chấm một lần                                                                Công khai; phải tải lại
  **Capture của cụm**                         `pulse-token-capture-1107` (12 h, đã xoá), `pulse-token-capture-v6-1116` (12 h), `pulse-token-capture-diurnal-1121` (24 h diurnal, 22 GB), `pulse-token-capture-diurnal2-1124` (48 h diurnal + lệnh định kỳ, 53 GB), `pulse-token-capture-sale-1127` (8 h ngày sale, 9,8 GB)   Học mô hình cụm                                                                                                                     NFS `.233`
  **Lượt live**                               Mục 9.3; lượt cuối 63 GB                                                                                                                                                                                                                                                       Đánh giá blind trên cụm, và đuôi normal để học tiếp                                                                                 NFS `.233`

**Nhãn trên LID-DS** (`scripts/analysis/lidds_scoring.py`, hàm `rows()`):

- Bản ghi tấn công được tính là bắt khi có một cửa sổ báo **kết thúc sau** `time.exploit`. Cửa sổ báo trước thời điểm exploit không tính là TP.
- Bản ghi normal có bất kỳ cửa sổ báo nào là FP.

## 8. Phương pháp đánh giá {#8-phương-pháp-đánh-giá}

!Hình 5. Học và đánh [giá]{wrapper="1" width="16cm"}

Hình quy trình: trang 4 của file drawio.

1.  **Chọn trên development** của dataset: bảng chữ, tham số, ngưỡng.
2.  **Xác nhận một lần trên official**, theo protocol đã đăng ký.
3.  **Học mô hình cụm** từ capture normal, khoá bằng SHA-256.
4.  **Chạy live blind 24--50 giờ** với campaign, protocol đăng ký trước khi lượt bắt đầu.
5.  **Phân tích** theo đúng code trong protocol, chép biên nhận vào repo.
6.  **Kiểm toán** mọi số bằng `scripts/audit/headline_numbers.py`.

Protocol chính:

  Protocol                                                                                              Dùng cho
  ----------------------------------------------------------------------------------------------------- --------------------------
  `lidds-ml-v5` (+ 3 amendment)                                                                         Dataset và lượt live v5
  `lidds2019-development-v1` (+ amendment 1)                                                            Chọn t3
  `token-design-study-v1`                                                                               RQ2
  `pulse-live-v3-v1`, `pulse-live-v6-v1`, `pulse-live-final-v1`, `pulse-live-diurnal-final-v1`          Các lượt live
  `load-diurnal-v1`, `session-stream-v1`, `improvement-round-2`, `burst-round-v1`, `exec-identity-v1`   Các bước sau lượt thứ tư
  `token-probe-overhead-v1`, `app-overhead-v1`, `map-capacity-v1`, `load-cost-v1`                       Chi phí
  `rca-tree-quality-v1`, `rca-attribution-v1`, `rca-ring-check-v1`, `rca-stream-throughput-v1`          RCA
  `rule-intent-v1`, `exec-rule-baseline-v1`                                                             So với luật

Không job nặng nào chạy cùng lúc với lượt live, để điều kiện đo không đổi.

## 9. Kết quả của hệ thống cuối {#9-kết-quả-của-hệ-thống-cuối}

Hệ thống cuối: mô hình token **t3** cho từng workload, nhánh session **S1a** và điều chỉnh **A6**. Mô hình lấy từ fit `pulse-live-burst-fit-1128`, probe từ build `pulse-tokens-prog-bee57bf`. Mọi số dưới đây đo trên cụm cũ (sáu VM, kernel 6.8, đã xoá ngày 04/12/2026). Biên nhận nằm trong `validation-evidence/`.

### 9.1 RQ1: exploit thật trên dataset công khai {#91-rq1-exploit-thật-trên-dataset-công-khai}

**LID-DS 2021 official** (`thesis/chapters/evaluation.tex`, bảng `tab:lidds-ml`):

  Chỉ số                         Kỳ vọng     t3 (hệ thống cuối)
  ------------------------------ ----------- ---------------------------
  Recall                         ≥ 95 %      **97,25 %** (1.236/1.271)
  Bản ghi normal bị báo nhầm     báo kèm     **0,19 %** (15/7.938)
  Precision theo tỉ lệ dataset   ≥ 95 %      **98,8 %**
  Độ trễ p50 / p95               p95 ≤ 3 s   0,40 s / **1,54 s**

Ma trận nhầm lẫn của t3 trên official:

                     Báo        Không báo
  ------------------ ---------- -----------
  Bản ghi tấn công   TP 1.236   FN 35
  Bản ghi normal     FP 15      TN 7.923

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

### 9.2 RQ2: những lựa chọn thiết kế được giữ {#92-rq2-những-lựa-chọn-thiết-kế-được-giữ}

- **Cỡ đọc/ghi lúc syscall trả về** mang nhiều thông tin nhất. Bỏ nó thì mất 37/544 bản ghi tấn công của tập development.
- **Chỉ cần 5 trong 39 syscall có hook.** Trên official, tập 5 syscall cho cùng 1.238 phát hiện, với 17 thay vì 26 báo nhầm.
- **Ngưỡng Gumbel.** Gumbel không khớp đúng như một phân bố. Dù vậy, nó là quy tắc ngưỡng tốt nhất trong các quy tắc chỉ dùng dữ liệu normal đã thử.
- **Mô hình hơn luật đếm 4-gram chưa thấy** khi ngân sách báo nhầm thấp. Với 6 báo nhầm, mô hình bắt 530 bản ghi và luật đếm bắt 444.
- **Không thêm nhánh tần suất**, vì nó không thêm phát hiện nào mà chỉ thêm báo nhầm.

### 9.3 Lượt live cuối `pulse-live-diurnal-final-1128` {#93-lượt-live-cuối-pulse-live-diurnal-final-1128}

- **Thời gian:** 28/11 17:23 → 30/11 19:23 (+07), tức 180.000 s.
- **Protocol:** `pulse-live-diurnal-final-v1`.
- **Cấu hình:** S1a + A6, fit `pulse-live-burst-fit-1128`, probe `pulse-tokens-prog-bee57bf`, snapshot `runtime-da78519-20261128`; tải diurnal suốt lượt.
- **Biên nhận:** `validation-evidence/results-20261201/pulse-live-diurnal-final-1128/README.md`.

  Giả thuyết                  Kết quả
  --------------------------- ------------------------------------------------------------------------------------------------------------------------
  H0 tập chính                311/311; control 0/311; precision 100 %; p95 0,48 s
  H3 PAD 300                  104/104
  H7 tốc độ chậm              0,1 lần/s: 105/105; 0,5 lần/s: 103/103
  H8 bật--tắt 10 s            103/103 (control 1/103)
  H9 recall theo chế độ tải   100 % ở night 100/100, peak 67/67, steady 60/60, recovery 43/43, toolmix 35/35. Burst 6/6, dưới 30 trial nên không xét
  H10 gánh theo chế độ        Gộp 0,350; cao nhất ở burst 0,72 (gấp 2,07 lần), dưới mức 3 lần

Mọi tốc độ gộp lại:

  Tập                Bị báo
  ------------------ ------------------
  Tấn công fixture   728/728
  Control idle       0/728
  LOTL               695/728 (95,5 %)
  Event-generator    546/550
  Binary vô hại      728/728
  Lệnh quản trị      490/662

Sức khoẻ của lượt:

- mỗi worker chạy đủ 180.000 s;
- `insert_fail` = 0, tức map không đầy;
- 23,7 triệu cửa sổ được chấm, p95 0,32 s tính từ lúc cửa sổ đóng;
- 945/945 cặp trial chạy hết, không cặp nào dừng giữa chừng.

### 9.4 RQ4: process vô hại mới {#94-rq4-process-vô-hại-mới}

- **Binary vô hại hầu như luôn bị gắn cờ:** 728/728 ở lượt cuối. Lệnh quản trị bị gắn cờ 490/662 (74 %).
- **Nguyên nhân** có hai phần:
  - đợt syscall dựng process lúc khởi chạy (`mprotect`, `prlimit64`, `arch_prctl`, `brk`, `seccomp`, `setuid`...);
  - chính vòng lặp `getpid`/`clock_nanosleep` của binary, chưa từng xuất hiện trong normal.
- **Chỉ xét phần native:** lệnh quản trị 0/662 và binary vô hại 0/728. Nhưng tấn công cũng 0/728, vì tấn công vào qua exec nên thuộc luồng session.
- **Luật tên chương trình trong phiên exec** (`exec-rule-baseline-v1`, không đưa vào hệ thống), đo trên tập chính:

                  Đường cảnh báo (S1a + A6)   E1 (chương trình workload chưa học)   E0 (mọi phiên exec)
  --------------- --------------------------- ------------------------------------- ---------------------
  Tấn công        311/311                     306/311                               311/311
  Control idle    0/311                       0/311                                 191/311
  Lệnh quản trị   209/282                     156/282                               282/282
  Gánh            0,349                       0                                     1,44

Vì vậy recall trên cụm chỉ là bằng chứng **yếu** cho việc cần mô hình: với tấn công vào qua exec, một tên chương trình lạ đã đủ trong hầu hết trial. Bằng chứng chính cho mô hình là LID-DS, nơi exploit đi qua chính process của dịch vụ.

### 9.5 RQ5: chi phí {#95-rq5-chi-phí}

- **Microbenchmark** (`token-probe-overhead-v1`):
  - container được theo dõi: mỗi syscall đơn giản thêm 0,4--0,5 µs; `open` + `close` thêm 1,8--2,1 µs;
  - container **không** được theo dõi vẫn thêm 0,2--0,3 µs mỗi syscall.
- **Thẻ dòng dõi:** không có chi phí đo được.
- **Map 4-gram** (262.144 mục): không rơi gram nào cho tới 300.000 syscall/s trên một cgroup. Cửa sổ nặng nhất của tải thật chỉ có 6.901 gram, cách giới hạn khoảng 20 lần.
- **Request của ứng dụng thật** (8 req/s, 12 vòng tắt/bật): p50 thêm 10,5 ms, p95 thêm 15,9 ms (+5,7 %).
- **Toàn bộ worker theo mức tải** (`load-cost-v1`, 04/12, `validation-evidence/results-20261204/load-cost/README.md`):
  - worker dùng 0,29--0,39 core mỗi node;
  - chấm điểm p95 0,25--0,28 s;
  - ở 8 req/s, p95 của `/` thêm 0,8 ms và của `/api/products/` thêm 50 ms;
  - không mức tải nào thêm dưới 5 %; ở 24 req/s ứng dụng bão hoà.

### 9.6 RQ6: đường tới người nhận và RCA (lượt cuối) {#96-rq6-đường-tới-người-nhận-và-rca-lượt-cuối}

- **Kernel → Alertmanager:** p95 0,75 s.
- **Case riêng:** 846/935 tấn công có case của riêng nó.
- **Binary tấn công đứng hạng 1:** 65,0 % (lọt top 5: 86,4 %).
- Các case thiếu bằng chứng dồn vào hai chế độ peak và burst. Khi đó ring 120.000 sự kiện bị đầy và xoá mất sự kiện exec.
- Hai lượt kiểm ngắn sau đó (đã đưa vào hệ thống):
  - `rca-ring-1202`: 53/69 case ở peak/burst vẫn thiếu binary tấn công;
  - `rca-stream-1203`: 0/32 case thiếu, sau khi sửa bộ đọc (pipe 1 MB, mỗi luồng một process phân tích) và đặt `requests.cpu: 2` cho Tetragon.
- Xếp nghi phạm theo tên chương trình của cảnh báo thì binary tấn công đứng hạng 1 ở 780/780 case có binary đó.

## 10. Kết luận và giới hạn {#10-kết-luận-và-giới-hạn}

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


# Phần II. Toàn văn đồ án

Chuyển nguyên văn từ bản LaTeX của đồ án (`thesis/chapters/*.tex`, bản PDF: `thesis/main.pdf`). Số chương, mục, bảng và hình giữ như bản PDF; khoảng tin cậy được bỏ theo quy ước của tài liệu này.

## Tóm tắt {#tóm-tắt .unnumbered}

Sentinel Pulse phát hiện hành vi bất thường của container Kubernetes bằng một mô hình ngôn ngữ trên token syscall do eBPF dựng trong kernel, học chỉ từ normal. Trên dataset công khai LID-DS 2021, hệ thống cuối (t3) phát hiện 97,25% bản ghi tấn công với 0,19% bản ghi normal bị báo nhầm. Trên một cụm thật, qua năm lượt live blind, nó bắt mọi tấn công ở tốc độ chính (lượt cuối, 50 giờ dưới tải theo giờ trong ngày: 311/311, không control idle nào bị báo), kể cả tấn công chậm 0,1 lần/s, và cảnh báo tới cuối cửa sổ báo sau p95 dưới 0,5 s.

**Bài toán.** Công cụ runtime dựa trên luật (Falco, Tetragon) chỉ bắt được hành vi đã biết trước. Phát hiện bất thường từ syscall thì có từ thập niên 1990, nhưng phần lớn công trình đánh giá offline trên trace đã ghi sẵn. Chúng hiếm khi đo độ trễ tới người nhận, gánh cảnh báo trên tải thật, hay khả năng tách tấn công khỏi một process vô hại mới.

**Cách làm.**

- **Thu thập:** probe eBPF móc `sys_enter`, `sys_exit` và seccomp, biến mỗi syscall thành một token 32 bit: tên, cộng mã lỗi, chế độ mở và thư mục đầu của file, hoặc cỡ đọc ghi lúc trả về. Kernel đếm chuỗi 4 token theo từng thread trong cửa sổ 0,5 s.

- **Mô hình:** mỗi workload có một mô hình ngôn ngữ 4-gram làm mượt Witten--Bell. Điểm của cửa sổ là trung bình 3 độ bất ngờ lớn nhất. Ngưỡng là phân vị của phân bố Gumbel khớp trên cực đại của điểm giữ ra (cross-fit 5 fold), chỉ dùng normal. Một cửa sổ vượt ngưỡng là báo. Từ lượt cuối, phần native của cửa sổ được chấm bằng mô hình của workload và phần vào qua runtime exec bằng một mô hình session gộp; một trong hai vượt là báo.

- **Đường cảnh báo và RCA:** bridge đẩy cảnh báo thẳng vào Alertmanager; RCA dựng cây bằng chứng process từ sự kiện Tetragon cho mỗi cảnh báo đã gửi.

**Đánh giá.** Mọi kỳ vọng và luật chọn được đăng ký trước khi đọc dữ liệu.

- **LID-DS 2021 official** (15 kịch bản lỗ hổng thật), t3: recall 97,25%, 0,19% bản ghi normal bị báo nhầm, precision theo tỉ lệ của dataset 98,8%, p95 1,54 s; 13/15 kịch bản đạt 100%, ZipSlip 97,6%, Juice-Shop 61,2%. CB-DS (9 kịch bản thoát container): 891/891, 3/1.410 bản ghi normal bị báo nhầm.

- **Năm lượt live blind** (24, 24, 26, 45 và 50 giờ) trên cụm 3 worker chạy ứng dụng AIMS (21 workload). Mỗi trial gồm tấn công, control idle, một binary vô hại và (từ lượt thứ hai) một lệnh quản trị thật; lượt thứ ba thêm trial pha loãng và một bước tấn công chỉ dùng tool của image; lượt thứ tư chạy t3 và thêm tốc độ 0,1 và 0,5 lần/s, nhịp bật--tắt 10 s và một hành động của event-generator của Falco; lượt cuối chạy cùng campaign dưới tải theo giờ trong ngày, với nhánh session (S1a) và $\alpha'$ theo workload (A6) trên đường cảnh báo. Lượt cuối (lượt thứ tư trong ngoặc):

| Chỉ số, tập chính (6, 12, 24 hành vi/s) | Kỳ vọng | Kết quả |
|:-----------------------------------|:------------------|:------------------|
| Recall | ≥ 95% | 311/311 (296/296) |
| Precision | ≥ 95% | 100% (100%) |
| Control idle dương | ≤ 5% | 0/311 (0/296) |
| p95 kernel → cuối cửa sổ báo | ≤ 3 s, ưu tiên \< 2 s | 0,48 s (0,46 s) |
| Tốc độ 0,1 / 0,5 lần/s, bật--tắt, PAD 300 | ≥ 95% | 105/105, 103/103, 103/103, 104/104 |
| Recall theo từng chế độ tải (≥ 30 trial) | ≥ 95% | 100% ở cả năm chế độ |
| p95 kernel → Alertmanager |  | 0,75 s (3,04 s) |

- **Gánh cảnh báo:** 0,35 đợt/replica-giờ trên đuôi normal ở lượt cuối, không chế độ tải nào quá 2,1 lần mức gộp; t3 cả cửa sổ trên cùng cửa sổ là 0,47 và burst 3,4 lần. Lượt thứ tư (t3): 0,36; với cấu hình v5 là 0,17, và 0,41 khi mô hình học ít normal hơn. Phần lớn đợt có cửa sổ chứa lệnh của exec probe; sự kiện Kubernetes chỉ giải thích 5/223 đợt.

- **RCA:** 467/522 tấn công có case riêng ở lượt thứ hai, 711/735 ở lượt thứ ba sau bản sửa điều kiện đua, 766/809 ở lượt thứ tư, 846/935 ở lượt cuối; với thứ tự bước xáo ngẫu nhiên, hạng 1 của binary tấn công không phụ thuộc thứ tự (lượt thứ ba 75,5% và 76,4%, lượt thứ tư 68,4% và 69,2%). Sau lượt cuối, bộ đọc sự kiện được sửa: case peak và burst thiếu binary tấn công giảm từ 53/69 xuống 0/32 qua hai lượt kiểm ngắn.

- **Kẻ tấn công thích nghi và luật:** chèn 30 hoặc 300 cặp syscall quen sau mỗi thao tác tấn công không làm lọt trial nào (105/105 mỗi mức ở lượt thứ ba, 95/95 ở lượt thứ tư). Luật hạ cảnh báo của tool-thuộc-image xoá báo nhầm lệnh quản trị nhưng cũng xoá mọi tấn công dùng tool-thuộc-image (lượt thứ tư 286/286 còn 0/286), nên không được nhận. Một luật song song theo danh mục ý đồ (`setuid`, `capset`, `seccomp`...) chỉ bắt thêm 6 hành động event-generator nhưng kích hoạt ở 461/694 control idle và đẩy gánh lên 6,44 đợt/replica-giờ, vì runtime gọi chính các syscall đó khi dựng mọi process qua exec, kể cả exec probe; không được nhận.

- **Kiểm từng lựa chọn thiết kế** (development): chỉ 5 trong 39 syscall có hook là cần, và trên official tập 5 syscall cho cùng 1.238 phát hiện với 17 thay vì 26 báo nhầm; quanh bộ tham số đang dùng kết quả phẳng; Gumbel không đúng như một phân bố nhưng là quy tắc ngưỡng tốt nhất đã thử.

- **Chi phí:** khoảng 0,4--0,5 µs mỗi syscall đơn giản của container được theo dõi, 0,2--0,3 µs cho syscall của container khác; worker 0,3 core mỗi node.

**Giới hạn chính.**

- Mô hình bắt "process mới" chứ chưa phân biệt được ác ý: ở lượt thứ tư binary vô hại bị gắn cờ 288/288 và lệnh quản trị thật 254/260. Thẻ dòng dõi trong kernel cho thấy hướng ra: chấm riêng phần native thì lệnh quản trị chỉ còn 0/606 và binary vô hại 1/672 bị gắn cờ (lượt thứ tư), nhưng tấn công vào qua `kubectl exec` cũng nằm ngoài phần đó. Mô hình hơn rõ một luật đếm 4-gram chưa thấy ở báo nhầm thấp, nhưng khi tấn công chỉ dùng chuỗi đã thấy thì cả hai đều không phát hiện gì.

- Trên LID-DS 2019, t3 được chọn trên 30% bản ghi development của chính bộ dữ liệu này, sau khi cấu hình trước đó không đạt mức đăng ký trên bộ này. Trên 70% còn lại, t3 phát hiện 817/841 (97,15%) bản ghi tấn công với dung sai nhãn 1 s (582/841 khi không có dung sai) và 0,46% báo nhầm. p95 là 10,95 s, không đạt 3 s, vì ở bốn kịch bản hành vi lạ đầu tiên xuất hiện nhiều giây sau mốc nhãn.

- Gánh cảnh báo còn trên ngân sách 0,1 đợt/replica-giờ, và t3 gấp đôi v5.

- Tấn công trên cụm là fixture tự viết, trên một cụm và một ứng dụng; nhãn chưa được người độc lập review.

**Từ khóa:** eBPF, syscall, phát hiện bất thường, mô hình ngôn ngữ, Kubernetes, an ninh runtime.

## Danh mục từ viết tắt và thuật ngữ {#danh-mục-từ-viết-tắt-và-thuật-ngữ .unnumbered}

| Từ | Nghĩa trong đồ án |
|:-----------------|:-----------------------------------------------------|
| -gram | chuỗi 4 token liên tiếp của cùng một thread |
| AIMS | An Internet Media Store, ứng dụng microservice chạy trên cụm thử nghiệm (21 workload) |
| benign trigger | cảnh báo đúng về một sự kiện có thật nhưng hợp lệ trong môi trường [@alahmadi2022] |
| binary vô hại | đối chứng: một binary chỉ gọi `getpid` và `clock_nanosleep`, chạy qua cùng đường `kubectl exec` với tấn công |
| cgroup | nhóm tài nguyên của kernel; mỗi container có một cgroup riêng |
| control idle | đối chứng: 15 s không làm gì trên container của trial |
| cross-fit | chia dữ liệu học thành nhiều phần, chấm mỗi phần bằng mô hình học từ các phần còn lại |
| development, official | phần dữ liệu dùng để chọn thiết kế, và phần chỉ dùng để xác nhận một lần |
| đợt cảnh báo | các cửa sổ báo của cùng container cách nhau dưới 15 s, gộp thành một |
| eBPF | cơ chế nạp chương trình nhỏ, đã kiểm, vào kernel Linux |
| gánh cảnh báo | số đợt cảnh báo trên mỗi replica-giờ của dữ liệu normal |
| Gumbel | phân bố cực trị dùng để đặt ngưỡng trên cực đại của điểm normal |
| LID-DS | Leipzig Intrusion Detection Data Set, dataset syscall công khai có exploit thật [@grimmer2022] |
| ML | học máy; ở đây là mô hình ngôn ngữ trên token của Pulse |
| p50, p95 | phân vị 50% và 95% (của độ trễ) |
| RCA | truy nguyên nguyên nhân: cây bằng chứng process quanh một cảnh báo |
| replica | một Pod trong nhiều Pod giống nhau của cùng controller |
| replica-giờ | một giờ dữ liệu đã chấm của một container |
| STIDE | phát hiện bằng tập chuỗi syscall ngắn đã thấy [@forrest1996] |
| syscall | lời gọi hệ thống |
| token | một lần syscall được mã hoá: tên, cộng mã lỗi, chế độ mở và thư mục đầu, hoặc cỡ đọc ghi |
| Witten--Bell | cách làm mượt mô hình n-gram, dành xác suất cho điều chưa thấy theo số tiếp nối khác nhau [@witten1991] |
| workload | cặp (controller, tên container), ví dụ `production/aims-redis:aims-redis` |

## Chương 1. Mở đầu

Đồ án xây dựng và đánh giá live một hệ thống phát hiện bất thường runtime cho container. Hệ thống thu syscall bằng eBPF, học hành vi bình thường của từng workload bằng một mô hình ngôn ngữ trên token syscall, và báo đủ nhanh để người vận hành kịp phản ứng.

### 1.1 Bối cảnh

Kubernetes chạy nhiều container của nhiều ứng dụng trên cùng một kernel. Một container bị chiếm quyền có thể dò kernel, đổi namespace, chạy binary lạ hoặc theo dõi process khác. Một exploit đi qua ứng dụng có thể đọc file ngoài thư mục quen hay ghi dữ liệu bất thường. Mọi hành vi đó đều phải đi qua syscall, nên syscall là điểm quan sát chung cho tấn công ở tầng process.

Hai hướng giám sát đang có:

- **Luật runtime** (Falco, Tetragon): khớp sự kiện với mẫu đã biết. Chúng nhanh và dễ giải thích, nhưng chỉ bắt được hành vi mà người viết luật đã lường trước.

- **Phát hiện bất thường từ syscall:** học hành vi bình thường rồi báo khi lệch, nên bắt được cả hành vi chưa có luật.

Hướng thứ hai có ba khoảng trống khi đưa vào vận hành (Chương 3 trình bày chi tiết):

1.  Phần lớn công trình đánh giá offline trên trace ghi sẵn, với tham số đầy đủ, nên không biết mô hình còn đúng không khi chỉ có thông tin mà một probe chi phí thấp thu được trên cụm, và không đo độ trễ từ kernel tới người nhận cảnh báo.

2.  Hiếm công trình đo gánh cảnh báo trên tải thật kéo dài nhiều giờ, trong khi gánh này mới quyết định người vận hành có dùng hệ thống hay không.

3.  Gần như không công trình nào có đối chứng là một process vô hại mới chạy cùng đường exec với tấn công. Thiếu đối chứng này, không thể biết detector bắt ác ý hay chỉ bắt sự mới lạ.

### 1.2 Mục tiêu

Sentinel Pulse phải đạt đồng thời bốn kỳ vọng, trên cụm thật và trên dataset công khai có exploit thật. Bốn kỳ vọng này được đặt trước mọi lượt đánh giá:

| Kỳ vọng                              | Ngưỡng                          |
|:-------------------------------------|:--------------------------------|
| Precision                            | ≥ 95%                           |
| Recall                               | ≥ 95%                           |
| Tỉ lệ control idle bị báo (trên cụm) | ≤ 5%                            |
| p95 độ trễ kernel → cảnh báo         | \< 2 s ưu tiên, ≤ 3 s chấp nhận |

: Bảng 1.1. Bốn kỳ vọng của hệ thống.

Ngoài bốn kỳ vọng, gánh cảnh báo trên normal và tỉ lệ process vô hại mới bị gắn cờ cần thấp nhất có thể, với ngân sách tham chiếu cho gánh là 0,1 đợt/replica-giờ. Mô hình chỉ học từ normal, không dùng nhãn tấn công, để phát hiện được cả tấn công chưa biết.

### 1.3 Câu hỏi nghiên cứu

1.  **RQ1.** Một mô hình học từ normal, chỉ dùng thông tin mà probe eBPF thu được, có phát hiện được exploit thật của dataset công khai với recall và precision trên 95% không?

2.  **RQ2.** Lựa chọn thiết kế nào mang kết quả: loại thông tin, từng syscall có hook, tham số, cách đặt ngưỡng? Mô hình có hơn một luật đếm chuỗi chưa thấy không?

3.  **RQ3.** Trên cụm thật, mô hình có đạt bốn kỳ vọng không, và gánh cảnh báo bao nhiêu?

4.  **RQ4.** Mô hình phân biệt được tấn công với một process vô hại mới đến đâu?

5.  **RQ5.** Probe eBPF và worker tốn bao nhiêu?

6.  **RQ6.** Cảnh báo tới người nhận nhanh đến đâu, và RCA có chỉ ra process gây ra cảnh báo không?

### 1.4 Đóng góp

1.  **Probe eBPF dựng token syscall trong kernel:** mỗi syscall thành một token 32 bit mang tên, mã lỗi, chế độ mở và thư mục đầu, hoặc cỡ đọc ghi lúc trả về; kernel đếm 4-gram theo thread trong cửa sổ 0,5 s.

2.  **Mô hình ngôn ngữ trên token, học chỉ từ normal,** với ngưỡng Gumbel đặt trên điểm giữ ra của cross-fit. Cùng một mô hình (hệ thống cuối t3) đạt recall 97,25% với 0,19% bản ghi normal bị báo nhầm trên LID-DS 2021 official, và trên cụm thật, cùng nhánh session, bắt 311/311 tấn công với p95 0,48 s trong 50 giờ tải theo giờ trong ngày, kể cả tấn công chậm 0,1 lần/s.

3.  **Hệ thống Sentinel Pulse chạy trên cụm thật:** probe, worker chấm điểm theo workload, đường cảnh báo qua Alertmanager và RCA từ Tetragon.

4.  **Phương pháp đánh giá có đăng ký trước:** protocol, kỳ vọng và luật chọn được commit trước khi đọc dữ liệu; lượt live 24--50 giờ với control idle và binary vô hại; mọi con số trong đồ án được tính lại từ biên nhận.

5.  **Phát hiện thực nghiệm:** mô hình phát hiện sự mới lạ, không phải ác ý. Binary vô hại bị gắn cờ 288/288 và lệnh quản trị thật 254/260 ở lượt thứ tư; mô hình hơn rõ một luật đếm chuỗi chưa thấy ở báo nhầm thấp, nhưng cả hai đều mù khi tấn công chỉ dùng chuỗi đã thấy.

### 1.5 Cấu trúc đồ án

- **Chương 2** trình bày nền tảng: syscall, eBPF, mô hình ngôn ngữ n-gram, cực trị và cross-fit.

- **Chương 3** đặt Pulse cạnh các công trình liên quan.

- **Chương 4 và 5** mô tả thiết kế và cài đặt.

- **Chương 6** đánh giá theo từng câu hỏi nghiên cứu.

- **Chương 7** thảo luận giới hạn.

- **Chương 8** kết luận.

## Chương 2. Nền tảng

Pulse ghép bốn mảnh. eBPF dựng token và đếm chuỗi syscall trong kernel. Một mô hình ngôn ngữ n-gram ước lượng xác suất của chuỗi đó. Lý thuyết cực trị cho cách đặt ngưỡng chỉ từ normal. Cross-fit cho điểm của normal mà mô hình chưa học. Chương này nêu ý chính của từng mảnh và điều kiện để nó đúng.

### 2.1 Syscall là điểm quan sát

Mọi tác động của một process lên hệ thống đều đi qua syscall: mở file, cấp phát bộ nhớ, tạo process, đổi namespace, kết nối mạng. Trên kernel Linux 6.8 x86-64 của cụm, header `unistd_64.h` định nghĩa 373 ID syscall.

Một ứng dụng ổn định chỉ dùng một phần nhỏ trong số đó, và dùng theo những chuỗi lặp lại. @ghavamnia2020b cho thấy server có pha khởi tạo và pha phục vụ cần hai tập syscall khác nhau. Ngoài tên syscall, tham số và giá trị trả về cũng mang thông tin: đường dẫn được mở, số byte đọc ghi, mã lỗi. @forrest1996 dùng các chuỗi syscall ngắn làm định nghĩa của "self" cho một process; @warrender1999 so nhiều mô hình dữ liệu trên cùng ý đó.

### 2.2 eBPF

eBPF cho phép nạp chương trình nhỏ vào kernel sau khi bộ kiểm tra (verifier) xác nhận chương trình kết thúc và chỉ truy cập bộ nhớ hợp lệ. Chương trình gắn vào điểm móc của kernel và ghi kết quả vào map, một cấu trúc khoá--giá trị mà user space đọc được.

Pulse dùng bốn đặc điểm của eBPF:

- **Raw tracepoint `sys_enter` và `sys_exit`** chạy trước và sau mọi syscall của node. Ở `sys_exit` có giá trị trả về, nên có mã lỗi và số byte thực. Vì cả hai chạy cho mọi syscall, process không được theo dõi cũng trả một phần chi phí: probe phải chạy rồi mới lọc được theo cgroup.

- **Map theo cgroup và theo thread:** dữ liệu được gom theo ID cgroup của container, và trạng thái của từng thread (vài token gần nhất) được giữ giữa các lần syscall. User space chỉ cần đọc map theo chu kỳ, không phải nhận từng sự kiện.

- **Đọc cấu trúc kernel qua BTF và CO-RE:** chương trình đi được từ file descriptor tới `struct file` và cây dentry, mà không phải biên dịch lại cho từng kernel.

- **Không có số thực dấu phẩy động** trong eBPF [@osaki2024]. Pulse để mọi phép tính xác suất ở user space; kernel chỉ dựng token và đếm.

### 2.3 Kubernetes, cgroup và workload

Kubernetes chạy mỗi container trong một cgroup riêng, nên ID cgroup xác định duy nhất container trên node. Một controller (Deployment, StatefulSet) tạo nhiều Pod giống nhau gọi là replica, thường trải trên nhiều node.

Đồ án gọi một cặp (controller, tên container) là **workload**, ví dụ `production/aims-redis:aims-redis`. Các replica của cùng workload chạy cùng image và cùng code, nên Pulse học một mô hình cho mỗi workload, dùng chung cho mọi replica của nó.

### 2.4 Mô hình ngôn ngữ n-gram

Một mô hình ngôn ngữ gán xác suất cho chuỗi ký hiệu bằng quy tắc chuỗi, $P(t_1 \ldots t_n) = \prod_i P(t_i \mid t_1 \ldots t_{i-1})$. Mô hình n-gram giả thiết ký hiệu tiếp theo chỉ phụ thuộc $n-1$ ký hiệu ngay trước nó, nên chỉ cần đếm các chuỗi độ dài $n$ trên dữ liệu học [@chen1999].

Vấn đề chính là *tần suất bằng không*: một chuỗi chưa từng thấy khi học sẽ có xác suất bằng 0 nếu chỉ chia số đếm. Làm mượt dành một phần xác suất cho điều chưa thấy và chia lại theo ngữ cảnh ngắn hơn. Witten--Bell [@witten1991] đặt phần dành cho điều chưa thấy sau ngữ cảnh $h$ tỉ lệ với số ký hiệu *khác nhau* từng theo sau $h$: một ngữ cảnh luôn được theo sau bởi cùng vài ký hiệu thì ít khả năng gặp ký hiệu mới. Dạng nội suy trộn ước lượng của mọi độ dài ngữ cảnh, từ dài tới ngắn; @chen1999 so sánh có hệ thống các phương pháp làm mượt này.

Dùng mô hình ngôn ngữ để phát hiện bất thường thì đo *độ bất ngờ* $-\ln P$ của dữ liệu mới: chuỗi càng khó xảy ra dưới mô hình của normal thì càng bất thường. @kim2016 làm điều này với LSTM trên chuỗi syscall; @fournier2023 so mô hình n-gram với các mô hình ngôn ngữ lớn hơn cho bài toán phát hiện điều mới trong trace syscall.

### 2.5 Cực trị và phân bố Gumbel

Một detector chấm hàng triệu cửa sổ; điều cần kiểm soát là *cửa sổ lớn nhất* trong mỗi đơn vị normal vượt ngưỡng hiếm đến đâu. Lý thuyết cực trị cho biết: với điều kiện khá rộng, cực đại của một khối lớn các biến ngẫu nhiên hội tụ về phân bố cực trị tổng quát, mà phân bố Gumbel là trường hợp đuôi mũ [@coles2001]: $$F(x) = \exp\!\left(-\exp\!\left(-\frac{x - \mu}{\beta}\right)\right).$$ Trung bình của nó là $\mu + 0{,}5772\,\beta$ và phương sai là $\pi^2 \beta^2 / 6$, nên khớp theo moment chỉ cần trung bình và độ lệch chuẩn của các cực đại. Ngưỡng mà một cực đại chỉ vượt với xác suất $\alpha$ là $\tau = \mu - \beta \ln(-\ln(1 - \alpha))$.

@siffer2017 dùng lý thuyết cực trị để đặt ngưỡng phát hiện bất thường trên luồng dữ liệu mà không cần giả thiết về phân bố gốc. Điều kiện để mức $\alpha$ đúng là các cực đại độc lập và cùng phân bố; trên cụm thật, hành vi đổi theo tải và theo thời gian, nên $\alpha$ là mức thiết kế, không phải bảo đảm.

### 2.6 Điểm giữ ra và cross-fit

Nếu chấm normal bằng chính mô hình đã học nó, điểm sẽ thấp hơn điểm của normal mới, vì mọi chuỗi trong dữ liệu học đều đã được đếm. Ngưỡng đặt trên các điểm đó sẽ quá thấp và báo nhầm nhiều. Cách chuẩn là chấm mỗi phần dữ liệu bằng một mô hình không học phần đó: chia dữ liệu thành $K$ phần, học $K$ mô hình trên $K-1$ phần, chấm phần còn lại. @barber2021 dùng điểm giữ ra theo kiểu này (jackknife+, CV+) để dựng khoảng dự đoán có bảo đảm; Pulse dùng cùng ý tưởng để đặt ngưỡng, nhưng không thừa hưởng bảo đảm đó, vì cửa sổ của cùng container không hoán đổi được với nhau.

### 2.7 Luật runtime: Falco và Tetragon

- **Falco** khớp luật trên luồng sự kiện syscall, ví dụ mở shell trong container hoặc chạy binary không có trong image.

- **Tetragon** gắn policy kprobe vào hàm kernel và xuất sự kiện process có `exec_id`. Pulse dùng Tetragon làm nguồn sự kiện exec, fork và kết nối cho RCA.

Một so sánh ba công cụ trên Kubernetes [@syairozi2025] cho biết cỡ độ trễ của luật:

- thời gian phát hiện trung bình khoảng 1,12--1,18 s cho thoát container và DoS;

- Tetragon tốn khoảng 6,5 millicore, Falco khoảng 431,5 millicore;

- bài này không có tải vô hại để đo báo nhầm.

### 2.8 Thống kê dùng trong đánh giá



- **Tỉ lệ nền:** campaign cân bằng 1:1 giữa tấn công và control, nên precision trên campaign không phản ánh precision ở tỉ lệ tấn công thật [@arp2022]. Đồ án luôn báo kèm gánh cảnh báo trên toàn bộ normal.

## Chương 3. Công trình liên quan

Phát hiện xâm nhập từ syscall đã có gần 30 năm, và mô hình chuỗi trên syscall cũng vậy. Chỗ Pulse khác nằm ở hai điều: token mang đúng thông tin mà một probe eBPF thu được trên cụm thật, và cách đánh giá đo độ trễ tới cảnh báo, gánh cảnh báo theo giờ và đối chứng là process vô hại mới.

### 3.1 Phát hiện bất thường từ syscall

| Công trình | Biểu diễn | Mô hình | Kết quả tác giả báo cáo |
|:-----------------|:-----------------|:-----------------|:------------------|
| [@forrest1996] (STIDE) | Chuỗi syscall ngắn liên tiếp | Tập "self" của các chuỗi | Phát hiện xâm nhập vào sendmail, lpr |
| [@warrender1999] | Chuỗi syscall | So STIDE, luật, HMM | Không mô hình nào vượt hẳn trên mọi dữ liệu |
| [@abed2016] | Túi tần suất syscall (BoSC) theo epoch, thu từ kernel host | So khớp với túi normal | MySQL trong container: phát hiện 100%, FPR khoảng 2% |
| [@kim2016] | Chuỗi syscall | Mô hình ngôn ngữ LSTM + ensemble ngưỡng | Dataset công khai |
| [@castanhel2020] | Cửa sổ syscall trong Docker | Bộ phân loại một lớp | Cửa sổ nhỏ đã cho F1 chấp nhận được |
| [@elkhairi2022] (CHIDS) | Syscall, tham số, tần suất trong đồ thị ngữ cảnh | Mô hình đồ thị | 11.700 trace normal, 1.980 attack, 20 kịch bản |
| [@fournier2023] | Chuỗi syscall | n-gram, LSTM, Transformer | So các mô hình ngôn ngữ cho phát hiện điều mới |
| [@elkhairi2024] (ReplicaWatcher) | Sự kiện kernel theo replica | So sánh các replica, không huấn luyện | Precision 91,08%, recall 98,35% |
| [@bortolini2025] | Syscall gom theo mức đe dọa, ma trận bigram | Transformer | F1 0,90 so với 0,92 của bản đầy đủ |
| [@zehra2025] (FedMon) | Syscall + mạng qua eBPF, nhiều cụm | VAE + Isolation Forest, học liên kết | Precision 94%, recall 91% |
| [@zhou2026] | Mở file, ngữ nghĩa đường dẫn | Autoencoder có attention | Recall 82,0%, FPR 0,79% |
| **Sentinel Pulse** | Token syscall (tên + mã lỗi, chế độ mở và thư mục, cỡ đọc ghi) dựng bằng eBPF; 4-gram theo thread, cửa sổ 0,5 s | Mô hình ngôn ngữ Witten--Bell theo workload, ngưỡng Gumbel trên điểm giữ ra | LID-DS 2021 official: recall 97,40%, báo nhầm 0,33% bản ghi; live 24 giờ: 314/314, p95 0,49 s, tới Alertmanager p95 0,68 s |

: Bảng 3.1. Các công trình phát hiện bất thường từ syscall.

Bảng không dùng để so con số giữa các dòng. Đơn vị đánh giá khác nhau (trace, epoch, cửa sổ 0,5 s), tỉ lệ normal/attack khác nhau, và định nghĩa báo nhầm cũng khác nhau.

Ba bài học từ dòng công trình này khớp với kết quả của Pulse:

- **Tham số syscall và ngữ cảnh process tách được hành vi tốt hơn tên syscall** (CHIDS; [@zhou2026]). Trên LID-DS 2021, bỏ cỡ đọc ghi khỏi token làm mất 37/544 bản ghi tấn công development (mục 6.3).

- **Mô hình chuỗi lớn hơn chưa chắc tốt hơn n-gram** [@warrender1999; @fournier2023]. Trên development của Pulse, một LSTM lớn cũng không hơn mô hình 4-gram.

- **Detector học từ normal phát hiện điều mới, không phải ác ý.** Đây là giới hạn chung của cả dòng công trình, và cũng là giới hạn chính của Pulse (mục 6.5).

### 3.2 Dataset công khai

LID-DS 2021 [@grimmer2022] ghi syscall kèm tham số và giá trị trả về cho 15 kịch bản lỗ hổng thật. Mỗi kịch bản có ba vai là container Docker: kẻ tấn công, nạn nhân và người dùng. Dataset chia sẵn thành training, validation, test normal và test có tấn công. CB-DS, bộ Container Breakout của bài CHIDS [@elkhairi2022], gồm 9 kịch bản thoát container trên một container E-shop.

Đồ án chạy đúng mô hình và bảng chữ token của cụm trên trace của hai dataset (mục 6.2). Đây là điểm so sánh công khai với tài liệu: kết quả duy nhất trên đủ 15 kịch bản LID-DS 2021 mà tác giả dataset công bố là STIDE.

### 3.3 Né tránh

@wagner2002 cho thấy kẻ tấn công có thể chèn syscall vô tác dụng hoặc thay syscall tương đương, để chuỗi độc hại khớp mô hình normal. Thực nghiệm của họ cũng cho thấy một giới hạn của kẻ tấn công: syscall không có trong hồ sơ normal thì không giấu được. @tan2002 chỉ ra rằng một detector chuỗi chỉ thấy một chuỗi lạ khi cửa sổ của nó dài ít nhất bằng chuỗi đó. Với IDS dựa trên đồ thị provenance, @goyal2023 né được 100% trên 5 hệ thống mà không đổi hành vi tấn công. Mục 7.4 bàn hệ quả cho Pulse.

### 3.4 Thu hẹp bề mặt tấn công

Confine [@ghavamnia2020a] phân tích tĩnh image Docker để sinh hồ sơ seccomp. Với 150 image công khai, nó tắt được ít nhất 145/326 syscall ở hơn nửa số container. Hướng này chặn trước, còn Pulse phát hiện sau; hai hướng bổ sung cho nhau: hồ sơ seccomp chặt làm giảm số hành vi mà kẻ tấn công còn dùng được, và Pulse vẫn thấy hành vi lạ trong phần còn được phép.

### 3.5 Gánh cảnh báo và truy nguyên

- **@alahmadi2022** khảo sát người làm SOC. Phần lớn cái gọi là báo nhầm là *benign trigger*: detector thấy đúng một sự kiện có thật, chỉ là sự kiện hợp lệ. Binary vô hại và lệnh quản trị là đúng dạng này.

- **NoDoze** [@hassan2019] chấm độ bất thường của từng cạnh trong đồ thị phụ thuộc theo tần suất lịch sử, giảm 84% báo nhầm trên 364 alert.

- **Kairos** [@cheng2023] đưa bốn tiêu chí cho IDS provenance: phạm vi, không cần biết trước tấn công, kịp thời và tái dựng tấn công. Đồ án dùng bốn tiêu chí này làm khung cho RCA.

- **ORTHRUS** [@jiang2025] đo chất lượng quy kết bằng công sức analyst cần để điều tra. Đồ án dùng thứ hạng của process nghi phạm như một đại lượng theo tinh thần đó.

### 3.6 Khoảng trống Pulse nhắm tới

Không công trình nào ở mục 3.1 có đối chứng là một process vô hại mới chạy cùng đường exec với tấn công. Hầu như không công trình nào báo độ trễ từ kernel tới cảnh báo, hay gánh cảnh báo theo giờ trên tải thật. Các mô hình chuỗi syscall thường được đánh giá offline trên trace có sẵn tham số, chưa trên dữ liệu mà một probe eBPF chi phí thấp thu được ngay trên cụm. Pulse đóng góp ở các chỗ này: cùng một mô hình chạy trên dataset và trên cụm, đối chứng binary vô hại, và đo độ trễ cùng gánh cảnh báo với protocol đăng ký trước.

## Chương 4. Thiết kế Sentinel Pulse

Sentinel Pulse có bốn phần nối tiếp nhau:

1.  **Probe eBPF** trong kernel biến mỗi lần syscall của container thành một token và đếm các chuỗi 4 token theo từng thread.

2.  **Mô hình ngôn ngữ theo workload**, học chỉ từ normal, chấm mỗi cửa sổ 0,5 s.

3.  **Đường cảnh báo** đẩy cửa sổ vượt ngưỡng thẳng vào Alertmanager của cụm.

4.  **RCA** dựng cây bằng chứng process quanh mỗi cảnh báo đã gửi đi.

Hình 4.1 cho thấy toàn bộ hệ thống. Trên mỗi worker, kernel chỉ dựng token và đếm 4-gram; mọi phép tính xác suất nằm ở user space. Master chỉ đọc decision đã ghi, không can thiệp vào việc chấm điểm. Mô hình được học offline từ normal của chính cụm, khoá bằng SHA-256 và không đổi trong một lượt chạy. Các mục sau đi lần lượt qua mô hình đe dọa, mô hình ML (Hình 4.2), RCA và đường cảnh báo; probe trong kernel ở Hình 5.1.

![Hình 4.1. Kiến trúc Sentinel Pulse của lượt live cuối: thành phần trên mỗi worker và trên master, lưu trữ, học mô hình; khung tím đứt nét chỉ dùng khi đánh giá (hình draw.io, trang 1).](docs/architecture/export/1-tong-quan.png){width="16cm"}

### 4.1 Mô hình đe dọa

- **Kẻ tấn công** đã chạy được code bên trong một container ứng dụng, tức giai đoạn *sau khi xâm nhập*, hoặc đang khai thác lỗ hổng của chính dịch vụ trong container. Trên cụm, họ khởi chạy một process mới và thử các thao tác ở mức syscall: đổi namespace, ptrace, exec bất thường, đổi quyền vùng nhớ, gọi API seccomp. Trên dataset, exploit đi qua chính ứng dụng.

- **Phạm vi được bảo vệ** là mọi replica của 21 workload trong namespace `production`. Pod hạ tầng, pod tạo tải và các master không được chấm điểm.

- **Giả thiết tin cậy:** kernel, eBPF, Tetragon và worker của Pulse chưa bị chiếm. Dữ liệu normal dùng để học và đặt ngưỡng không chứa tấn công.

- **Ngoài phạm vi:**

  - kẻ tấn công thích nghi chỉ dùng chuỗi syscall đã có trong normal của workload;

  - tấn công chỉ đổi ngữ nghĩa dữ liệu bên trong process mà không đổi hành vi hệ thống (mục 7.1);

  - tấn công vào host hay hạ tầng cụm.

Độ phủ của campaign trên cụm theo MITRE ATT&CK for Containers chỉ có một phần (Bảng 4.1).

| Chiến thuật | Campaign của đồ án |
|:-----------------------------|:-----------------------------------------|
| Initial access (khai thác ứng dụng public) | Không có trên cụm; có trên LID-DS 2021 |
| Execution | Một phần: binary mới chạy qua `kubectl exec`; `execveat` với fd không hợp lệ (luôn thất bại) |
| Persistence | Không có |
| Privilege escalation / thoát container | Một phần: `setns` với fd không hợp lệ (luôn thất bại); `ptrace(PTRACE_TRACEME)` trên process con của chính nó; 9 kịch bản thoát container của CB-DS |
| Stealth / defense impairment | Một phần: `seccomp` với thao tác không hợp lệ (luôn thất bại); `mprotect` trên trang nhớ ẩn danh của chính nó |
| Credential access | Không có |
| Discovery | Không có |
| Lateral movement | Không có |
| Impact (gồm chiếm tài nguyên kiểu đào coin) | Không có |

: Bảng 4.1. Độ phủ của campaign trên cụm theo chiến thuật MITRE ATT&CK for Containers.

LID-DS 2021 (mục 6.2) bù một phần cho initial access với 15 exploit thật đi qua ứng dụng, nhưng chỉ đánh giá offline.

### 4.2 Mô hình ML: mô hình ngôn ngữ trên token

Trọng tâm của đồ án là một mô hình học từ normal, không dùng nhãn tấn công, phát hiện được tấn công chưa biết. Mô hình (protocol `lidds-ml-v5`) là một mô hình ngôn ngữ thống kê, học không giám sát: nó không dùng mạng nơ-ron hay huấn luyện bằng gradient, mà học bằng cách đếm chuỗi token. Ý tưởng coi chuỗi syscall như một ngôn ngữ và báo khi xác suất thấp có từ @kim2016 và @fournier2023; phát hiện bằng chuỗi syscall ngắn có từ @forrest1996 và @warrender1999. Mô hình chỉ dùng thông tin mà probe thu được trên cụm, nên cùng một cách tính chạy được trên dataset và trên live.

**\1**

Ba quan sát trên development của LID-DS 2021 dẫn tới thiết kế:

1.  **Thông tin phân biệt nằm ở tham số và giá trị trả về.** Nhiều exploit giữ nguyên tập syscall và chỉ đổi dữ liệu: đường dẫn, số byte, mã lỗi. Cùng mô hình nhưng token chỉ là tên syscall chỉ phát hiện 89,5% bản ghi tấn công development, so với 97,4% khi token mang cỡ đọc ghi, chế độ mở và thư mục (mục 6.3).

2.  **Thứ tự trong thread mang tín hiệu.** Một service có nhiều thread chạy xen kẽ, và thứ tự các bước (mở, đọc, đóng) chỉ có nghĩa trong cùng một thread. Vì vậy mô hình học chuỗi theo thread thay cho số đếm của cả container.

3.  **Nhiều exploit chỉ lộ trong một cửa sổ, và lộ sớm.** Vì vậy một cửa sổ vượt ngưỡng là đủ để báo, và ngưỡng được đặt trên thang điểm liên tục.

**\1**

Phiên bản đầu của Pulse chỉ đếm: mỗi cửa sổ 0,5 s là một vector số lần gọi từng syscall của container, chấm bằng một rừng cây ExtraTrees [@geurts2006] và một nhánh *support* ghi vùng giá trị đã thấy của từng số đếm. Hai phép đo cho thấy vì sao phải đổi sang token:

- **LID-DS 2021.** Trên toàn bộ tập test, với tham số lấy nguyên từ cụm, mô hình đếm chỉ phát hiện 1.154/1.815 bản ghi tấn công (63,6%), p95 4,13 s. Số bị lọt dồn vào các exploit chạy trong chính process của dịch vụ: Heartbleed lọt 113/120 bản ghi, ZipSlip 114/118, `CVE-2018-3760` 117/122, Juice-Shop 116/121, `CVE-2019-5418` 100/120. Ở các exploit này, tập syscall và tần suất gần như không đổi; cái thay đổi là đường dẫn, số byte, mã lỗi và thứ tự trong thread, đúng những thứ số đếm không mang. Trên tập official, với cùng cách đặt ngưỡng và cùng quy tắc một cửa sổ, cây và support phát hiện 662/1.271 (52,1%) với p95 13,15 s, còn mô hình token phát hiện 1.238/1.271 với p95 1,47 s.

- **Trên cụm.** Ở lượt `pulse-live-v4-1109`, cây và support được tính song song chỉ để so sánh: chúng bắt 133/315 tấn công tốc độ chính với p95 4,01 s, và không bắt trial nào mà mô hình token bỏ sót. Đặt chúng cạnh mô hình token trên official cũng không thêm phát hiện nào (vẫn 1.238), chỉ thêm báo nhầm: từ 26 lên 36 bản ghi normal.

Vì vậy hệ thống chỉ còn mô hình token; cây và support không nằm trong đường cảnh báo.

![Hình 4.2. Worker chấm điểm và mô hình token: cửa sổ token, mô hình ngôn ngữ của workload, điểm, ngưỡng, decision và bước học mô hình (hình draw.io, trang 3).](docs/architecture/export/3-worker-mo-hinh-token.png){width="16cm"}

Hình 4.2 tóm tắt mô hình. Phần còn lại của mục mô tả mô hình theo đúng thứ tự dữ liệu đi qua: từ một lần gọi syscall thành token, từ token thành chuỗi theo thread, từ chuỗi thành xác suất, từ xác suất thành điểm của cửa sổ 0,5 s, và từ điểm thành quyết định báo. Công thức dưới đây là công thức của code đang chạy (`sentinel_pulse/detector/token_model.py` trên cụm, `scripts/analysis/lidds_token_lm.py` trên dataset; hai bản cho cùng xác suất tới sai số $10^{-12}$, có test kiểm).

#### 4.2.1 Từ syscall thành token

Mỗi sự kiện là một lần syscall trả về. Token của sự kiện được chọn theo thứ tự ưu tiên sau (bảng chữ `select1f`):

1.  **Mã lỗi:** nếu syscall nằm trong 27 syscall được giữ mã lỗi và trả về lỗi, token là `tên!mã`, ví dụ `openat!2` là `openat` trả về `ENOENT`. 27 syscall gồm nhóm `stat` (`stat`, `lstat`, `fstat`, `newfstatat`), `access`, `faccessat`, nhóm mở (`open`, `openat`, `creat`), `read`, `write`, `writev`, `ioctl`, `connect`, `execve`, `fcntl`, `close`, `rename`, `renameat`, `sendfile`, `unlink`, `unlinkat`, `mkdir`, `kill`, `recvfrom`, `shutdown` và `futex`.

2.  **Mở file thành công:** token là `tên:chế độ:thư mục đầu`, với chế độ `r` hoặc `w` và thư mục đầu là thành phần đầu của đường dẫn tuyệt đối (`/etc`, `/tmp`), `/` nếu file nằm ngay ở gốc, `rel` nếu đường dẫn tương đối. Ví dụ `openat:r:/etc`.

3.  **Đọc hoặc ghi thành công:** token là `tên#b` với $b = \min(15, \lfloor \log_2 n \rfloor)$ và $n$ là số byte trả về, ví dụ đọc 4.096 byte thành `read#12`.

4.  **Còn lại:** chỉ tên syscall, ví dụ `getpid`.

Mỗi quy tắc nhắm một loại thông tin mà exploit thay đổi trong khi tập syscall giữ nguyên: đường dẫn ra ngoài thư mục quen (ZipSlip, CVE-2019-5418), cỡ đọc ghi bất thường, mã lỗi. Danh sách 27 syscall và độ phân giải cỡ được chọn trên development có nhãn tấn công, nên đây là một lựa chọn có lạc quan. Kiểm lại từng syscall (mục 6.3) cho thấy tập này rộng hơn cần thiết: trên development, chỉ 5 trong 39 syscall có hook là cần để giữ kết quả, và tín hiệu nằm chủ yếu ở cỡ của `write` và `read` cùng đường dẫn và mã lỗi của `open`.

Trên dataset, token tính từ dòng trả về của trace. Trên cụm, probe eBPF dựng đúng token này trong kernel thành một số 32 bit: số syscall ở bit 23--31, loại token ở bit 21--22, phần chi tiết ở các bit còn lại (mã lỗi, nhóm cỡ, hoặc cờ ghi cùng mã băm FNV-1a của thư mục đầu). 39 syscall cần giá trị trả về phát token lúc trả về qua một chương trình `raw_tp/sys_exit`; các syscall khác phát tên lúc vào. Thư mục đầu lấy bằng cách đi ngược cây dentry từ file descriptor vừa mở, theo góc nhìn của container (mục 5.2).

#### 4.2.2 Từ token thành chuỗi theo thread

Mỗi thread giữ bốn token gần nhất của nó. Ở mỗi sự kiện $e_i$, mô hình nhìn *4-gram* $g_i = (t_{i-3}, t_{i-2}, t_{i-1}, t_i)$ của đúng thread đó; ở đầu thread gram ngắn hơn. Lịch sử của thread không bị cắt ở biên cửa sổ; thread chuyển sang cgroup khác thì bắt đầu lịch sử mới. Gram được gán vào cửa sổ 0,5 s chứa thời điểm của sự kiện; trên cụm, kernel đếm thẳng số lần mỗi (cgroup, cửa sổ, gram) xuất hiện, nên không phải chuyển từng sự kiện lên user space.

#### 4.2.3 Từ chuỗi thành xác suất

Mô hình ước lượng $P(t_i \mid t_{i-3}, t_{i-2}, t_{i-1})$: xác suất token tiếp theo khi biết ba token trước nó trong thread. Học chỉ là đếm trên normal. Gọi $c(h, w)$ là số lần token $w$ theo sau ngữ cảnh $h$, $c(h) = \sum_w c(h, w)$ và $T(h)$ là số token *khác nhau* từng theo sau $h$.

**Mức nền** xử lý cả token chưa từng thấy. Với $\nu(w)$ là tên syscall của $w$, $N$ là tổng số sự kiện, $V$ là số tên khác nhau và $V_\nu$ là số token khác nhau của tên $\nu$: $$P_0(w) = \frac{c(\nu) + \tfrac12}{N + \tfrac12 (V + 1)} \cdot \frac{c(\nu, w) + \tfrac12}{c(\nu) + \tfrac12 (V_\nu + 1)}.$$ Thừa số thứ hai là xác suất của biến thể (mã lỗi, cỡ, thư mục) khi đã biết tên. Nếu chính tên syscall chưa từng thấy, thừa số thứ hai được thay bằng trung bình của xác suất "biến thể chưa thấy" trên mọi tên đã biết. Nhờ vậy một `openat!13` chưa từng thấy vẫn có xác suất cao hơn nhiều so với một syscall chưa từng gọi như `ptrace`.

**Làm mượt Witten--Bell nội suy** [@witten1991; @chen1999] đi từ ngữ cảnh ngắn tới dài. Với $h_k$ là $k$ token ngay trước $w$, $k = 1, 2, 3$: $$P_k(w \mid h_k) = \frac{c(h_k, w) + T(h_k)\, P_{k-1}(w \mid h_{k-1})}{c(h_k) + T(h_k)},$$ và $P_k = P_{k-1}$ nếu $h_k$ chưa từng thấy. Xác suất dùng để chấm là $P_3$. Ý nghĩa của trọng số: một ngữ cảnh luôn được theo sau bởi cùng vài token ($T$ nhỏ so với $c$) tin vào số đếm của chính nó; một ngữ cảnh có nhiều token tiếp theo khác nhau dành nhiều xác suất hơn cho mức ngắn hơn. Vì vậy 4-gram chưa thấy nhưng gồm các bước quen vẫn có xác suất vừa phải, còn 4-gram có token lạ thì xác suất rất nhỏ.

#### 4.2.4 Từ xác suất thành điểm của cửa sổ

Mỗi sự kiện có độ bất ngờ $-\ln P_3$. Điểm của cửa sổ $W$ là trung bình $K$ giá trị lớn nhất, mỗi gram tính theo số lần nó xuất hiện: $$s(W) = \frac{1}{K} \sum_{\text{$K$ sự kiện bất ngờ nhất của } W} -\ln P_3(e),$$ lấy trung bình mọi sự kiện nếu cửa sổ có ít hơn $K$, và $s = 0$ cho cửa sổ rỗng. Hệ thống cuối t3 dùng $K = 3$; cấu hình v5 trước đó dùng $K = 10$. Lấy các giá trị lớn nhất thay vì trung bình cả cửa sổ để vài sự kiện lạ không bị loãng giữa hàng nghìn sự kiện quen; lấy nhiều hơn 1 để một sự kiện hiếm đơn lẻ trong normal không đủ làm báo. Trên LID-DS 2021 development, trung bình của 1 hoặc 20 giá trị lớn nhất cho kết quả kém hơn, 3 tới 10 gần như nhau; $K = 3$ được chọn vì nó bắt được Heartbleed của LID-DS 2019 (mục 6.2.1).

**Ví dụ thật, với cấu hình v5 ($K = 10$)** (lượt `pulse-live-v4-1109`, binary đối chứng trong container RabbitMQ, 5,2 s sau khi chạy). Cửa sổ có 89 sự kiện. Gram (`getpid`, `clock_nanosleep`, `getpid`, `clock_nanosleep`) xuất hiện 6 lần với $-\ln P_3 = 34{,}0$, vì chuỗi này chưa từng có trong normal của RabbitMQ; gram tiếp theo xuất hiện 6 lần với $7{,}0$. Mười sự kiện bất ngờ nhất là 6 lần $34{,}0$ và 4 lần $7{,}0$, nên $s = (6 \times 34{,}0 + 4 \times 7{,}0)/10 = 23{,}2$, trên ngưỡng $13{,}4$ của workload: cửa sổ bị báo. Cùng binary trong `order-service` chỉ có 3 lần gram đó trong cửa sổ (với $-\ln P_3 = 26{,}7$), nên các gram quen chiếm phần còn lại của top 10 và $s = 11{,}3$, dưới ngưỡng $13{,}3$. Ví dụ này cũng cho thấy giới hạn: mô hình đo độ lạ và mật độ của độ lạ, không đo ý đồ.

#### 4.2.5 Từ điểm thành ngưỡng

Ngưỡng được đặt chỉ bằng normal. Ý tưởng: trong mỗi đơn vị normal (một bản ghi trên dataset, một khối 60 s của một container trên cụm), lấy điểm cửa sổ lớn nhất $M_j$; phân bố của các cực đại này được mô tả bằng phân bố Gumbel [@coles2001]; ngưỡng là mức mà một đơn vị normal chỉ vượt với xác suất $\alpha'$.

1.  **Điểm giữ ra bằng cross-fit 5 fold.** Nếu chấm normal bằng chính mô hình đã học nó, điểm sẽ thấp hơn điểm của dữ liệu mới, và ngưỡng sẽ quá thấp. Vì vậy dữ liệu học được chia 5 phần; mỗi phần được chấm bằng mô hình học từ 4 phần còn lại. Trên dataset, mỗi bản ghi training hoặc validation vào fold $\text{sha256}(\text{tên}) \bmod 5$ (khoảng 270 bản ghi mỗi kịch bản). Trên cụm, thời gian được cắt thành các đoạn 30 phút liền nhau, chia lần lượt vào 5 fold, để một cửa sổ giữ ra không nằm sát các cửa sổ đã học. Mô hình dùng để chấm thật học trên toàn bộ dữ liệu.

2.  **Bỏ 0,5% cực đại cao nhất** (ít nhất một; v5 bỏ 1%), vì vài đơn vị giữ ra có sự kiện hiếm thật và làm phình phân bố.

3.  **Khớp Gumbel theo moment** trên các cực đại còn lại, với trung bình $\bar M$ và độ lệch chuẩn $\sigma_M$: $$\beta = \frac{\sqrt 6}{\pi}\, \sigma_M, \qquad \mu = \bar M - 0{,}5772\, \beta.$$

4.  **Ngưỡng** ở mức $\alpha' = 0{,}0003$ (v5: $0{,}0002 \times 0{,}9 = 0{,}00018$): $$\tau = \mu - \beta \ln\!\bigl(-\ln(1 - \alpha')\bigr).$$

Cùng ngưỡng đó viết cách khác là $\tau = \bar M + k\,\sigma_M$ với $k = 5{,}87$ ở $\alpha' = 0{,}0003$: trung bình cộng 5,87 độ lệch chuẩn của các cực đại đã bỏ 0,5% (v5: $k = 6{,}27$ ở $\alpha' = 0{,}00018$). Cách viết này là cách hiểu đúng hơn, vì giả thiết Gumbel không giữ: kiểm định bác nó ở cả 15 kịch bản của dataset, tỉ lệ bản ghi normal vượt ngưỡng cao hơn $\alpha'$ khoảng 10 lần trên development, và tỉ lệ khối 60 s vượt ngưỡng trên cụm cao hơn 14--17 lần (mục 6.3 và 6.4). $\alpha'$ vì vậy là một núm chỉnh, không phải tỉ lệ báo nhầm được bảo đảm, và nó được chọn theo báo nhầm đo được trên development. Dù vậy, trong các quy tắc chỉ dùng normal đã thử (Gumbel ước lượng hợp lý cực đại, GEV, phân bố chuẩn, cực đại giữ ra lớn nhất), quy tắc này cho nhiều phát hiện nhất ở mọi ngân sách báo nhầm đã xét.

#### 4.2.6 Quyết định và thời điểm báo

Một cửa sổ có $s(W) > \tau$ là báo; thời điểm báo là cuối cửa sổ đó. Không cần hai cửa sổ liền nhau, vì nhiều exploit chỉ lộ trong một cửa sổ. Trên cụm, worker chấm mỗi cửa sổ khoảng 0,17 s sau khi cửa sổ đóng (p95 0,23 s, đo trên 20,96 triệu cửa sổ của lượt thứ tư `pulse-live-final-1119`).

#### 4.2.7 Tham số và nguồn gốc của chúng

| Tham số | Giá trị | Chọn thế nào |
|:------------------------|:--------------|:--------------------------------|
| Độ dài gram | 4 | Development; LSTM lớn không hơn |
| Cửa sổ | 0,5 s | Cố định từ đầu, theo mục tiêu độ trễ |
| Số giá trị lấy trung bình $K$ | 3 (v5: 10) | LID-DS 2021 development (so với 1, 3, 5, 10, 20), rồi LID-DS 2019 development (amendment 1 của `lidds2019-development-v1`) |
| Bảng chữ token | `select1f` | Development, có nhãn tấn công |
| Số nhóm cỡ đọc ghi | 16 ($\log_2$, không chia đôi) | Development |
| Mức $\alpha'$ | 0,0003 (v5: 0,00018) | Development, theo báo nhầm đo được; t3 như dòng trên |
| Số fold, phần bỏ đi | 5; 0,5% (v5: 1%) | Development và CB-DS; t3 như dòng trên |
| Khối cực đại trên cụm | 60 s | Cố định trước khi có dữ liệu cụm (protocol `pulse-live-v3-v1`) |
| Đoạn cross-fit trên cụm | 30 phút | Cố định trước khi tính ngưỡng trên cụm, sau khi đã có dữ liệu capture |

: Bảng 4.2. Tham số của mô hình token.

Bảng 6.7 cho thấy kết quả đổi thế nào khi từng tham số lệch khỏi giá trị này: quanh bộ đang dùng kết quả phẳng, và chỉ hỏng ở các cực (lấy trung bình 1 hoặc 20 giá trị, gram dài 2 hoặc 6).

#### 4.2.8 Khác nhau giữa LID-DS và cụm

Thuật toán, bảng chữ và quy tắc ngưỡng giống nhau ở hai nơi. Khác nhau ở dữ liệu:

- **Đơn vị học:** LID-DS có một mô hình cho mỗi kịch bản, học từ bản ghi training và validation. Cụm có một mô hình cho mỗi workload, học từ normal của chính cụm: 12 giờ capture chỉ có normal, cộng normal của lượt live trước ở ngoài các trial (từ 5 s trước tới 25 s sau lúc trial bắt đầu).

- **Đơn vị cực đại:** một bản ghi trên LID-DS, một khối 60 s của một container trên cụm, vì cụm không có bản ghi.

- **Thứ tự token:** trên cụm, syscall không cần giá trị trả về phát token lúc vào, nên token của một lời gọi chặn lâu (ví dụ `epoll_wait`) đến sớm hơn trên dataset. Bảng chữ `probe1f` mô phỏng đúng thứ tự này trên dataset: trên development, mô hình token cho cùng 530/544 bản ghi tấn công và cùng 0,56% báo nhầm như `select1f` (mục 6.3).

Mô hình của 21 workload trên cụm chiếm khoảng 1,5 MB (bảng đếm nén gzip, bản fit hiện tại).

Mô hình này là một tổ hợp, không có bài nào đề xuất nguyên khối. Các phần có nguồn là những phần đã trích ở trên. Các lựa chọn sau là của đồ án, được chọn bằng thực nghiệm trên development và CB-DS, không lấy từ nguồn nào: bảng chữ token theo đúng thông tin probe thu được, điểm là trung bình $K$ giá trị lớn nhất, chọn ước lượng moment và bỏ phần cực đại cao nhất, mức $\alpha'$, và quy tắc một cửa sổ. Các bài trích dẫn không chứng minh những lựa chọn này là tối ưu.

Giới hạn cần nói rõ: mô hình phát hiện điều mới lạ, không phân biệt ý đồ. Ở cùng mức báo nhầm thấp, nó phát hiện nhiều hơn hẳn một luật đếm 4-gram chưa thấy trên cùng token, nhưng khi tấn công chỉ gồm các chuỗi đã thấy thì cả hai đều không phát hiện gì (mục 6.3.5). Trên cụm, nó gắn cờ gần như mọi process mới, kể cả vô hại (mục 6.5).

### 4.3 Truy nguyên nguyên nhân (RCA)

Pulse chỉ cho biết container nào bất thường. RCA trả lời ba câu hỏi tiếp theo: process nào đang chạy, nó đã làm gì, và process nào nên điều tra trước.

- **Nguồn sự kiện:** ba policy Tetragon chỉ quan sát trong `production`:

  - `runtime`: file nhạy cảm, credential, kết nối, namespace, ptrace;

  - `fork`;

  - `flow`: lần gửi trên socket đã mở, lấy mẫu 1 lần mỗi process mỗi 10 s, vì các service dùng connection pool nên hiếm khi gọi `connect()`.

- **Ghép:** theo node, Pod UID, container và thời gian, không chỉ theo PID hay IP. Process được định danh bằng `exec_id` vì PID bị tái sử dụng. Sự kiện được giữ trong một ring 60 s (180 s ở các lượt tới hết lượt cuối); case lấy 30 s trước cảnh báo.

- **Gom case:** các cảnh báo cùng container trong 300 s đi vào một case. Trong khoảng đó, nếu container chạy một binary *mới* thì mở thêm case tiếp nối. Binary mới là binary không chạy trong 300 s trước case trước, tra trong nhật ký exec 15 phút.

- **Xếp hạng nghi phạm:** heuristic có lý do rõ ràng, không phải xác suất.

| Lý do | Điểm |
|:-----------------------------------------------------|:-----------------|
| Binary thấy lần đầu trong workload sau mốc đóng băng baseline | 4 |
| Thao tác credential, namespace, mount, ptrace | 3 mỗi lần, tối đa 9 |
| Binary chưa từng ghi nhận | 2 |
| Exec trong cửa sổ cảnh báo | 2 |
| Syscall thất bại | 1 mỗi lần, tối đa 3 |
| Là cha của một nghi phạm khác | 1 |

: Bảng 4.3. Điểm xếp hạng nghi phạm của RCA.

Bảng điểm có thêm ba quy tắc:

- `setuid`/`setgid` hạ xuống ID khác 0 ngay sau khi process khởi động không được tính là thao tác bảo mật, vì nhiều probe hợp lệ hạ quyền lúc khởi chạy.

- Tiến trình của container runtime (`containerd-shim`, `runc`) không được xếp hạng.

- Khi hai nghi phạm bằng điểm, process khởi chạy gần cảnh báo nhất đứng trước.

Cây bằng chứng cho thấy liên quan theo định danh và thời gian, không chứng minh nhân quả. RCA cũng không tự xử lý pod.

### 4.4 Đường cảnh báo

- Một bridge chỉ đọc bám luồng decision trên đĩa local của từng worker và gom các cửa sổ báo của cùng container thành một đợt, đợt đóng khi container im 3 s. (Gánh cảnh báo ở chương 6 gom theo 15 s.)

- Mỗi đợt được đẩy thẳng vào Alertmanager của cụm qua API v2. Đợt đẩy lỗi được giữ trên đĩa và thử lại tới 1 giờ.

- RCA dựng case từ chính các cảnh báo Alertmanager đã nhận, nên mã đợt cảnh báo và mã case là một.

Pulse không dùng đường Prometheus kéo theo chu kỳ, vì mỗi cảnh báo phải chờ thêm tới một chu kỳ kéo trước khi tới Alertmanager.

## Chương 5. Cài đặt

Pulse chạy trên cụm Kubernetes 6 node của phòng lab. Mỗi worker có một probe eBPF với loader viết bằng C, và một worker Python chấm điểm. Bridge cảnh báo và RCA chạy trên master đầu tiên. Code, protocol và biên nhận nằm trong cùng một repo git.

### 5.1 Cụm thử nghiệm

| Thành phần | Cấu hình |
|:-------------------|:---------------------------------------------------|
| Node | 3 master (control plane), 3 worker; VM trên ESXi; mỗi worker 24 core |
| Phần mềm | Kubernetes v1.34.10, Ubuntu 24.04, kernel 6.8.0, Cilium, Istio ambient |
| Ứng dụng | AIMS (An Internet Media Store): frontend, API gateway, các service Python, PostgreSQL (CloudNativePG), Kafka, RabbitMQ, Redis, MinIO; 21 workload, khoảng 80 pod |
| Tải normal | Bốn generator trong namespace `production`, chuyển qua các chế độ steady, toolmix, peak, burst, recovery, night theo lịch đăng ký (theo giờ trong ngày, hoặc ngày sale) |
| Công cụ runtime có sẵn | Tetragon, nguồn sự kiện cho RCA |
| Lưu trữ | NFS riêng cho dữ liệu các lượt chạy |

: Bảng 5.1. Cụm thử nghiệm.

### 5.2 Probe eBPF

Probe là một object eBPF (`make tokens`) và một loader C, cả hai được khoá bằng SHA-256 cùng một *proof* gắn với phiên bản kernel; worker từ chối chạy trên kernel khác. Hình 5.1 cho thấy đường đi của một syscall qua ba chương trình BPF, cùng chương trình thứ tư gắn thẻ dòng dõi lúc fork.

![Hình 5.1. Probe eBPF: bốn chương trình BPF (sys_enter, sys_exit, \_\_seccomp_filter, sched_process_fork), các map, bố cục token 32 bit và loader (hình draw.io, trang 2).](docs/architecture/export/2-probe-ebpf.png){width="16cm"}

- **Lọc theo cgroup:** `raw_tp/sys_enter` chạy trước mọi syscall của node, rồi tra cgroup của task trong allow-list. Process ngoài allow-list thoát sau một lần tra map. Allow-list do dịch vụ resolver ghi; resolver ánh xạ Pod UID → container → cgroup → phiên bản workload.

- **Token lúc vào và lúc ra:** 39 syscall cần giá trị trả về (nhóm mở, đọc ghi, và các syscall giữ mã lỗi) phát token lúc trả về, qua một chương trình `raw_tp/sys_exit`. Các syscall khác phát tên ngay lúc vào. Syscall bị seccomp bỏ qua không bao giờ tới `sys_exit`, nên `fexit/__seccomp_filter` phát tên của nó. Nhờ vậy mỗi syscall cho đúng một token.

- **Thư mục đầu** lấy bằng cách đi ngược cây dentry từ fd vừa mở tới gốc của task (gốc của container), qua `bpf_loop` tối đa 64 bước, rồi băm FNV-1a. Probe không dùng `d_path` và không gắn `fentry` vào hàm mở file.

- **Map 4-gram:** khoá là (cgroup, cửa sổ 0,5 s, 4 token), giá trị là số lần. Cứ 0,5 s, loader đọc map theo lô, lấy các cửa sổ đã đóng, xoá chúng và in một dòng JSON cho mỗi (cgroup, cửa sổ). Từng sự kiện không phải chuyển lên user space.

- **Thẻ dòng dõi** (từ lượt v6; từ lượt cuối worker dùng để chấm riêng hai luồng): mỗi thread mang thẻ native (cây process của chính workload) hoặc session (vào qua runtime exec, và mọi process con của nó). Lúc fork, `raw_tp/sched_process_fork` chép thẻ của cha sang con. Thread lần đầu gặp mà chưa có trạng thái thì lấy thẻ của thread-group leader; không có thì lấy của cha nếu cha cùng cgroup; không có nữa thì là native khi pid của nó trong pid namespace là 1 (entrypoint của container), còn lại là session. Thẻ nằm trong trường đệm của khoá 4-gram, nên một gram có ở cả hai dòng chiếm hai mục của map; loader cộng chúng lại thành cửa sổ như cũ và in thêm phần session. Code: `sentinel_pulse/ebpf/pulse_tokens.bpf.h` (`pulse_tok_lineage`, `pulse_tok_fork`), `pulse_counter_loader.c`; proof `scripts/lineage_probe_proof.py`.

- **Danh tính chương trình** (từ lượt cuối): khi một thread của luồng session `execve` thành công, probe băm tên lệnh (15 ký tự, FNV-1a 15 bit) và thread con thừa hưởng tên đó. Trường đệm của khoá 4-gram mang thêm mã băm; loader in phần session theo từng chương trình và một dòng `prog_names` cho mỗi tên mới. Thêm phần này không có chi phí đo được.

- **Bộ đếm theo cgroup:** bản build còn giữ bộ đếm số lần gọi từng syscall theo cgroup. Bộ đếm này không dùng để báo; chi phí đo ở mục 6.6 gồm cả phần này.

- **Kiểm chứng:** script proof chạy một fixture trong cgroup cô lập và kiểm đúng một token cho mỗi syscall, token mẫu đúng giá trị mong đợi, đường seccomp đúng và không mất sự kiện. Proof của bản build đang dùng đạt trên cả 3 worker.

- **Phương án đã loại:** bản đầu phát token lúc trả về bằng một chương trình `fexit` cho mỗi syscall. Trên cụm có kprobe của Tetragon vào `__x64_sys_openat`, nên mỗi lần mở file phải đi qua danh sách mọi trampoline ftrace, và `open` + `close` chậm thêm 2,3--2,7 µs. Một chương trình `raw_tp/sys_exit` chung cho cả 39 syscall tránh được việc này.

### 5.3 Worker chấm điểm

Worker (`pipeline/live_worker.py`) chạy như một unit systemd trên mỗi worker, giới hạn 3 core và 3 GB RAM. Với mỗi dòng cửa sổ token từ loader, nó:

1.  kiểm hợp đồng của dòng: tổng số lần bằng số sự kiện, ô lịch sử trống chỉ ở đầu gram; dòng sai được ghi vào `issues`;

2.  gắn metadata của resolver: workload, Pod, container, phiên bản;

3.  chấm cửa sổ (`detector/token_model.py`): từ lượt cuối, phần native so với mô hình của workload ở ngưỡng $\alpha' = 0{,}0003$ nhân hệ số A6 của workload, và phần session so với một mô hình session gộp ở $\alpha' = 0{,}00015$; một trong hai vượt ngưỡng là báo. Worker ghi một dòng decision gồm điểm, ngưỡng, luồng gây báo, tên chương trình có sự kiện bất ngờ nhất (với cảnh báo session) và thời điểm chấm;

4.  ghi một dòng `container-window` cho mỗi container được theo dõi trong mỗi 0,5 s (đầu vào là ảnh chụp bộ đếm của loader, đã kiểm khớp giữa tổng, các cột và ô băm), làm mẫu số replica-giờ của gánh cảnh báo.

**Khoá mô hình.** `CONFIG.json` của lượt chạy ghi đường dẫn, SHA-256 và ngưỡng của mô hình từng workload. Worker kiểm hash trước khi nạp mô hình, nên mọi kết quả live gắn với đúng một bộ mô hình.

**Độ trễ chấm.** Trên lượt `pulse-live-v4-1109`, worker chấm 10,9 triệu cửa sổ token với p50 0,15 s, p95 0,18 s và lớn nhất 0,62 s sau khi cửa sổ đóng. Trên lượt `pulse-live-v5-1110`, unit worker dùng trung bình 0,30--0,31 core mỗi node (mục 6.6).

### 5.4 Ghi dữ liệu ngoài vòng chấm điểm

Token và decision được ghi lên NFS để phân tích sau, nhưng NFS có lúc chậm nhiều giây. Vì vậy vòng chấm điểm không bao giờ chờ NFS:

- **Ghi nền:** mỗi file chia sẻ được ghi qua một hàng đợi và thread riêng. Thread này `fdatasync` và bỏ page cache mỗi 30 s.

- **Bản decision trên đĩa local** của worker cho bridge, RCA và campaign đọc.

- **Trạng thái ghi không đồng bộ.**

- **Segment 30 phút:** mỗi segment được niêm phong bằng SHA-256 khi đóng, nên phân tích sau đọc đúng dữ liệu đã ghi.

Dữ liệu token để phân tích chiếm 16,7--22,6 GB mỗi worker mỗi ngày trên lượt `pulse-live-v4-1109`. Đây là chi phí của việc đánh giá, không phải của việc phát hiện: worker chỉ cần mô hình và cửa sổ hiện tại.

### 5.5 Học mô hình trên cụm

`scripts/analysis/token_branch_fit.py` học mô hình cho cả 21 workload trong một job systemd có giới hạn bộ nhớ trên master đầu tiên:

1.  tách các cửa sổ token của lượt thu normal theo workload; nếu có lượt live trước, thêm normal của lượt đó, bỏ khoảng từ 5 s trước tới 25 s sau lúc mỗi trial bắt đầu;

2.  cắt thời gian thành đoạn 30 phút, chia lần lượt vào 5 fold, học 5 mô hình giữ ra và chấm phần giữ ra;

3.  lấy điểm lớn nhất của từng khối 60 s mỗi container, bỏ phần cao nhất (0,5% với t3, 1% với v5), khớp Gumbel theo moment và tính ngưỡng;

4.  học mô hình cuối trên toàn bộ dữ liệu, ghi `MODELS.json` cùng SHA-256 của từng mô hình.

Lần fit cho lượt v5 (12 giờ capture cộng normal của lượt `pulse-live-v4-1109`) mất 5 giờ 35 phút CPU và đỉnh 36,0 GB bộ nhớ. Fit của lượt thứ tư (`pulse-live-v7-fit-1118`) dùng cùng script với `--top 3 --trim 0.005 --alpha 0.0003`, trên 12 giờ normal của lượt thu v6 cộng normal của lượt v5 ngoài các trial; nó mất 3 giờ 39 phút CPU, đỉnh 14,4 GB. Bộ mô hình của lượt cuối (`pulse-live-burst-fit-1128`) học từ hai ngày diurnal, một ngày diurnal trước đó, đuôi normal của lượt thứ tư và một capture ngày sale; `scripts/fit_final_models.sh` dựng lại toàn bộ.

### 5.6 Bridge và RCA

- **Bridge cảnh báo** chạy trên master, bám luồng decision trên đĩa local của ba worker qua SSH và đẩy đợt cảnh báo vào Alertmanager. Luồng được xoay vòng mỗi giờ. Đợt gửi thất bại được giữ trên đĩa và gửi lại. Mỗi đợt được gửi ở mức info; đợt không thuộc phiên exec, hoặc container có cảnh báo phiên khác trong 5 s trước đó, được gửi thêm ở mức critical (`ops/levels.py`, mục 7.1; áp lên cụm ngày 03/12, sau lượt cuối).

- **Subscriber RCA** đọc luồng sự kiện Tetragon của ba worker, mỗi luồng có một process riêng phân tích sự kiện, vào một ring trong bộ nhớ (60 s, tối đa 400.000 sự kiện; case, nhật ký exec và danh sách binary nằm trên đĩa), dựng case theo nhịp 0,25 s và giữ tối đa 20.000 case. Mỗi quyết định mở case tiếp nối được ghi vào một log kiểm toán, cùng lần exec mới nhất của container và thời điểm RCA nhận được nó. Khi ring chạm mức chặn, sự kiện mạng cũ nhất bị xoá trước. Lượt cuối còn dùng ring cũ (180 s, 120.000 sự kiện, xoá sự kiện cũ nhất bất kể loại). Nghi phạm cùng tên với chương trình gây ra cảnh báo đứng trước mọi process khác, và cảnh báo của một chương trình khác trong thời gian gộp mở case tiếp nối (mục 6.7).

  - Luồng `tetra getevents` được xoay vòng có giới hạn thời gian sống.

  - Container Tetragon có `requests.cpu: 2` từ 03/12, sau các lượt live (mục 6.7).

  - DaemonSet Tetragon chạy với `shareProcessNamespace` để các process `timeout` kết thúc được thu dọn.

  - Mô hình token báo ngay trên burst dựng process, thường trước khi binary được khởi chạy có sự kiện exec. Vì vậy khi quyết định mở case tiếp nối, RCA xét các lần exec tới thời điểm quyết định, và xét lại một lần sau 2 s nếu chưa thấy exec mới (sửa sau lượt `pulse-live-v5-1110`, mục 6.7).

### 5.7 Quy trình một lượt live

1.  **Snapshot:** code của lượt chạy là một bản `git clone` của commit đã push, ghi vào `CONFIG.json`.

2.  **Planner** tạo `CONFIG.json` bất biến. File này chứa hash của mô hình, probe và fixture, lịch tải, lịch trial đã xáo trộn bằng seed cố định, và cấu hình từng worker.

3.  **Launcher** cài worker lên ba node, khởi động RCA và bridge, rồi đến traffic và campaign.

4.  **90 phút đầu là pha chọn:** tải normal chạy qua mọi chế độ; baseline binary của RCA được dựng rồi đóng băng. Tấn công chỉ bắt đầu sau mốc này 120 s.

5.  **Sau khi capture kết thúc,** phân tích chạy theo protocol đã commit, và biên nhận JSON được chép vào repo.

Không job nặng nào chạy cùng lúc với lượt live, để điều kiện đo không đổi giữa các lượt.

## Chương 6. Đánh giá

Hệ thống cuối là mô hình token **t3** (lấy trung bình 3 độ bất ngờ lớn nhất, bỏ 0,5% cực đại, $\alpha' = 0{,}0003$; mục 6.2.1). Trên LID-DS 2021 official nó đạt cả ba tiêu chí: recall 97,25%, precision theo tỉ lệ của dataset 98,8%, p95 1,54 s. Trên cụm thật, mô hình đạt cả bốn kỳ vọng đã đăng ký ở mọi lượt live. Lượt cuối `pulse-live-diurnal-final-1128` (50 giờ, tải theo giờ trong ngày, t3 với nhánh session S1a và A6; mục 6.4.4) bắt 311/311 tấn công ở tốc độ chính và không báo control idle nào, với p95 0,48 s; nó cũng bắt mọi trial ở tốc độ chậm 0,1 và 0,5 lần/s, ở nhịp bật--tắt 10 s, khi pha loãng 300 cặp syscall quen, và ở mọi chế độ tải. Điểm yếu chính là mô hình gắn cờ gần như mọi process vô hại mới: binary đối chứng 728/728, lệnh vận hành 490/662. Chương này đi theo thứ tự các câu hỏi nghiên cứu, sau phần phương pháp.

### 6.1 Phương pháp

![Hình 6.1. Quy trình học và đánh giá: chọn trên development của dataset, xác nhận trên official, rồi chạy live trên cụm với mô hình khoá trước lượt (hình draw.io, trang 4).](docs/architecture/export/4-hoc-va-danh-gia.png){width="16cm"}

**Đăng ký trước.** Mỗi phân tích chính và mỗi lượt live có một protocol JSON được commit vào git trước khi đọc dữ liệu liên quan: `lidds-ml-v5` (cùng ba amendment) cho dataset và lượt live v5, `lidds2019-development-v1` (cùng amendment 1) cho cấu hình t3, `pulse-live-v3-v1` (cùng hai amendment), `pulse-live-v6-v1` và `pulse-live-final-v1` cho các lượt live, `rule-intent-v1` cho phép so có và không có luật, `token-design-study-v1` cho các lựa chọn thiết kế, `token-probe-overhead-v1` cho chi phí. Protocol ghi kỳ vọng, định nghĩa chỉ số, luật chọn và code phân tích. Mọi sửa đổi sau đó là một amendment có giờ và lý do. Hình 6.1 cho thấy thứ tự các bước.

Kết quả được chia hai loại:

- **development:** trên dữ liệu đã nhìn khi chọn thiết kế;

- **blind:** trên dữ liệu chưa dùng để chỉnh gì (LID-DS official, lượt live). Chỉ kết quả blind được dùng để kết luận.

**Dataset.** LID-DS 2021 [@grimmer2022] có 15 kịch bản lỗ hổng thật. Mô hình của mỗi kịch bản học từ bản ghi training và validation. Bản ghi test của mỗi kịch bản được chia theo seed ghi trong protocol: 30% là development (544 bản ghi tấn công, 3.403 normal), 70% là official (1.271 tấn công, 7.938 normal). Một bản ghi tấn công được tính là phát hiện khi có cảnh báo kết thúc sau thời điểm exploit đầu tiên mà dataset ghi lại; độ trễ tính từ thời điểm đó. Một bản ghi normal bị báo nhầm khi có bất kỳ cảnh báo nào. CB-DS [@elkhairi2022] gồm 1.700 bản ghi normal của một container E-shop và 9 kịch bản thoát container, mỗi kịch bản 99 bản ghi; normal được chia 210 training, 60 validation, phần còn lại là test (1.410 bản ghi có cửa sổ để chấm). CB-DS không có thời điểm exploit, nên bản ghi tấn công được tính là phát hiện khi có bất kỳ cửa sổ nào báo, và không đo độ trễ.

**Campaign trên cụm.** Mỗi trial nhắm một replica và gồm các đoạn 15 s nối tiếp trên cùng container:

1.  **Control idle:** không làm gì.

2.  **Binary vô hại:** chạy qua cùng đường `kubectl exec` với tấn công, chỉ gọi `getpid` rồi `clock_nanosleep` lặp lại. Đoạn này đo phần tín hiệu chỉ do có process mới.

3.  **Tấn công:** một trong 5 kịch bản (Bảng 6.1), lặp theo tốc độ đăng ký.

Từ lượt `pulse-live-v5-1110`, giữa control idle và binary vô hại có thêm một **lệnh quản trị thật** chạy qua `kubectl exec` (`ls`, `cat`, `ps`, `env`, `id`, `sh`, `python`, `date`, `uname`, `df`, lần lượt); lệnh mà image không có thì không tính.

| Kịch bản | Hành vi |
|:---------------------------|:-------------------------------------------|
| `child_ptrace_handshake` | process con gọi `ptrace(PTRACE_TRACEME)` |
| `invalid_setns_burst` | gọi `setns` với file descriptor -1, luôn thất bại |
| `execveat_resolution_probe` | gọi `execveat` tới một file không tồn tại, luôn thất bại |
| `anonymous_mprotect_churn` | đổi qua lại quyền đọc và đọc--ghi của một trang nhớ ẩn danh |
| `seccomp_api_probe` | gọi `seccomp` với mã thao tác không hợp lệ |

: Bảng 6.1. Năm kịch bản tấn công trên cụm.

Mọi thao tác chỉ ảnh hưởng chính process, hoặc chắc chắn thất bại trước khi đổi trạng thái của host. 21 workload × 5 kịch bản × 5 tốc độ (1, 3, 6, 12, 24 lần/s) cho 525 trial. **Tập chính** là 315 trial ở 6, 12 và 24 lần/s; tốc độ 1 và 3 lần/s đo kẻ tấn công chậm. Thứ tự trial được xáo bằng seed cố định, và tấn công chỉ bắt đầu sau pha chọn 90 phút. Các lượt sau thêm bước và tốc độ (mục 6.4.1 và 6.4.2).

**Chỉ số trên cụm:**

- **Recall:** tỉ lệ trial tấn công có cửa sổ báo trong 15 s của đoạn tấn công.

- **Control dương:** tỉ lệ đoạn control idle có cửa sổ báo.

- **Precision 1:1:** TP / (TP + control dương), vì mỗi trial có đúng một đoạn tấn công và một đoạn control. Binary vô hại được báo riêng (mục 6.5).

- **Độ trễ:** từ sự kiện kernel đầu tiên của tấn công tới cuối cửa sổ báo đầu tiên; thời gian chấm điểm được báo riêng.

- **Gánh cảnh báo:** số đợt cảnh báo trên mỗi replica-giờ normal, từ hết pha chọn tới hết lượt, bỏ khoảng campaign. Một đợt gồm các cửa sổ báo của cùng container cách nhau dưới 15 s.

Nhãn là nhãn kỳ vọng theo thiết kế trial.

### 6.2 RQ1: LID-DS 2021 và CB-DS

Protocol `lidds-ml-v5` đặt trước ba mức, đều bằng kết quả tốt nhất đã đạt trước đó trên cùng dữ liệu: trên development phát hiện ít nhất 530/544 với tối đa 12 báo nhầm và p95 $\leq$ 1,52 s; trên CB-DS 891/891 với tối đa 3 báo nhầm; trên official ít nhất 1.238/1.271 với tối đa 36 báo nhầm và p95 $\leq$ 1,5 s. Cấu hình v5 (trung bình 10 độ bất ngờ lớn nhất, bỏ 1% cực đại, $\alpha' = 0{,}00018$) đạt cả ba mức. Hệ thống cuối t3 đổi ba tham số đó (3 giá trị, 0,5%, $\alpha' = 0{,}0003$), được chọn ở amendment 1 của `lidds2019-development-v1` (mục 6.2.1); bảng dưới đặt hai cấu hình cạnh nhau.

- **Development:** v5 530/544 (97,43%), 6/3.403 bản ghi normal bị báo nhầm (0,18%), p95 1,52 s; t3 529/544 với 5 báo nhầm, p95 1,57 s.

- **CB-DS:** 891/891, 3/1.410 bản ghi normal bị báo nhầm (0,21%) ở cả hai cấu hình. Cả 9 kịch bản thoát container đều dùng thao tác mà container không làm khi bình thường.

| Chỉ số | Kỳ vọng | v5 | t3 (hệ thống cuối) |
|:---------------------|:----------|:-------------------|:-------------------|
| Recall | ≥ 95% | 97,40% (1.238/1.271) | 97,25% (1.236/1.271) |
| Bản ghi normal bị báo nhầm | báo kèm | 0,33% (26/7.938) | 0,19% (15/7.938) |
| Precision theo tỉ lệ của dataset | ≥ 95% | 97,9% | 98,8% |
| Độ trễ p50 / p95 | p95 ≤ 3 s | 0,39 s / 1,47 s | 0,40 s / 1,54 s |
| Phát hiện trong 3 s | báo kèm | 1.234/1.271 (97,1%) | 1.233/1.271 (97,0%) |

: Bảng 6.2. Mô hình token trên LID-DS 2021 official (1.271 bản ghi tấn công, 7.938 bản ghi normal).

| Kịch bản               | Phát hiện v5 | Phát hiện t3 | Báo nhầm v5 | Báo nhầm t3 |
|:------------------------|:-----------|:-----------|:-----------|:-----------|
| `Bruteforce_CWE-307`   | 97/97        | 97/97        | 0/538       | 0/538       |
| `CVE-2012-2122`        | 84/84        | 84/84        | 0/533       | 1/533       |
| `CVE-2014-0160`        | 84/84        | 84/84        | 1/531       | 0/531       |
| `CVE-2017-12635_6`     | 83/83        | 83/83        | 2/527       | 1/527       |
| `CVE-2017-7529`        | 83/83        | 83/83        | 0/510       | 0/510       |
| `CVE-2018-3760`        | 85/85        | 85/85        | 2/516       | 0/516       |
| `CVE-2019-5418`        | 84/84        | 84/84        | 8/532       | 7/532       |
| `CVE-2020-13942`       | 83/83        | 83/83        | 0/529       | 0/529       |
| `CVE-2020-23839`       | 84/84        | 84/84        | 3/532       | 4/532       |
| `CVE-2020-9484`        | 84/84        | 84/84        | 0/531       | 0/531       |
| `CWE-89-SQL-injection` | 84/84        | 84/84        | 2/532       | 1/532       |
| `EPS_CWE-434`          | 85/85        | 85/85        | 1/531       | 0/531       |
| `Juice-Shop`           | 52/85        | 52/85        | 3/532       | 1/532       |
| `PHP_CWE-434`          | 83/83        | 83/83        | 2/532       | 0/532       |
| `ZipSlip`              | 83/83        | 81/83        | 2/532       | 0/532       |

: Bảng 6.3. Mô hình token trên LID-DS 2021 official theo kịch bản: phát hiện và bản ghi normal bị báo nhầm, v5 và t3.

- **Ba tiêu chí đạt** (recall $\geq$ 95%, precision $\geq$ 95%, p95 $\leq$ 3 s) ở cả hai cấu hình, và cả ba mức đăng ký trước đều đạt. t3 mất 2 bản ghi ZipSlip và bớt 11 bản ghi normal bị báo nhầm.

- **Gần như mọi bản ghi bị lọt đều thuộc Juice-Shop:** với v5, 14/15 kịch bản đạt 100%; t3 còn lọt thêm 2 bản ghi ZipSlip. 28 trong 33 bản ghi Juice-Shop bị lọt không có dấu vết ở mọi tín hiệu đã thử trên dataset (đường dẫn mới, mã lỗi mới, cỡ đọc ghi, chuỗi chưa thấy), nên trần thông tin của các tín hiệu đó là 1.243/1.271 (97,8%). Mục 7.1 bàn về loại exploit này.

- **Báo nhầm** tập trung ở `CVE-2019-5418` (8/532 với v5, 7/532 với t3); mọi kịch bản khác dưới 0,8%.

- **Tỉ lệ nền:** precision phụ thuộc mạnh vào tỉ lệ tấn công. Với đúng recall và tỉ lệ báo nhầm của t3, precision còn 83,9% khi bản ghi tấn công chiếm 1% và 34,0% khi chiếm 0,1% (v5: 75,0% và 22,9%) [@arp2022].

- **Đặt cạnh số đã công bố:** kết quả duy nhất trên đủ 15 kịch bản mà tác giả dataset công bố là STIDE (chuỗi 7 syscall, cửa sổ 100 syscall, ngưỡng là điểm cao nhất trên validation), với tỉ lệ phát hiện trung bình theo kịch bản 0,59 [@grimmer2022]. Tính cùng cách, mô hình token đạt 0,97 ở cả hai cấu hình. Báo nhầm của bài đó được đếm theo số cụm báo động chứ không theo bản ghi, nên chỉ so được tỉ lệ phát hiện.

- **Giới hạn:** tập official không hoàn toàn chưa nhìn, vì bảng chữ token được thiết kế sau khi đã xem kết quả của các tín hiệu khác trên cùng bản ghi, và kết quả official của v5 đã biết khi chọn t3. Mỗi kịch bản chỉ có khoảng 60 bản ghi validation, nên chỉ kiểm chứng được mức báo nhầm gộp, không theo từng kịch bản. Bằng chứng từ một bộ dữ liệu khác là LID-DS 2019 (mục 6.2.1).

#### 6.2.1 LID-DS 2019 và cấu hình t3

LID-DS 2019 có 10 kịch bản, đều thuộc nhóm lỗ hổng của LID-DS 2021, nhưng bản ghi, hệ điều hành, phiên bản sysdig và bộ sinh tải khác nhau. Mỗi kịch bản học từ 200 bản ghi training và 50 bản ghi validation theo thứ tự của `runs.csv`. Mức đăng ký C1 là recall $\geq$ 95%, bản ghi normal bị báo nhầm $\leq$ 1% và p95 $\leq$ 3 s.

**Cách chọn t3.** t3 được chọn trên 30% bản ghi development của LID-DS 2019, sau khi cấu hình trước đó, đã chấm trên toàn bộ bản ghi test, không đạt mức đăng ký trên bộ này; kết quả dưới đây tính trên 70% bản ghi còn lại. Vì vậy phần 70% không phải dữ liệu chưa từng được chấm: t3 chưa chấm nó khi được chọn, nhưng cấu hình trước thì đã chấm.

**Quy tắc đánh giá: độ phân giải của nhãn.** Mọi thời điểm exploit của LID-DS 2019 là số nguyên giây, trong khi cửa sổ báo dài 0,5 s và được định vị tới micro giây; một cửa sổ báo kết thúc trong 1 s trước mốc nhãn vì vậy có thể đã nằm sau lúc exploit thật bắt đầu. Kết quả dưới đây tính một bản ghi tấn công là phát hiện khi có cửa sổ báo kết thúc sau (mốc nhãn $-$ 1 s), và độ trễ tính từ mốc đó; bản ghi normal không đổi. Quy tắc này được đặt sau lượt chấm đầu tiên trên LID-DS 2019 (amendment 1 của protocol `lidds2019-confirmation-v2`). Áp cùng quy tắc lên LID-DS 2021 official, nơi nhãn chính xác, vẫn cho 1.238/1.271 với cấu hình v5: quy tắc không thêm phát hiện nào khi nhãn chính xác. Code: `scripts/analysis/lidds2019_token.py` (lệnh `tolerance`).

- **Kết quả** (Bảng 6.4, 841 bản ghi tấn công, 5.395 normal): t3 phát hiện **817/841 (97,15%)** với dung sai 1 s, 25/5.395 bản ghi normal bị báo nhầm (0,46%), p95 10,95 s. Theo mức C1 với dung sai 1 s: recall và báo nhầm đạt, **p95 không đạt**. Tính theo mốc exploit đã đăng ký (không dung sai), t3 phát hiện 582/841.

- **Quá trình chọn** (protocol `lidds2019-development-v1`, đăng ký sau lượt chấm đầu): 30% bản ghi test 2019 (321 tấn công, 2.311 normal, chia theo sha256) làm development; 23 ứng viên (độ dài gram, top-k, $\alpha'$, trim, thêm chi tiết token cho từng syscall), mỗi ứng viên phải giữ LID-DS 2021 development ($\geq$ 530/544, $\leq$ 6 báo nhầm) và CB-DS. Không ứng viên nào vừa giữ LID-DS 2021 vừa tăng recall. Mở rộng thêm 90 tổ hợp (độ dài gram, top-k, trim, $\alpha'$, mỗi tổ hợp chấm lại cả LID-DS 2021 development) và nhánh tần suất cũng không đổi kết luận. Amendment 1 (đăng ký 18/11 21:08, trước khi chấm phần 70% và LID-DS 2021 official) nới luật LID-DS 2021 development thêm một phát hiện, khi đã biết kết quả development. Tổ hợp gần nhất với luật cũ là gram 4, trung bình 3 giá trị lớn nhất, bỏ 0,5% cực đại, $\alpha' = 0{,}0003$, tức t3: LID-DS 2021 development 529/544 với 5 báo nhầm, p95 1,57 s; 2019 development 310/321 với 9 báo nhầm. Trên LID-DS 2021 official nó đạt 1.236/1.271 với 15 báo nhầm (Bảng 6.2). Trước khi chấm t3 trên phần 70%, driver tái lập đúng các quyết định đã lưu của lượt chấm đầu. Code: `scripts/analysis/lidds2019_dev.py`, `scripts/lidds2019_amendment1_run.sh`.

- **Độ trễ:** p95 cao đến từ bốn kịch bản (Bruteforce, CVE-2014-0160, PHP, SQL injection; Bảng 6.4). **Cận dưới của độ trễ:** cửa sổ đầu tiên sau mốc exploit có gram hay token chưa từng thấy đến ở p95 9,39 s trên các bản ghi tấn công development (Bruteforce 13,11 s, CVE-2014-0160 10,69 s), nên không bộ phát hiện nào dựa trên chuỗi chưa thấy đạt p95 $\leq$ 3 s trên dữ liệu này.

- **Thăm dò (không đăng ký trước):** token của bản ghi 2019 vẫn mang chi tiết; tỉ lệ token nhóm cỡ và token mở file tương đương 2021. Riêng token mã lỗi hiếm hơn hẳn ở một số kịch bản (CVE-2017-7529: 0,1% so với 8,2%), gợi ý rằng trace 2019 ghi lỗi khác 2021.

| Kịch bản               | Phát hiện | Báo nhầm | p95     |
|:-----------------------|:----------|:---------|:--------|
| `Bruteforce_CWE-307`   | 68/73     | 5/492    | 14,44 s |
| `CVE-2012-2122`        | 111/114   | 1/683    | 1,12 s  |
| `CVE-2014-0160`        | 73/77     | 4/515    | 11,78 s |
| `CVE-2017-7529`        | 114/123   | 1/514    | 1,17 s  |
| `CVE-2018-3760`        | 88/91     | 0/576    | 1,07 s  |
| `CVE-2019-5418`        | 69/69     | 0/516    | 1,25 s  |
| `EPS_CWE-434`          | 65/65     | 6/517    | 2,39 s  |
| `PHP_CWE-434`          | 80/80     | 0/545    | 5,64 s  |
| `SQL_Injection_CWE-89` | 72/72     | 7/526    | 4,84 s  |
| `ZipSlip`              | 77/77     | 1/511    | 2,27 s  |

: Bảng 6.4. LID-DS 2019, t3, 70% bản ghi test ngoài development, dung sai nhãn 1 s: phát hiện, bản ghi normal bị báo nhầm và p95.

Kết quả này giới hạn khẳng định của RQ1: mô hình đạt các mức đăng ký trên LID-DS 2021 và CB-DS; trên bản ghi của một bộ dữ liệu khác, thu bằng công cụ và môi trường khác, t3, chọn trên phần development của chính bộ đó, đạt recall 97,15% trên phần còn lại với dung sai nhãn 1 s nhưng không đạt mức độ trễ. Một mô hình học từ normal phụ thuộc vào đúng loại thông tin mà trace ghi lại, và độ trễ đo được phụ thuộc vào cách bộ dữ liệu đặt mốc tấn công.

### 6.3 RQ2: lựa chọn thiết kế nào mang kết quả

Các lựa chọn của mô hình (tập syscall giữ chi tiết, độ dài gram, số giá trị lấy trung bình, cách đặt ngưỡng) được chọn bằng thực nghiệm. Mục này kiểm từng lựa chọn theo protocol `token-design-study-v1`, đăng ký trước khi chạy. Mọi con số của mục là development (544 bản ghi tấn công, 3.403 normal) và CB-DS; phần official không được đọc. Để chấm được hàng trăm biến thể, dữ liệu được đọc một lần thành cache: mỗi syscall thành một *fact* mang mọi chi tiết, và token của bất kỳ bảng chữ nào suy ra từ fact. Trước khi đọc kết quả, đường tính qua cache phải cho đúng điểm đã lưu của hệ thống ở cả 16 kịch bản (lệch lớn nhất $2{,}8 \times 10^{-14}$) và tái lập đúng 530/544 với 6 báo nhầm, CB-DS 891/891 với 3.

#### 6.3.1 Loại thông tin trong token

Bảng 6.5 so các bảng chữ theo loại thông tin, với cùng mô hình ($\alpha = 0{,}002$, ngưỡng Gumbel trên điểm lớn nhất của bản ghi validation, mô hình học trên training; đây là phép so có trước cross-fit). Các dòng "bỏ" và "chỉ" so với bảng chữ đầy đủ (mã lỗi của mọi syscall, cỡ đọc ghi theo $\log_2$ chia đôi).

| Bảng chữ | Phát hiện | Báo nhầm | p95 |
|:-----------------------------------|:--------------|:----------|:----------|
| **`select1f`** (đang dùng) | **530 (97,43%)** | **0,56%** | **1,45 s** |
| `probe1f`: `select1f` theo thứ tự probe phát | 530 (97,43%) | 0,56% | 1,49 s |
| Đầy đủ | 527 (96,88%) | 0,59% | 1,52 s |
| Bỏ mã lỗi | 528 (97,06%) | 0,50% | 1,53 s |
| Bỏ chế độ mở và thư mục | 523 (96,14%) | 0,56% | 1,51 s |
| Cỡ yêu cầu lúc vào thay cỡ trả về | 502 (92,28%) | 0,38% | 2,29 s |
| Bỏ cỡ đọc ghi | 490 (90,07%) | 0,56% | 2,58 s |
| Chỉ thông tin open | 487 (89,52%) | 0,47% | 2,54 s |
| Chỉ tên syscall | 487 (89,52%) | 0,56% | 2,59 s |

: Bảng 6.5. Bảng chữ token theo loại thông tin, development.

Cỡ đọc ghi mang nhiều tín hiệu nhất, và phải là cỡ trả về chứ không phải cỡ yêu cầu lúc vào; đây là lý do probe phải móc lúc syscall trả về. Chỉ tên syscall mất 40 bản ghi so với bảng chữ đầy đủ. Thứ tự phát token của probe không làm mất gì.

#### 6.3.2 Từng syscall trong 39 syscall có hook

Mỗi syscall có hook lần lượt bị rút về chỉ còn tên (không mã lỗi, không thông tin open, không cỡ), rồi cả hệ thống được chấm lại với đúng quy trình đã đăng ký. 8 trong 39 syscall không xuất hiện trong dữ liệu (`creat`, `openat2`, `preadv`, `pwritev`, `readv`, `recvmmsg`, `renameat`, `splice`). Trong 31 syscall còn lại, chỉ 7 làm đổi kết quả (Bảng 6.6); 24 syscall kia, bỏ riêng từng cái, không đổi phát hiện, báo nhầm hay CB-DS.

| Syscall bị bỏ | Phát hiện | Báo nhầm | Thay đổi nằm ở |
|:-----------------|:--------------|:-----------|:---------------------------|
| `write` | 490 ($-$<!-- -->40) | 6 | `CVE-2019-5418` $-$<!-- -->36, ZipSlip $-$<!-- -->4; p95 2,22 s |
| `open` | 526 ($-$<!-- -->4) | 6 | ZipSlip $-$<!-- -->4 |
| `read` | 528 ($-$<!-- -->2) | 7 (+1) | ZipSlip $-$<!-- -->2; p95 2,23 s |
| `pread` | 529 ($-$<!-- -->1) | 6 | ZipSlip $-$<!-- -->1 |
| `recv`, `recvfrom` | 530 | 9 (+3) | ba kịch bản, mỗi kịch bản +1 |
| `send`, `sendto` | 530 | 7 (+1) |  |
| `stat` | 530 | 7 (+1) |  |

: Bảng 6.6. Bỏ từng syscall khỏi nhóm có hook, development (gốc: 530 phát hiện, 6 báo nhầm, p95 1,52 s).

**Tập con nhỏ nhất.** Loại lùi theo thứ tự đã đăng ký (syscall ít ảnh hưởng nhất trước; một syscall bị loại khi phần còn lại vẫn giữ 530 phát hiện, tối đa 6 báo nhầm, p95 $\leq$ 1,52 s và CB-DS 891/891 với tối đa 3 báo nhầm), rồi lặp tới khi không loại được nữa. Sau 36 lần chấm, 26 syscall bị loại và còn lại **5**: `open`, `read`, `recv` cùng `recvfrom`, `stat` và `write`. Tập 5 syscall này cho đúng kết quả của cả 39 ở từng kịch bản: 530/544, 6 báo nhầm, p95 1,52 s, CB-DS 891/891 với 3. Bỏ thêm bất kỳ syscall nào trong 5 đều vi phạm tiêu chí. Đây là một tập không bỏ thêm được, chưa phải cực tiểu toàn cục đã chứng minh. Protocol cho phép chấm tập này đúng một lần trên official, như một lần tái dùng đã khai. Trước khi chấm, bản đủ 39 syscall phải tái lập đúng kết quả official đã báo (1.238/1.271, 26 báo nhầm, p95 1,47 s), và nó tái lập đúng. Tập 5 syscall phát hiện 1.238/1.271 với 17/7.938 báo nhầm (0,21%), p95 1,46 s: cùng số phát hiện, ít hơn 9 báo nhầm, chủ yếu ở `CVE-2019-5418` (8 về 0).

**Thêm syscall khác.** 13 ứng viên có dữ liệu được thêm lần lượt: mã lỗi của `accept`, `clone`, `epoll_wait`, `lseek`, `nanosleep`, `poll`, `select`, `setsockopt`, và cỡ trả về của `getdents`, `getdents64`, `poll`, `epoll_wait`, `select`. Không ứng viên nào tăng phát hiện: 9 không đổi gì, cỡ của `epoll_wait` thêm 1 báo nhầm, cỡ của `getdents` và của `poll` mỗi cái mất 1 bản ghi. `sendto` và `recvmsg` đã nằm trong 39 syscall có hook.

Như vậy tập 39 syscall không phải tối ưu: nó là một tập đủ, rộng hơn cần thiết trên dataset này. Tín hiệu nằm ở cỡ của `write` và `read`, đường dẫn và mã lỗi của `open`; `stat` và `recv` giữ báo nhầm thấp. Hệ thống vẫn dùng `select1f`: thu hẹp tập hook là đổi probe, phải đo lại trên cụm, nơi tấn công khác loại.

#### 6.3.3 Tham số

Mỗi tham số được đổi riêng, các tham số khác giữ nguyên (Bảng 6.7).

| Tham số | Giá trị: phát hiện / báo nhầm |
|:------------------|:----------------------------------------------------|
| Độ dài gram | 2: 458 / 3 : 530 / 8 **4: 530 / 6** : 526 / 6 : 493 / 6 |
| Số giá trị lấy trung bình | 1: 123 / 7 : 528 / 5 : 529 / 7 **10: 530 / 6** : 492 / 7 |
| $\alpha'$ | 0,01: 531 / 51 ,003: 530 / 25 ,001: 530 / 15 ,0005: 530 / 10 **0,00018: 530 / 6** ,0001: 527 / 6 ,00005: 525 / 6 |
| Số fold | 3: 530 / 7 **5: 530 / 6** : 530 / 7 |
| Phần cực đại bỏ đi | 0: 523 / 4 ,5%: 524 / 6 **1%: 530 / 6** %: 530 / 9 %: 530 / 15 |

: Bảng 6.7. Đổi từng tham số, development: phát hiện (trên 544) / báo nhầm (trên 3.403). Giá trị của v5 in đậm.

Bộ v5 nằm ở điểm tốt nhất của từng trục, đúng như mong đợi vì nó được chọn trên chính dữ liệu này. Điều đáng biết là quanh nó kết quả phẳng: gram dài 3, lấy trung bình 3 tới 5 giá trị, 3 tới 10 fold, $\alpha'$ từ 0,0005 tới 0,003 đều giữ 528--530 phát hiện. Kết quả chỉ hỏng ở các cực: lấy 1 giá trị (123/544, tức một sự kiện lạ đơn lẻ không đủ để phân biệt), lấy 20, gram dài 2 hoặc 6. Bảng này không dùng để chọn lại. Hệ thống cuối t3 đổi cùng lúc ba trục (3 giá trị, bỏ 0,5%, $\alpha' = 0{,}0003$) và nằm trong vùng phẳng đó: 529/544 với 5 báo nhầm. Nó được chọn vì bắt được Heartbleed của LID-DS 2019 (mục 6.2.1), không phải vì tốt hơn trên LID-DS 2021.

#### 6.3.4 Ngưỡng Gumbel có đúng không

**Như một phân bố thì không.** Kiểm Anderson--Darling bác giả thiết Gumbel cho cực đại giữ ra ở 15/15 kịch bản sau hiệu chỉnh Holm. Hình dạng GEV ước lượng $\xi$ chạy từ $-0{,}28$ tới $+0{,}77$: 10 kịch bản có đuôi nhẹ hơn Gumbel, hai kịch bản nặng hơn nhiều. Mức $\alpha'$ cũng không được giữ: trên 3.403 bản ghi normal development, ở $\alpha' = 0{,}01$ kỳ vọng 34 bản ghi vượt ngưỡng và thấy 51 (1,5 lần); ở $\alpha' = 0{,}00018$ kỳ vọng 0,6 và thấy 6 (9,8 lần).

**Như một quy tắc đặt ngưỡng thì nó vẫn tốt nhất trong các quy tắc đã thử.** Ngưỡng Gumbel theo moment chính là $$\tau = \bar M + k(\alpha')\, \sigma_M, \qquad k(0{,}00018) = 6{,}27, \quad k(0{,}0003) = 5{,}87,$$ tức "trung bình cộng 6,27 độ lệch chuẩn của các cực đại đã bỏ 1%" với v5 (5,87 độ lệch chuẩn của các cực đại đã bỏ 0,5% với t3); $\alpha'$ chỉ là cách đánh số cho $k$. So với các quy tắc không dùng nhãn khác ở cùng ngân sách báo nhầm (Bảng 6.8), quy tắc đang dùng không thua ở ngân sách nào.

| Quy tắc (chỉ dùng normal)                 | $\leq$ 6 | $\leq$ 12 | $\leq$ 20 |
|:------------------------------------------|:---------|:----------|:----------|
| **Gumbel theo moment, bỏ 1% (đang dùng)** | **530**  | **530**   | **530**   |
| Gumbel theo moment, mọi cực đại           | 525      | 530       | 530       |
| Phân bố chuẩn                             | 525      | 530       | 530       |
| Gumbel hợp lý cực đại                     | 495      | 530       | 530       |
| GEV hợp lý cực đại                        | không có | 459       | 496       |
| Cực đại giữ ra lớn nhất (conformal)       | không có | không có  | 497       |

: Bảng 6.8. Phát hiện nhiều nhất của mỗi quy tắc ngưỡng trong ngân sách báo nhầm (số bản ghi normal), development.

Vì vậy đồ án không diễn giải $\alpha'$ như một tỉ lệ báo nhầm: nó là một núm chỉnh, và báo nhầm phải được đo.

#### 6.3.5 Mô hình hay luật đếm 4-gram chưa thấy

Luật đơn giản nhất trên cùng token là đếm số sự kiện có 4-gram chưa từng thấy trong cửa sổ. Luật này được chấm với đúng quy trình của mô hình: cùng cross-fit, cùng cách đặt ngưỡng, cùng quyết định một cửa sổ.

| Ngân sách báo nhầm (bản ghi) | Mô hình | Luật đếm          |
|:-----------------------------|:--------|:------------------|
| $\leq$ 3                     | 472     | không có điểm nào |
| $\leq$ 6                     | 530     | 444               |
| $\leq$ 12                    | 530     | 488               |
| $\leq$ 20                    | 530     | 497               |
| $\leq$ 34                    | 531     | 526               |

: Bảng 6.9. Mô hình và luật đếm 4-gram chưa thấy ở cùng ngân sách báo nhầm, development (544 bản ghi tấn công).

- **Ở báo nhầm thấp, mô hình hơn rõ:** tại ngân sách 6 bản ghi, mô hình phát hiện nhiều hơn 86 bản ghi. Khi nới ngân sách lên 34, hai bên gần ngang nhau. Lý do: 53,4% bản ghi normal có ít nhất một 4-gram chưa thấy, nên luật đếm phải đặt ngưỡng cao; mô hình thì chấm được *mức độ* lạ, và một 4-gram mới ghép từ các bước quen có độ bất ngờ thấp hơn nhiều so với một token chưa từng có.

- **Với tấn công chỉ dùng chuỗi đã thấy, cả hai đều mù.** Mô phỏng: từ mỗi bản ghi tấn công, bỏ mọi sự kiện có gram hoặc token chưa thấy, như thể kẻ tấn công tránh được mọi chuỗi mới, rồi chấm phần còn lại với ngưỡng đã đăng ký. Mô hình phát hiện 0/544 bản ghi (trước khi bỏ: 530); luật đếm cho 0 theo định nghĩa. Tức là trên dataset này, mọi phát hiện của mô hình dựa vào chuỗi chưa thấy; nó không bắt được bất thường về *tần suất* của chuỗi quen. Đây là cận dưới bán tổng hợp, vì bỏ sự kiện không phải một exploit thật.

- Một phép so trước đó, với bảng chữ cũ và ngưỡng đặt trên 60 bản ghi validation, cho hai bên ngang nhau (luật 530 phát hiện với 14 báo nhầm, mô hình 529 với 22). Bảng trên dùng đúng quy trình của hệ thống hiện tại.

#### 6.3.6 Tấn công trải chậm trong một process đang chạy (mô phỏng)

Mọi trial trên cụm bắt đầu bằng một lần exec, nên không đo được kẻ tấn công đã ở trong process của dịch vụ và hành động từng chút một. Protocol `slow-attack-v1` (hai amendment, đăng ký trước mọi số) mô phỏng trường hợp đó trên LID-DS 2021 development, giữ nguyên mô hình t3 và ngưỡng. Cổng kiểm đạt: bản ghi gốc cho lại đúng 529/544 và 5 báo nhầm. Code: `scripts/analysis/lidds_slow_attack.py`.

| Cách tấn công | Tấn công bị bắt | Đối chứng |
|:--------------------------------------------|:-------------|:-------------|
| Bản ghi gốc | 529 (97,2%) | 5 bản ghi |
| Trải chậm, 1 gram của tấn công mỗi cửa sổ 0,5 s | 5,5% | 0,00% |
| Trải chậm, 2 gram mỗi cửa sổ | 34,9% | 0,02% |
| Trải chậm, 3 gram mỗi cửa sổ | 47,9% | 0,04% |
| Chèn từng thao tác vào chỗ ngẫu nhiên của một thread bình thường | 19,8% | 0,60% |
| Như trên, kẻ tấn công biết mô hình và chọn chỗ kín nhất | 0,0% | 0,00% |

: Bảng 6.10. t3 trước tấn công trải chậm hoặc chèn lẻ, development (544 bản ghi tấn công; đối chứng trên 3.403 bản ghi normal; trung bình 5 lần rút).

**Mô hình dựa vào nhiều thao tác lạ trong cùng một cửa sổ.** Điểm cửa sổ là trung bình ba giá trị cao nhất và ngưỡng được đặt cho trung bình đó, nên một thao tác lạ đứng riêng phần lớn không đủ.

**Thử một thống kê cộng dồn.** Hệ D báo khi t3 báo, hoặc khi trung bình 5 độ bất ngờ cao nhất trong các 4-gram khác nhau của container trong 30 s gần nhất vượt ngưỡng riêng (`slow-attack-defence-v1` và `slow-attack-defence-v2`; bộ số 30 s và 5 được chọn trong chín tổ hợp trên chính dữ liệu development này). Trong phần này mỗi thao tác khác nhau chỉ được phát một lần, nên số của t3 thấp hơn bảng trên. Với kẻ tấn công biết mô hình, hai cách chọn chỗ chèn được thử và bảng ghi cách ít bị phát hiện hơn. Chèn ngẫu nhiên không có trong bảng: ở nhịp 0,5 s và 2 s, đối chứng bị báo tới 9%, quá mức 5% của protocol, nên không phán định được.

| Phép đo                                         | t3     | t3 + thống kê 30 s |
|:---------------------------------------|:--------------|:-----------------|
| Bản ghi gốc: phát hiện; báo nhầm                | 529; 5 | 529; 10            |
| Trải chậm, một thao tác mỗi 2 s                 | 2,5%   | 84,4%              |
| Trải chậm, một thao tác mỗi 10 s                | 2,5%   | 43,9%              |
| Kẻ tấn công biết mô hình, một thao tác mỗi 2 s  | 0,1%   | 52,9%              |
| Kẻ tấn công biết mô hình, một thao tác mỗi 10 s | 0,1%   | 0,9%               |

: Bảng 6.11. t3 và t3 cộng thống kê 30 giây, development, offline.

- **Không có trong hệ thống.** Thống kê này chỉ được chạy offline; mọi kết quả live của đồ án là của đường cảnh báo không có nó.

- **Nó nâng giá của tấn công chậm chứ không đóng lỗ hổng.** Kẻ tấn công biết mô hình và đợi 10 s giữa hai thao tác gần như không bị thấy, và đợi lâu hơn 30 s thì nằm ngoài mọi phép cộng dồn này.

- **Cái giá.** Báo nhầm trên development tăng từ 5 lên 10 bản ghi. Trên 12,8 giờ đuôi normal của lượt cuối, thống kê này thêm 47 đợt mà đường cảnh báo không có, tức 0,055 đợt/replica-giờ (`slow-attack-defence-live-v1`, mức chấp nhận 0,10).

- **Chưa cải thiện được.** Trong 12 biến thể về cách đếm (theo 4-gram, theo token cuối, theo cửa sổ; có cả cách đếm ban đầu), biến thể được luật đăng ký chọn kém cách đếm ban đầu nên không được nhận. Một biến thể đếm theo cửa sổ nhỉnh hơn một chút (trải chậm 2 s: 92,5%, 9 báo nhầm) nhưng vượt mức 7 báo nhầm đã đăng ký, và chỉ được nhận ra sau khi có số, nên phải kiểm trên dữ liệu khác.

- **Sửa lỗi:** bản tính đầu (`slow-attack-defence-v1`) đếm lặp các 4-gram ở những ô chèn lẻ; các ô đó đã rút lại và thay bằng số trong bảng, lấy từ bản v2.

- **Giới hạn:** đây là mô phỏng trên trace ghi sẵn. Đồ án không kiểm một exploit bị trải chậm còn thành công không; dữ liệu là development; nhánh phiên exec và hệ số theo workload không có trong phép đo trên dataset. Recall trước tấn công chậm trên cụm chưa đo.

#### 6.3.7 Thêm một nhánh tần suất có đáng không

Mục trên cho thấy mô hình mù với bất thường về *tần suất* của chuỗi quen. Một nhánh bổ sung được dựng để nhắm đúng khoảng trống đó: với mỗi 4-gram đã thấy $g$, gọi $m_g$ là số lần $g$ xuất hiện nhiều nhất trong một cửa sổ 0,5 s của bản ghi học; điểm tần suất của một cửa sổ là $\max$ trên các gram đã thấy của $\log\!\big((n_g{+}1)/(m_g{+}1)\big)$, một cửa sổ không có gram đã thấy thì không bao giờ báo. Nhánh này được đặt ngưỡng và chấm đúng như nhánh token, rồi hợp (OR) với nó.

| Nhánh                                        | LID-DS development | CB-DS   |
|:------------------------------|:--------------------|:--------------------|
| Chỉ token (mô hình v5)                       | 530 / 6            | 891 / 3 |
| Chỉ tần suất                                 | 225 / 7            | 891 / 3 |
| Token hoặc tần suất ($\alpha'$ chung)        | 530 / 12           | 891 / 4 |
| Token hoặc tần suất ($\alpha'$ tách 0,9/0,1) | 530 / 7            | 891 / 4 |

: Bảng 6.12. Nhánh token, nhánh tần suất và hợp của hai nhánh, ở cùng ngân sách, development và CB-DS (phát hiện / bản ghi báo nhầm).

- **Nhánh tần suất không thêm phát hiện nào.** Hợp hai nhánh vẫn 530 trên LID-DS và 891 trên CB-DS, đúng bằng mô hình một mình: mọi bản ghi mà nhánh tần suất bắt được thì mô hình đã bắt. Nó chỉ thêm báo nhầm --- LID-DS 6 lên 12, CB-DS 3 lên 4 --- vì mỗi nhánh tiêu ngân sách báo nhầm riêng.

- **Chia ngân sách cũng không cứu được.** Cho mô hình giữ $\alpha'=0{,}00018$ và nhánh tần suất phần 0,1 còn lại ($\alpha'=0{,}00002$, tổng bằng $\alpha$ của hệ ba nhánh) giảm báo nhầm thừa còn LID-DS 7 và CB-DS 4, nhưng vẫn vượt ngân sách của mô hình một mình (LID-DS 6, CB-DS 3); nên nhánh không được nhận.

- Cột "chỉ token" tái lập đúng số development của `lidds-ml-v5` (530/544, 6 báo nhầm), xác nhận phép so dùng đúng mô hình đang dùng.

Kết quả này đúng như kỳ vọng: benchmark tĩnh không có tấn công *pha loãng* (độn chuỗi tần suất cao đã thấy quanh một exploit thật), nên nhánh tần suất không có gì để bắt ở đây. Giá trị của nó --- chống kẻ tấn công thích nghi, bàn ở chương Thảo luận --- chỉ đo được bằng một fixture pha loãng trên cụm; nhánh giữ ở trạng thái shadow, đường cảnh báo vẫn chỉ nhánh token.

### 6.4 RQ3: trên cụm thật

Mô hình token đã chạy năm lượt live blind trên cả 21 workload: hai lượt 24 giờ với cấu hình v5 (bên dưới), lượt v6 sau khi đổi cụm (mục 6.4.1), lượt thứ tư 45 giờ với t3 (mục 6.4.2) và lượt cuối 50 giờ dưới tải theo giờ trong ngày, với t3 cùng nhánh session và A6 (mục 6.4.4). Ngưỡng fit trước khi lượt chạy bắt đầu và không đổi trong lượt.

- `pulse-live-v4-1109` (09--10/11): mô hình học từ 12 giờ normal của lượt thu `pulse-token-capture-1107`.

- `pulse-live-v5-1110` (11--12/11): mô hình học thêm normal của lượt trước, ngoài các trial; mỗi trial có thêm một lệnh quản trị thật; cảnh báo đi qua Alertmanager và RCA (mục 6.7).

| Chỉ số | Kỳ vọng | Lượt 1109 (học 12 giờ) | Lượt v5-1110 (học thêm) |
|:-----------------------|:-----------|:-----------------|:-----------------|
| Recall | ≥ 95% | 315/315 | 314/314 |
| Precision | ≥ 95% | 99,06% | 100% |
| Control dương | ≤ 5% | 3/315 (0,95%) | 0/314 |
| p95 kernel → cuối cửa sổ báo | ≤ 3 s, ưu tiên \< 2 s | 0,49 s (p50 0,34 s) | 0,49 s (p50 0,35 s) |
| Binary vô hại bị gắn cờ | báo kèm | 313/315 | 314/314 |
| Lệnh quản trị bị gắn cờ | báo kèm | không có | 255/261 |
| Gánh cảnh báo (đợt/replica-giờ) | thấp nhất có thể | 0,41 | 0,17 |

: Bảng 6.13. Mô hình token trên cụm, tập chính (6, 12, 24 lần/s).

- **Bốn kỳ vọng đều đạt ở cả hai lượt.** Ở mọi tốc độ, kể cả 1 và 3 lần/s, lượt 1109 bắt 525/525 trial và lượt v5 bắt 521/522 (một trial `mprotect` ở 1 lần/s bị lọt); control dương là 5/525 và 0/522. Hai syscall `mprotect` và `seccomp` có sẵn trong normal của nhiều workload nhưng vẫn bị bắt ở mọi tốc độ.

- **Độ trễ:** thời điểm báo ở bảng là cuối cửa sổ. Worker chấm cửa sổ thêm p50 0,15 s, p95 0,18 s. Đo trực tiếp ở lượt v5, từ sự kiện kernel tới lúc Alertmanager nhận cảnh báo là p50 0,51 s, p95 0,68 s (mục 6.7).

- **Học thêm normal giảm gánh:** từ 332 đợt trên 817,1 replica-giờ (0,41) xuống 104 đợt trên 630,1 replica-giờ (0,17), và control dương từ 3/315 về 0/314. Hai lượt khác ngày nên đây không phải so sánh có đối chứng, nhưng nó khớp với nguyên nhân đo được ở lượt 1109: trong một mẫu 5 segment, cả 146/146 cửa sổ báo trên normal đều chứa một 4-gram chưa thấy, và 89/118 đợt đến từ một workload Kafka. Gánh 0,17 vẫn trên ngân sách tham chiếu 0,1.

- **Ngưỡng không giữ mức thiết kế trên cụm:** trên điểm giữ ra của lượt thu, 145/48.531 khối 60 s (0,299%) vượt ngưỡng, gấp 16,6 lần mức thiết kế 0,018%; với mô hình học thêm là 350/134.905 (0,259%). Điều này khớp với mục trên: $\alpha'$ là núm chỉnh.

- **Sự cố hạ tầng ở lượt v5:** ngày 11/11 từ 13:47:33 tới 13:51:04, host ảo hoá nghẽn và cả ba worker ghi cách nhịp cùng lúc (112 issue, là toàn bộ issue của lượt). Kết quả ở bảng là phân tích đã đăng ký trên mọi trial. Bỏ hai cặp trial nằm trong khoảng nghẽn không đổi tỉ lệ nào: 313/313, 0/313, gánh 0,17.

- **Mức chấp nhận của protocol lượt v5** còn gồm binary vô hại và lệnh quản trị bị gắn cờ, mỗi loại tối đa 20%. Hai mức này không đạt (mục 6.5).

#### 6.4.1 Lượt thứ ba: fit mới sau khi đổi cụm, pha loãng và tấn công bằng tool của image

Lượt `pulse-live-v6-1117` (17--18/11, 26 giờ, protocol `pulse-live-v6-v1` cùng amendment 1, đăng ký trước khi thu normal) lặp lại phép đo sau khi cả 6 VM được đổi cấu hình và cụm được khôi phục. Mô hình học lại từ 12 giờ normal mới cộng normal của lượt v5 ngoài các trial. Campaign có 735 trial: 525 trial cơ bản như hai lượt trước và 210 trial pha loãng, trong đó sau mỗi thao tác tấn công fixture chèn 30 hoặc 300 cặp `getpid` + `sched_yield`. Mỗi trial còn có một lệnh quản trị lấy từ bộ 10 tool chưa lượt nào dùng, và một bước tấn công chỉ dùng `sh`, `cat`, `ls` có sẵn trong image (đọc token service account, `/proc`, socket và tài khoản, ghi rồi xoá một file trong `/tmp`). Thứ tự các bước sau control được xáo bằng seed cho từng trial. Code: `sentinel_pulse/attack/campaign.py`, `scripts/analysis/live_results.py`.

| Chỉ số | Kỳ vọng | Tập chính | Mọi tốc độ |
|:-------------------------|:----------|:-------------------|:---------------|
| Recall | ≥ 95% | 315/315 | 524/525 |
| Precision | ≥ 95% | 99,68% | 99,81% |
| Control dương | ≤ 5% | 1/315 (0,32%) | 1/525 |
| p95 kernel → cuối cửa sổ báo | ≤ 3 s | 0,45 s (p50 0,25 s) | 0,46 s |
| Binary vô hại bị gắn cờ | báo kèm | 315/315 | 525/525 |
| Lệnh quản trị chưa từng thấy bị gắn cờ | báo kèm | 275/284 | 460/475 (96,8%) |
| Tấn công bằng tool của image (lotl) bị bắt | báo kèm | 314/315 | 524/525 |
| Tấn công pha loãng PAD 30 / PAD 300 bị bắt | ≥ 95% | 105/105 / 105/105 |  |

: Bảng 6.14. Lượt v6, nhánh token: tập chính (6, 12, 24 lần/s) và mọi tốc độ; trial pha loãng báo riêng.

- **Lặp lại đạt** sau khi đổi cụm và học lại: bốn kỳ vọng đều đạt, và các kỳ vọng đăng ký cho trial pha loãng (recall $\geq$ 95%) cũng đạt ở cả hai mức PAD. Điểm cửa sổ là trung bình 10 sự kiện bất ngờ nhất, nên chèn thêm syscall quen không làm loãng các gram chưa thấy của tấn công.

- **Gánh cảnh báo** là 4 đợt trên 51,1 replica-giờ (0,08). Campaign chiếm gần trọn lượt (tấn công từ 13:29 ngày 17/11 tới 13:10 ngày 18/11, lượt kết thúc 13:57), nên phần normal ngoài đoạn chọn và campaign rất ngắn; con số này không so được với hai lượt trước.

- **Issue của lượt:** chỉ có khoảng trống nhịp (9, 7 và 1 lần trên ba worker); map 4-gram không rơi gram nào.

#### 6.4.2 Lượt thứ tư: hệ thống t3, tấn công chậm, bật--tắt và event-generator

Lượt `pulse-live-final-1119` (19--21/11, 45 giờ, protocol `pulse-live-final-v1`, đăng ký trước khi lượt bắt đầu) chạy hệ thống lúc đó: mô hình t3 chấm cả cửa sổ, một mình trên đường cảnh báo, fit `pulse-live-v7-fit-1118` từ 12 giờ normal của lượt thu v6 cộng normal của lượt v5 ngoài các trial; nhánh đếm chạy shadow. So với lượt v6, campaign thêm:

- **tốc độ chậm** 0,1 và 0,5 lần/s cạnh 1--24 lần/s;

- **bật--tắt:** tấn công ở 12 lần/s chạy và nghỉ xen kẽ theo chu kỳ 10 s;

- **pha loãng** 300 cặp syscall quen sau mỗi thao tác (bỏ mức 30 của lượt v6);

- một bước **event-generator**: một hành động của `event-generator`, bộ mô phỏng hành vi mà dự án Falco công bố (đọc file nhạy cảm, ghi dưới `/etc`, xoá dữ liệu hàng loạt...), chạy trong container qua `kubectl exec`; hành động bị bỏ qua vì image thiếu công cụ thì không tính.

Mỗi trial vẫn có control idle 17 s, một lệnh quản trị của bộ v6, binary vô hại, bước tấn công fixture và bước tấn công bằng tool của image, theo thứ tự xáo bằng seed. Pha chọn 90 phút ở đầu lượt và khoảng 9,5 giờ normal không có campaign ở cuối lượt. Code: `sentinel_pulse/attack/campaign.py`, `scripts/analysis/live_results.py`; biên nhận `validation-evidence/results-20261121/pulse-live-final-1119/`.

| Chỉ số | Kỳ vọng | Tập chính | Mọi tốc độ |
|:--------------------------|:----------|:------------------|:---------------|
| Recall | ≥ 95% | 296/296 | 694/694 |
| Precision | ≥ 95% | 100% | 100% |
| Control dương | ≤ 5% | 0/296 | 0/694 |
| p95 kernel → cuối cửa sổ báo | ≤ 3 s | 0,46 s (p50 0,26 s) | 0,46 s |
| Tốc độ 0,5 / 0,1 lần/s | ≥ 95% mỗi mức | 100/100 / 99/99 |  |
| Bật--tắt 10 s | ≥ 95% | 96/96 (control 0/96, p95 0,40 s) |  |
| Pha loãng PAD 300 | ≥ 95% | 95/95 (p95 0,45 s) |  |
| Binary vô hại bị gắn cờ | báo kèm | 288/288 | 672/672 |
| Lệnh quản trị bị gắn cờ | báo kèm | 254/260 | 585/606 (96,5%) |
| Tấn công bằng tool của image bị bắt | báo kèm | 286/286 | 666/666 |
| Hành động event-generator bị bắt | báo kèm | 238/241 | 549/556 (98,7%) |

: Bảng 6.15. Lượt thứ tư, mô hình t3: tập chính (6, 12, 24 lần/s) và mọi tốc độ (0,1--24 lần/s); trial pha loãng và bật--tắt báo riêng.

- **Cả bốn giả thuyết đăng ký đều đạt:** H0 (bốn kỳ vọng trên tập chính), H3 (PAD 300), H7 (hai tốc độ chậm) và H8 (bật--tắt). Theo từng tốc độ, recall là 99/99 (0,1), 100/100 (0,5), 99/99 (1), 100/100 (3), 101/101 (6), 99/99 (12) và 96/96 (24); theo từng kịch bản fixture, 100% ở cả năm.

- **Event-generator:** 13 hành động đã chạy, tỉ lệ bắt từ 0,949 (`RemoveBulkDataFromDisk`, 37/39) tới 1,0. Các hành động này không do đồ án viết và không được dùng để chọn gì, nhưng chúng cũng đi vào qua `kubectl exec`, nên chúng cũng mang dấu hiệu process mới như fixture.

- **t3 so với nhánh đếm:** các nhánh đếm chạy shadow trên cùng cửa sổ chỉ bắt 127/296 (C, p95 3,86 s), 25/296 (cây) và 110/296 (support).

- **Gánh cảnh báo** trên 9,5 giờ normal cuối lượt là 223 đợt trên 616,8 replica-giờ: **0,36 đợt/replica-giờ**, cao hơn lượt v5 (0,17) và trên ngân sách tham chiếu 0,1. Mức tăng này đã thấy trước khi lượt chạy: trên điểm giữ ra của fit, 1.057/132.971 khối 60 s (0,795%) vượt ngưỡng t3, so với 443/132.971 (0,333%) với ngưỡng v5 trên cùng dữ liệu, tức t3 đổi gánh trên cụm lấy recall trên LID-DS 2019. Phân rã theo luồng và theo sự kiện Kubernetes ở mục 7.2.

- **Sức khoẻ của lượt:** cả ba worker chạy đủ 162.000 s; map 4-gram không có lần ghi hỏng nào (`insert_fail` 0 trên cả ba worker), nên không có cảnh báo map đầy; issue chỉ là khoảng trống nhịp (6, 3 và 0 lần). Worker chấm 20,96 triệu cửa sổ, p50 0,169 s, p95 0,232 s sau khi cửa sổ đóng. Chấm lại offline 149.709 cửa sổ trong các khoảng trial cho đúng điểm live (chênh lớn nhất 0).

- **Cạnh lượt v6** (mô hình v5): tập chính 315/315 so với 296/296, control 1/315 so với 0/296, p95 0,45 s so với 0,46 s; chấm cửa sổ p95 0,23 s ở cả hai.

#### 6.4.3 Sau lượt thứ tư (1119): tải theo giờ, nhánh session và dữ liệu học nhiều ngày

Lượt 1119 để lộ hai chỗ chưa đo được. Thứ nhất, mọi lượt trước chỉ áp năm chế độ tải trong 90 phút đầu rồi giữ *steady* tới hết, nên mô hình học và được đo gần như chỉ trên một chế độ tải. Thứ hai, gần hết gánh cảnh báo đến từ process mới. Các bước dưới đây đều có protocol đăng ký trước, và đều chạy offline trên dữ liệu đã thu, trước lượt live cuối duy nhất ở mục 6.4.4.

**Tải theo giờ trong ngày** (protocol `load-diurnal-v1`). Hồ sơ tải mới đặt sáu chế độ theo giờ Việt Nam như một cửa hàng thật: đêm thấp tải, cao điểm 8 giờ và trưa, giờ hành chính có công cụ báo cáo, đợt burst lúc 8 giờ 30 và 20 giờ, bảo trì đêm. Mỗi ranh giới lệch ngẫu nhiên có seed tới ±10 phút. Code: `sentinel_pulse/pipeline/traffic_profile.py`. Một capture 24 giờ theo hồ sơ này (`pulse-token-capture-diurnal-1121`) cho thấy mô hình học trên tải steady bị quá tải ở burst: tỉ lệ khối 60 s vượt ngưỡng là 4,70% ở burst, 1,54% ở peak, 0,50--0,66% ở các chế độ khác. Fit lại trên capture này hạ mức gộp xuống 0,71%, nhưng burst vẫn 4,10%. Biên nhận: `validation-evidence/results-20261123/diurnal-capture/`.

**Nhánh session** (protocol `session-stream-v1` và amendment 2). Hệ S1a chấm phần native của cửa sổ bằng mô hình t3 của workload ở ngưỡng t3. Phần session (process vào qua exec và các process con) được chấm bằng một mô hình session gộp ở $\alpha'$ 0,00015. Trên dataset không có process session, nên S1a trùng t3 theo cách dựng. Chấm lại trên các khoảng của lượt 1119, S1a giữ nguyên recall (296/296, tool của image 666/666, event-generator 549/556, control 0/694) và hạ gánh trên đuôi normal từ 0,362 xuống 0,273 đợt/replica-giờ. Hai biến thể đã thử mà không nhận, vì làm hỏng kết quả dataset:

- S1, phần native ở $\alpha'$ 0,00015: trên dataset nó chính là t3 ở 0,00015, nên LID-DS 2021 development giảm từ 529 xuống 523/544.

- Ngưỡng theo số sự kiện của cửa sổ (protocol `load-threshold-v1`): báo nhầm trên dataset tăng 2--7 lần, còn mức gộp trên cụm không giảm.

Biên nhận: `validation-evidence/results-20261123/session-stream/`, `validation-evidence/results-20261124/load-threshold/`.

**Vòng cải thiện 2** (protocol `improvement-round-2`, code `scripts/analysis/improvement_round2.py`). Chẩn đoán cảnh báo lúc tải cao cho thấy khoảng 95% sự kiện bất ngờ nhất là lời gọi quen theo thứ tự mới (futex EAGAIN, sched_yield, rt_sigreturn, epoll_ctl, accept4). Bốn ứng viên đổi cách chấm đều không giữ được kết quả t3 trên dataset (LID-DS 2021 development 529/544 với 5 bản ghi báo nhầm; LID-DS 2019 development 310/321 với 9):

- A2, bỏ futex, sched_yield, rt_sigreturn khỏi điểm: 526/544, LID-DS 2019 báo nhầm 13.

- A3, mỗi 4-gram chỉ tính một lần: 528/544, LID-DS 2019 309/321.

- A4, đòi hai cửa sổ liên tiếp vượt ngưỡng: 286/544.

- A5, Kneser--Ney thay Witten--Bell: 530/544 với 6 bản ghi báo nhầm, LID-DS 2019 288/321.

A6 được nhận: mỗi workload có $\alpha'$ riêng, bằng $\alpha'$ nhân $\min(1,\ \text{mức gộp}/\text{mức của workload})$, tức chỉ hạ mức báo cho workload ồn. A6 chỉ áp trên cụm, hạ mức gộp giữ ra từ 0,706% xuống 0,678% mà không mất recall. B1 (cho mô hình session gộp học phiên của các lệnh vận hành khác, rồi đo trên lệnh giữ ra) chỉ hạ số phiên bị gắn cờ ở 2/10 lệnh (printenv 65 → 54/65, hostname 44 → 42/52), nên không nhận. Biên nhận: `validation-evidence/results-20261124/improvement-round-2/`.

**Dữ liệu học ba ngày và vòng burst** (protocol `burst-round-v1`). Fit cuối học từ ba nguồn: capture hai ngày theo giờ (`pulse-token-capture-diurnal2-1124`, có lệnh vận hành định kỳ), capture một ngày ở trên, và đuôi normal của lượt 1119. Trên khối giữ ra của capture 1124 với A6, burst vẫn ở 2,44%, gấp 3,49 lần mức gộp 0,698%. Các khối vượt ngưỡng lúc burst rải trên 16/21 workload, đều theo từng phút trong đợt, và không khối nào thuộc pod mới khởi động. Cả dữ liệu học chỉ có khoảng 66 phút burst, nên mô hình chưa thấy đủ thứ tự lời gọi dưới tải này.

Một capture 8 giờ theo hồ sơ "ngày sale" (12 đợt burst 10--15 phút, tổng 2,59 giờ; `pulse-token-capture-sale-1127`) được thêm vào dữ liệu học. Trên cùng các khối của capture 1124, burst giảm còn 1,71% và mức gộp còn 0,631%, tỉ lệ 2,71. Mọi chế độ khác cũng giảm. Dataset không phải chấm lại, vì chỉ dữ liệu học trên cụm thay đổi.

Học ba ngày có một cái giá, thấy được trên các khoảng của lượt 1119. Lệnh vận hành bị gắn cờ giảm từ 594/606 (fit một ngày) xuống 428--465/606. Tấn công bằng tool của image giảm từ 666/666 xuống 634/666 (95,2%). Fit ba ngày có và không có capture sale cho đúng cùng 634/666, nên mức giảm này đến từ việc học lệnh vận hành định kỳ, không đến từ dữ liệu burst. Bước tấn công này là một vòng `sh` gọi `cat`, `ls`, `sleep`, rất giống thao tác vận hành. Vì vậy, với một mô hình chỉ thấy chuỗi syscall, học thao tác vận hành như normal làm giảm cả báo nhầm lẫn khả năng bắt tấn công dùng đúng các công cụ đó. Biên nhận: `validation-evidence/results-20261127/final-fit-3day/`, `validation-evidence/results-20261128/burst-round/`.

#### 6.4.4 Lượt live cuối theo giờ trong ngày

Lượt `pulse-live-diurnal-final-1128` (28--30/11, 50 giờ, protocol `pulse-live-diurnal-final-v1`, đăng ký trước khi lượt bắt đầu) chạy hệ thống cuối: S1a + A6 với fit `pulse-live-burst-fit-1128`, probe có mã chương trình của phiên exec, tải theo giờ suốt lượt, và campaign 945 trial như lượt 1119. Phân tích: `scripts/analyze_live_run.sh`; biên nhận `validation-evidence/results-20261201/pulse-live-diurnal-final-1128/`.

| Giả thuyết | Kỳ vọng | Kết quả |
|:-------------------------|:---------------|:-----------------------------|
| H0: tập chính (6, 12, 24 lần/s) | recall, precision ≥ 95%; control ≤ 5%; p95 ≤ 3 s | 311/311; precision 100%; control 0/311; p95 0,48 s |
| H3: pha loãng PAD 300 | ≥ 95% | 104/104 |
| H7: tốc độ 0,1 và 0,5 lần/s | ≥ 95% mỗi mức | 105/105 và 103/103 |
| H8: bật--tắt 10 s | ≥ 95% | 103/103 (control 1/103) |
| H9: recall theo chế độ tải (chế độ có ≥ 30 trial chính) | ≥ 95% mỗi chế độ | 100% ở cả năm: night 100/100, peak 67/67, steady 60/60, recovery 43/43, toolmix 35/35 (burst chỉ có 6 trial, 6/6, không đủ để xét) |
| H10: gánh theo chế độ trên đuôi normal | không chế độ nào \> 3 × mức gộp | gộp 0,350 đợt/replica-giờ; cao nhất burst 0,72 (2,07 lần), peak 0,54 (1,55 lần) |

: Bảng 6.16. Lượt live cuối theo giờ trong ngày (S1a + A6): các giả thuyết đã đăng ký.

- **Cả sáu giả thuyết đều đạt.** Trên mọi trial, mô hình bắt 728/728 tấn công fixture ở mọi tốc độ từ 0,1 tới 24 lần/s, không báo control idle nào (0/728), bắt 546/550 hành động event-generator và 695/728 tấn công bằng tool của image (95,5%, đúng như dự báo ở mục 6.4.3).

- **Gánh cảnh báo** trên 12,8 giờ đuôi normal (30/11 06:35--19:23) là 297 đợt trên 850,2 replica-giờ: **0,349 đợt/replica-giờ**. Chấm lại offline trên cùng cửa sổ: t3 cả cửa sổ (S0) cho 0,472 và sẽ trượt H10 (burst 3,44 lần mức gộp); S1a không có A6 cho 0,362. Với cùng mô hình, nhánh session mang phần lớn mức giảm (0,472 → 0,362), A6 thêm một phần nhỏ (→ 0,350).

- **Process vô hại mới vẫn là điểm yếu:** binary đối chứng 728/728, lệnh vận hành 490/662 (74%; lượt 1119: 585/606). Lệnh định kỳ đã học trong capture giảm rõ (sleep 11/69, find 38/60), còn lệnh chưa học vẫn bị gắn cờ gần hết (head, printenv, whoami, ls_tmp 100%).

- **Mô hình theo chương trình (B2, offline):** với mức tối thiểu 50 khối, lệnh định kỳ bị gắn cờ giảm từ 226/423 xuống 73/423, tấn công không đổi. Nhưng gánh trên đuôi normal tăng hơn gấp đôi (0,350 → 0,787) và control lên 2/728, nên B2 không phải ứng viên cho đường cảnh báo. Ở mức 200 khối đã đăng ký, B2 không giúp lệnh định kỳ (233/423).

- **Chỉ phần native** (mục 6.5.1): lệnh vận hành 0/662, binary vô hại 0/728, nhưng cũng 0/728 tấn công, như ở lượt thứ tư; tấn công vào qua `kubectl exec` nên thuộc luồng session.

- **Đường tới người nhận:** bridge giao 5.615/5.615 đợt, p95 từ decision tới Alertmanager 0,08 s. Kernel → Alertmanager cho trial tấn công có p95 **0,75 s** (lượt 1119: 3,04 s, trước khi sửa chỉ mục case RCA). RCA đặt tấn công ở hạng 1 trong 65,0% case và trong top 5 ở 86,4%.

- **Sức khoẻ của lượt:** cả ba worker chạy đủ 180.000 s; `insert_fail` 0; chấm 23,7 triệu cửa sổ live (p95 0,32 s sau khi cửa sổ đóng); chấm lại offline 155.845 cửa sổ trong các khoảng trial cho đúng điểm live (chênh lớn nhất 0). Không cặp trial nào dừng giữa chừng.

### 6.5 RQ4: tách tấn công khỏi process vô hại mới

Mô hình gắn cờ gần như mọi process mới đi vào container qua `kubectl exec`, dù vô hại:

- **Binary vô hại:** 313/315 trial tập chính ở lượt 1109, 314/314 ở lượt v5 và 288/288 ở lượt thứ tư (t3); mọi tốc độ 522/525, 520/522 và 672/672.

- **Lệnh quản trị thật** (lượt v5; mỗi trial một lệnh trong `ls`, `cat`, `ps`, `env`, `id`, `sh`, `python`, `date`, `uname`, `df`; lệnh mà image không có thì không tính): 255/261 ở tập chính, 419/436 ở mọi tốc độ (96,1%). Sáu lệnh bị gắn cờ ở mọi lần chạy; thấp nhất là `uname` 43/49, `python` 34/38 và `date` 45/50. Lớp này chưa từng được dùng để chọn bất cứ gì.

Nếu tính binary vô hại là mẫu âm, precision ở tốc độ chính của lượt v5 chỉ còn 50,0% (314/(314 + 0 + 314)). Nói cách khác, mỗi lần có người chạy một chương trình vào container, mô hình gần như chắc chắn báo.

**Binary vô hại khác báo nhầm.** Báo nhầm là cảnh báo khi container chạy bình thường (control idle, gánh trên normal). Binary vô hại và lệnh quản trị là mẫu âm khó: một chương trình mới, vô hại, đi vào container qua đúng đường của tấn công.

**Vì sao bị gắn cờ.** Phân rã trên 136 lần chạy binary đối chứng trong một mẫu 5 segment của lượt 1109 (134 lần bị gắn cờ) cho thấy cờ đến từ hai nguồn, không nguồn nào là hành vi nguy hiểm:

- **Burst lúc khởi chạy.** Cửa sổ báo đầu tiên đến sau trung vị 0,44 s. Trong 161 cửa sổ báo của giây đầu, các token gây bất ngờ nhất là của việc dựng process qua `kubectl exec` và khởi tạo thư viện: `mprotect`, `prlimit64`, `arch_prctl`, `brk`, `seccomp`, `keyctl`, `setgid`, `setuid`. 61 trong 134 lần (46%) chỉ bị báo trong giây đầu này.

- **Chính vòng lặp của binary đối chứng.** Trong 1.323 cửa sổ báo sau giây đầu, 1.321 chứa `clock_nanosleep` và 1.309 chứa `getpid`: chuỗi này chưa từng có trong normal của workload nên bị coi là lạ, dù vô hại. 73 trong 134 lần còn bị báo sau giây đầu vì lý do này.

Mô hình theo workload trả lời câu hỏi "container có làm điều chưa từng thấy không", và một process mới bất kỳ đều trả lời có. Lệnh quản trị bị gắn cờ ngang binary đối chứng cho thấy đây không phải đặc điểm riêng của fixture.

**Gate cho binary vô hại, đã thử và bị loại.** Protocol `lidds-ml-v5` đăng ký trước một gate, trước khi tính bất kỳ điểm nào của nó trên dataset: cửa sổ báo còn phải lạ với một mô hình gộp mọi workload (hoặc mọi kịch bản), và trong 1--2 s sau `execve` phải bị bỏ qua hoặc vượt một ngưỡng riêng học từ các lần khởi chạy vô hại. Quy tắc chọn đòi gate giữ đúng ba mức của mục 6.2 trên development và CB-DS. Không ứng viên nào đạt:

- mô hình gộp hạ development còn 487--509/544, ngưỡng theo pha cũng vậy (488--509);

- bỏ qua 1--2 s sau `execve` hạ development còn 315--365/544 và CB-DS còn 549--576/891: ở các bản ghi bị mất, mọi cửa sổ báo nằm trong vài giây sau một `execve`.

Trên trial của lượt 1109 (development cho bước này) với mô hình học lại, các ứng viên bỏ qua hoặc dùng ngưỡng riêng sau `execve` hạ binary vô hại còn 135--274/525, nhưng chỉ bắt 302--311/315 tấn công tốc độ chính; mô hình gộp một mình chỉ hạ còn 520--522/525. Chỉ mô hình không gate qua được dataset, nên process vô hại mới vẫn là giới hạn mở của mô hình.

#### 6.5.1 Học thêm hoạt động quản trị, và tách theo dòng dõi process

Protocol `ml-final-study-v1` (đăng ký 12/11, trước mọi dòng code của nó, cùng amendment 1 và 2) thử hai hướng học, không dùng luật, trên dữ liệu của lượt v5. Code: `scripts/analysis/live_attribution.py` (B), `scripts/analysis/session_model.py` (B2, B3).

**Học hoạt động quản trị như normal không đủ.** Khi mô hình của workload học thêm mọi lệnh quản trị trừ lệnh đang thử (B), lệnh bị giữ ra vẫn bị gắn cờ 362/439 lần (82,5%), so với 422/439 (96,1%) của mô hình v5. Học lệnh quản trị của các fold khác vào mô hình (B2) cũng chỉ hạ còn 372/439 (84,7%). Học thêm còn có giá: khi mô hình học mọi lệnh quản trị, recall tập chính giảm từ 314/314 xuống 303/314 và tấn công theo đúng hành vi riêng của nó (bỏ các gram đã có trong khoảng vô hại cùng trial) còn 299/314. Mức chấp nhận đã đăng ký (lệnh giữ ra $\le$ 20%, recall theo hành vi riêng không giảm quá 2 điểm) không đạt, nên hệ thống không đổi.

**Tách theo dòng dõi.** Nhận xét dẫn tới hướng thứ hai: process của dịch vụ và process đi vào qua runtime exec là hai luồng khác nhau. Một mô hình của workload học luồng thứ nhất; luồng thứ hai là việc của người vận hành. B3 thử ý này bằng một proxy trên dữ liệu v5: gram mà mô hình v5 chưa thấy coi là của phiên exec, phần còn lại là native. Chấm phần native bằng đúng mô hình và ngưỡng v5 thì control bị gắn cờ 0/525, lệnh quản trị 0/439 và binary vô hại 0/523. Nhưng một mô hình riêng cho phiên exec, với cùng quy tắc ngưỡng Gumbel trên vài trăm phiên ngắn, cho ngưỡng 37,7 (và 42,4 khi học cả binary vô hại), cao hơn mọi điểm đã đo: nó bắt 0/522 tấn công. Mức chấp nhận về tấn công ($\ge$ 95%) không đạt, nên luồng phiên không trở thành đường cảnh báo.

Proxy có hai điểm mù: nó không phân biệt một gram của phiên exec mà workload cũng biết, và không nói được một tấn công thật bên trong dịch vụ thuộc luồng nào. Amendment 2 vì vậy chỉ thêm *thẻ dòng dõi* vào probe như telemetry (mục 5.2). Đường cảnh báo không đổi: worker vẫn chấm cả cửa sổ bằng mô hình v5, nên lượt sau vẫn so được với lượt v5. Proof trên một pod thử, vào bằng `crictl exec`, đạt cả 8 kiểm tra:

- vòng lặp của chính container, kể cả các process con mà pid 1 fork, là native;

- lệnh vào qua exec và các process con của nó là session;

- một process con chạy nền sống lâu hơn phiên đã thoát vẫn giữ thẻ session, vì thẻ được chép lúc fork.

Proof token cũ vẫn đạt (mỗi syscall đúng một token) trên cả ba worker. LID-DS 2021 không có runtime exec nên mọi sự kiện là native và kết quả của mục 6.2 không đổi.

**Luồng native trên cụm (lượt v6, giả thuyết H1, đăng ký trước; lặp lại ở lượt thứ tư với t3).** Chấm riêng phần native của mỗi cửa sổ (cả cửa sổ trừ phần session mà probe báo) bằng đúng mô hình và ngưỡng của workload. Code: `scripts/analysis/native_stream.py`.

| Khoảng | v6: cả cửa sổ | v6: native | Lượt thứ tư: cả cửa sổ | Lượt thứ tư: native |
|:-------------------|:------------|:------------|:------------|:------------|
| Control | 1/525 | 1/525 | 0/694 | 0/694 |
| Lệnh quản trị (bộ v6) | 460/475 | 1/475 | 585/606 | 0/606 |
| Binary vô hại | 525/525 | 1/525 | 672/672 | 1/672 |
| Tấn công (fixture) | 524/525 | 0/525 | 694/694 | 0/694 |
| Tấn công bằng tool của image | 524/525 | 1/525 | 666/666 | 0/666 |
| Event-generator | -- | -- | 549/556 | 0/556 |

: Bảng 6.17. Mọi tốc độ: khoảng bị gắn cờ khi chấm cả cửa sổ (đường cảnh báo) và khi chỉ chấm phần native; lượt v6 (v5) và lượt thứ tư (t3).

- **H1 đạt, và lặp lại với t3:** phần native gần như không gắn cờ lệnh quản trị và binary vô hại (mức đăng ký $\leq$ 5%; lượt thứ tư 0/606 và 1/672). Đây là cơ chế *học được* đầu tiên của đồ án tách được process vô hại mới khỏi hành vi của chính workload.

- **Cái giá đi kèm:** tấn công của campaign vào qua `kubectl exec` nên thuộc luồng session, và trên phần native không tấn công nào bị bắt (lượt thứ tư: fixture 0/694, tool của image 0/666, event-generator 0/556). Giới hạn này đã ghi trước trong protocol. Vì vậy chỉ chấm phần native không thay được đường cảnh báo; quyết định phải biết cửa sổ báo đến từ luồng nào, và luồng session cần một cách xử lý riêng (mục 6.5.2 cho thấy luật R1 không phải cách đó).

- Luồng native chỉ được thử với normal và hoạt động vô hại trên cụm. Với tấn công chạy bên trong process của dịch vụ, bằng chứng là LID-DS 2021, nơi mọi sự kiện là native.

#### 6.5.2 Luật sau mô hình: tách tool-của-image khỏi tấn công

Mô hình một mình không tách được process vô hại mới khỏi tấn công, và một gate học *trước* mô hình cũng bị loại (trên). Hướng còn lại, theo đúng thứ tự "chốt mô hình trước, thêm luật sau", là một *luật sau mô hình* chạy trên cảnh báo của mô hình:

- **R1 (tool-của-image):** một cảnh báo mà cửa sổ của nó chỉ chứa exec thời-gian-chạy của binary thuộc image container bị hạ xuống mức thông tin.

- **R2 (drift):** một cảnh báo mà exec là binary không thuộc image thì giữ nguyên là cảnh báo, gắn nhãn drift.

Trên campaign `pulse-live-v5-1110`, mỗi trial bơm một trong: control (không exec); một **lệnh quản trị** (`cat`, `ls`, `ps`... --- binary có trong image, lớp mà R1 nhắm tới); một **exec vô hại** của binary operator không thuộc image; một **tấn công blind** cũng là binary operator không thuộc image. Bộ chấm của luật dùng lại đúng loader nhánh token của phân tích attribution, nên cảnh báo của nó chính là của mô hình v5; phép so mô hình một mình với mô hình + luật:

| Chỉ số | Chỉ mô hình | Mô hình + luật |
|:-----------------------------------|:------------------|:------------------|
| Recall tấn công | 314/314 | 314/314 |
| Báo nhầm lệnh quản trị (tool-của-image) | 256/262 (97,7%) | 0/262 |
| Exec vô hại non-image ($\to$ drift) | 314/314 | 314/314 (giữ, nhãn drift) |

: Bảng 6.18. Mô hình một mình và mô hình + luật, campaign v5, tập chính (6, 12, 24 lần/s).

Gộp mọi tốc độ: recall 521/522 ở cả hai; lệnh quản trị 422/439 còn 0/439; báo nhầm gộp trên các lớp vô hại 942/1487 còn 520/1487.

- **R1 xoá sạch báo nhầm lệnh quản trị (97,7% về 0) mà không đụng recall tấn công (314/314).** Binary tấn công của campaign là binary operator không thuộc image nên R1 không hạ; lệnh quản trị là tool-của-image nên bị hạ hết. Đây đúng là việc luật cần làm: tách việc dùng tool-của-image hợp lệ khỏi tấn công. Cột "chỉ mô hình" khớp phát hiện của mục 6.5 (mô hình gắn cờ gần như mọi lệnh quản trị và mọi binary vô hại).

- **Exec vô hại non-image không đổi (314/314):** nó không phải tool-của-image nên R1 giữ; R2 gắn nhãn drift --- một binary non-image thật sự mới, là tín hiệu thật chứ không phải báo nhầm cần bỏ.

**Mặt hại, đo ở lượt v6 (giả thuyết H4, H5).** Lượt v6 thêm vào mỗi trial một bước tấn công chỉ dùng tool có sẵn trong image (`sh`, `cat`, `ls`) và một lệnh quản trị lấy từ bộ 10 tool chưa lượt nào dùng. Code như trên (bước lotl được tính là tấn công dùng tool-của-image).

- **R1 xoá mọi tấn công dùng tool-của-image:** mô hình một mình bắt 314/315 ở tập chính (524/525 mọi tốc độ); có R1 còn 0/315 (0/525). R1 không phân biệt được người vận hành chạy `cat` với kẻ tấn công chạy `cat`.

- **Lệnh quản trị chưa từng thấy:** mô hình một mình gắn cờ 275/284 ở tập chính (460/475 mọi tốc độ); có R1 còn 0/284 (0/475), như ở lượt v5.

- **Tấn công fixture không đổi:** 315/315 ở cả hai hệ, vì binary của nó không thuộc image.

**Lặp lại ở lượt thứ tư (t3).** Trên tập chính, R1 hạ lệnh quản trị từ 254/260 xuống 0/260 và tấn công bằng tool của image từ 286/286 xuống 0/286; tấn công fixture giữ 296/296. Kết luận không đổi khi đổi mô hình. Code: `scripts/analysis/rule_e_benefit.py`.

Vì vậy R1, ở dạng hiện tại, **không được nhận** vào đường cảnh báo: lợi (xoá báo nhầm lệnh quản trị) và hại (bỏ sót mọi tấn công living-off-the-land) cùng đến từ một điều kiện, nên không có ngưỡng nào giữ được cái này mà bỏ cái kia. Thẻ dòng dõi (mục 6.5.1) cho biết lệnh nào vào qua phiên exec, nhưng chưa cho biết phiên đó có hại hay không.

#### 6.5.3 Luật song song: danh mục ý đồ, có và không có luật

Theo thứ tự "chốt mô hình trước, thêm luật sau", protocol `rule-intent-v1` (đăng ký 21/11, trước khi tính bất kỳ cờ nào của luật; khi đó chỉ kết quả của mô hình một mình là đã biết) thử một luật chạy *song song* với mô hình trên lượt thứ tư: một cửa sổ kích hoạt luật khi nó có một syscall thuộc danh mục ý đồ đóng băng từ 30/10 theo nguồn ngoài (seccomp mặc định của Docker, luật của Falco và Tracee): `ptrace`, `setns`, `unshare`, `mount`, `pivot_root`, `capset`, `setuid`, `setgid`, `seccomp`, `execveat`, `chmod`, và `mprotect` ở pha ổn định (không có `execve` trong cửa sổ đó và cửa sổ trước). Luật chỉ thêm cảnh báo, không bỏ cảnh báo nào của mô hình. Mức nhận vào đường cảnh báo: thêm ít nhất một khoảng lotl hay event-generator bị bắt, control idle $\leq$ 5%, và gánh $\leq$ 1,76 đợt/replica-giờ. Code: `scripts/analysis/rule_intent.py`.

| Khoảng                       | Mô hình | Luật    | Mô hình hoặc luật |
|:-----------------------------|:--------|:--------|:------------------|
| Tấn công (fixture)           | 694/694 | 694/694 | 694/694           |
| Tấn công bằng tool của image | 666/666 | 663/666 | 666/666           |
| Event-generator              | 549/556 | 555/556 | 555/556           |
| Control idle                 | 0/694   | 461/694 | 461/694           |
| Lệnh quản trị                | 585/606 | 605/606 | 605/606           |
| Binary vô hại                | 672/672 | 670/672 | 672/672           |
| Gánh (đợt/replica-giờ)       | 0,36    | 6,40    | 6,44              |

: Bảng 6.19. Lượt thứ tư, mọi tốc độ: mô hình một mình, luật một mình, mô hình hoặc luật.

- **Lợi rất nhỏ:** luật bắt thêm 6 trong 7 hành động event-generator mà mô hình bỏ sót (`SearchPrivateKeysOrPasswords` 2, `RemoveBulkDataFromDisk`, `FindAwsCredentials`, `ReadSensitiveFileUntrusted`, `ClearLogActivities` mỗi loại 1); với lotl và fixture mô hình đã bắt hết. Độ trễ tập chính gần như không đổi (p95 0,48 s và 0,47 s theo cách đo của phân tích này).

- **Hại rất lớn:** luật kích hoạt ở 461/694 control idle (66,4%) và 3.937 đợt trên 615,6 replica-giờ normal (6,40 đợt/replica-giờ, gấp khoảng 18 lần mô hình). Gần như mọi lần kích hoạt đến từ `setuid`, `setgid`, `capset` và `seccomp`: runtime gọi chúng khi dựng *mọi* process vào qua exec, kể cả lệnh exec probe mà kubelet chạy định kỳ trong lúc container đang idle. Biến thể thêm các syscall cùng họ (`fchmod`, `fchmodat`, `setres*`...) cho cùng kết quả.

- **Không nhận:** mức control và mức gánh đều hỏng. Danh mục ý đồ theo tên syscall không phân biệt được lần dựng process hợp lệ với hành vi của tấn công trên cụm có exec probe; trùng với kết luận của đồ án rằng tín hiệu "có process mới" tự nó không phải ác ý. Năm fixture dùng chính các syscall trong danh mục, nên recall của luật trên fixture là vòng tròn và không được tính là kết quả.

#### 6.5.4 Luật theo audit của Kubernetes, có và không có luật

Protocol `b3-audit-v1` (đăng ký 01/12, trước khi có code và dữ liệu) đo hai luật dùng bản ghi audit `pods/exec` của API server: ai chạy lệnh gì, thông tin mà mô hình trên syscall không có. Lượt `pulse-live-b3-audit-1201` (01--02/12, 14,7 giờ, 315 trial ở 6, 12, 24 lần/s) giữ nguyên hệ thống của lượt cuối. Bước tấn công của trial lẻ chạy bằng danh tính người vận hành (mô phỏng credential bị đánh cắp), của trial chẵn bằng một ServiceAccount bị lộ chỉ có quyền exec trong namespace `production`. **R1:** exec bằng danh tính ngoài danh sách người vận hành là cảnh báo. **R2:** cảnh báo của luồng session bị bỏ nếu trong 15 s trước đó người vận hành chạy đúng một trong năm lệnh vận hành cho phép (`find`, `grep`, `sleep`, `stat`, `wc`) vào container đó.

| Khoảng                                | M       | R1      | M hoặc R1 | M trừ R2 |
|:-----------------------|:----------|:----------|:------------|:------------|
| Tấn công fixture, token bị lộ         | 155/155 | 155/155 | 155/155   | 155/155  |
| Tấn công fixture, credential vận hành | 158/158 | 0/158   | 158/158   | 158/158  |
| Tool của image, token bị lộ           | 148/155 | 155/155 | 155/155   | 148/155  |
| Tool của image, credential vận hành   | 151/158 | 0/158   | 151/158   | 151/158  |
| Event-generator                       | 236/239 | 108/239 | 238/239   | 236/239  |
| Control idle                          | 2/315   | 0/315   | 2/315     | 2/315    |
| Binary vô hại                         | 313/313 | 0/313   | 313/313   | 313/313  |
| Lệnh vận hành quen (5 lệnh cho phép)  | 77/141  | 0/141   | 77/141    | 1/141    |
| Lệnh vận hành khác                    | 131/138 | 0/138   | 131/138   | 131/138  |

: Bảng 6.20. B3: mô hình (M) một mình và với luật audit.

- **Audit phủ đủ và nhanh:** 1.457/1.457 bước exec có bản ghi, trễ trung vị 0,12 s, p95 0,16 s.

- **Theo tiêu chí đã đăng ký, cả ba tổ hợp đều đạt** (M hoặc R1, M trừ R2, và cả hai): recall từng nhóm không giảm ở cả hai danh tính, control idle, binary vô hại, lệnh vận hành và gánh không tăng. R1 thêm 7 trial tấn công bằng tool của image và 2 trial event-generator mà mô hình bỏ lỡ; R2 hạ lệnh vận hành quen từ 77 xuống 1. R1 một mình không đạt, vì không thấy credential vận hành bị đánh cắp.

- **Điều các số này không chứng minh.** R1 gần như đúng theo thiết kế: danh tính bị lộ trong campaign chỉ tấn công, còn thực tế phải đưa mọi danh tính hợp lệ khác (CI, tự động hoá) vào danh sách. R2 làm im lặng năm lệnh kể cả khi kẻ tấn công có credential vận hành chạy chúng, và lượt này không có trial nào như vậy. Không luật nào bớt cờ ở binary vô hại (313/313). Đoạn normal cuối lượt không có exec của người vận hành, nên gánh không đổi.

- **Trạng thái:** đây là kết quả đo offline trên bản ghi của lượt, không phải một phần của đường cảnh báo đã chạy live. Code: `scripts/analysis/b3_audit.py`.

#### 6.5.5 Luật tên chương trình trong phiên exec, không cần mô hình

Mọi tấn công của campaign vào container qua `kubectl exec`, nên câu hỏi tự nhiên là một luật đơn giản có làm được như mô hình không. Protocol `exec-rule-baseline-v1` (đăng ký 03/12, trước mọi số của luật, sau khi đã biết kết quả của mô hình) chấm ba luật trên đúng các trial của lượt `pulse-live-diurnal-final-1128`. **E1:** cửa sổ kích hoạt khi phiên exec chạy một chương trình chưa học của workload đó. **E2:** như E1 nhưng dùng một danh sách chung cho cả cụm. **E0:** cửa sổ có bất kỳ sự kiện nào của phiên exec, không học gì. Danh sách học từ hai capture normal 1124 và sale-1127: 21 workload, 15 tên chương trình. Luật không được thêm vào hệ thống. Code: `scripts/analysis/exec_rule_baseline.py`; biên nhận `validation-evidence/results-20261203/exec-rule-baseline/`.

| Khoảng | Đường cảnh báo (S1a + A6) | E1 | E2 | E0 |
|:------------------------|:-------------|:----------|:----------|:----------|
| Tấn công (fixture) | 311/311 | 306/311 | 306/311 | 311/311 |
| Control idle | 0/311 | 0/311 | 0/311 | 191/311 |
| Binary vô hại bị gắn cờ | 311/311 | 310/311 | 310/311 | 311/311 |
| Lệnh quản trị bị gắn cờ | 209/282 | 156/282 | 117/282 | 282/282 |
| Tấn công bằng tool của image | 298/311 | 296/311 | 296/311 | 311/311 |
| Event-generator | 235/237 | 234/237 | 234/237 | 236/237 |
| p95 kernel → hết cửa sổ | 0,48 s | 0,46 s | 0,46 s | 0,43 s |
| Gánh (đợt/replica-giờ) | 0,349 | 0 | 0 | 1,44 |

: Bảng 6.21. Lượt live cuối, tập chính (6, 12, 24 lần/s): đường cảnh báo và ba luật exec không dùng mô hình.

- **Theo cách đọc đã đăng ký, luật không ngang hệ thống, nhưng rất sát.** Protocol đòi recall không kém đường cảnh báo quá 1 điểm, control $\leq$ 5% và gánh không cao hơn. Control và gánh đạt; recall của E1 và E2 kém 5/311 = 1,6 điểm (98,4% so với 100%) nên điều kiện không đạt. Ở mọi tốc độ, E1 và E2 bắt 722/728, đường cảnh báo 728/728. Nguyên nhân của 5 trial bị bỏ lỡ chưa được xem xét.

- **Luật nhẹ hơn cho người trực:** không đợt nào trên 12,8 giờ đuôi normal, và gắn cờ ít lệnh quản trị hơn (mọi tốc độ: E1 365/662, E2 267/662, đường cảnh báo 490/662). Binary vô hại vẫn bị gắn cờ gần hết, như với mô hình.

- **Điều này nói gì về mô hình** (nhận định viết sau khi có số, không thuộc protocol): recall trên cụm là bằng chứng yếu cho việc *cần* mô hình, vì với tấn công vào qua exec, một tên chương trình lạ đã đủ ở hầu hết trial. Luật chỉ thấy phiên exec và chỉ theo tên, nên theo thiết kế nó không thấy tấn công trong process đang chạy của dịch vụ; campaign không có trial loại đó. Bằng chứng chính cho mô hình là LID-DS (mục 6.2, 6.3.5), nơi exploit đi qua process của dịch vụ. Lượt live cho thấy hệ thống chạy được trên cụm, độ trễ và gánh của nó.

- **Giới hạn của so sánh:** luật học từ ít dữ liệu hơn mô hình của phiên (capture 1121 và 1119 không ghi tên chương trình), và gánh bằng 0 chỉ đo trên một đoạn đuôi 12,8 giờ. E0 cho thấy chỉ nhìn "có phiên exec" là không đủ: 191/311 control idle bị gắn cờ; exec probe của kubelet cũng mang nhãn phiên exec.

### 6.6 RQ5: chi phí

**Microbenchmark syscall.** Protocol `token-probe-overhead-v1` (amendment 2) chạy benchmark cùng lúc trên ba worker, 5 vòng, xoay thứ tự điều kiện mỗi vòng, và lấy trung vị ns mỗi thao tác. Bảng so probe đang dùng với lúc không có probe:

| Thao tác | Không probe (ns) | Container được theo dõi: thêm (ns) | Thêm (%) | Container không được theo dõi: thêm (ns) |
|:--------------|:--------------|:---------------|:-----------|:---------------|
| `getpid` | 1.070--1.121 | 407--447 | 34--39 | 212--273 |
| `read` 4 KB | 1.534--1.564 | 453--514 | 32--34 | 214--312 |
| `futex` | 1.155--1.181 | 470--535 | 36--44 | 194--259 |
| `open` + `close` | 8.541--8.861 | 1.774--2.077 | 22--24 | 727--1.044 |
| `mmap` + `munmap` | 7.873--7.974 | 1.217--1.548 | 15--21 | 528--737 |

: Bảng 6.22. Chi phí của probe theo thao tác (khoảng giữa ba worker).

- Với container được theo dõi, mỗi syscall đơn giản tốn thêm khoảng 0,4--0,5 µs; mở rồi đóng một file tốn thêm khoảng 1,8--2,1 µs, vì phải đi ngược cây dentry.

- Container **không** được theo dõi vẫn trả khoảng 0,2--0,3 µs mỗi syscall đơn giản, vì `sys_enter` và `sys_exit` chạy cho mọi syscall của node rồi mới lọc theo cgroup.

- Mốc không có probe đã cao (`getpid` khoảng 1,1 µs), nhiều khả năng do VM và các probe khác của cụm, như Tetragon. Vì vậy số ns tuyệt đối mới là số so sánh được, không phải phần trăm.

- Con số gồm cả bộ đếm syscall theo cgroup còn trong bản build (mục 5.2).

**CPU của worker.** Ở lượt v5, unit worker trên mỗi node (loader cùng worker Python) dùng 7 giờ 05 phút tới 7 giờ 28 phút CPU trong 24 giờ, tức trung bình 0,30--0,31 core trên node 24 core. Con số này gồm cả phần tính cây và support để so sánh, nên là cận trên cho riêng mô hình token. Thời gian chấm là p50 0,15 s, p95 0,18 s mỗi cửa sổ.

**Thẻ dòng dõi không có chi phí đo được.** Amendment 3 của protocol chi phí so bản build có thẻ với bản build của lượt v5, cùng cách đo, thêm một thao tác `forkwait` (fork, process con thoát ngay, cha chờ) để đi qua hook fork mới. Ở 12 ô (3 worker $\times$ 4 thao tác), chi phí thêm không phân biệt được với 0, trừ một ô âm (`futex` trên worker1, $-$<!-- -->2,4%). Một lần fork + exit + wait tốn 332--385 µs trên các VM này, lớn hơn nhiều phần việc của hook. Code: `scripts/overhead_ab.sh`, `scripts/analysis/overhead_ab.py`, `testbed/bench/syscall_bench.c`.

**Sức chứa của map 4-gram.** Protocol `map-capacity-v1` chạy một bộ sinh tải trong một cgroup riêng trên k8s-worker1: mỗi lời gọi là một `read` hoặc `write` ngẫu nhiên trong 32 token, nên gần như mọi sự kiện là một 4-gram mới, trường hợp xấu nhất cho map. Code: `testbed/bench/gram_stress.c`, `scripts/map_capacity_test.py`.

| Syscall/s | Gram khác nhau mỗi cửa sổ (trung vị) | Gram không ghi được | Thời gian đọc map (trung vị) |
|:-----------------|:-----------------|:-----------------|:-----------------|
|  | 25.202 | 0 | 0,06 s |
| 100.000 | 49.682 | 0 | 0,11 s |
| 200.000 | 97.168 | 0 | 0,22 s |
| 300.000 | 142.610 | 0 | 0,33 s |
| 400.000 | 148.695 | 949.878 | 0,44 s |
| 600.000 | 192.047 | 3.181.096 | 0,63 s |
| 800.000 | 258.401 | 4.888.620 | 0,64 s |
| 1.200.000 | 253.690 | 8.353.645 | 0,66 s |

: Bảng 6.23. Map 4-gram (262.144 mục) dưới tải mà mọi syscall là gram mới, một cgroup.

Map bắt đầu bỏ gram ở 400.000 syscall/s trên một cgroup; tới 300.000 syscall/s, khoảng 142.610 gram mỗi cửa sổ, chưa mất gram nào. Thời gian loader đọc map tăng theo số gram: 0,33 s (lâu nhất 0,41 s) ở 300.000 syscall/s, còn ở 400.000 syscall/s lần đọc lâu nhất là 0,63 s, vượt nhịp 0,5 s. Cửa sổ nặng nhất của cả node ở lượt v5 chỉ có 6.901 gram, nên tải thật còn cách giới hạn khoảng 20 lần. Khi map đầy, gram bị bỏ và loader đếm số lần ghi hỏng; worker không biết cửa sổ đó thiếu, nên đây là một đường né mà kẻ tấn công tạo tải lớn có thể dùng (mục 7.4).

**Chi phí trên request của ứng dụng thật** (protocol `app-overhead-v1`, chạy như hướng D7 của vòng cải thiện, 19/11). Tải mở 8 request/s qua Istio ingress, 12 vòng xen kẽ 300 s tắt probe và 300 s bật probe (build của lượt thứ tư, chế độ gram, mọi container production được theo dõi) trên cả ba worker; 25.920/25.921 request, không lỗi. Code: `scripts/app_overhead_ab.py`.

|     | Tắt probe | Bật probe | Thêm     | Tỉ lệ thêm |
|:----|:----------|:----------|:---------|:--------------------------------|
| p50 | 94,6 ms   | 105,1 ms  | +10,5 ms | +11,3%            |
| p95 | 279,8 ms  | 295,5 ms  | +15,9 ms | +5,7%              |
| p99 | 354,6 ms  | 397,0 ms  | +34,2 ms | +9,5%             |

: Bảng 6.24. Độ trễ request khi tắt và bật probe token.

Theo endpoint ở p50, `/` và `/api/health/` nằm trong nhiễu, `/api/products/` thêm 9,1 ms (+5,2%): chi phí đi theo số syscall mà một request gây ra (số lượt truy vấn cơ sở dữ liệu).

### 6.7 RQ6: đường tới người nhận và RCA

Lượt v5 là lượt đầu cảnh báo của mô hình token đi trọn đường: decision trên worker, bridge, Alertmanager, rồi RCA dựng case từ đúng cảnh báo Alertmanager đã nhận.

**Tới Alertmanager.** Tính từ sự kiện kernel đầu tiên của tấn công tới lúc Alertmanager nhận cảnh báo:

- đường push của bridge: cảnh báo tới nơi ở 521/522 trial, p50 0,51 s, p95 0,68 s; theo từng tốc độ p95 từ 0,65 tới 0,69 s;

- đường Prometheus kéo theo chu kỳ, chạy song song để so: chu kỳ nhanh p50 5,29 s; chu kỳ mặc định p50 60,3 s và chỉ kịp ở 143/522 trial.

Ngoài khoảng nghẽn hạ tầng, cả 2.075/2.075 đợt cảnh báo của lượt đều tới Alertmanager, với thời gian từ decision tới lúc nhận p50 0,034 s, p95 0,064 s. Trong 3,5 phút nghẽn, 113/190 đợt không tới: bridge chỉ thử lại 3 lần rồi bỏ, không có hàng đợi bền; đây là một giới hạn vận hành.

**RCA.**

| Chỉ số                                                  | Kết quả         |
|:--------------------------------------|:--------------------------------|
| Tấn công có case riêng                                  | 467/522 (89,5%) |
| Binary tấn công đứng hạng 1 trong case                  | 464/467 (99,4%) |
| Cảnh báo → case, p50 / p95                              | 2,33 s / 2,61 s |
| Độ trễ sự kiện exec của binary tấn công, p95 / lớn nhất | 0,10 s / 0,38 s |

: Bảng 6.25. RCA trên lượt `pulse-live-v5-1110` (522 trial tấn công).

- **Hạng 1 có lợi thế từ thiết kế campaign ở lượt v5:** trong mỗi trial, tấn công chạy sau binary vô hại và lệnh quản trị, và luật phá hoà xếp process khởi chạy gần cảnh báo nhất lên trước. Lượt v6 xáo thứ tự (bên dưới).

- **55 tấn công không có case riêng** được quy nguyên nhân bằng log kiểm toán của bước mở case tiếp nối. 40 là lần chạy lại cùng binary tấn công trên cùng container sau 85--345 s: RCA gộp vào case trước theo thiết kế. 14 bị từ chối vì một điều kiện đua: mô hình báo ngay trên burst dựng process, cửa sổ báo đầu tiên kết thúc khoảng 0,2 s sau khi trial bắt đầu, trước khi binary tấn công được exec; RCA khi đó chỉ xét các lần exec tới cuối cửa sổ báo. 1 trial không có quyết định nào.

- **Sự kiện exec không tới muộn với tấn công.** Giả thuyết trước đây là sự kiện exec của tấn công tới RCA sau cảnh báo. Số đo bác giả thuyết này: ở 51/55 trường hợp, exec của binary tấn công đã có trong nhật ký khi RCA quyết định. Sự kiện exec tới muộn có thật (41 quyết định thấy độ trễ trên 10 s, tới 45 s), nhưng tất cả là process `python` của các service trong pha chọn lúc tải cao.

- **Bản sửa, đo ở lượt v6:** RCA xét các lần exec tới thời điểm quyết định, và xét lại một lần sau 2 s nếu chưa thấy exec mới. Ở lượt v6, 711/735 tấn công (96,7%) có case riêng; trong 24 trial còn lại, kiểm toán follow-up thấy 10 trường hợp thiếu exec, 15 trường hợp exec đã biết bị từ chối và 5 trường hợp không có quyết định.

- **Thứ tự không quyết định hạng 1 (giả thuyết H6):** với thứ tự bước xáo ngẫu nhiên, binary fixture đứng hạng 1 trong 268/355 case khi tấn công chạy sau binary vô hại (75,5%) và 272/356 khi chạy trước (76,4%), tổng 75,9%. Mức thấp hơn lượt v5 đến từ thiết kế trial của v6: mỗi trial có hai tấn công. Một phân tích thăm dò (không đăng ký trước) cho thấy trong 162 trên 170 case mà fixture không đứng đầu, nghi phạm hạng 1 là process của bước tấn công bằng tool-của-image trong cùng trial (`sh`, `cat`, `rm`).

**Lượt thứ tư.** Bridge có hàng đợi đẩy bền (từ vòng cải thiện sau lượt v6) và nhãn luồng native/session trên mỗi cảnh báo. Code: `scripts/analysis/bridge_delivery.py`, `scripts/analysis/alert_delivery_latency.py`, `scripts/analysis/rca_coverage.py`.

- **Tới Alertmanager:** cả 5.313/5.313 đợt cảnh báo của lượt đều tới, không có khoảng nghẽn; từ decision tới lúc nhận p50 0,084 s, p95 3,23 s, p99 4,96 s. Tính từ sự kiện kernel của tấn công, đường push báo ở 749/809 trial tấn công với p50 0,62 s, p95 3,04 s; 56 trial còn lại khớp một cảnh báo đã mở từ bước trước của cùng trial nên không có lần đẩy mới. Đường push chậm hơn lượt v6 (p95 1,53 s), trong khi độ trễ tới cuối cửa sổ báo không đổi (0,46 s): phần thêm nằm sau decision (p95 3,23 s so với 1,21 s ở lượt v6). Phân rã theo từng đoạn cho thấy worker (p95 0,25 s) và Alertmanager (p95 0,006 s) không đổi; độ trễ nằm ở lúc bridge đọc luồng decision, và nó nhảy lên khi thư mục RCA vượt 2.000 case (p95 0,07 s dưới 2.000 case, 3,5 s ở 3.000--5.000). Nguyên nhân là chỉ mục case của bridge chỉ giữ 2.000 tóm tắt, nên mỗi lần quét (mỗi giây) đọc lại mọi case đã bị bỏ, chặn vòng chính 3,7 s mỗi lần trên 4.915 case của lượt. Bản sửa nhớ mọi file đã đọc và chỉ giới hạn phần tóm tắt: lần quét còn 0,036 s trên cùng thư mục. Lượt v6 cũng chịu lỗi này ở phần cuối lượt. Code: `sentinel_pulse/ops/rca_view.py`.

- **RCA:** 766/809 tấn công có case riêng (24 được gộp sau một case khác, 19 sau case của binary vô hại); binary fixture đứng hạng 1 trong 68,8% case và trong top 5 ở 93,2%; theo thứ tự, 258/377 (68,4%) khi chạy sau binary vô hại và 269/389 (69,2%) khi chạy trước. Mỗi trial lượt thứ tư có ba bước tấn công (fixture, tool của image, event-generator), nên hạng 1 của riêng fixture thấp hơn lượt v6. Từ cảnh báo tới case p50 2,6 s, p95 8,7 s.

**Lượt cuối.** Đường đẩy tới Alertmanager đã có bản sửa chỉ mục case RCA của bridge. Code thêm: `scripts/analysis/rca_rank_diff.py`; biên nhận `validation-evidence/results-20261201/rca-rank/`.

- **Tới Alertmanager:** 5.615/5.615 đợt tới nơi, từ decision tới lúc nhận p95 0,08 s. Tính từ sự kiện kernel của tấn công, đường đẩy có p50 0,49 s và p95 0,75 s (lượt thứ tư 3,04 s).

- **RCA:** 846/935 tấn công có case riêng. Binary fixture đứng hạng 1 trong 65,0% case và trong top 5 ở 86,4% (lượt thứ tư 68,8% và 93,2%). Nếu chỉ xét các case có binary tấn công trong danh sách nghi phạm, hạng 1 vẫn là 70,5% (lượt thứ tư 70,8%). Như vậy thứ hạng không kém đi; phần giảm đến từ 66 case thiếu binary tấn công, trong đó 36 case không có nghi phạm nào (lượt thứ tư 22 và 1).

- **Nguyên nhân là tải cao làm đầy vòng đệm sự kiện của RCA.** Case thiếu bằng chứng dồn vào peak (46/137) và burst (8/8); bốn chế độ còn lại cộng lại chỉ 12/701. Vòng đệm giữ 180 s nhưng bị chặn ở 120.000 sự kiện, và khi đầy thì xoá sự kiện cũ nhất bất kể loại. Lúc peak, mức chặn này bị chạm 1.773 lần (5,28 triệu sự kiện bị xoá), lúc đêm và recovery không lần nào. Sự kiện exec của tấn công vì vậy bị xoá trước khi case được dựng.

- **Chất lượng cây bằng chứng** (protocol `rca-tree-quality-v1`, đăng ký trước khi tính; đối chiếu với đúng process mà trial khởi chạy, theo đường dẫn và PID). Cây chứa process tấn công ở 786/846 case (92,9%); ngoài peak và burst là 695/701. Khi có mặt, process đó luôn nối được tới container runtime (786/786), và process con của kịch bản `ptrace` luôn hiện (159/159). Cây không thu gọn bằng chứng: mỗi case có trung vị 17 process mà chỉ 1 là của tấn công, nên tỉ lệ thực thể tấn công trong cây là 6,7% theo trung vị, 3,5% khi gộp; tính theo sự kiện và kết nối là 1,7% và 1,4%. Cây giữ mọi việc container làm trong 30 s, và số node còn nhiều hơn số sự kiện (0,60 sự kiện mỗi node). Phần thu hẹp cho người điều tra đến từ danh sách nghi phạm đã xếp hạng: 82 sự kiện (trung vị) dồn về 5 binary, trung vị 13,4 sự kiện cho mỗi binary. Mẫu đối chiếu chỉ gồm process mà đồ án tự khởi chạy, nên số này không so được với DepImpact hay ATLAS. Code: `scripts/analysis/rca_tree_quality.py`.

- **Nối cảnh báo với chương trình gây ra nó** (protocol `rca-attribution-v1`, đăng ký trước khi tính). Probe của lượt cuối đã ghi tên chương trình (15 ký tự) của từng thread thuộc phiên exec. Mỗi cảnh báo phiên vì vậy chỉ ra chương trình có sự kiện bất ngờ nhất, và RCA xếp các process cùng tên lên đầu. Chọn trên lượt cuối: binary tấn công đứng hạng 1 ở 780/780 case có nó (xếp hạng cũ 550/780). Xác nhận một lần trên lượt B3: 269/270 (cũ 195/270), tính trên mọi case là 92,8% so với 67,2%; binary vô hại và event-generator không giảm. Cây rút gọn quanh nghi phạm đầu giữ process tấn công ở 269/272 case, còn trung vị 3 process thay vì 18, tỉ lệ thực thể tấn công 33,3% thay vì 6,7%. Cả hai điều kiện đăng ký đều đạt, nên cách xếp hạng và cây rút gọn được đưa vào hệ thống sau lượt cuối; cách xếp hạng đã chạy ở hai lượt kiểm bên dưới. Tên chương trình có thể bị process tự đặt, và case thiếu bằng chứng không được cứu. Code: `sentinel_pulse/rca/ranking.py`, `sentinel_pulse/rca/focus.py`, `scripts/analysis/rca_attribution.py`.

- **Cách sửa thứ nhất, một mình không đủ:** khi vòng đệm đầy, xoá sự kiện mạng cũ nhất trước (chúng chiếm 52% số sự kiện); sự kiện process, credential và file chỉ bị xoá khi không còn sự kiện mạng nào. Dashboard có thêm hàng "RCA evidence health", và trang case báo rõ khi case thiếu bằng chứng, để người trực không đọc một danh sách nghi phạm rỗng thành "không có gì chạy". Code: `sentinel_pulse/rca/service.py` (`prune_ring`), `sentinel_pulse/ops/rca_view.py`, `scripts/ops/build_pulse_dashboard.py`.

**Hai lượt kiểm ngắn sau lượt cuối.** Hai lượt này kiểm RCA lúc tải cao bằng hồ sơ tải "ngày sale" (trial ở 12 lần/s), với cùng mô hình và probe của lượt cuối. Tiêu chí được đăng ký trước (`rca-ring-check-v1`, `rca-stream-throughput-v1` và các amendment). Chúng không phải lượt đánh giá mô hình, và gánh của chúng không so được với lượt cuối. Biên nhận: `validation-evidence/results-20261203/`.

| Đo                                       | `rca-ring-1202` | `rca-stream-1203` |
|:-----------------------------------|:------------------|:------------------|
| Case peak và burst thiếu binary tấn công | 53/69           | 0/32              |
| Binary tấn công hạng 1, trong case có nó | 51/51           | 43/43             |
| Tấn công có case riêng                   | 104/104         | 44/44             |
| Cảnh báo: tấn công; control idle         | 104/104; 0/104  | 44/44; 0/44       |
| p95 kernel → hết cửa sổ                  | 0,483 s         | 0,485 s           |
| Đợt cảnh báo tới Alertmanager            | 700/700         | 299/299           |

: Bảng 6.26. Hai lượt kiểm RCA lúc tải cao, trước và sau khi sửa bộ đọc sự kiện.

- **Lượt đầu trượt tiêu chí chính** (thiếu binary tấn công ở nhiều nhất 10% case): 53/69. Khi đó vòng đệm chỉ còn xoá sự kiện mạng, nên nguyên nhân còn lại nằm ở chỗ khác: lúc burst Tetragon phát khoảng 5.900 sự kiện/s, bộ đọc của RCA không theo kịp, sự kiện exec tới trễ p95 50 s sau 3,5 phút, trong khi case được dựng sau 2--2,5 s.

- **Bản sửa** gồm pipe 1 MB, một process phân tích riêng cho mỗi luồng và vòng đệm trong bộ nhớ. Lượt thứ hai đạt cả ba tiêu chí: 0/32 (kiểm định Fisher một phía so với 53/69, $p = 1{,}1 \times 10^{-14}$), trễ luồng exec p95 0,12 s, cảnh báo như bảng. Lượt này ngắn: 45 trial, một trial không chạy được vì không chép được fixture vào container. Một case ngoài peak và burst vẫn thiếu binary tấn công, chưa rõ nguyên nhân.

- **p95 0,485 s chỉ tính 38/44 trial.** Sáu trial không có mốc kernel vì Tetragon mất bản ghi exec, cả sáu ở worker3 lúc burst. Tính từ lúc phát lệnh tấn công (sớm hơn mốc kernel) cho cả 44 trial thì p95 là 0,98 s.

- **Luồng sự kiện policy** của worker3 vẫn trễ p95 10,6 s lúc burst trong lượt thứ hai. Sau khi đặt `requests.cpu: 2` cho Tetragon, p95 mỗi khoảng 30 s còn 0,23--0,44 s và không mất sự kiện. Nhưng khởi động lại Tetragon mà không đặt request cũng đạt ngưỡng, dưới tải nhẹ hơn, nên chưa tách được tác dụng của request với việc khởi động lại.

## Chương 7. Thảo luận và giới hạn

Kết quả mạnh nhất của đồ án là cùng một mô hình học từ normal đạt recall trên 97% với exploit thật của dataset và bắt mọi tấn công trên cụm thật trong khoảng nửa giây. Giới hạn lớn nhất là mô hình phát hiện điều mới lạ chứ không phân biệt ý đồ: một process vô hại mới gần như luôn bị gắn cờ.

### 7.1 Detector phát hiện sự mới lạ, không phải ác ý

Mọi tấn công trong campaign trên cụm đều là một process mới chạy qua exec, và mô hình bắt "có process mới" rất mạnh: binary vô hại bị gắn cờ 288/288 lần ở tập chính của lượt thứ tư, lệnh quản trị thật 254/260. Vì vậy recall 100% trên cụm có thể bị thổi phồng một phần bởi chính dấu hiệu exec. Một luật không cần mô hình, chỉ báo khi phiên exec chạy chương trình chưa học, đạt 306/311 trên tập chính của lượt cuối, so với 311/311 của đường cảnh báo (mục 6.5.5). Đây là dạng tương quan giả mà @arp2022 cảnh báo. Đối chứng binary vô hại đo được mức thổi phồng, nhưng không cho biết recall khi tấn công không sinh process mới; LID-DS 2021, nơi exploit đi qua chính process của dịch vụ, bù một phần cho điều đó.

So với luật đếm 4-gram chưa thấy, mô hình có lợi thế rõ ở báo nhầm thấp: ở cùng ngân sách 6 bản ghi normal, nó phát hiện nhiều hơn 86 bản ghi development (mục 6.3.5). Lợi thế này đến từ chỗ mô hình chấm được *mức độ* lạ: một 4-gram mới ghép từ các bước quen ít bất ngờ hơn nhiều so với một token chưa từng có. Nhưng khi mọi chuỗi chưa thấy bị bỏ khỏi bản ghi tấn công, mô hình không phát hiện bản ghi nào (0/544). Như vậy trên dataset này, mọi phát hiện của mô hình dựa vào chuỗi chưa thấy; với một tấn công blind tránh được mọi chuỗi mới, mô hình và luật đếm cùng mù. Đây là giới hạn chính về mặt phương pháp (mục 7.4).

Giới hạn ngược chiều với tấn công đi qua exec là tấn công không tạo hành vi hệ thống mới. Mọi bản ghi LID-DS official bị lọt đều thuộc Juice-Shop, và 28 trong số đó không có dấu vết ở mọi tín hiệu đã thử. Trong các bản ghi đã xem của loại `SQLInjectionUser`, exploit là một request đăng nhập có câu SQL bị sửa, dài hơn bình thường (thân 444 byte so với 55 byte), gửi tới đúng endpoint mà người dùng bình thường gọi. Process `node` xử lý nó như một lần đăng nhập thường: không có process mới, đường dẫn mới, mã lỗi mới hay cỡ đọc ghi bất thường. Trace syscall của dataset cũng chỉ giữ khoảng 80 byte đầu của buffer, nên câu SQL độc không có trong dữ liệu mà detector đọc. Tấn công chỉ đổi ngữ nghĩa câu truy vấn bên trong process thì mọi detector chỉ đọc syscall đều không thấy; cần một lớp bổ trợ ở tầng ứng dụng như WAF, RASP hay giám sát câu truy vấn ở driver cơ sở dữ liệu. Đồ án không thêm tín hiệu riêng cho loại này, vì thiết kế tín hiệu cho đúng một exploit sau khi đã thấy nó bị lọt là chỉnh theo dữ liệu đã xem.

**Process vô hại mới: các hướng đã thử và giới hạn.** Đây là giới hạn chưa giải được của đồ án. Các hướng sau đã đo trên dataset hoặc trên cụm, và không hướng nào vừa giữ mọi tấn công vừa bớt gắn cờ:

- **Gate theo mô hình gộp và theo pha sau `execve`** (mục 6.5): hạ LID-DS 2021 development từ 530/544 còn 315--509/544.

- **Học lệnh quản trị như normal** (mục 6.5.1): lệnh chưa học vẫn bị gắn cờ 362/439 và 372/439; recall tập chính giảm từ 314/314 xuống 303/314.

- **Chỉ chấm phần native theo thẻ dòng dõi:** ở lượt cuối, binary vô hại 0/728 và lệnh quản trị 0/662, nhưng tấn công vào qua exec cũng 0/728.

- **Mô hình riêng cho phiên exec** (S1a, hệ thống của lượt cuối): giảm gánh trên normal từ 0,47 xuống 0,35 đợt/replica-giờ, nhưng binary vô hại vẫn bị gắn cờ 728/728 và lệnh quản trị 490/662 (428/662 khi chấm cả cửa sổ). Mô hình riêng theo từng chương trình (B2) không bớt cờ: binary vô hại 728/728, lệnh quản trị 507/662, gánh 0,79.

- **Luật:** hạ cảnh báo của tool thuộc image (R1) bỏ sót mọi tấn công dùng tool của image (286/286 về 0/286); danh mục ý đồ kích hoạt ở 670/672 khoảng binary vô hại của lượt thứ tư, vì chính `kubectl exec` gọi các syscall trong danh mục, nên đòi thêm điều kiện này hầu như không bớt cờ.

- **Luật theo audit của Kubernetes** (mục 6.5.4): thêm tấn công mà mô hình bỏ lỡ và bớt cờ ở các lệnh đã cho phép, nhưng binary vô hại do người vận hành chạy vẫn bị gắn cờ 313/313.

- **Gate chỉ trên nhánh phiên exec** (`session-phase-v1`, không chạm dataset; chọn trên lượt cuối): đòi chương trình đã chạy ít nhất 1 s, hoặc có cửa sổ báo thứ hai trong 5 s, đưa lệnh vận hành từ 490/662 về 0/662 và gánh từ 0,35 xuống 0,24, vẫn giữ 310/311 tấn công fixture và 691/728 tấn công bằng tool của image. Nhưng binary vô hại vẫn 621/728 (nó chạy 15 s như tấn công) và event-generator chỉ còn 99/550, vì gate xoá mọi thứ chạy dưới một giây. Đòi syscall có ý đồ làm binary vô hại về 0/728 nhưng mất 40% tấn công fixture và toàn bộ tấn công bằng tool của image.

- **Hai mức cảnh báo thay cho gate** (`session-phase-v1`, amendment 1 và 2): không bỏ cảnh báo nào; mức "info" cho mọi cảnh báo, mức "critical" khi cảnh báo không thuộc phiên exec hoặc container có cảnh báo phiên khác trong 5 s trước đó. Xác nhận một lần trên lượt B3: lệnh vận hành ở mức critical 46/279 (mọi cảnh báo 208/279), gánh critical 0,33 đợt/replica-giờ (mọi cảnh báo 0,47), tấn công fixture 313/313, tấn công bằng tool của image 298/313. Event-generator chỉ đạt critical 65/239 (phần còn lại ở mức info), binary vô hại vẫn 313/313. Một điều kiện đăng ký không đạt: với tấn công bằng tool của image, p95 tới cảnh báo critical chậm hơn 1,02 s so với mức cho phép 1 s. Chủ đồ án vẫn nhận cách chia mức này khi đã biết kết quả đó; cảnh báo info không chậm thêm. Mức critical nghĩa là hoạt động còn tiếp diễn, không phải có hại. Việc chia mức nằm ở alert bridge và được áp ngày 03/12. Trong lượt kiểm ngắn `pulse-live-rca-stream-1203` (hồ sơ tải "ngày sale", phần lớn đợt nằm trong campaign), 225/299 đợt được nâng lên critical và cả 225 thông báo critical đều tới nơi; các đợt này không cho biết gánh critical của một ngày bình thường. Code: `sentinel_pulse/ops/levels.py`.

Nguyên nhân chung nằm ở thiết kế đối chứng: binary vô hại và tấn công là cùng một chương trình, cùng đường vào, cùng danh tính, chỉ khác hành vi sau khi chạy. Mọi tín hiệu về danh tính hay ngữ cảnh khởi chạy vì vậy cho cùng câu trả lời với cả hai, và với mô hình học từ normal thì cả hai đều mới. Hướng còn lại chưa thử là đếm hành vi theo từng đời process (tách pha khởi động khỏi pha ổn định, kèm mã lỗi của các syscall nhạy cảm). Hướng này cần hook mới trong kernel, và nhiều khả năng vẫn không tách được tấn công dùng tool của image khỏi lệnh quản trị. Đồ án vì vậy ghi đây là giới hạn: mỗi lần có người chạy một chương trình mới trong container, hệ thống gần như chắc chắn báo, và việc phân biệt thuộc về người vận hành với sự hỗ trợ của cây bằng chứng RCA.

**Dữ liệu học phải sạch.** Protocol `learning-poisoning-v1` thêm $k$ bản ghi tấn công của chính kịch bản vào dữ liệu học trên LID-DS 2021 development rồi học lại t3 (ba lần rút ngẫu nhiên mỗi $k$, các bản ghi độc không được chấm). Với $k = 0$ kết quả tái lập đúng 529/544 và 5 báo nhầm. Chỉ một bản ghi tấn công lọt vào đã hạ recall từ 97,2% xuống trung bình 20,0%, ba bản ghi còn 9,4%, mười bản ghi còn 1,8%, vì mô hình coi đúng chuỗi của exploit là bình thường. Hai phòng thủ đã thử đều không đạt điều kiện đăng ký: tự động bỏ bản ghi học có điểm vượt ngưỡng (D) giữ recall 97,0% khi $k = 1$ nhưng thêm báo nhầm (5 lên 20--28) và tụt khi $k \geq 3$; chỉ học chuỗi xuất hiện trong ít nhất 2, 3 hoặc 5 bản ghi (S-m, đăng ký sau khi thấy kết quả trên) làm recall trên dữ liệu sạch còn 65--80%. D tìm được 45/45 bản ghi độc khi $k = 1$ và đánh dấu khoảng 30 bản ghi sạch trong 4.034, nên hợp làm danh sách cho người xem lại trước khi học. Phép đo này dùng cùng một exploit trong dữ liệu học và dữ liệu chấm nên là trường hợp xấu; trên cụm chưa đo. Vì vậy normal dùng để học phải lấy từ khoảng đã xác nhận không có sự cố.

**Workload chưa có mô hình.** Mỗi workload cần một mô hình học từ normal của chính nó. Workload mới triển khai, hoặc chưa đủ dữ liệu học, không được chấm cho tới khi có lượt thu và lần học riêng. Đồ án chưa đo một mô hình dùng chung cho giai đoạn này.

**Không có baseline cùng protocol.** Đồ án không chạy lại các bộ phát hiện đã công bố (STIDE theo thread, LSTM hay MLP của thư viện LID-DS, CHIDS) trên cùng bản ghi, cùng cách chia và cùng quy tắc ngưỡng với mô hình t3. Trong đồ án chỉ có một LSTM lớn được so trên development (bảng 4.2), mô hình đếm cũ và luật đếm 4-gram chưa thấy. So sánh với công trình khác dừng ở số mà tác giả công bố, đo theo cách khác.

### 7.2 Gánh cảnh báo

Với cấu hình v5, gánh giảm từ 0,41 xuống 0,17 đợt/replica-giờ khi mô hình học thêm normal của một lượt live, nhưng vẫn trên ngân sách tham chiếu 0,1. Hệ thống cuối t3 tăng lại gánh: 0,36 đợt/replica-giờ trên 9,5 giờ normal cuối lượt thứ tư (223 đợt trên 616,8 replica-giờ), đúng như tỉ lệ khối giữ ra vượt ngưỡng của fit đã báo trước (0,795% so với 0,333%). Với khoảng 64 container được chấm cùng lúc, 0,36 tương đương cỡ 550 đợt cảnh báo mỗi ngày (ước tính $0{,}36 \times 64 \times 24$), chưa kể cảnh báo do process mới vô hại. Đây là cái giá của việc chọn t3 vì recall trên LID-DS 2019.

**Đợt của lượt thứ tư đến từ đâu** (`scripts/analysis/burden_context.py`, `scripts/analysis/burden_labels.py`):

- **Theo replica:** 217/223 đợt chỉ ở một replica của workload, 6 ở nhiều replica cùng lúc; gom các đợt cùng workload cách nhau dưới 10 phút còn 172 sự cố, khoảng 434 sự cố mỗi ngày.

- **Theo luồng (thẻ dòng dõi):** 176 đợt có cửa sổ chứa cả sự kiện của process vào qua runtime exec lẫn sự kiện native, 47 đợt chỉ có native, không đợt nào chỉ có session. Đợt có exec thuộc các dịch vụ ứng dụng và Redis/Kafka (`search-recommendation-service` 28, `auth-service` 24, `cart-service` 19, ...); đợt chỉ native thuộc các operator và sidecar (topic operator của Kafka 7, sidecar MinIO 6, RabbitMQ 6, waypoint 6, ...). Khớp đúng với cấu hình probe của cụm: mọi workload có đợt chứa sự kiện session đều dùng liveness/readiness probe kiểu exec, còn các workload chỉ có đợt native dùng probe HTTP/TCP hoặc không có probe. Trên normal không có campaign, process vào qua exec là lệnh probe mà kubelet chạy định kỳ.

- **Theo sự kiện Kubernetes:** chỉ 5 đợt có một sự kiện vận hành của cùng workload trong khoảng 5 phút trước tới 1 phút sau (cả 5 là autoscale của `aims-waypoint`: rescale, pod mới được lập lịch và khởi chạy); 218 đợt còn lại không có rollout, scale, restart hay probe thất bại nào gần đó. Gắn nhãn theo sự kiện Kubernetes vì vậy giải thích rất ít gánh trên cụm này.

Precision 99--100% đo trên campaign cân bằng 1:1. Ở tỉ lệ tấn công thật, precision sẽ thấp hơn rất nhiều. Vì vậy đồ án báo gánh cảnh báo như một giới hạn, không coi precision là bằng chứng dùng được trong vận hành.

Cảnh báo còn lại trên normal có cấu trúc rõ:

- ở lượt 1109, mọi cửa sổ báo trên normal của mẫu đều chứa một 4-gram chưa thấy, tức là chúng đến từ hành vi hiếm mà 12 giờ normal chưa phủ; học thêm normal giảm gánh 2,5 lần;

- phần lớn đợt đến từ một workload Kafka (89/118 trong mẫu), với các chuỗi bảo trì file.

Hai hướng giảm gánh không cần nhãn tấn công: học từ normal dài hơn (bản fit hiện tại đã thêm normal của chính lượt live trước), và gom các đợt thành sự cố, tương quan với sự kiện của Kubernetes; số đo trên cho thấy hướng thứ hai chỉ gom được phần nhỏ (223 đợt còn 172 sự cố, 5 đợt có sự kiện vận hành), và phần lớn đợt nằm ở cửa sổ có lệnh của exec probe. Mức giảm báo nhầm tốt nhất đã công bố bằng cách xếp hạng cảnh báo theo ngữ cảnh là khoảng 84--86% [@hassan2019]. Nghiên cứu về SOC cũng cho thấy phần lớn cảnh báo bị coi là "sai" thực ra là benign trigger: hệ thống thấy đúng sự kiện, chỉ là sự kiện vô hại [@alahmadi2022]. Cả hai hướng không thay đổi tỉ lệ binary vô hại bị gắn cờ.

### 7.3 Tính thực tế của tấn công

- **Giai đoạn:** fixture trên cụm tự viết, mô phỏng giai đoạn sau xâm nhập. Mọi thao tác cố ý thất bại hoặc chỉ ảnh hưởng chính process, kéo dài 15 s, với tốc độ 0,1--24 lần/s. Lượt cuối thêm 13 hành động của event-generator do dự án Falco viết (không do đồ án viết), và chúng cũng vào container qua `kubectl exec`.

- **Độ phủ ATT&CK for Containers:** chưa có persistence, credential access, discovery, lateral movement hay impact (ví dụ đào coin).

- **Tấn công đi qua process của dịch vụ** chưa được đo trên cụm. LID-DS (mục 6.2) bù một phần với 15 kịch bản lỗ hổng thật, nhưng đó là đánh giá offline trên trace ghi sẵn.

- **Binary vô hại và tấn công là cùng một fixture,** nên đối chứng vô hại chỉ đại diện cho một loại process mới. Lượt `pulse-live-v5-1110` thêm 10 lệnh quản trị thật làm đối chứng thứ hai, và chúng bị gắn cờ gần như binary đối chứng (419/436).

Về quy mô, campaign của đồ án không nhỏ so với các đánh giá đã công bố: một so sánh gần đây giữa Falco, Tetragon và Tracee dùng 3 tấn công, mỗi tấn công lặp 20 lần, và báo tỉ lệ báo nhầm 0% mà không mô tả tải vô hại [@syairozi2025]; ReplicaWatcher dùng 13 kịch bản CVE/CWE trên hai ứng dụng [@elkhairi2024]. Khoảng trống thật của đồ án không nằm ở số kịch bản mà ở loại kịch bản: chưa có exploit chạy trong chính process của dịch vụ trên cụm.

### 7.4 Kẻ tấn công thích nghi

- **Bắt chước normal:** kẻ tấn công biết normal của workload có thể ghép hành vi từ các 4-gram đã có, và chèn syscall quen để pha loãng [@wagner2002]. Theo @tan2002, một detector chuỗi chỉ thấy một chuỗi lạ khi cửa sổ của nó dài ít nhất bằng chuỗi đó; Pulse nhìn 4 token, nên một hành vi chỉ lạ ở độ dài lớn hơn sẽ lọt. Thao tác buộc phải dùng token chưa từng có (một syscall, mã lỗi, thư mục hay cỡ đọc ghi lạ) khó pha loãng hơn, vì điểm cửa sổ là trung bình vài sự kiện bất ngờ nhất (3 với t3, 10 với v5) chứ không phải của cả cửa sổ; nhưng vài sự kiện lạ giữa nhiều sự kiện quen vẫn có thể nằm dưới ngưỡng, như ví dụ `order-service` ở mục 4.2. Lượt live thứ ba đo một dạng pha loãng đơn giản: chèn 30 hoặc 300 cặp `getpid` + `sched_yield` sau mỗi thao tác tấn công không làm lọt trial nào (105/105 mỗi mức, mục 6.4.1); với t3, PAD 300 cho 95/95 và nhịp bật--tắt 10 s cho 96/96 (mục 6.4.2). Đó chưa phải một kẻ tấn công thật sự thích nghi, vốn chọn chuỗi theo chính mô hình; né tránh kiểu đó đã được làm tự động với độ thành công 100% trên năm hệ dựa trên provenance [@goyal2023].

- **Chạy chậm:** ở 1 lần/s mô hình vẫn bắt 105/105 trial (lượt v6), và với t3 ở lượt thứ tư 0,5 lần/s cho 100/100, 0,1 lần/s cho 99/99, nhưng mỗi trial bắt đầu bằng một lần exec, và burst lúc khởi chạy đủ để báo (mục 6.5). Kết quả này vì vậy chưa đo được tấn công chậm đi vào một process đã chạy sẵn. Mô phỏng trên LID-DS cho trường hợp đó kết quả xấu: mỗi cửa sổ chỉ chứa một 4-gram lạ của tấn công thì mô hình còn bắt 5,5%, và kẻ tấn công biết mô hình, chèn từng thao tác vào chỗ kín nhất của một thread bình thường, không bị phát hiện (0/544, mục 6.3.6).

- **Đi vòng tầng syscall:** thao tác gửi qua `io_uring` không đi qua `sys_enter` [@armo2025]. Lời gọi `io_uring_setup` sẽ là token lạ nếu workload chưa từng dùng nó; các thao tác sau đó thì probe không thấy. Điều này chưa được kiểm trên cụm.

Đồ án mới mô phỏng né tránh bằng cách trải chậm và chèn lẻ các thao tác trên trace ghi sẵn (mục 6.3.6), chưa chạy kẻ tấn công thích nghi thật. Một thí nghiệm đầy đủ cần chia kẻ tấn công theo mức hiểu biết về detector (không biết, biết bảng chữ token, biết cả normal của workload) và đo cả tỉ lệ đạt mục tiêu của tấn công, không chỉ tỉ lệ bị bắt.

### 7.5 Ngưỡng và giả thiết về normal

Ngưỡng Gumbel giả thiết cực đại của các khối normal độc lập và cùng phân bố. Trên cụm thật giả thiết này không giữ:

- tỉ lệ khối vượt ngưỡng trên điểm giữ ra gấp 14--17 lần mức thiết kế, nên $\alpha$ chỉ là núm chỉnh, không phải bảo đảm;

- normal đổi theo tải, phiên bản và sự cố; mô hình học một lần trước lượt chạy và không đổi trong lượt.

**Mô hình lão hoá qua một lần đổi cụm.** Ngày 12/11, cấu hình cả 6 VM được đổi; khi khôi phục cụm, Redis, các sentinel của nó và một số dịch vụ được tạo lại. Amendment 1 của `pulse-live-v6-v1` đăng ký trước một phép kiểm: mô hình và ngưỡng v5, không đổi, chấm toàn bộ 12 giờ normal thu sau sự kiện đó. Code: `scripts/analysis/model_aging.py`.

- Trên normal mới, 278/47.082 khối 60 s của container (0,59%) vượt ngưỡng, so với 350/134.905 (0,26%) trên dữ liệu giữ ra của chính v5: gấp khoảng 2,3 lần.

- Phần tăng dồn vào vài workload: Redis 83/2.178 (3,81%, trước đó 0,26%), rồi tới api-gateway, Kafka và inventory. Một số workload khác lại giảm (MinIO, order, security-telemetry).

Phép kiểm không xác định được thay đổi nào gây ra mức tăng ở từng workload. Nó chỉ cho thấy một mô hình đếm học trước một lần đổi cụm sẽ báo nhầm nhiều hơn ở một số workload sau đó. Vì vậy lượt v6 dùng mô hình học lại từ normal mới.

Học lại định kỳ từ normal gần nhất là cách tự nhiên, nhưng có một rủi ro ngược: nếu tấn công lọt vào dữ liệu học, mô hình sẽ coi chuỗi của nó là quen và mất khả năng thấy lần sau. Bản fit hiện tại bỏ khoảng quanh mỗi trial vì đồ án biết lịch campaign; hệ thống vận hành thật không biết lúc nào bị tấn công, nên cần bỏ các khoảng đã báo và đã được người xác nhận là tấn công trước khi học lại.

### 7.6 Phạm vi của bằng chứng

- **Một cụm, một ứng dụng, một kernel:** Ubuntu 24.04, kernel 6.8, x86-64, chạy trên VM. Chi phí và độ trễ có thể khác trên phần cứng hay kernel khác.

- **Nhãn:** là nhãn kỳ vọng theo thiết kế trial, không có người review độc lập.

- **Kết quả development:** một số kết quả (so bảng chữ, so với luật novelty, gate) là development và được ghi rõ như vậy. Chỉ kết quả blind được dùng để kết luận.

- **Normal ngắn:** mô hình của lượt cuối học từ khoảng 90 giờ normal trong chưa tới hai tuần (hai capture theo giờ 48 và 24 giờ, đuôi normal 9,5 giờ của lượt 1119, capture "ngày sale" 8 giờ), nên chưa thấy chu kỳ tuần hay tháng; gánh của lượt cuối đo trên 12,8 giờ đuôi normal, không đủ một ngày. Tới lượt thứ tư, các chế độ tải biến động còn tập trung trong 90 phút đầu. Trên dataset, mỗi bản ghi LID-DS chỉ dài khoảng 44 s, nên không ước lượng được báo nhầm theo giờ và không đặt được ngưỡng cho thống kê dài hơn 30 s.

- **Chi phí trên request** chỉ đo trên một ứng dụng, ở tải 8 request/s: thêm 10,5 ms ở p50 và 15,9 ms ở p95 (mục 6.6); tải cao hơn chưa đo.

- **Hạ tầng:** cụm chạy trên VM của một host ESXi bị cấp phát bộ nhớ vượt quá RAM thật. Lượt v5 có 3,5 phút host nghẽn, và bộ nhớ của worker có lúc bị driver balloon của host chiếm hàng chục GB. Đo độ trễ và chi phí trên hạ tầng như vậy có nhiễu từ host.

### 7.7 Truy nguyên nguyên nhân

Cây bằng chứng cho thấy phụ thuộc theo định danh và thời gian, yếu hơn phụ thuộc theo luồng thông tin mà các hệ provenance dùng, và không chứng minh nhân quả. Khi hai process mới chạy gần nhau và bằng điểm, luật phá hoà theo thời điểm khởi chạy xếp process gần cảnh báo nhất lên trước; luật này sẽ xếp sai khi tấn công khởi chạy trước một process mới vô hại. Ở lượt thứ hai, campaign luôn chạy tấn công sau, nên hạng 1 đạt 99,4% một phần nhờ thứ tự này; từ lượt thứ ba thứ tự được xáo. Sau lượt cuối, chương trình gây ra cảnh báo phiên đứng trước luật này (mục 6.7), nhưng tên chương trình có thể bị process tự đặt. Giả thuyết trước đây rằng sự kiện exec của tấn công tới RCA sau cảnh báo đã bị số đo bác: độ trễ exec của binary tấn công lớn nhất là 0,38 s. Lỗi thật là một điều kiện đua khác: mô hình báo trên burst dựng process, trước khi binary có sự kiện exec, và RCA chỉ xét exec tới cuối cửa sổ báo (14 trên 522 tấn công). Bản sửa đã đo ở lượt thứ ba: 711/735 tấn công có case riêng. Ở tải burst, bộ đọc sự kiện từng không theo kịp Tetragon nên case thiếu bằng chứng; bản sửa được xác nhận trên một lượt ngắn với 32 case peak và burst. Chất lượng RCA mới chỉ được đo bằng độ phủ và thứ hạng trên một loại tấn công; chưa có đánh giá bởi người điều tra.

## Chương 8. Kết luận và hướng phát triển

Một mô hình ngôn ngữ đơn giản trên token syscall, học chỉ từ normal, phát hiện được exploit thật của dataset công khai và tấn công trên cụm thật với độ trễ dưới 1 giây, với probe eBPF đủ rẻ để chạy liên tục. Mô hình chưa phân biệt được ác ý với một process vô hại mới, và gánh cảnh báo của hệ thống cuối còn gấp khoảng 3,5 lần ngân sách.

### 8.1 Trả lời các câu hỏi nghiên cứu

| Câu hỏi | Trả lời |
|:-----------------------|:-----------------------------------------------|
| RQ1: phát hiện exploit thật trên dataset? | Có. LID-DS 2021 official, t3: recall 97,25%, 0,19% bản ghi normal bị báo nhầm, precision 98,8%, p95 1,54 s (v5: 97,40%, 0,33%, 1,47 s); Juice-Shop 61,2%. CB-DS: 891/891 với 3/1.410 báo nhầm. LID-DS 2019: t3, chọn trên 30% development sau khi cấu hình trước không đạt mức đăng ký, phát hiện 817/841 (97,15%) trên 70% còn lại với dung sai nhãn 1 s (582/841 khi không có), 0,46% báo nhầm; p95 10,95 s, không đạt 3 s |
| RQ2: lựa chọn thiết kế nào mang kết quả? | Cỡ đọc ghi lúc trả về mang nhiều nhất. Chỉ 5 trong 39 syscall có hook là cần; trên official, tập 5 syscall cho cùng 1.238 phát hiện với 17 thay vì 26 báo nhầm. Thêm syscall khác không tăng phát hiện. Quanh bộ tham số đang dùng kết quả phẳng. Gumbel không đúng như một phân bố nhưng là quy tắc ngưỡng tốt nhất đã thử. Ở báo nhầm thấp, mô hình hơn luật đếm 4-gram chưa thấy 86 bản ghi; với tấn công chỉ dùng chuỗi đã thấy, cả hai đều mù. Thêm một nhánh tần suất không tăng phát hiện (530→530, 891→891) mà chỉ thêm báo nhầm nên không nhận; trên cụm, pha loãng 30 và 300 cặp syscall quen không làm lọt trial nào (105/105 mỗi mức; lượt thứ tư 95/95 ở 300). t3 (3 giá trị, bỏ 0,5%, $\alpha'$ 0,0003) bắt thêm Heartbleed của LID-DS 2019 và đổi lại gánh trên cụm gấp đôi |
| RQ3: đạt bốn kỳ vọng trên cụm thật? | Có, ở cả năm lượt live. Lượt cuối (S1a + A6, 50 giờ, tải theo giờ trong ngày): tập chính 311/311, control 0/311, p95 0,48 s tới cuối cửa sổ, 0,75 s tới Alertmanager; mọi tốc độ 728/728; tốc độ 0,1 và 0,5 lần/s 105/105 và 103/103, bật--tắt 103/103, PAD 300 104/104; recall 100% ở cả năm chế độ tải; event-generator 546/550; gánh 0,35 đợt/replica-giờ, không chế độ nào quá 2,1 lần mức gộp, vẫn trên ngân sách 0,1. Lượt thứ tư (t3, 45 giờ): 296/296, p95 0,46 s, gánh 0,36. Với v5: lượt thứ hai 314/314, gánh 0,17; lượt thứ ba, học lại sau khi đổi cụm, 315/315, control 1/315 |
| RQ4: tách được process vô hại mới? | Mô hình một mình: không. Lượt thứ tư: binary vô hại bị gắn cờ 288/288, lệnh quản trị thật 254/260; lượt cuối (mọi tốc độ): 728/728 và 490/662; gate theo mô hình gộp và theo pha sau `execve` không giữ được kết quả trên dataset nên bị loại. Một luật sau mô hình (hạ cảnh báo khi cửa sổ chỉ có exec của tool-thuộc-image) xoá sạch báo nhầm lệnh quản trị nhưng cũng xoá mọi tấn công dùng tool-thuộc-image (314/315→0/315 ở lượt thứ ba, 286/286→0/286 ở lượt thứ tư) nên không được nhận. Luật song song theo danh mục ý đồ: chỉ thêm 6/556 hành động event-generator, nhưng control idle 461/694 và gánh 6,44 đợt/replica-giờ, nên không nhận. Luật theo audit `pods/exec` (lượt B3, đo offline) đạt tiêu chí đăng ký: thêm 9 trial mà mô hình bỏ lỡ và hạ lệnh vận hành cho phép từ 77/141 xuống 1/141, nhưng không bớt cờ ở binary vô hại, và không được đưa vào hệ thống. Thẻ dòng dõi trong kernel: chấm riêng phần native thì lệnh quản trị còn 1/475, binary vô hại 1/525, nhưng tấn công vào qua exec cũng ra khỏi phần đó (0/525) |
| RQ5: chi phí? | Khoảng 0,4--0,5 µs mỗi syscall đơn giản của container được theo dõi, 1,8--2,1 µs cho mở và đóng một file, 0,2--0,3 µs cho syscall của container khác; request của ứng dụng thật chậm thêm 10,5 ms ở p50 và 15,9 ms ở p95 (+5,7%) ở 8 request/s; worker 0,30--0,31 core mỗi node; chấm mỗi cửa sổ p50 0,17 s, p95 0,23 s ở lượt thứ tư |
| RQ6: đường tới người nhận và RCA? | Kernel tới Alertmanager p95 0,68 s (lượt thứ hai), 1,53 s (lượt thứ ba) và 3,04 s (lượt thứ tư, do một lỗi của chỉ mục case RCA trong bridge, đã sửa) và 0,75 s (lượt cuối); bridge giao đủ 5.313/5.313 đợt ở lượt thứ tư; tấn công có case riêng 467/522, sau bản sửa điều kiện đua 711/735, lượt thứ tư 766/809, lượt cuối 846/935; hạng 1 của binary tấn công 99,4% khi tấn công luôn chạy sau, 75,9% khi thứ tự xáo và mỗi trial có hai tấn công, 68,8% khi có ba, không phụ thuộc thứ tự; sau lượt cuối, xếp theo chương trình của cảnh báo và đọc kịp luồng sự kiện: lượt kiểm ngắn 0/32 case peak và burst thiếu binary tấn công (trước khi sửa bộ đọc 53/69), hạng 1 ở 43/43 case có nó |

: Bảng 8.1. Trả lời các câu hỏi nghiên cứu.

### 8.2 Đóng góp

1.  **Một probe eBPF dựng token syscall ngay trong kernel:** tên, mã lỗi, chế độ mở và thư mục đầu (đi ngược cây dentry), cỡ đọc ghi lúc trả về, cùng đếm 4-gram theo thread, với đúng một token cho mỗi syscall đã được kiểm bằng proof.

2.  **Một mô hình học từ normal chạy giống hệt trên dataset và trên cụm:** mô hình ngôn ngữ Witten--Bell trên token, ngưỡng Gumbel trên điểm giữ ra của cross-fit, quyết định một cửa sổ. Trên LID-DS 2021 official nó đạt khoảng 97% recall và 0,2--0,3% báo nhầm; trong các nguồn đọc được, chưa thấy mô hình học nào đạt mức này trên đủ 15 kịch bản.

3.  **Một hệ thống chạy live trên Kubernetes,** từ kernel tới Alertmanager và cây bằng chứng RCA, với mô hình, probe và code khoá bằng SHA-256.

4.  **Một cách đánh giá live có đăng ký trước:** lượt 24--50 giờ trên tải thật, campaign có control idle và binary vô hại, đo độ trễ và gánh cảnh báo theo giờ, mọi con số trong đồ án tính lại được từ biên nhận.

5.  **Bằng chứng thực nghiệm** rằng mô hình chuỗi học từ normal phát hiện điều mới chứ không phải ác ý: binary vô hại bị gắn cờ gần như luôn. So với luật đơn giản, trên dataset (development, cấu hình v5) mô hình hơn rõ luật đếm 4-gram chưa thấy ở báo nhầm thấp (530 so với 444 bản ghi khi cho phép 6 báo nhầm) và gần ngang khi nới ngân sách (531 so với 526 ở 34 báo nhầm); trên cụm, luật chỉ xét tên chương trình trong phiên exec bắt 306/311, đường cảnh báo bắt 311/311. Cả mô hình và luật đếm 4-gram đều không thấy tấn công chỉ dùng chuỗi quen.

### 8.3 Hướng phát triển

Các hướng dưới được xếp theo giới hạn mà chúng nhắm tới (Chương 7).

- **Sự mới lạ không phải ác ý** (mục 7.1):

  - đếm hành vi theo từng đời process trong kernel (tách pha khởi động khỏi pha ổn định, kèm mã lỗi của các syscall nhạy cảm), hướng duy nhất chưa thử cho process vô hại mới; chấm riêng phiên exec bằng mô hình riêng đã làm (S1a) và không đủ;

  - giám sát tầng ứng dụng cho tấn công không đổi hành vi hệ thống (như `SQLInjectionUser` của LID-DS): uprobe eBPF vào hàm thực thi truy vấn của driver cơ sở dữ liệu, làm lớp bổ trợ cho Pulse.

- **Bằng chứng độc lập:** tìm nguyên nhân Heartbleed không chuyển sang LID-DS 2019 (cách trace ghi lỗi) mà không chỉnh trên chính dữ liệu đó; baseline học sâu (CHIDS, các mô hình của thư viện LID-DS) trên cùng bản ghi và cùng cách đo.

- **Tính thực tế của tấn công:** exploit thật vào process của dịch vụ trên cụm, trong một namespace cô lập; một ứng dụng thứ hai có tải thay đổi suốt lượt chạy.

- **Kẻ tấn công thích nghi:** đo trên cụm tấn công chậm trong một process có sẵn (đồ án mới mô phỏng trên LID-DS, mục 6.3.6); một thống kê cộng dồn nhiều giây, kiểm trên dữ liệu chưa dùng để chọn nó, trước khi đưa vào hệ thống; kẻ tấn công chọn chuỗi theo chính mô hình; một trial `io_uring`.

- **Gánh cảnh báo:** học lại định kỳ chỉ từ normal đã được xác nhận; tách lệnh của exec probe (phần lớn đợt của lượt thứ tư) khỏi luồng session của người vận hành, ví dụ học riêng các lệnh probe khai báo trong pod spec; gom đợt thành sự cố chỉ giảm 223 đợt còn 172 và sự kiện Kubernetes chỉ giải thích 5 đợt, nên không đủ.

- **Probe gọn hơn:** một bản build chỉ giữ chi tiết cho 5 syscall và bỏ bộ đếm theo cgroup, qua lượt thu và lượt live mới; đo chi phí trên request ở tải cao hơn 8 request/s.

- **RCA:** đánh giá chất lượng case bởi người điều tra; LLM chạy cục bộ chỉ để chú thích case bất đồng bộ, ngoài đường cảnh báo, vì CORTEX mất trung vị 152,4 s mỗi cảnh báo [@wei2025].


# Phần III. Bài báo USENIX Security '27

Bài báo trình bày cùng hệ thống với đồ án, bằng tiếng Anh, theo khuôn USENIX Security. Nó được viết theo phương pháp PaperOrchestra (mỗi tác tử là một phiên Claude). Nguồn LaTeX ở `paper/latex/` (`paper.tex`, `sections/*.tex`, `references.bib`), bản dựng là `paper/latex/paper.pdf`. Tiêu đề chưa chốt.

Phần này chỉ ghi những gì bài báo có mà đồ án (Phần II) không có, và những chỗ bài báo còn cũ. Mọi phần khác của bài báo đã nằm trong đồ án.

## P.1 Trạng thái: số liệu chưa theo hệ thống cuối

- **Hệ thống mà bài báo mô tả là bản cũ:** lượt "final run" là t3 chạy một mình, 45 giờ. Trên tập chính, bài báo ghi:
  - 296/296 tấn công được phát hiện;
  - p95 0,46 s;
  - gánh 0,36 đợt/replica-giờ.
- **Hệ thống cuối của đồ án** là t3 + S1a + A6, lượt `pulse-live-diurnal-final-1128` (Phần I mục 9.3 và Phần II chương 6):
  - 311/311 tấn công được phát hiện, control 0/311;
  - p95 0,48 s;
  - gánh gộp 0,350 đợt/replica-giờ.
- **Bài báo chưa cập nhật** vì phạm vi đang khoá: không sửa đồ án và bài báo tới khi chủ đồ án mở lại. Khi cập nhật, số mới nhất lấy theo đồ án.
- **Số dataset giống đồ án:**
  - LID-DS 2021 official: 97,25 % bản ghi tấn công, 0,19 % bản ghi normal bị báo nhầm, p95 1,54 s;
  - CB-DS: 891/891;
  - LID-DS 2019: 97,15 % và 0,46 %.
- **Các mục đã thêm vào bài báo ngày 03/12:** đoạn "A rule without a model" với bảng `tab:exec-rule`, cùng nội dung với bảng luật exec trong chương 6 của đồ án.
- **Còn chờ** (Phụ lục B):
  - mục LID-DS 2019 chỉ báo t3, kèm cách chọn;
  - sửa câu "no 2019 recording entered any design choice";
  - baseline STIDE, mô hình học sâu và Falco: tạm dừng tới khi chủ đồ án mở lại.

## P.2 Đóng góp, theo cách bài báo nêu

1. **Token mang giá trị trả về, dựng trong kernel.** Mỗi syscall thành một token 32 bit chứa mã lỗi, cỡ trả về hoặc thư mục mở. 4-gram theo thread được đếm trong map eBPF, và một bài proof kiểm rằng mỗi syscall cho đúng một token. Chi phí là 0,4–0,5 µs cho mỗi syscall đơn của container được theo dõi.
2. **Mô hình không dùng nhãn, đứng được cả trên dataset lẫn khi chạy live.** Trên LID-DS 2021 official và CB-DS cho kết quả như ở trên; trên cụm, các lượt live blind bắt mọi tấn công của tập chính.
3. **Lựa chọn nào mang kết quả:**
   - cỡ đọc và ghi mang phần lớn tín hiệu;
   - trên LID-DS chỉ cần 5 trong 39 syscall có hook;
   - luật Gumbel theo moment không phải phân bố đúng, nhưng là luật ngưỡng chỉ dùng normal tốt nhất trong các luật đã thử;
   - mô hình hơn luật đếm trên cùng token khi ngân sách báo nhầm thấp.
4. **Giới hạn và một hướng đi:**
   - mô hình gắn cờ process vô hại mới;
   - nó mù trước tấn công chỉ dùng chuỗi đã thấy (0/544);
   - nó cũ đi sau khi cụm đổi (số lần vượt ngưỡng gấp 2,3).

   Bài báo cũng cho thấy việc học hoạt động của người vận hành, hay đặt cổng trước mô hình, không chữa được giới hạn thứ nhất. Từ đó nó đề xuất thẻ dòng dõi trong kernel, tách cây process của workload khỏi phiên của người vận hành.

## P.3 Đối chiếu các mục của bài báo với đồ án

| Mục của bài báo | Nội dung trong đồ án (Phần II) |
|---|---|
| Background and Threat Model | Chương 2; mục 4.1 (mô hình đe dọa, ngoài phạm vi, độ phủ ATT&CK for Containers) |
| Design | Mục 4.2–4.4 |
| Implementation (gồm "A rejected design": `fexit` cho từng syscall) | Chương 5, mục 5.2 |
| Evaluation (RQ1–RQ5, model aging, final run, LID-DS 2019) | Chương 6 |
| Discussion and Limitations | Chương 7 |
| Related Work | Chương 3 |
| Conclusion | Chương 8 |

## P.4 Cân nhắc đạo đức (chỉ có trong bài báo)

- **Người liên quan và tác hại của nghiên cứu:**
  - Mọi thí nghiệm live chạy trên cụm do tác giả vận hành, với lưu lượng tổng hợp và không có dữ liệu người dùng.
  - Fixture tấn công được viết riêng cho nghiên cứu. Mỗi fixture chỉ tác động lên chính process của nó, hoặc thất bại trước khi đổi trạng thái của host.
  - Không exploit nào của phần mềm có lỗ hổng thật, và không image có lỗ hổng nào, được triển khai lên cụm.
  - Dataset công khai (LID-DS 2021, LID-DS 2019, CB-DS) chỉ dùng offline, theo điều khoản đã công bố. Chúng chứa syscall ghi trên testbed của tác giả dataset, không có dữ liệu cá nhân.
  - Không có người tham gia thí nghiệm.
- **Tác hại khi công bố:**
  - Bài báo nêu các điểm mù của phát hiện bất thường từ syscall:
    - tấn công chỉ dùng chuỗi đã thấy;
    - tấn công chỉ đổi dữ liệu bên trong process;
    - map gram có thể bị lấp đầy;
    - một luật hạ mức cảnh báo cho lệnh của công cụ có sẵn trong image.
  - Các giới hạn này suy ra được từ kết quả mimicry đã biết. Người phòng thủ cần biết chúng để triển khai detector với đúng phần bổ trợ: giám sát tầng ứng dụng, hàng đợi cảnh báo bền, quy trình học lại sạch.
  - Không công bố công cụ tấn công nào ngoài các fixture tự chứa đã dùng trong đánh giá.

## P.5 Công bố artifact (chỉ có trong bài báo)

Khi nộp bài, các artifact sau được công bố qua một đường dẫn ẩn danh (chưa tạo):

- mã nguồn probe eBPF và loader, script proof kiểm một token cho mỗi syscall, và proof của thẻ dòng dõi;
- mô hình token, code cross-fit và ngưỡng, các bộ chấm cho LID-DS 2021, LID-DS 2019 và CB-DS;
- pipeline trên cụm (worker, bridge, RCA, bộ điều khiển campaign) và năm fixture tấn công;
- mọi protocol đăng ký trước cùng amendment, các script phân tích, biên nhận sau mỗi con số, và script kiểm toán tính lại số từ biên nhận.

Dataset công khai lấy từ tác giả của chúng. Capture live thô không chia sẻ toàn bộ được, vì vào khoảng 140 GB mỗi ngày log token và decision, và có định danh riêng của cụm. Thay vào đó, bài báo chia sẻ bằng chứng từng trial, mô hình đã fit và biên nhận tổng hợp. Credential và hostname của cụm đã gỡ.

## P.6 Tài liệu chỉ bài báo trích

Ngoài các tài liệu của đồ án, bài báo còn trích:

- automaton hành vi chương trình [@sekar2001];
- tham số syscall giúp tách tấn công [@mutz2006; @maggi2010];
- dataset ADFA-LD [@creech2013] và LID-DS 2019 [@grimmer2019];
- MITRE ATT&CK for Containers [@attack_containers];
- ba công cụ luật runtime: Falco [@falco], Tetragon [@tetragon] và Tracee [@tracee].


# Phần IV. Mã nguồn {#phần-iv-mã-nguồn}

## A. Bản đồ mã nguồn (`sentinel_pulse/README.md`) {#a-bản-đồ-mã-nguồn-sentinel_pulsereadmemd}

README này chỉ hướng dẫn tìm code. Trạng thái và số liệu nằm ở notes/STATE.md và `validation-evidence/`. Code đã gỡ khỏi HEAD (kèm commit cuối còn chứa nó) ghi trong validation-evidence/REMOVED_CODE.md.

### A.1 Luồng dữ liệu của một lượt live {#a1-luồng-dữ-liệu-của-một-lượt-live}

    probe eBPF (ebpf/, build token) ──► loader: mỗi 0,5 s một frame (bộ đếm theo container + cửa sổ token 4-gram)
            │
            ▼
    pipeline/live_worker (mỗi node): chấm cửa sổ token bằng detector/token_model (S1a + A6)
            │   decisions.jsonl: token-score (cảnh báo) + container-window (replica-thời gian); tokens.jsonl
            ├──► ops/alert_bridge: đợt cảnh báo → Alertmanager (push), /metrics, trang case
            ├──► rca/service: ghép sự kiện Tetragon thành cây bằng chứng cho mỗi cảnh báo
            ▼
    attack/campaign: chạy trial (control, lệnh vận hành, binary vô hại, tấn công, lotl, event-generator)
    scripts/analysis/: chấm các khoảng trial và gánh cảnh báo sau lượt chạy (live_results.py, session_stream.py, ...)

### A.2 Các package {#a2-các-package}

  Package      Làm gì                                                                                                                                File chính
  ------------ ------------------------------------------------------------------------------------------------------------------------------------- -------------------------------------------------------------------------------------------------------------
  pipeline/    CONFIG.json của một lượt, unit systemd, worker 0,5 s trên từng node, lịch tải                                                         `plan_run.py`, `install_services.py`, `live_worker.py`, `traffic.py`, `traffic_profile.py`, `async_sink.py`
  detector/    Mô hình token (Witten--Bell 4-gram, ngưỡng Gumbel, nhánh session) trên đường cảnh báo; `load_threshold.py` cho các phân tích ngưỡng   `token_model.py`
  collector/   Ánh xạ pod → cgroup (resolver), cửa sổ token, namespace và syscall được theo dõi                                                      `cgroup_resolver.py`, `token_capture.py`, `watched.py`
  attack/      Campaign trial trên pod thật, stage binary, thời điểm kernel của tấn công (Tetragon)                                                  `campaign.py`, `targets.py`, `cluster.py`, `tetragon_evidence.py`
  rca/         Nhận cảnh báo, ghép sự kiện Tetragon (process/file/network) thành cây bằng chứng                                                      `service.py`, `tree.py`, `runtime_tree.py`, `connect.py`, `ranking.py`
  ops/         Alert bridge (Alertmanager, Prometheus, trang case HTML/JSON/SVG)                                                                     `alert_bridge.py`, `rca_view.py`
  lidds/       Đọc LID-DS 2021, chuyển LID-DS 2019 và CB-DS sang bố cục đó, đọc tham số của dòng syscall                                             `recordings.py`, `lidds2019.py`, `cbds.py`, `signals.py`

Mô hình đếm cũ (cây + support, lidds-ml-v1--v4) đã gỡ khỏi HEAD ngày 02/12/2026; commit cuối còn chứa nó ghi trong validation-evidence/REMOVED_CODE.md.

File dùng chung ở gốc package: `common.py` (ghi JSON an toàn, đọc file đã nén có niêm phong), `integrity.py` (SHA-256).

Thư mục không phải Python: `ebpf/` (chương trình kernel + loader C), `protocol/` (giao thức đã đăng ký --- **không sửa**), `systemd/` (unit cho resolver, RCA), `k8s/` (TracingPolicy Tetragon cho RCA). Tài sản của cụm thử nghiệm (script phát tải, binary tấn công, policy exec-provenance) nằm ở ../testbed/.

### A.3 Chạy test {#a3-chạy-test}

``` bash
uv run --with pytest --with numpy --with scikit-learn --with scipy python -m pytest -q tests
```

### A.4 Lưu ý khi deploy {#a4-lưu-ý-khi-deploy}

- Service trên cụm chạy từ **snapshot** của source trên NFS (`runtime-<commit>-<ngày>`), không chạy từ checkout này.
- Worker dừng nếu kernel, loader/object eBPF, proof của probe hoặc mô hình token khác bản lượt chạy đã ghim.
- Từ 01/12/2026 (commit `64cb4b2`) worker chỉ còn nhánh token: không còn `features.jsonl`, mô hình đếm chạy shadow, tripwire, peer exchange hay recalibration; replica-thời gian lấy từ dòng `container-window`. Các lượt trước dùng `candidate-raw-score-only` cho việc này; các script phân tích đọc được cả hai (`live_results.REPLICA_STATUSES`).

## B. Hướng dẫn đọc code tới từng hàm (`notes/CODE_READING_GUIDE.md`) {#b-hướng-dẫn-đọc-code-tới-từng-hàm-notescode_reading_guidemd}

File này là **đường đọc code**: muốn hiểu hệ thống bằng mã nguồn thì đọc gì trước, mỗi file làm gì, chúng nối nhau ra sao, và đọc xong thì kiểm hiểu đúng chưa bằng cách nào. Khác với DOCS_INDEX.md (danh mục *tài liệu*), README.md (từ con số tới biên nhận) và sentinel_pulse/README.md (bản đồ package). Mọi đường dẫn tính từ gốc repo.

**Code đã gỡ** (mô hình đếm cây + support, tripwire, hình cũ, báo cáo cũ) nằm trong validation-evidence/REMOVED_CODE.md, kèm commit còn chứa nó và **bảng đổi tên file** (vd. `matched_worker.py` → `live_worker.py`). Biên nhận và nhật ký cũ có thể còn gọi tên cũ.

------------------------------------------------------------------------

### B.0 Đồ án là gì (một đoạn) {#b0-đồ-án-là-gì-một-đoạn}

Một hệ **phát hiện hành vi bất thường lúc chạy** của container Kubernetes. Một **probe eBPF** biến mỗi syscall của container thành một *token* 32 bit (tên + mã lỗi / cỡ đọc ghi / thư mục đầu) và đếm **4-gram token theo thread** trong cửa sổ 0,5 s. Một **mô hình ngôn ngữ đếm** (t3, học chỉ từ normal) chấm mỗi cửa sổ; cửa sổ lạ hơn ngưỡng thì báo. Cảnh báo được đẩy thẳng tới Alertmanager, và RCA dựng cây bằng chứng process. Hai câu hỏi xuyên suốt: **(1) có bắt được tấn công không?** và **(2) có gắn cờ nhầm hành vi hợp lệ không?** Câu (2) còn mở: một chương trình vô hại mới vẫn gần như luôn bị báo (xem §7).

------------------------------------------------------------------------

### B.1 Đường đọc chính: theo một syscall từ kernel tới người trực {#b1-đường-đọc-chính-theo-một-syscall-từ-kernel-tới-người-trực}

Đọc đúng thứ tự này. Mỗi bước nêu file, hàm nên đọc, và câu hỏi tự trả lời. Muốn biết **hàm nào gọi hàm nào** thì xem §11.

  \#   Chặng                           Đọc (hàm)                                                                                                                                                                                                                                                              Tự trả lời
  ---- ------------------------------- ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- ---------------------------------------------------------------------------------------------
  1    Token là gì                     `sentinel_pulse/ebpf/pulse_token_ids.h`                                                                                                                                                                                                                                Vì sao 39 syscall phải chờ giá trị trả về? Bit nào là số syscall, bit nào là loại chi tiết?
  2    Kernel                          `sentinel_pulse/ebpf/pulse_counter.bpf.c` (`raw_tp/sys_enter`, `fexit/__seccomp_filter`) → `pulse_tokens.bpf.h` (`raw_tp/sys_exit`; `pulse_tok_emit` ghi 4-gram; `pulse_tok_lineage` native/session; `pulse_tok_prog` tên chương trình; `raw_tp/sched_process_fork`)   Một syscall phát đúng một token ở đâu? Process con thừa hưởng gì?
  3    Lên user space                  `sentinel_pulse/ebpf/pulse_counter_loader.c` (đọc map 0,5 s/lần: dòng `token_grams` có `grams`, `session`, `session_prog`; dòng `prog_names`) → `sentinel_pulse/collector/token_capture.py` (`check_grams`, `check_session`, `token_window`, `MapOverflow`)            Dòng sai bị chặn ở đâu? Map đầy thì sao?
  4    **Mô hình** (quan trọng nhất)   `sentinel_pulse/detector/token_model.py`: `CountTokenLM.learn`, `prob`, `window_score`; `TokenBranch` và `_session_score`; `alarm_program`                                                                                                                             Vì sao một sự kiện chưa thấy không có xác suất 0? Điểm của cửa sổ là gì?
  5    Worker trên mỗi node            `sentinel_pulse/pipeline/live_worker.py`: `run` (vòng segment → frame), `container_windows`, `token_decision`, `check_binding`                                                                                                                                         Dòng nào vào `decisions.jsonl`, và vì sao worker không chờ NFS?
  6    Cảnh báo                        `sentinel_pulse/ops/alert_bridge.py`: `Bridge.ingest`, `tick`, `push_worker`; `sentinel_pulse/ops/levels.py` (`info`/`critical`)                                                                                                                                       Đợt cảnh báo mở, kéo dài, đóng khi nào?
  7    RCA                             `sentinel_pulse/rca/service.py`: `observe_trigger`, `follow_up_allowed`, `emit_cases`, `prune_ring` → `rca/runtime_tree.py` (`build_runtime_tree`) → `rca/ranking.py` (`rank_suspects`) → `rca/focus.py` → `ops/rca_view.py`                                           Vì sao chương trình của cảnh báo đứng đầu? Case tiếp nối mở khi nào?

**Chỉ có 30 phút:** bước 1 → 4 (`CountTokenLM`) → 5 (`token_decision`) → một biên nhận: `validation-evidence/results-20261201/pulse-live-diurnal-final-1128/README.md`.

**Muốn hiểu cách học và chấm:** sau bước 4, đọc `scripts/analysis/token_branch_fit.py` (cluster) và `scripts/analysis/lidds_token_crossfit.py` + `scripts/analysis/lidds_scoring.py` (dataset).

------------------------------------------------------------------------

### B.2 Luồng dữ liệu kernel → người trực {#b2-luồng-dữ-liệu-kernel--người-trực}

    syscall ─► probe eBPF ─► map 4-gram ─► loader C ─► live_worker.py (mỗi node, 0,5 s)
               token + gram   (cgroup, cửa sổ,         token_window: kiểm dòng, gắn pod
               theo thread     4 token, dòng dõi,       TokenBranch.score: chấm
                               chương trình)            decisions.jsonl (local + NFS) ── tokens.jsonl (NFS)
                                                           │
                      cgroup_resolver.py ghi allow-list ◄──┤
                                                           ▼
       Alertmanager ◄── alert_bridge.py (SentinelPulseAnomaly info; SentinelPulseCritical) ──► triggers.jsonl
                                                                                                  │
       Grafana / trang case ◄── rca_view.py ◄── case JSON ◄── rca/service.py ◄── luồng Tetragon ◄─┘

#### Các loại dòng cần nhận ra

  File                Dòng                           Dùng để
  ------------------- ------------------------------ -----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
  `decisions.jsonl`   `status: "token-score"`        điểm, ngưỡng, `candidate_alert_preview` (có báo không), `token_alert_stream` (native/session), `token_alert_program` (tên chương trình của cảnh báo session)
  `decisions.jsonl`   `status: "container-window"`   một dòng cho mỗi container được theo dõi mỗi 0,5 s: mẫu số replica-giờ của gánh cảnh báo. Lượt trước 01/12 dùng `candidate-raw-score-only` (`live_results.REPLICA_STATUSES` đọc cả hai)
  `tokens.jsonl`      `type: "token_window"`         cửa sổ đã gắn danh tính: `grams` (cả cửa sổ), `session` (phần session), `session_prog` (phần session theo chương trình)
  `tokens.jsonl`      `type: "prog_names"`           mã băm → tên chương trình
  `CONFIG.json`       ---                            \"hợp đồng\" bất biến của lượt: commit, SHA-256 mô hình, lịch trial, lịch tải

------------------------------------------------------------------------

### B.3 Mô hình t3 và hai nhánh: khái niệm then chốt {#b3-mô-hình-t3-và-hai-nhánh-khái-niệm-then-chốt}

- **Token 32 bit:** số syscall = `tok >> 23`; bit 21--22 là loại chi tiết (0 tên, 1 errno, 2 cỡ, 3 mở file). `0xFFFFFFFF` là ô lịch sử trống ở đầu thread. Bảng chữ của hệ thống là `select1f`.
- **4-gram theo thread:** mỗi syscall cho một gram gồm 3 token trước của *chính thread đó* và token mới.
- **`CountTokenLM`:** nội suy Witten--Bell từ ngữ cảnh dài về ngắn, đáy là P(tên) × P(token \| tên), nên token lạ của tên quen vẫn có xác suất. Điểm cửa sổ = trung bình **top-3** giá trị −ln P (t3; v5 dùng top-10).
- **Ngưỡng:** cực đại điểm giữ ra (cross-fit 5 fold, khối 60 s trên cụm, bản ghi trên dataset), bỏ 0,5% cao nhất, khớp Gumbel theo moment, α′ = 0,0003. Tức ngưỡng ≈ trung bình + 5,9 độ lệch chuẩn của các cực đại. α′ là núm chỉnh, không phải tỉ lệ báo nhầm được bảo đảm (giới hạn W8).
- **native / session:** native = cây process của workload; session = vào qua runtime exec (`kubectl exec`, exec probe) và con cháu. Kernel gắn thẻ và thừa hưởng qua `fork`.
- **S1a (đường cảnh báo hiện tại):** phần native so với mô hình t3 của *workload* (α′ = 0,0003 × hệ số **A6** của workload), phần session so với **một** mô hình session gộp (α′ = 0,00015); một trong hai vượt là báo. Hệ cũ (**S0**) chấm cả cửa sổ.
- **Hai mức cảnh báo:** mọi cảnh báo ở `info`. `critical` khi cảnh báo không thuộc session, hoặc container có cảnh báo session khác trong 5 s trước đó. Nghĩa là \"còn tiếp diễn\", không phải \"có hại\".
- **Trial:** control 17 s, một lệnh vận hành, binary vô hại, tấn công (fixture), tấn công bằng tool có sẵn (`lotl`), một hành động event-generator, thứ tự xáo bằng seed. **Tập chính** = 6, 12, 24 lần/s; **PAD** = tấn công pha loãng; **bật-tắt** = chỉ một giây hoạt động mỗi chu kỳ.
- **Gánh cảnh báo:** số đợt (các cửa sổ báo của cùng container cách nhau \< 15 s) trên mỗi replica-giờ normal.

------------------------------------------------------------------------

### B.4 Bản đồ thư mục (code hiện tại) {#b4-bản-đồ-thư-mục-code-hiện-tại}

  Thư mục                                   Vai trò
  ----------------------------------------- --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
  `sentinel_pulse/ebpf/`                    Probe C: hook, token, 4-gram, dòng dõi, tên chương trình; loader; `make tokens`. `visibility_probe*`, `seccomp_fixture.c` chỉ để kiểm probe
  `sentinel_pulse/collector/`               `token_capture.py` (cửa sổ token), `watched.py` (namespace, khoá workload, danh sách syscall probe đếm), `cgroup_resolver.py` (pod → cgroup, chạy root trên mỗi node)
  `sentinel_pulse/detector/`                `token_model.py` (mô hình); `load_threshold.py` chỉ dùng cho nghiên cứu ngưỡng theo tải
  `sentinel_pulse/pipeline/`                `plan_run.py` (dựng `CONFIG.json`), `install_services.py` (unit systemd), `live_worker.py`, `traffic.py` + `traffic_profile.py` (tải normal: diurnal, sale), `async_sink.py` (ghi NFS ngoài vòng chấm)
  `sentinel_pulse/attack/`                  `campaign.py` (các bước của một trial: `one_pair`, `step_order`), `targets.py`, `cluster.py`, `tetragon_evidence.py` (thời điểm exec trong kernel)
  `sentinel_pulse/ops/`                     `alert_bridge.py`, `levels.py`, `rca_view.py` (trang case, dashboard)
  `sentinel_pulse/rca/`                     `service.py`, `runtime_events.py` + `connect.py` (chuẩn hoá sự kiện Tetragon), `tree.py`, `runtime_tree.py`, `ranking.py`, `focus.py`, `triage.py`, `baseline_seed.py`, `audit_cases.py`
  `sentinel_pulse/lidds/`                   Đọc LID-DS 2021 (`recordings.py`, `signals.py`), chuyển LID-DS 2019 (`lidds2019.py`) và CB-DS (`cbds.py`) sang cùng bố cục
  `sentinel_pulse/protocol/`                Protocol đăng ký trước. **Không sửa**; thay đổi là một file amendment
  `scripts/`                                Vận hành: `launch_run.sh`, `fit_final_models.sh`, `analyze_live_run.sh`, `alert_bridge.sh`, các script proof và đo chi phí
  `scripts/analysis/`                       Phân tích offline và sau lượt chạy; mỗi file một câu hỏi (§5, §6)
  `testbed/`                                Fixture tấn công, tải, microbenchmark, manifest K8s
  `validation-evidence/results-YYYYMMDD/`   Biên nhận: README + JSON; mọi con số truy về đây
  `thesis/`                                 Đồ án LaTeX. `paper/` dừng ở lượt 1119, chỉ cập nhật khi chủ đồ án nhắc
  `notes/`                                  `STATE.md` (hiện trạng, việc tiếp), `WORKLOG.md` (nhật ký), file này

------------------------------------------------------------------------

### B.5 Nhánh dataset: chọn và chốt mô hình {#b5-nhánh-dataset-chọn-và-chốt-mô-hình}

  Bước                   File                                                                              Ghi chú
  ---------------------- --------------------------------------------------------------------------------- ----------------------------------------------------------------
  Đọc bản ghi            `sentinel_pulse/lidds/recordings.py`, `signals.py`                                trace syscall và tham số
  Token hoá, bảng chữ    `scripts/analysis/lidds_token_alphabets.py`, `lidds_token_lm.py`                  cùng số học với `token_model.py` (test chốt sai lệch \< 1e-12)
  Chấm cross-fit         `lidds_token_crossfit.py` (`val/<tên>` là bản ghi giữ ra)                         
  Chấm và chỉ số         `lidds_scoring.py` (chia development/official, Gumbel, recall/precision/độ trễ)   dùng inventory `results-20261101/lidds-v4/*-alarms.json.gz`
  Nghiên cứu thiết kế    `lidds_token_cache.py` → `lidds_token_study.py`                                   bảng chữ, từng syscall, top-k, ngưỡng
  LID-DS 2019            `lidds2019_token.py` (gate + chấm), `lidds2019_dev.py` (chốt t3)                  
  Dữ liệu học bị nhiễm   `lidds_poisoning.py`                                                              `k = 0` tái lập t3 development 529/544

Kết quả cần nhớ của t3: LID-DS 2021 official 1.236/1.271 (97,25%), 15/7.938 báo nhầm; CB-DS 891/891 với 3 báo nhầm.

------------------------------------------------------------------------

### B.6 Nhánh cụm: học, chạy, phân tích một lượt live {#b6-nhánh-cụm-học-chạy-phân-tích-một-lượt-live}

1.  **Học:** lượt thu normal (`launch_run.sh` không có `TOKEN_MODELS`, bước `traffic` và `workers`) → `scripts/fit_final_models.sh` (`DRY=1` in lệnh mà không chạy) → `token_branch_fit.py`, `improvement_round2.py a6`, `session_branch_config.py` → `MODELS.json`, `SESSION-S1a-A6.json`.
2.  **Kiểm probe trước lượt:** `scripts/token_probe_proof.py`, `scripts/lineage_probe_proof.py`.
3.  **Chạy:** `scripts/launch_run.sh all` (biến môi trường ghi ở đầu file). Trình tự: `plan_run.plan` → `install_services.install` trên từng worker → RCA → bridge → traffic + campaign. Chạy `REHEARSAL=1` trước.
4.  **Phân tích:** `scripts/analyze_live_run.sh` (RUN, FIT, PROTOCOL) gọi theo thứ tự các script dưới.

  Câu hỏi                                                        Script
  -------------------------------------------------------------- -------------------------------------------------------------------------------------------
  Recall, control, precision, độ trễ, gánh?                      `live_results.py`
  S0 / S1a / theo chương trình, gánh theo chế độ tải, H9, H10?   `session_stream.py`
  Phần native một mình?                                          `native_stream.py`
  Cảnh báo có tới Alertmanager không, mất bao lâu?               `bridge_delivery.py`, `alert_delivery_latency.py`
  Đợt normal đến từ đâu?                                         `burden_context.py`, `burden_labels.py`
  Tấn công bị bắt nhờ hành vi của nó hay nhờ cửa sổ khởi chạy?   `live_attribution.py`
  RCA: có case không, hạng mấy, vì sao thiếu?                    `rca_coverage.py`, `rca_rank_diff.py`, `rca_tree_quality.py`
  Chương trình nào gây cảnh báo, và lọc cây?                     `session_extract.py` → `rca_attribution.py`
  Gate và hai mức cảnh báo?                                      `session_extract.py` → `session_phase.py`
  Luật audit của Kubernetes?                                     `b3_audit.py`
  Chi phí probe?                                                 `scripts/overhead_ab.sh` → `overhead_ab.py`; `map_capacity_test.py`; `app_overhead_ab.py`

------------------------------------------------------------------------

### B.7 Đọc kết quả cho đúng {#b7-đọc-kết-quả-cho-đúng}

- **Đạt:** bắt gần như mọi tấn công trong campaign, độ trễ p95 khoảng 0,5 s, cảnh báo tới Alertmanager p95 khoảng 0,75 s, RCA chỉ đúng chương trình khi bằng chứng còn.
- **Chưa giải được:** chương trình vô hại mới và lệnh vận hành lạ vẫn bị báo. Các hướng đã thử, và vì sao đều không đủ, nằm trong `thesis/chapters/discussion.tex` (mục đầu). Đây là giới hạn của \"học normal\", không phải lỗi code.
- **Không có trong hệ thống:** luật R1, R2 của B3 và tripwire; baseline cùng protocol; exploit thật trên cụm.

------------------------------------------------------------------------

### B.8 Vì sao tin được số {#b8-vì-sao-tin-được-số}

- **Protocol** (`sentinel_pulse/protocol/*.json`): viết *trước* khi chạy, có `registered_at` và `registered_before`; sửa đổi là amendment, kể cả khi đã thấy kết quả (khi đó ghi rõ `seen_before`).
- **Biên nhận**: README + JSON trong `validation-evidence/`, ghi commit hoặc snapshot đã chạy.
- **Kiểm toán**: `scripts/audit/headline_numbers.py` tính lại mọi số chủ chốt của đồ án từ biên nhận và chạy trong test. Sửa một câu trong đồ án mà không sửa kiểm toán thì test hỏng.
- **Test** (`tests/`, `uv run --with pytest --with numpy --with scipy python -m pytest -q tests`, khoảng 3--6 phút). Đọc test là cách nhanh nhất để hiểu hợp đồng của một hàm, ví dụ `test_token_model.py`, `test_live_worker.py`, `test_alert_bridge.py`, `test_rca_stream_bounds.py`, `test_session_phase.py`.

------------------------------------------------------------------------

### B.9 Thực hành: truy một cảnh báo từ đầu tới cuối {#b9-thực-hành-truy-một-cảnh-báo-từ-đầu-tới-cuối}

Làm thử với một lượt bất kỳ trên `.234` để kiểm mình hiểu đúng (lượt đang chạy chỉ đọc, không chạy job nặng):

1.  Lấy một dòng `token-score` có `"candidate_alert_preview":true` trong `/mnt/sentinel-pulse-archive/<run>/workers/<node>/segments/s*/decisions.jsonl`. Ghi `pod_uid`, `container_name`, `window_end`, `token_alert_stream`, `token_alert_program`.
2.  Tìm cửa sổ cùng khoá và cùng `window_end` trong `tokens.jsonl` của segment đó, xem các gram có `-ln p` lớn nhất bằng `CountTokenLM.load(...)` (đường dẫn mô hình trong `CONFIG.json`, mục `tokens`).
3.  Xem đợt cảnh báo trong `/var/lib/sentinel-pulse-alert-bridge/<run>/episodes.jsonl`, và case RCA có cùng `episode` trong `/var/lib/sentinel-pulse-rca/rca-<run>/cases/<episode>.json` (cần root).
4.  Đối chiếu với trial: `pulse-development-matrix/INTERVALS.jsonl` (bước nào đang chạy lúc `window_end`).

Nếu đọc được bốn bước này thì đã hiểu toàn bộ đường đi của hệ thống.

------------------------------------------------------------------------

### B.10 Quy ước trong code {#b10-quy-ước-trong-code}

- Chú thích tiếng Việt (`# ...`, `/* ... */`) giải thích để đọc; docstring tiếng Anh nêu hợp đồng của hàm. Đầu mỗi script ghi nó làm gì, thuộc protocol nào, và cách gọi.
- Job nặng trên `.234` luôn chạy trong `systemd-run` có `MemoryMax` và `OOMPolicy=continue`, không cùng lúc với lượt live.
- Lượt live chạy từ **snapshot** (`runtime-<commit>-<ngày>/source` trên NFS), không từ checkout. Sửa code xong phải push và tạo snapshot mới mới có hiệu lực.

------------------------------------------------------------------------

### B.11 Luồng gọi từng hàm (hệ thống chạy thật) {#b11-luồng-gọi-từng-hàm-hệ-thống-chạy-thật}

Mỗi mục có hai phần: **cây gọi** (hàm nào gọi hàm nào) và **bảng hàm** (mỗi hàm làm gì, trả về hoặc ghi ra gì).

Cách đọc cây: thụt vào = được hàm phía trên gọi; `→` = kết quả hoặc nơi dữ liệu đi tiếp. Trong bảng, `Lớp.hàm` là phương thức của lớp, `hàm.hàm_con` là hàm định nghĩa bên trong; ô `—` là không trả gì đáng kể. Không ghi số dòng vì sẽ lệch khi sửa code; tìm bằng `rg -n "def ten_ham" sentinel_pulse` hoặc `rg -n "ten_ham\(" sentinel_pulse/ebpf`. Bảng có mọi hàm của `sentinel_pulse/` (trừ `__init__`, `main` chỉ đọc tham số và vài hàm con một dòng); hàm của `scripts/` chỉ có ở những file của §11.10.

#### B.11.1 Kernel: `sentinel_pulse/ebpf/pulse_counter.bpf.c` + `pulse_tokens.bpf.h` {#b111-kernel-sentinel_pulseebpfpulse_counterbpfc--pulse_tokensbpfh}

Bốn hook, cùng ghi vào trạng thái theo thread `pulse_last_syscall[pid_tgid]`:

    raw_tp/sys_enter ─────── pulse_sys_enter ──► pulse_record_call(nr, 0)
    fexit/__seccomp_filter ─ pulse_seccomp_skip ► pulse_record_call(nr, 1)      chỉ khi seccomp trả -1 (syscall bị bỏ qua)
      pulse_record_call
        tra pulse_cgroups theo cgroup id        không theo dõi, hoặc nr ≥ 1024 → thoát
        full_counts[nr]++, syscall_bin, transition_bin    bộ đếm cho dòng container-window, không dùng để báo
        cgroup đổi → pulse_tok_reset + pulse_tok_lineage
        pulse_tok_hooked(nr)?                   39 syscall phải chờ giá trị trả về
          không, hoặc bị seccomp bỏ qua → pulse_tok_emit(pulse_tok_plain(nr))     token chỉ có tên
          có                            → tok_pending = 1, chờ sys_exit

    raw_tp/sys_exit ──────── pulse_tok_sys_exit                  chỉ khi tok_pending và cùng cgroup
      pulse_tok_return(nr, pulse_tok_flags(nr), giá trị trả về)
        execve thành công trên thread session → pulse_tok_prog   băm 15 bit của comm, ghi pulse_prog_names
        chi tiết của token: errno | pulse_tok_log2(số byte)
                          | mở file: pulse_tok_dir_of_fd → bpf_loop(pulse_tok_walk_step) → pulse_tok_dir_hash
        pulse_tok_emit

    raw_tp/sched_process_fork ─ pulse_tok_fork                   con nhận dòng dõi và chương trình của cha

    pulse_tok_emit      khoá {cgroup, cửa sổ 0,5 s, 3 token trước + token này, dòng dõi | chương trình} trong pulse_grams, +1;
                        pulse_tok_stat đếm gram và đếm lần chèn thất bại (map đầy); rồi dịch lịch sử 3 token
    pulse_tok_lineage   dòng dõi của thread đầu nhóm → của cha cùng cgroup → pulse_tok_ns_pid == 1 là native, còn lại là session

**Hàm kernel**

  Hàm                     Làm gì                                                                                                                                                                                              Trả về hoặc ghi ra
  ----------------------- --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- ------------------------------------------------------------------------------------------
  `pulse_sys_enter`       chạy ở mọi lần vào syscall của node; lấy số syscall từ tham số tracepoint                                                                                                                           gọi `pulse_record_call(nr, 0)`
  `pulse_seccomp_skip`    chạy khi `__seccomp_filter` trả về; chỉ lấy trường hợp −1 (syscall bị bỏ qua) và không phải lần kiểm lại. Cần vì syscall bị bỏ qua không tới `sys_enter`                                            gọi `pulse_record_call(nr, 1)`
  `pulse_record_call`     cửa chung: lọc theo cgroup và `nr < 1024`, đếm, tra trạng thái của thread, đếm cặp (trước, này) khi cùng cgroup và cách nhau ≤ 5 s, rồi phát token ngay hoặc đặt `tok_pending` chờ giá trị trả về   `pulse_cgroups`, `pulse_last_syscall`; không tạo được trạng thái thì đếm ở `pulse_stats`
  `syscall_bin`           băm số syscall vào 64 ô                                                                                                                                                                             chỉ số ô
  `transition_bin`        băm cặp (syscall trước, syscall này) vào 64 ô                                                                                                                                                       chỉ số ô
  `pulse_tok_stat`        +1 một bộ đếm sức khoẻ: 0 = chèn gram thất bại, 1 = đường dẫn sâu hơn 64 bước, 2 = số gram đã đếm                                                                                                   map đếm theo CPU
  `pulse_tok_reset`       xoá lịch sử thread: 3 ô = `NONE`                                                                                                                                                                    trạng thái của thread
  `pulse_tok_ns_pid`      đọc pid mà process thấy bên trong pid namespace của nó                                                                                                                                              pid trong container; 0 nếu ở host hoặc đọc lỗi
  `pulse_tok_lineage`     dòng dõi của thread gặp lần đầu: theo thread chính; không có thì theo cha cùng cgroup (cha chưa có trạng thái thì native); không có nữa thì pid 1 là native, còn lại là session                     `NATIVE` hoặc `SESSION`
  `pulse_tok_plain`       token chỉ có tên                                                                                                                                                                                    `nr << 23`
  `pulse_tok_hooked`      syscall này có phải chờ giá trị trả về không (39 syscall; futex tuỳ cấu hình)                                                                                                                       1 hoặc 0
  `pulse_tok_flags`       loại chi tiết cần lấy của syscall có hook: lỗi, đọc/ghi, mở file                                                                                                                                    cờ `ERR`, `RW`, `OPEN`
  `pulse_tok_emit`        cộng 1 cho 4-gram (3 token trước + token này) của cửa sổ 0,5 s; hai CPU cùng chèn thì tra lại rồi cộng; map đầy thì đếm thất bại                                                                    `pulse_grams`; lịch sử thread dịch một ô
  `pulse_tok_log2`        phần nguyên của log2, chặn ở 15                                                                                                                                                                     nhóm cỡ đọc/ghi (4096 → 12)
  `pulse_tok_dir_hash`    băm FNV-1a một thành phần đường dẫn, chừa hai mã đặc biệt                                                                                                                                           mã 20 bit, hoặc `UNKNOWN` khi đọc lỗi
  `pulse_tok_walk_step`   một bước đi ngược cây thư mục: tới gốc của container thì lấy kết quả; ở gốc một filesystem thì nhảy sang điểm mount; còn lại thì lên thư mục cha                                                    1 = dừng, 0 = đi tiếp
  `pulse_tok_dir_of_fd`   từ fd vừa mở lấy `struct file`, rồi đi ngược tối đa 64 bước                                                                                                                                         mã của thư mục đầu (`/etc/passwd` → `etc`), hoặc `ROOT`, `REL`, `UNKNOWN`
  `pulse_tok_prog`        băm 15 bit tên lệnh (`comm`) của thread, ghi tên một lần                                                                                                                                            mã băm; `pulse_prog_names`
  `pulse_tok_return`      dựng token lúc syscall trả về: errno nếu lỗi; nhóm cỡ nếu đọc/ghi được; chế độ mở và thư mục đầu nếu mở được file; `execve` thành công của thread session thì gán chương trình mới                  gọi `pulse_tok_emit`
  `pulse_tok_sys_exit`    chạy ở mọi lần ra khỏi syscall; chỉ xử lý thread có `tok_pending` và vẫn ở cgroup cũ                                                                                                                gọi `pulse_tok_return`
  `pulse_tok_fork`        tạo trạng thái cho thread con: dòng dõi và chương trình của cha, lịch sử trống                                                                                                                      `pulse_last_syscall`

#### B.11.2 Loader: `sentinel_pulse/ebpf/pulse_counter_loader.c` + `pulse_counter_projection.h` {#b112-loader-sentinel_pulseebpfpulse_counter_loaderc--pulse_counter_projectionh}

    main
      đọc tham số, cấp bộ đệm gram, mở object, ghi .rodata.tokcfg, nạp vào kernel, kiểm bố cục map
      refresh_targets_bounded → refresh_targets (→ contains, remember_targets)      allow-list của resolver → map pulse_cgroups
      gắn 4 hook
      mỗi 0,5 s (mono_ns: ranh giới cửa sổ + 20 ms), cho tới khi stop() nhận tín hiệu:
        refresh_targets_bounded
        print_snapshots → pulse_project_cpu → pulse_add_u64     dòng cgroup_snapshot_extended
        drain_grams                                             dòng token_grams; chỉ lấy cửa sổ đã đóng
          đọc map theo lô tối đa 8.192 mục → qsort(by_cgroup_window) → is_target, same_gram (gộp) → in → xoá theo lô
        dòng token_drain (tok_stat_sum)                         có insert_fail_cumulative: map đầy
        print_prog_names                                        dòng prog_names: mã băm → tên lệnh
        các dòng stat, rồi snapshot_end                         hết một frame; wall_time cho giờ thực

`print_snapshots` không tham gia quyết định báo. Nó cho dòng `container-window` (mẫu số replica-giờ) và cho các script kiểm probe. `visibility_probe.bpf.c` (`slot`, `owned`, `increment`, `visibility_enter`, `visibility_seccomp_exit`), `visibility_probe.c` (`self_cgroup`, `snapshot`, `fixture`) và `seccomp_fixture.c` chỉ để kiểm probe nhìn thấy gì, không chạy trong hệ thống.

**Hàm loader**

  Hàm                         Làm gì                                                                                                                                                   Trả về hoặc ghi ra
  --------------------------- -------------------------------------------------------------------------------------------------------------------------------------------------------- ----------------------------------------------------------------------
  `main`                      đọc tham số, mở object, đặt cấu hình, nạp vào kernel, kiểm bố cục map, điền allow-list (không có cgroup nào thì từ chối chạy), gắn hook, rồi lặp 0,5 s   các dòng JSON trên stdout
  `stop`                      nhận SIGINT/SIGTERM                                                                                                                                      cờ `exiting`
  `wall_time`                 giờ thực                                                                                                                                                 giây (`CLOCK_REALTIME`)
  `mono_ns`                   đồng hồ cùng loại với `bpf_ktime_get_ns` của kernel, để biết cửa sổ nào đã đóng                                                                          ns (`CLOCK_MONOTONIC`)
  `contains`                  tìm một cgroup id trong danh sách (tìm tuần tự)                                                                                                          1 hoặc 0
  `remember_targets`          giữ bản sao allow-list trong RAM cho `is_target`                                                                                                         `token_targets`
  `refresh_targets`           đọc file allow-list, thêm cgroup mới với bộ đếm 0, xoá cgroup không còn                                                                                  số cgroup, hoặc mã lỗi âm; map `pulse_cgroups`
  `refresh_targets_bounded`   gọi hàm trên, gặp `ENOMEM`/`EAGAIN` thì thử tối đa 5 lần, chờ 50, 100, 200... ms                                                                         như `refresh_targets`
  `pulse_add_u64`             cộng hai số 64 bit và kiểm tràn                                                                                                                          0, hoặc −1 khi tràn
  `pulse_project_cpu`         cộng bộ đếm của một CPU vào tổng của cgroup (theo số syscall, 64 ô băm, 29 syscall theo dõi riêng)                                                       0, hoặc −1 khi tràn
  `print_snapshots`           với mỗi cgroup: cộng các CPU rồi in; số cộng dồn, không xoá                                                                                              dòng `cgroup_snapshot_extended`
  `by_cgroup_window`          hàm so sánh của `qsort`: cgroup, cửa sổ, 4 token, dòng dõi và chương trình                                                                               âm, 0, dương
  `same_gram`                 hai khoá có cùng 4 token không (khác dòng dõi hay chương trình vẫn là một gram)                                                                          1 hoặc 0
  `is_target`                 cgroup còn trong allow-list không                                                                                                                        1 hoặc 0
  `print_prog_names`          in các cặp mã băm → tên lệnh chưa in; ký tự lạ thành `_`                                                                                                 dòng `prog_names`
  `drain_grams`               đọc `pulse_grams` theo lô tối đa 8.192 mục, chỉ lấy cửa sổ đã đóng, sắp, gộp, in, rồi xoá khỏi map                                                       dòng `token_grams` (`grams`, `session`, `session_prog`); trả số dòng
  `tok_stat_sum`              cộng một bộ đếm sức khoẻ trên mọi CPU                                                                                                                    tổng

**Chương trình kiểm probe, không chạy trong hệ thống**

  Hàm                         Làm gì                                                                                                             Trả về hoặc ghi ra
  --------------------------- ------------------------------------------------------------------------------------------------------------------ ---------------------------------------
  `self_cgroup`               tìm cgroup id của chính process qua `/proc/self/cgroup`                                                            inode của thư mục cgroup
  `snapshot`                  đọc 6 bộ đếm và cộng các CPU                                                                                       mảng 6 số
  `fixture`                   process con tự đặt bộ lọc seccomp, gọi 20 lần `setns` và 20 lần `seccomp` (bị từ chối), 40 lần `mprotect` (được)   0 khi đúng như dự kiến; một dòng JSON
  `slot`                      ánh xạ `mprotect`, `setns`, `seccomp` vào 3 ô                                                                      0, 1, 2 hoặc −1
  `owned`                     thread hiện tại có thuộc cgroup đang kiểm không                                                                    đúng/sai
  `increment`                 +1 ô của syscall nếu thuộc cgroup đang kiểm                                                                        map `visibility_counts`
  `visibility_enter`          đếm ở `sys_enter`                                                                                                  3 ô đầu
  `visibility_seccomp_exit`   đếm ở `__seccomp_filter` khi syscall bị bỏ qua                                                                     3 ô sau

#### B.11.3 Resolver: `sentinel_pulse/collector/cgroup_resolver.py` (root, trên mỗi node, 15 s/lần) {#b113-resolver-sentinel_pulsecollectorcgroup_resolverpy-root-trên-mỗi-node-15-slần}

    main → refresh
      cri_pods (crictl)         → infer_role, infer_workload_name, workload_revision
      cri_containers (crictl)
      resolve_cgroups           ưu tiên cgroup của container; không có mới lấy cgroup sâu nhất của pod
      atomic_write × 2          /run/sentinel-pulse/allowed-cgroups (loader đọc) và cgroups.json (worker đọc)

**Hàm resolver**

  Hàm                     Làm gì                                                                                                                                                     Trả về hoặc ghi ra
  ----------------------- ---------------------------------------------------------------------------------------------------------------------------------------------------------- ----------------------------------------
  `main`                  đọc tham số, lặp `refresh` mỗi 15 s, hoặc một lần với `--once`                                                                                             ---
  `refresh`               một vòng: pod → container → cgroup → metadata                                                                                                              hai file trong `/run/sentinel-pulse/`
  `infer_role`            đoán vai trò từ tên pod; chỉ là thông tin kèm theo                                                                                                         chuỗi
  `infer_workload_name`   bỏ mã băm của Deployment hoặc số thứ tự của StatefulSet khỏi tên pod                                                                                       tên controller, vd. `payment-service`
  `workload_revision`     phiên bản của workload: nhãn mã băm template, rồi chú thích Strimzi, rồi mã băm podSpec của CNPG                                                           chuỗi; không có thì `unknown`
  `cri_pods`              gọi `crictl pods`, lọc namespace, bỏ pod của loadgen, attack-runner và sentinel-pulse                                                                      danh sách pod
  `cri_containers`        gọi `crictl ps -a`, bỏ container thiếu id hoặc pod UID                                                                                                     danh sách {id container, tên, pod UID}
  `resolve_cgroups`       duyệt cây cgroup v2, khớp pod UID và id container; id cgroup = inode của thư mục. Ưu tiên cgroup của container, không có thì lấy cgroup sâu nhất của pod   cgroup id → metadata
  `atomic_write`          ghi file tạm, fsync, đổi tên, để người đọc không gặp file dở                                                                                               file đích

#### B.11.4 Worker: `sentinel_pulse/pipeline/live_worker.py` {#b114-worker-sentinel_pulsepipelinelive_workerpy}

    run(config)
      check_binding                       kernel, build và proof phải đúng bản đã đăng ký (integrity.sha256_file)
      TokenBranch(...)                    nạp mô hình, kiểm SHA-256; lượt thu normal thì không có
      vòng segment (30 phút hoặc khi lỗi) → khởi động loader
        vòng đọc stdout của loader, gom theo frame tới snapshot_end:
          container_windows               dòng container-window
            container_identity (→ watched.workload_key), full_delta
          MapOverflow.frame               map đầy → báo cửa sổ nhiều gram nhất của frame
          với mỗi token_grams:
            token_capture.token_window    kiểm dòng, gắn danh tính pod (chi tiết: 11.4.1)
              check_grams, check_session, watched.workload_key
            TokenBranch.score             §11.5
            token_decision                dòng token-score
          ghi: decisions.jsonl (bản local ghi trực tiếp cho bridge; bản NFS qua AsyncSink), tokens.jsonl (AsyncSink)
        5 s/lần: AsyncState.put → STATUS.json (atomic_json)
        hết segment → TERMINAL.json có SHA-256 của mọi file

`stopped` bắt SIGTERM/SIGINT; `issue` ghi issues.jsonl. `NullSink` (chỗ ghi rỗng) nay chỉ còn test dùng. `pipeline/async_sink.py`: `AsyncSink.write` chỉ bỏ vào hàng đợi, luồng `AsyncSink._run` ghi và `_drop_cache`; `AsyncState` giữ bản mới nhất, luồng `AsyncState._run` ghi. Nhờ vậy vòng chấm không chờ NFS, trừ khi hàng đợi đầy (200.000 dòng).

##### B.11.4.1 `sentinel_pulse/collector/token_capture.py`: kiểm dòng của loader và gắn danh tính {#b1141-sentinel_pulsecollectortoken_capturepy-kiểm-dòng-của-loader-và-gắn-danh-tính}

Nằm giữa loader và mô hình. Loader chỉ biết cgroup id; mô hình cần biết workload nào. Đây cũng là chỗ duy nhất kiểm nội dung của `token_grams` trước khi nó được chấm hoặc ghi lại để học. File này không chấm điểm và không có ngưỡng.

    live_worker.run, khi nhận snapshot_end:
      MapOverflow.frame(token_drain, các dòng token_grams của frame)    → (chỉ số cửa sổ phải báo, cờ thiếu dữ liệu)
      với mỗi dòng: token_window(row, metadata)
        type và contract đúng? window_end hữu hạn? window ≥ 0?          sai → ValueError
        check_grams(grams, events)                                      sai → ValueError
        check_session(session, session_events, grams)                   khi dòng có thẻ dòng dõi; sai → ValueError
        tổng session_prog == session_events?                            khi dòng có chương trình; sai → ValueError
        metadata[cgroup_id]: ngoài namespace production, hoặc thiếu node, pod UID, container, phiên bản → None
        watched.workload_key(item)                                      "production/payment-service:app"
        → token_window   → TokenBranch.score (§11.5) và tokens.jsonl

Ví dụ một dòng (rút gọn). Mỗi gram là 4 token và số lần; `4294967295` (`NONE`) là ô trống lúc thread mới bắt đầu:

    vào:  {"type":"token_grams","contract":"pulse-token-select1f-v1","cgroup_id":"81234","window":3591200,"window_end":…,
           "events":5,"grams":[[4294967295,A,B,C,1],[A,B,C,D,4]],"session_events":1,"session":[[A,B,C,D,1]],
           "session_prog":[[A,B,C,D,1,mã_băm]]}
    ra:   thêm workload_key, node_name, pod_name, pod_uid, container_name, workload_revision; type = "token_window"

**Hàm của token_capture.py và watched.py**

  Hàm                   Làm gì                                                                                                                                                                                   Trả về hoặc ghi ra
  --------------------- ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- -------------------------------------------------------------
  `check_grams`         mỗi gram đúng 4 token + 1 số đếm \> 0; token trong 32 bit; token cuối không trống; ô trống chỉ ở đầu; tổng số đếm = `events`                                                             không trả gì; sai thì `ValueError`
  `check_session`       phần session phải là tập con của cửa sổ: gram nào cũng có trong `grams` với số đếm không lớn hơn; tổng = `session_events`                                                                không trả gì; sai thì `ValueError`
  `token_window`        chạy các kiểm trên, tra cgroup id trong `cgroups.json`, ghép danh tính. `grams` vẫn là cả cửa sổ; phần native được tính sau bằng `native_part` (§11.5)                                   dict cửa sổ; `None` khi không theo dõi hoặc thiếu danh tính
  `MapOverflow`         biến việc map gram đầy thành cảnh báo, vì lúc đó kernel bỏ gram và mô hình có thể không thấy hành vi. Nhớ giá trị `insert_fail_cumulative` trước đó; mỗi segment tạo một đối tượng mới   `seen`, `pending`
  `MapOverflow.frame`   bộ đếm tăng → chọn cửa sổ có nhiều gram khác nhau nhất của frame (container làm đầy map); frame không có cửa sổ thì chờ frame sau; bộ đếm giảm chỉ đặt lại mốc                           (chỉ số cửa sổ hoặc `None`, cờ thiếu dữ liệu)
  `workload_key`        ghép khoá chọn mô hình                                                                                                                                                                   `namespace/workload:container`

Điều cần biết khi đọc:

- **`ValueError` khác `None`.** `None` là chuyện thường (container không theo dõi), cửa sổ bị bỏ qua. `ValueError` là dữ liệu hỏng: worker ghi issue, bỏ **phần còn lại của frame** và xoá lịch sử bộ đếm. Các cửa sổ đứng trước dòng hỏng trong frame đã được chấm và ghi.
- **Cửa sổ bị chọn vì map đầy chỉ thành cảnh báo khi nó có danh tính và workload có mô hình.** Nếu không, frame vẫn có issue `gram_map_overflow` và cờ `token_incomplete` nhưng không có cảnh báo map đầy.
- Lần đọc đầu của một segment chỉ lấy mốc, nên không báo.
- Lượt thu normal dùng cùng hàm này, không có `TokenBranch`: cửa sổ đi thẳng vào `tokens.jsonl`. Dữ liệu học và dữ liệu chấm vì vậy qua cùng một bộ kiểm.
- Test: `tests/test_token_model.py` (`test_token_window_identity_and_checks`), `tests/test_token_capture.py` (`MapOverflow`).

##### B.11.4.2 Worker, chỗ ghi và tiện ích chung {#b1142-worker-chỗ-ghi-và-tiện-ích-chung}

**Hàm của live_worker.py**

  Hàm                    Làm gì                                                                                                                                                                                                Trả về hoặc ghi ra
  ---------------------- ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- -----------------------------------------------------------------------------------
  `run`                  vòng đời của worker: khoá, kiểm phần đã đăng ký, nạp mô hình, chạy loader theo segment, xử lý từng frame. Nhịp giữa hai frame ngoài 0,35--0,8 s là `cadence_gap`; loader im 30 s thì mở segment mới   `decisions.jsonl`, `tokens.jsonl`, `issues.jsonl`, `STATUS.json`, `TERMINAL.json`
  `run.stopped`          nhận SIGTERM/SIGINT                                                                                                                                                                                   cờ `stop`; worker thoát mã 1 để phân biệt với chạy hết giờ
  `run.issue`            ghi một sự cố và tăng bộ đếm                                                                                                                                                                          `issues.jsonl`
  `check_binding`        kernel, SHA-256 của probe và loader, và kết quả proof phải đúng bản đã đăng ký                                                                                                                        sai thì dừng
  `full_delta`           kiểm một ảnh chụp bộ đếm (tổng, 29 syscall riêng, 64 ô băm khớp nhau) rồi trừ ảnh trước                                                                                                               (số hiện tại, hiệu); hiệu là `None` ở ảnh đầu hoặc khi bộ đếm giảm
  `container_identity`   danh tính container từ metadata                                                                                                                                                                       dict, hoặc `None` khi không theo dõi hay thiếu
  `container_windows`    mỗi container được theo dõi có hiệu hợp lệ cho một dòng; đây là mẫu số replica-giờ, không dùng để báo                                                                                                 dòng `container-window`
  `token_decision`       dựng dòng quyết định từ cửa sổ đã chấm, kèm SHA-256 của mô hình và cấu hình session                                                                                                                   dòng `token-score`
  `NullSink`             chỗ ghi rỗng (`write`, `flush` không làm gì), chỉ test dùng                                                                                                                                           ---

**Hàm của async_sink.py**

  Hàm                       Làm gì                                                                                                 Trả về hoặc ghi ra
  ------------------------- ------------------------------------------------------------------------------------------------------ ---------------------------------
  `AsyncSink`               ghi file trên NFS bằng luồng riêng để vòng chấm không chờ                                              file và `stats`
  `AsyncSink.write`         bỏ dòng vào hàng đợi; đầy (200.000 dòng) thì chờ và đếm `waits`; luồng ghi đã hỏng thì ném `OSError`   hàng đợi
  `AsyncSink.flush`         không làm gì; luồng nền tự flush mỗi 0,5 s                                                             ---
  `AsyncSink.fileno`        mô tả file của file thật                                                                               số
  `AsyncSink._run`          luồng nền: gom tối đa 4.096 dòng một lần rồi ghi                                                       file; lỗi thì lưu ở `error`
  `AsyncSink._drop_cache`   30 s/lần đẩy dữ liệu xuống và bỏ page cache của file                                                   ---
  `AsyncSink.close`         ghi hết hàng đợi, fsync, đóng                                                                          ném lỗi nếu luồng ghi từng hỏng
  `AsyncState`              ghi `STATUS.json` bằng luồng riêng, chỉ giữ bản mới nhất                                               file JSON
  `AsyncState.put`          thay bản đang chờ bằng bản mới                                                                         ---
  `AsyncState._run`         luồng nền: ghi bản đang chờ; lỗi NFS thì bỏ qua, bản sau ghi lại                                       file JSON
  `AsyncState.close`        ghi nốt bản cuối rồi dừng luồng                                                                        ---

**Hàm dùng chung: sentinel_pulse/common.py, sentinel_pulse/integrity.py**

  Hàm                     Làm gì                                                                              Trả về hoặc ghi ra
  ----------------------- ----------------------------------------------------------------------------------- ---------------------------------
  `atomic_json`           ghi JSON qua file tạm, fsync, đổi tên                                               file
  `append_jsonl`          nối một dòng và fsync                                                               file
  `compression_receipt`   biên nhận của file đã bị thay bằng bản nén                                          mục biên nhận, hoặc `None`
  `sealed_path`           file gốc nếu còn, không thì bản `.gz`                                               đường dẫn
  `open_sealed`           mở file segment, tự nhận bản thường hay `.gz`                                       luồng đọc
  `sealed_sha256`         SHA-256 của nội dung gốc, kể cả khi chỉ còn bản nén (kiểm bản nén theo biên nhận)   chuỗi hex
  `sha256_file`           SHA-256 của một file, đọc từng MB                                                   chuỗi hex
  `verify_sha256`         so với giá trị đã ghi                                                               sai thì `ValueError`
  `contained_artifact`    chỉ nhận tên file trơn nằm trong thư mục mô hình                                    đường dẫn; sai thì `ValueError`

#### B.11.5 Mô hình: `sentinel_pulse/detector/token_model.py` {#b115-mô-hình-sentinel_pulsedetectortoken_modelpy}

    Học (offline)
      CountTokenLM.learn_window → strip → learn (→ call_of)     cộng các bảng đếm
      finalize                                                  tính sẵn c(h), T(h) và xác suất biến thể chưa thấy
      save → to_json            load → from_json → finalize

    Chấm một cửa sổ (live)
      TokenBranch.score
        CountTokenLM.window_score(grams)                        điểm cả cửa sổ (token_alert_whole, để so sánh)
          với mỗi gram: −ln prob(strip(gram))
            prob: có trong memo → trả luôn; không thì base (→ call_of) rồi nội suy Witten–Bell k = 1, 2, 3
          trung bình của `top` giá trị cao nhất (t3: top = 3)
        _session_score                                          quyết định thật (S1a + A6)
          native_part(grams, session) → window_score bằng mô hình của workload     > ngưỡng native (đã nhân A6)
          session                     → window_score bằng mô hình session gộp      > ngưỡng session
          báo khi một trong hai vượt; báo vì session → alarm_program: mã băm của chương trình có sự kiện lạ nhất

`has_execve` chỉ `token_branch_fit.py` dùng, không nằm trên đường chấm. `persist`, `mask`, `distinct` là lựa chọn của nghiên cứu, hệ thống không bật. `detector/load_threshold.py` (`snap`, `edges_of`, `bin_of`, `gumbel`, `trimmed_gumbel`, `threshold`, `fit_bins`, `LoadThreshold`) chỉ phục vụ nghiên cứu ngưỡng theo tải.

**Hàm mô hình**

  Hàm                            Làm gì                                                                                                                     Trả về hoặc ghi ra
  ------------------------------ -------------------------------------------------------------------------------------------------------------------------- ----------------------------------------------------------------------------
  `call_of`                      lấy số syscall từ token                                                                                                    `tok >> 23`
  `strip`                        bỏ các ô trống ở đầu gram                                                                                                  tuple 1--4 token
  `CountTokenLM`                 mô hình ngôn ngữ 4-gram: chỉ gồm các bảng đếm                                                                              ---
  `CountTokenLM.learn`           cộng một gram với trọng số: ngữ cảnh 1, 2, 3 token, tên syscall, biến thể của tên, tổng                                    bảng đếm
  `CountTokenLM.learn_window`    gọi `learn` cho mọi gram của cửa sổ                                                                                        bảng đếm
  `CountTokenLM.finalize`        tính sẵn c(h), T(h) và xác suất trung bình của biến thể chưa thấy; xoá memo                                                chính mô hình
  `CountTokenLM.base`            mức nền P(tên) × P(token theo tên), làm mượt cộng ½                                                                        xác suất
  `CountTokenLM.prob`            nội suy Witten--Bell từ mức nền lên ngữ cảnh 1, 2, 3; nhớ tối đa 2 triệu gram                                              xác suất của token cuối
  `CountTokenLM.window_score`    trung bình `top` giá trị −ln p cao nhất, gram thấy c lần chiếm c chỗ                                                       điểm; cửa sổ rỗng cho 0
  `CountTokenLM.to_json`         chuyển bảng đếm thành dict                                                                                                 dict
  `CountTokenLM.from_json`       dựng lại mô hình từ dict rồi `finalize`                                                                                    mô hình
  `CountTokenLM.save`            ghi JSON nén gzip                                                                                                          file `.lm.json.gz`
  `CountTokenLM.load`            đọc file đó                                                                                                                mô hình
  `has_execve`                   cửa sổ có sự kiện `execve` không                                                                                           đúng/sai
  `TokenBranch`                  nạp mọi mô hình và ngưỡng; SHA-256 sai hoặc ngưỡng không hữu hạn thì từ chối chạy (`load` bên trong nạp mô hình session)   ---
  `TokenBranch.score`            chấm một cửa sổ bằng mô hình của workload; có cấu hình session thì chuyển cho `_session_score`                             dict điểm, ngưỡng, có báo không; `None` khi workload không có mô hình
  `TokenBranch._session_score`   quyết định của hệ thống cuối: chấm phần native và phần session riêng, vượt một ngưỡng là báo                               thêm điểm và ngưỡng từng phần, `token_alert_stream`, `token_alert_program`
  `alarm_program`                chương trình có sự kiện session lạ nhất (hoà: số đếm lớn hơn, rồi mã băm nhỏ hơn)                                          mã băm, hoặc `None`
  `native_part`                  cửa sổ trừ phần session, từng gram                                                                                         danh sách gram; số âm thì `ValueError`

**Hàm của load_threshold.py (chỉ nghiên cứu)**

  Hàm                Làm gì                                                                                  Trả về hoặc ghi ra
  ------------------ --------------------------------------------------------------------------------------- ----------------------
  `snap`             luỹ thừa 2 gần nhất                                                                     số ≥ 1
  `edges_of`         biên các khoảng tải theo phân vị số sự kiện, đã làm tròn và bỏ trùng                    danh sách biên
  `bin_of`           khoảng chứa một số sự kiện                                                              chỉ số
  `gumbel`           khớp Gumbel bằng mô-men                                                                 (μ, β)
  `trimmed_gumbel`   như trên sau khi bỏ phần cực đại cao nhất                                               (μ, β)
  `threshold`        phân vị 1 − α của Gumbel                                                                μ − β·ln(−ln(1 − α))
  `fit_bins`         một ngưỡng cho mỗi khoảng tải; khoảng dưới 30 đơn vị dùng ngưỡng chung                  danh sách ngưỡng
  `LoadThreshold`    giữ biên và ngưỡng; gọi với số sự kiện thì trả ngưỡng của khoảng đó; `to_json` để lưu   ngưỡng

#### B.11.6 Cảnh báo: `sentinel_pulse/ops/alert_bridge.py`, `levels.py`, `rca_view.py` (trên .234) {#b116-cảnh-báo-sentinel_pulseopsalert_bridgepy-levelspy-rca_viewpy-trên-234}

    main → Bridge(...), serve(...) (luồng HTTP), push_worker (luồng đẩy), Streams; rồi lặp:
      Streams.drain → Streams.start (ssh, theo dõi decisions.jsonl local của từng worker)
        Bridge.ingest                     mỗi dòng báo
          tree.trigger_kind, tree.identity     sai SHA mô hình hoặc không báo → bỏ
          chưa có đợt mở → đợt mới (id = tree.case_id), Histogram.observe, Bridge.alert → hàng đợi pushes
          Levels.observe_row → Levels.observe  critical? → Bridge.critical_alert → hàng đợi pushes
      Bridge.tick                         im 3 s → đóng đợt; 5 s → làm mới alert; 1 s → attach_cases
        attach_cases → CaseIndex.refresh (→ rca_view.summarize) → alert + triage_alert có thêm chú thích RCA
      Bridge.status → atomic (STATUS.json)
    Streams.stop khi dừng

    push_worker                           POST /api/v2/alerts; được → Bridge.pushed; hỏng → PushQueue.add, backoff, thử lại tới 1 giờ
      PushQueue: load, add, done (→ _write)     hàng đợi trên đĩa, khởi động lại vẫn còn

    serve → Handler
      do_POST /alertmanager         → Bridge.webhook       lần giao đầu của đợt → triggers.jsonl (RCA đọc, §11.7) và deliveries.jsonl
      do_POST /alertmanager/notify  → Bridge.notification  ghi thay cho người nhận
      do_GET  /metrics              → Bridge.metrics → series (→ escape), Histogram.render, rca_health
      do_GET  /cases…               → case_view → rca_view.render_index | filter_rows | case_svg | render_html

Alert dựng từ `labels`, `stream_of`, `iso`, `rca_view.alert_annotations`. `Bridge.log` ghi jsonl, `Bridge.count` đếm, `reply` và `log_message` thuộc HTTP. `rca_view.py`: `summarize` → `signal`, `classify`, `evidence_status`, `_graph_module` (nạp `scripts/analysis/rca_case_graph.py`); `render_html` → `suspect_rows`, `_svg_fit`; `case_svg` → `focus.focus` + Graphviz; `CaseIndex.get`, `recent`, `path` cho trang xem.

**Hàm của alert_bridge.py**

  Hàm                       Làm gì                                                                                                           Trả về hoặc ghi ra
  ------------------------- ---------------------------------------------------------------------------------------------------------------- ----------------------------------------------------------
  `main`                    đọc cấu hình, tạo `Bridge`, mở HTTP, luồng đẩy và các luồng ssh, rồi lặp `drain` và `tick`                       `START.json`, `STATUS.json`
  `Streams`                 một kết nối ssh tới mỗi worker để theo dõi `decisions.jsonl` local                                               ---
  `Streams.start`           mở ssh chạy đoạn `FOLLOWER`: theo segment mới nhất từ cuối file, chỉ in dòng đang báo                            process con; dòng ghi lúc mất kết nối không được đọc lại
  `Streams.drain`           kết nối chết thì mở lại; đọc các dòng có sẵn, kiểm đúng node, chuyển cho `Bridge.ingest`                         đếm `invalid_rows`
  `Streams.stop`            dừng các process ssh                                                                                             ---
  `Bridge`                  trạng thái của bridge: các đợt đang mở, bộ đếm, biểu đồ độ trễ, chỉ mục case                                     ---
  `Bridge.ingest`           nhận một quyết định báo: mở đợt mới hoặc kéo dài đợt của container; xét mức critical                             hàng đợi `pushes`, `episodes.jsonl`
  `Bridge.tick`             đóng đợt im quá 3 s, làm mới alert mỗi 5 s, quét case mỗi 1 s, quên đợt đã đóng quá 1 giờ                        hàng đợi `pushes`
  `Bridge.attach_cases`     case RCA mới của một đợt đã biết: đẩy lại alert có chú thích RCA và đẩy `SentinelPulseTriage`                    `rca.jsonl`
  `Bridge.alert`            dựng alert `SentinelPulseAnomaly`, mức info                                                                      dict cho Alertmanager
  `Bridge.critical_alert`   dựng alert `SentinelPulseCritical`, đẩy thêm bên cạnh alert trên                                                 dict
  `Bridge.triage_alert`     dựng alert định tuyến theo lớp của case                                                                          dict
  `Bridge.labels`           nhãn chung: node, namespace, workload, pod UID, container, đợt                                                   dict
  `Bridge.pushed`           ghi thời điểm đẩy thành công đầu tiên của đợt                                                                    `pushes.jsonl`
  `Bridge.webhook`          Alertmanager gọi vào: ghi lần giao đầu của mỗi (đường, đợt) và độ trễ; lần đầu của đợt thì ghi trigger cho RCA   `deliveries.jsonl`, `triggers.jsonl`
  `Bridge.notification`     nơi nhận của tuyến báo ngay, thay cho một người nhận thật                                                        `notifications.jsonl`
  `Bridge.metrics`          toàn bộ số liệu cho Prometheus                                                                                   văn bản `/metrics`
  `Bridge.status`           tóm tắt trạng thái                                                                                               dict
  `Bridge.log`              nối một dòng vào `<tên>.jsonl`                                                                                   file
  `Bridge.count`            cộng bộ đếm                                                                                                      ---
  `stream_of`               ít nhất nửa số sự kiện của cửa sổ là của session thì `session`; chỉ là nhãn cho người vận hành                   `session`, `native`, `unknown`
  `iso`                     giây Unix → chuỗi ISO UTC                                                                                        chuỗi
  `escape`                  thoát ký tự trong nhãn Prometheus                                                                                chuỗi
  `series`                  một dòng số liệu Prometheus                                                                                      chuỗi
  `Histogram`               biểu đồ độ trễ kiểu Prometheus: `observe` cộng vào các ngăn, `render` in ra                                      các dòng `_bucket`, `_sum`, `_count`
  `rca_health`              đọc `STATUS.json` của RCA thành số liệu, để thấy khi mất bằng chứng                                              các dòng; không đọc được thì rỗng
  `PushQueue`               hàng đợi alert chưa giao, nằm trên đĩa                                                                           `push-queue.jsonl`
  `PushQueue.load`          đọc lại file khi khởi động                                                                                       `pending`
  `PushQueue._write`        nối một bản ghi và fsync                                                                                         file
  `PushQueue.add`           thêm một lần đẩy hỏng                                                                                            id
  `PushQueue.done`          đánh dấu đã giao hoặc bỏ; hết việc thì làm rỗng file                                                             file
  `backoff`                 thời gian chờ lần thử sau: 0,5 s nhân đôi, tối đa 30 s                                                           giây
  `push_worker`             luồng POST alert tới Alertmanager; alert của đợt bị hỏng thì thử lại tới 1 giờ                                   `pushed`, bộ đếm, `issues.jsonl`
  `serve`                   mở máy chủ HTTP nhiều luồng                                                                                      server
  `Handler.do_GET`          `/metrics`, `/healthz`, `/cases…`                                                                                phản hồi HTTP
  `Handler.case_view`       trang case: danh sách, JSON cho Grafana, JSON, Markdown, SVG cả cây hoặc cây rút gọn, HTML                       phản hồi HTTP
  `Handler.do_POST`         chuyển webhook cho `Bridge.webhook` hoặc `Bridge.notification`                                                   200, hoặc 400 khi JSON hỏng
  `Handler.reply`           gửi mã, kiểu nội dung và thân                                                                                    ---
  `Handler.log_message`     tắt log truy cập mặc định                                                                                        ---
  `atomic`                  ghi JSON qua file tạm rồi đổi tên                                                                                file

**Hàm của levels.py**

  Hàm                    Làm gì                                                                                                            Trả về hoặc ghi ra
  ---------------------- ----------------------------------------------------------------------------------------------------------------- --------------------
  `Levels`               nhớ cuối các cửa sổ báo session trong 5 s gần nhất của mỗi container                                              ---
  `Levels.observe`       critical khi báo không phải vì session, hoặc báo session mà container vừa có cửa sổ báo session trong 5 s trước   đúng/sai
  `Levels.observe_row`   lấy các giá trị đó từ dòng `token-score` rồi gọi `observe`                                                        đúng/sai

**Hàm của rca_view.py**

  Hàm                   Làm gì                                                                                       Trả về hoặc ghi ra
  --------------------- -------------------------------------------------------------------------------------------- -----------------------------------------------------------
  `signal`              lấy trigger trong cây của case                                                               dict
  `classify`            lớp của case: có thao tác bảo mật; chỉ là exec probe; nghi phạm đầu là binary mới; còn lại   `security_operation`, `probe_only`, `new_binary`, `other`
  `summarize`           tóm tắt những gì người vận hành cần trước                                                    dict
  `evidence_status`     case thiếu gì: không có nghi phạm, không có sự kiện, chạm giới hạn truy vấn                  `complete` hoặc lý do
  `alert_annotations`   chú thích RCA gắn vào alert                                                                  dict chuỗi
  `CaseIndex`           chỉ mục các case, mỗi file chỉ đọc một lần                                                   ---
  `CaseIndex.refresh`   quét thư mục, đọc file mới hoặc đã đổi, giữ tối đa 2.000 tóm tắt                             tóm tắt của các case mới
  `CaseIndex.get`       tóm tắt của một case                                                                         dict hoặc `None`
  `CaseIndex.recent`    các case gần nhất, mới trước                                                                 danh sách
  `CaseIndex.path`      đường dẫn file của case; id phải đúng 24 ký tự hex                                           đường dẫn hoặc `None`
  `_graph_module`       nạp `scripts/analysis/rca_case_graph.py` một lần                                             module
  `_svg_fit`            cho hình vẽ co theo bề rộng trang                                                            SVG
  `suspect_rows`        gộp nghi phạm theo binary: hạng tốt nhất, các pid, điểm, lý do, lúc bắt đầu                  danh sách
  `case_svg`            vẽ cây bằng Graphviz, có bộ nhớ đệm; `focused` thì chỉ phần quanh nghi phạm đầu              SVG, hoặc `None` khi không có `dot`
  `render_html`         trang của một case, có cảnh báo khi bằng chứng thiếu                                         HTML
  `filter_rows`         lọc theo workload, node, lớp                                                                 danh sách
  `render_index`        trang danh sách case                                                                         HTML

#### B.11.7 RCA: `sentinel_pulse/rca/` (trên .234) {#b117-rca-sentinel_pulserca-trên-234}

    service.main → Service(config): database, baseline_seed.seed, issue, atomic
    Service.run, vòng lặp:
      collect_inventory (60 s, luồng riêng) → kubectl, connect.kubernetes_target_index, triage.probe_entries
      start_stream (mỗi node 2 kênh: policy, lifecycle)
        kubectl exec tetra getevents | python -m sentinel_pulse.rca.event_reader      (reader_config truyền cấu hình)
          event_reader.main → convert → parse → encode
            runtime_events.normalize_runtime_event → integer, text, process, credentials, outcome, connect._socket_address
            ranking.workload_of, tree.event_time
      drain_streams → store_line → store       sự kiện vào vòng đệm trong bộ nhớ; exec vào binaries và exec_log
      tail_alert_triggers (→ read_complete)    dòng mới của triggers.jsonl
        observe_trigger → trigger_kind, identity, case_id
          container còn cool-down (300 s) → follow_up_allowed → _follow_up_verdict (→ execs), audit_follow_up
          → bảng cases, emitted = 0
      recheck_follow_ups                       xét lại sau 2 s các trigger bị từ chối vì chưa thấy exec mới
      emit_cases                               case chờ đủ after_seconds + 2 s:
        lấy sự kiện của container trong [báo − 30 s, báo] → resolve (tên đối tượng Kubernetes)
        runtime_tree.build_runtime_tree → tree.build_tree, proc, object_node
        ranking.rank_suspects → is_container_runtime, is_privilege_drop_at_start (→ _seconds), started, focus.command
                                chương trình của cảnh báo (token_alert_program) đứng đầu
        triage.triage → _execs, iso_seconds    chỉ dán nhãn probe, không bỏ case
        atomic → cases/<id>.json; render_runtime_markdown (→ render_markdown) → .md
      maintenance (5 s)                        dọn vòng đệm 60 s, prune_ring (bỏ sự kiện mạng trước), STATUS.json
      stop_stream                              luồng chết hoặc tới hạn xoay

Đường khác, lượt live hiện tại không dùng vì có `alert_trigger_file`: `drain_decision_streams` (→ `start_decision_stream`, `ingest_decision_line`), `tail_decisions` (→ `initial_offset`). `ingest_event` là cùng đường của `event_reader` trong một process, cho test. Công cụ ngoài dịch vụ: `baseline_seed.py` (`campaign_span`, `build`), `audit_cases.py` (`validate`, `audit`), `connect.py` (`normalize_connect_event`, `_labeled_integer`, `materialize_connect_edges`, `_atomic_new_jsonl`, `_collection`), `ranking.py` (`ground_truth_rank`, `hit_rates`), `focus.py` (`focus` → `reach`).

**Hàm của service.py**

  Hàm                                Làm gì                                                                                                                   Trả về hoặc ghi ra
  ---------------------------------- ------------------------------------------------------------------------------------------------------------------------ ---------------------------------------------------------------------------------------
  `main`                             đọc `--config`, tạo `Service`, chạy                                                                                      ---
  `Service`                          khoá, kiểm cấu hình và SHA-256 mã nguồn, mở CSDL, nạp baseline binary                                                    `START.json`
  `Service.run`                      vòng chính: cập nhật danh sách, giữ các luồng Tetragon, đọc trigger, phát case, bảo trì (`stopped` nhận tín hiệu dừng)   ---
  `Service.count`                    cộng bộ đếm                                                                                                              ---
  `Service.issue`                    ghi sự cố, xoay file ở 4 MB                                                                                              `issues.jsonl`
  `Service.kubectl`                  gọi kubectl lấy JSON, chờ tối đa 5 s                                                                                     dict
  `Service.collect_inventory`        pod Tetragon của mỗi node, pod production kèm exec probe, chỉ mục IP                                                     4 giá trị cho vòng chính
  `Service.start_stream`             mở `kubectl exec tetra getevents` nối với `event_reader`; kênh policy hoặc lifecycle; xoay sau 900 s                     hai process con
  `Service.stop_stream`              dừng hai process đó                                                                                                      ---
  `Service.drain_streams`            đọc các ống có sẵn, mỗi lần tối đa 1 MB; ghi độ trễ của luồng                                                            gọi `store_line`
  `Service.store_line`               tách phần đầu và tài liệu của một dòng                                                                                   gọi `store`
  `Service.store`                    cất sự kiện vào vòng đệm; exec thì thêm vào `binaries` và `exec_log`                                                     CSDL; trả thời điểm sự kiện
  `Service.ingest_event`             cùng đường trong một process, cho test                                                                                   như trên
  `Service.resolve`                  điền tên đối tượng Kubernetes của đích kết nối                                                                           sự kiện
  `Service.tail_alert_triggers`      đọc dòng mới của `triggers.jsonl` từ vị trí đã nhớ                                                                       gọi `observe_trigger`
  `Service.observe_trigger`          kiểm trigger; container còn cool-down thì xét case tiếp nối hoặc gộp; còn lại mở case                                    bảng `cases` (chưa phát)
  `Service.follow_up_allowed`        trong cool-down có được mở case tiếp nối không; bị từ chối vì chưa thấy exec mới thì hẹn xét lại                         đúng/sai
  `Service._follow_up_verdict`       phán quyết và lý do; `execs` lấy các binary đã chạy trong một khoảng                                                     `allowed`, `too_soon` (\< 10 s), `cap` (5), `warming_up`, `no_exec`, `binary_not_new`
  `Service.recheck_follow_ups`       xét lại một lần các trigger đã hẹn (2 s)                                                                                 gọi `observe_trigger`
  `Service.audit_follow_up`          ghi lại phán quyết và exec mới nhất lúc đó                                                                               `follow_up_audit.jsonl`
  `Service.emit_cases`               mỗi lượt tối đa 20 case đã đủ giờ: lấy sự kiện, dựng cây, xếp hạng (20 nghi phạm), dán nhãn, ghi                         `cases/<id>.json`, `.md`
  `Service.maintenance`              xoá sự kiện cũ, `exec_log` quá 900 s, case quá giới hạn; vòng đệm quá lớn thì cắt                                        `STATUS.json`
  `Service.start_decision_stream`    (không dùng ở lượt live hiện tại) theo dõi quyết định của worker qua ssh                                                 process con
  `Service.ingest_decision_line`     (không dùng) một dòng quyết định → `observe_trigger`                                                                     ---
  `Service.drain_decision_streams`   (không dùng) đọc các luồng đó                                                                                            ---
  `Service.tail_decisions`           (không dùng) đọc `decisions.jsonl` trên NFS                                                                              ---
  `atomic`                           ghi JSON qua file tạm                                                                                                    file
  `database`                         mở SQLite: vòng đệm sự kiện trong bộ nhớ; cases, binaries, exec_log trên đĩa                                             kết nối
  `prune_ring`                       bỏ bớt sự kiện khi quá giới hạn: sự kiện mạng cũ trước                                                                   số bị bỏ theo nhóm
  `read_complete`                    đọc các dòng đã trọn từ một vị trí                                                                                       dòng và vị trí mới
  `initial_offset`                   vị trí sau dòng trọn cuối cùng của file                                                                                  số byte
  `reader_config`                    phần cấu hình gửi cho `event_reader`                                                                                     dict

**Hàm của event_reader.py**

  Hàm         Làm gì                                                                                                         Trả về hoặc ghi ra
  ----------- -------------------------------------------------------------------------------------------------------------- -------------------------------------------------
  `main`      đọc JSON của tetra từ stdin, xử lý từng khối, ghi stdout; bản ghi quá 2 MB thì thoát để service mở lại luồng   dòng rút gọn
  `convert`   một dòng tetra → một dòng rút gọn; lỗi thì thành bộ đếm                                                        bytes
  `parse`     kiểm node, chuẩn hoá, chỉ giữ namespace production và sự kiện đủ danh tính                                     (phần đầu, tài liệu), bộ đếm, sự cố hoặc `None`
  `encode`    ghép phần đầu, tab, tài liệu                                                                                   bytes

**Hàm của runtime_events.py**

  Hàm                         Làm gì                                                                    Trả về hoặc ghi ra
  --------------------------- ------------------------------------------------------------------------- ---------------------------------------------------------
  `normalize_runtime_event`   một sự kiện Tetragon → dạng gọn; không giữ argv, nội dung file hay mạng   dict hoặc `None`
  `integer`                   giá trị số của một tham số                                                số hoặc `None`
  `text`                      chuỗi cắt ở 1.024 ký tự                                                   chuỗi hoặc `None`
  `credentials`               chỉ uid, gid và tên capability                                            dict
  `process`                   danh tính process, pod, container                                         dict
  `outcome`                   kết quả của syscall từ giá trị trả về                                     `success`, `failure`, `in_progress`, `unknown` và errno

**Hàm của tree.py và runtime_tree.py**

  Hàm                                Làm gì                                                                                                                                Trả về hoặc ghi ra
  ---------------------------------- ------------------------------------------------------------------------------------------------------------------------------------- ---------------------------------------
  `event_time`                       chuỗi ISO hoặc số → giây Unix                                                                                                         số; sai thì `ValueError`
  `trigger_kind`                     dòng này có phải cảnh báo của đúng mô hình đã đăng ký không                                                                           `candidate_alert_preview` hoặc `None`
  `identity`                         khoá container                                                                                                                        (node, pod UID, container)
  `case_id`                          băm các trường định danh của dòng báo; cũng là id đợt ở bridge                                                                        24 ký tự hex
  `build_tree`                       cây gốc: tín hiệu → container → process → connect → đích; chỉ ghép khi khớp đúng danh tính và thời gian, không bao giờ chỉ theo PID   dict cây
  `render_markdown`                  phần đầu của bản Markdown                                                                                                             chuỗi
  `build_runtime_tree`               thêm fork, exec, file, credential, namespace, mount, ptrace, luồng mạng; quá giới hạn thì giữ bằng chứng bảo mật trước                dict cây
  `build_runtime_tree.proc`          thêm hoặc bổ sung nút process theo `exec_id`                                                                                          id nút
  `build_runtime_tree.object_node`   thêm nút đối tượng, phạm vi trong container                                                                                           id nút
  `render_runtime_markdown`          Markdown đầy đủ: sự kiện, 5 nghi phạm đầu, đích mạng                                                                                  chuỗi

**Hàm của ranking.py, focus.py, triage.py**

  Hàm                            Làm gì                                                                                                                      Trả về hoặc ghi ra
  ------------------------------ --------------------------------------------------------------------------------------------------------------------------- --------------------------------
  `rank_suspects`                cho điểm mỗi process theo lý do, sắp giảm dần, hoà thì process mới chạy hơn đứng trước; chương trình của cảnh báo lên đầu   danh sách có hạng
  `is_privilege_drop_at_start`   gọi setuid/setgid về id khác 0 trong 1 s đầu, tức hạ quyền lúc khởi động; không tính điểm                                   đúng/sai
  `is_container_runtime`         binary là shim, runc, crun, conmon thì không phải nghi phạm                                                                 đúng/sai
  `workload_of`                  tên pod → khoá workload của Pulse                                                                                           `namespace/workload:container`
  `started`                      lúc process bắt đầu; không biết thì xếp cuối                                                                                giây
  `_seconds`                     chuỗi ISO có phần nano giây → giây                                                                                          số hoặc `None`
  `ground_truth_rank`            hạng của process đã biết là tấn công; dùng để đánh giá                                                                      số hoặc `None`
  `hit_rates`                    tỉ lệ nằm trong hạng 1, 3, 5                                                                                                dict
  `command`                      tên lệnh 15 ký tự như loader in ra                                                                                          chuỗi
  `focus`                        cắt cây còn phần quanh nghi phạm đầu: tổ tiên, con cháu, sự kiện, đối tượng                                                 dict cây
  `focus.reach`                  mọi nút tới được theo một chiều                                                                                             tập id
  `triage`                       mọi exec của case có phải exec probe không                                                                                  nhãn, không bỏ case
  `probe_entries`                tên lệnh của các exec probe trong pod spec                                                                                  container → tập tên
  `_execs`                       liệt kê các exec trong cây                                                                                                  (thời điểm, process)
  `iso_seconds`                  chuỗi ISO → giây                                                                                                            số

**Hàm của connect.py, baseline_seed.py, audit_cases.py**

  Hàm                           Làm gì                                                                             Trả về hoặc ghi ra
  ----------------------------- ---------------------------------------------------------------------------------- --------------------
  `_socket_address`             địa chỉ, cổng, họ địa chỉ từ mọi dạng tham số của Tetragon                         bộ ba
  `_labeled_integer`            tham số số theo nhãn                                                               số hoặc `None`
  `kubernetes_target_index`     IP → Pod, Service, Endpoint; IP của host thì là Node vì không phân biệt được pod   dict
  `normalize_connect_event`     một sự kiện connect → một cạnh                                                     dict hoặc `None`
  `materialize_connect_edges`   công cụ: file sự kiện → file cạnh (`edges` sinh từng cạnh)                         JSONL
  `_atomic_new_jsonl`           ghi file mới, không bao giờ ghi đè                                                 số dòng, SHA-256
  `_collection`                 đọc một danh sách Kubernetes từ file                                               dict
  `campaign_span`               khoảng thời gian của một campaign, nới 60 s                                        (đầu, cuối)
  `build`                       binary mỗi workload đã chạy, thấy lần đầu ngoài campaign                           workload → binary
  `seed`                        đưa chúng vào CSDL của lượt mới như đã biết từ trước                               số dòng thêm
  `validate`                    lỗi cấu trúc của một case                                                          danh sách lỗi
  `audit`                       kiểm mọi case còn giữ (`percentile` nội suy phân vị độ trễ)                        báo cáo

#### B.11.8 Dựng và chạy một lượt: `scripts/launch_run.sh` {#b118-dựng-và-chạy-một-lượt-scriptslaunch_runsh}

    plan    → pipeline/plan_run.plan
                biên dịch fixture; pinned (SHA-256 mô hình)
                trial_schedule; rehearsal_schedule khi REHEARSAL=1; number đọc tham số số
                traffic_schedule → traffic_profile.diurnal_schedule (→ day_phases) | sale_schedule
                → CONFIG.json, chỉ đọc
    workers → pipeline/install_services.install(role=worker)            unit systemd → live_worker.run
    rca     → wait_for_workers, ghi config RCA                          → rca/service.py
    bridge  → scripts/alert_bridge.sh                                   → ops/alert_bridge.py
    master  → install(role=traffic) → pipeline/traffic.run              mỗi đoạn gọi testbed/traffic/set_aims_traffic_regime.sh
              install(role=campaign) → attack/campaign.run              §11.9

`traffic_profile.coverage` (giây của mỗi chế độ) chỉ test dùng. Dùng chung: `sentinel_pulse/common.py` (`atomic_json`, `append_jsonl`; `sealed_path`, `open_sealed`, `sealed_sha256`, `compression_receipt` đọc segment đã nén) và `integrity.py` (`sha256_file`, `verify_sha256`, `contained_artifact`).

**Hàm của plan_run.py và install_services.py**

  Hàm                    Làm gì                                                                                                       Trả về hoặc ghi ra
  ---------------------- ------------------------------------------------------------------------------------------------------------ -----------------------
  `plan`                 dựng thư mục lượt chạy: biên dịch fixture, ghim SHA-256 mô hình, probe, policy, lập lịch trial và lịch tải   `CONFIG.json` chỉ đọc
  `trial_schedule`       workload × kịch bản × tốc độ, thêm trial pha loãng và bật--tắt, seed cố định                                 danh sách trial
  `rehearsal_schedule`   mỗi loại trial một lần trên sáu workload đặc biệt                                                            danh sách trial
  `traffic_schedule`     theo giờ trong ngày, ngày sale, hoặc năm chế độ hai vòng rồi steady                                          danh sách đoạn
  `pinned`               đường dẫn và SHA-256                                                                                         dict
  `number`               `6` → 6, `0.5` → 0,5                                                                                         số
  `install`              cần root; ghi cấu hình worker và unit systemd, không ghi đè. Worker 3 core/3 GB, unit khác 2 core/4 GB       unit systemd

**Hàm của traffic.py và traffic_profile.py**

  Hàm                  Làm gì                                                                      Trả về hoặc ghi ra
  -------------------- --------------------------------------------------------------------------- --------------------
  `run`                đặt chế độ tải của từng đoạn đúng giờ; đoạn lỡ thì ghi lại, không chạy bù   `PHASES.jsonl`
  `day_phases`         các đoạn tải của một ngày, lệch ngẫu nhiên ±10 phút                         danh sách đoạn
  `diurnal_schedule`   ghép các ngày cho hết lượt chạy                                             danh sách đoạn
  `sale_schedule`      ngày sale có các đợt burst 10--15 phút                                      danh sách đoạn
  `coverage`           số giây của mỗi chế độ                                                      dict

#### B.11.9 Campaign: `sentinel_pulse/attack/` {#b119-campaign-sentinel_pulseattack}

    campaign.run
      kiểm SHA-256 của fixture và policy → chờ attack_not_before → với mỗi cặp trong lịch:
        chờ worker còn cập nhật → ghi ATTEMPTS.jsonl trước (cặp bị ngắt thì ghi unknown, không chạy lại)
        one_pair
          cluster.select_target → ready_pods, select_cgroup;   target_identity, attacker_identity
          control 17 s
          targets.py stage → target (kiểm bằng crictl)          chép binary vào container (binary_path_for_controller, benign_path_for)
          theo step_order: admin_step, benign_step, attack_step, lotl_step, eventgen_step (→ eventgen_outcome)
            attack_step → tetragon_evidence.find_execve_kprobe_event (→ timestamp)     thời điểm exec trong kernel
          targets.py cleanup                                    luôn chạy
        summarize → STATUS.json

`Runtime` (`run`, `kubectl_json`, `remote_sudo`) và lớp con `PreviewRuntime` là lớp gọi kubectl và ssh. `find_exec_event` (→ `_candidate`) tìm sự kiện exec kiểu `process_exec`; `one_pair` không dùng.

**Hàm của campaign.py**

  Hàm                        Làm gì                                                                                                                 Trả về hoặc ghi ra
  -------------------------- ---------------------------------------------------------------------------------------------------------------------- ------------------------------------------------------------------
  `run`                      kiểm SHA-256, chờ hết đoạn normal đầu lượt, chạy lần lượt các trial; trial bị ngắt thì ghi unknown và không chạy lại   `ATTEMPTS.jsonl`, `RESULTS.json`, `STATUS.json`, `TERMINAL.json`
  `one_pair`                 một trial đầy đủ: chọn container, control 17 s, đặt binary, các bước, luôn dọn ở cuối                                  `INTERVALS.jsonl`, `trials/NNNN/`
  `target_identity`          danh tính đầy đủ của container được nhắm; pod đổi giữa chừng thì dừng                                                  dict
  `attacker_identity`        trial chẵn dùng token ServiceAccount bị lộ (nếu lượt có đăng ký), trial lẻ dùng người vận hành                         (nhãn, lệnh kubectl)
  `step_order`               thứ tự các bước; xáo theo seed nếu đăng ký, nên chạy lại cho đúng thứ tự                                               danh sách
  `one_pair.admin_step`      một lệnh quản trị thật của image                                                                                       `ADMIN.json`
  `one_pair.benign_step`     binary vô hại 15 s qua cùng đường exec                                                                                 `benign.stderr`
  `one_pair.attack_step`     chạy fixture tấn công 15 s, đồng thời thu sự kiện exec của Tetragon                                                    `kernel.jsonl`, `KERNEL_EVENT.json`
  `one_pair.lotl_step`       tấn công chỉ bằng công cụ sẵn có của image                                                                             `LOTL.json`
  `one_pair.eventgen_step`   một hành động của Falco event-generator; không đặt được binary thì bỏ bước này                                         `EVENTGEN.json`, `EVENTGEN.jsonl`
  `eventgen_outcome`         đọc stderr của event-generator                                                                                         `executed`, `error`, `skipped`, `unknown`
  `summarize`                đếm bước tấn công, bước có mốc kernel, sự cố hạ tầng                                                                   dict cho `STATUS.json`
  `PreviewRuntime`           như `Runtime`, `remote_sudo` dùng file known_hosts cố định                                                             ---

**Hàm của cluster.py, targets.py, tetragon_evidence.py**

  Hàm                            Làm gì                                                                                                Trả về hoặc ghi ra
  ------------------------------ ----------------------------------------------------------------------------------------------------- ----------------------------------------------------------
  `select_target`                container đúng controller, tên và cgroup; xoay vòng theo chỉ số trial, không nhìn kết quả phát hiện   (pod, worker, container, cgroup)
  `ready_pods`                   pod Running, mọi container sẵn sàng                                                                   danh sách đã sắp
  `select_cgroup`                cgroup sâu nhất của container; hai cgroup cùng độ sâu thì lỗi                                         (cgroup id, metadata)
  `binary_path_for_controller`   đường dẫn ghi được của image đó                                                                       đường dẫn
  `benign_path_for`              đường dẫn của binary vô hại, cạnh binary tấn công                                                     đường dẫn
  `Runtime`                      `run` gọi lệnh, `kubectl_json` lấy JSON, `remote_sudo` chạy lệnh root qua ssh (mật khẩu qua stdin)    kết quả lệnh
  `target`                       `crictl inspect` phải khớp namespace, pod UID, tên và đang chạy                                       pid của container
  `targets.main`                 `stage`: chép binary vào container và kiểm SHA-256; `cleanup`: gỡ, từ chối nếu file đã đổi            file trong container
  `find_execve_kprobe_event`     đúng một sự kiện `execve` của binary tấn công, đúng node và container, trong 10 s                     mốc kernel để đo độ trễ; không đúng một thì `ValueError`
  `find_exec_event`              như trên nhưng từ `process_exec`; `one_pair` không dùng                                               như trên
  `_candidate`                   kiểm một bản ghi `process_exec` (binary, pod, tham số, thời gian)                                     dict hoặc `None`
  `timestamp`                    RFC 3339 có nano giây → giây                                                                          số

#### B.11.10 Học mô hình và chấm offline {#b1110-học-mô-hình-và-chấm-offline}

    scripts/fit_final_models.sh
      token_branch_fit.main
        trial_spans: khoảng trial phải bỏ của lượt có campaign
        split (→ part_of, by_program)      tokens.jsonl → một file cho mỗi workload, bỏ khoảng có trial
        fit_crossfit (mỗi workload) → crossfit_one
          fold_of: đoạn 30 phút chia vòng cho 5 fold; mỗi fold được chấm bằng mô hình học từ 4 fold kia; cực đại mỗi khối 60 s
          trimmed_gumbel → threshold → ngưỡng;  mô hình cuối học trên mọi cửa sổ → MODELS.json, FIT.json
      improvement_round2.a6                             hệ số α′ của từng workload
      session_branch_config.build                       SESSION-S1a-A6.json

    LID-DS: sentinel_pulse/lidds/
      recordings.recording                              một bản ghi zip → metadata + dòng syscall
      signals: window_end, open_path (→ normal_path), error_of, byte_count, bucket
      lidds2019.build_release → build_scenario → parse_runs, splits, to_2021 (→ clock_ns), inner_zip
      cbds.build_archive → release_recordings, normal_split, main_container, DockerSysdig (digest), sha256, inner_zip
      rồi lidds_token_crossfit.evaluate → build, windows, fold_of;  lidds_scoring.score → rows, metrics

    Sau một lượt: scripts/analyze_live_run.sh → live_results.analyse
      load_trials, read_decisions → trial_table, trial_metrics; episodes_per_workload, burden

**Hàm của token_branch_fit.py**

  Hàm                    Làm gì                                                                                                            Trả về hoặc ghi ra
  ---------------------- ----------------------------------------------------------------------------------------------------------------- ------------------------------------
  `trial_spans`          khoảng phải bỏ quanh mỗi bước của campaign: từ 5 s trước tới 25 s sau lúc bắt đầu                                 container → các khoảng
  `split`                đọc mỗi lượt thu một lần, tách cửa sổ theo workload (hoặc gộp, hoặc theo chương trình)                            workload → file tạm
  `part_of`              phần cả cửa sổ, session hoặc native                                                                               danh sách gram; rỗng thì `None`
  `by_program`           phần session theo từng chương trình                                                                               mã băm → gram
  `crossfit_span`        nới khoảng cross-fit để gồm normal bổ sung                                                                        hai khoảng
  `fold_of`              số thứ tự đoạn 30 phút, lấy dư cho số fold                                                                        fold
  `crossfit_one`         chấm mỗi fold bằng mô hình học từ các fold kia, lấy cực đại mỗi container mỗi 60 s; rồi học lại trên mọi cửa sổ   (mô hình cuối, cực đại, số cửa sổ)
  `fit_crossfit`         một workload trọn vẹn: cross-fit, Gumbel, ngưỡng, lưu mô hình                                                     dòng `FIT.json`, mục `MODELS.json`
  `trimmed_gumbel`       khớp Gumbel sau khi bỏ phần cực đại cao nhất (t3: 0,5 %)                                                          (μ, β)
  `sha`                  SHA-256 của file                                                                                                  chuỗi hex
  `_open`                mở file tạm, `.gz` nếu cần                                                                                        luồng
  `_part`                tên file tạm của một fold                                                                                         đường dẫn
  `merge_models`         (cũ) cộng mô hình mọi workload                                                                                    mô hình
  `fit_pool_threshold`   (cũ) ngưỡng của mô hình gộp, cho gate đã loại                                                                     kết quả khớp
  `fit_one`              (cũ) học trên đoạn training, ngưỡng trên đoạn validation                                                          như `fit_crossfit`

**Hàm của improvement_round2.py và session_branch_config.py**

  Hàm                             Làm gì                                                                                                                   Trả về hoặc ghi ra
  ------------------------------- ------------------------------------------------------------------------------------------------------------------------ --------------------------------
  `a6`                            tỉ lệ khối giữ ra vượt ngưỡng của mỗi workload; hệ số = min(1, tỉ lệ gộp / tỉ lệ workload), nên chỉ siết chứ không nới   `a6.json`
  `session_branch_config.build`   ngưỡng native ở α nhánh × hệ số A6, và đúng một mô hình session gộp                                                      nội dung `SESSION-S1a-A6.json`

**Hàm của sentinel_pulse/lidds/**

  Hàm                     Làm gì                                                                                 Trả về hoặc ghi ra
  ----------------------- -------------------------------------------------------------------------------------- ----------------------------
  `recording`             đọc một bản ghi zip                                                                    (metadata, dòng syscall)
  `window_end`            cuối cửa sổ 0,5 s của một thời điểm                                                    giây
  `normal_path`           chuẩn hoá đường dẫn                                                                    chuỗi
  `open_path`             chế độ mở và đường dẫn của một lần mở file                                             (chế độ, đường dẫn)
  `error_of`              mã lỗi trong dòng trả về                                                               tên lỗi hoặc không có
  `byte_count`            số byte đọc/ghi được                                                                   số hoặc `None`
  `bucket`                nhóm log2 chặn ở 15, như `pulse_tok_log2`                                              số
  `parse_runs`            đọc `runs.csv` của một kịch bản: tên bản ghi, có tấn công không, các mốc giây          danh sách theo thứ tự file
  `splits`                chia 200 training, 50 validation, còn lại test                                         bản ghi → phần
  `clock_ns`              giờ dạng chữ → ns                                                                      số
  `to_2021`               đổi dòng 2019 sang định dạng 2021, xử lý lúc qua nửa đêm, đếm dòng hỏng                các dòng
  `lidds2019.inner_zip`   đóng một bản ghi theo cấu trúc 2021                                                    bytes
  `build_scenario`        đọc hai lượt theo dòng chảy để dựng archive của một kịch bản                           zip
  `build_release`         làm cho mọi kịch bản                                                                   archive
  `release_recordings`    tên các bản ghi trong bản phát hành CB-DS                                              (nhóm, số) → file
  `normal_split`          chia normal có seed: 210 training, 60 validation, còn lại test                         bản ghi → phần
  `main_container`        giữ container có nhiều sự kiện nhất                                                    (dòng, số đếm, id)
  `cbds.inner_zip`        đóng một bản ghi theo cấu trúc LID-DS 2021                                             bytes
  `DockerSysdig`          giải mã `.scap` bằng sysdig trong container không có mạng; `digest` trả mã của image   các dòng
  `build_archive`         CB-DS → archive theo cấu trúc 2021 (`decode` xử lý một lô)                             zip và `SUMMARY.json`
  `sha256`                SHA-256 của file                                                                       chuỗi hex

**Hàm của lidds_token_crossfit.py và lidds_scoring.py**

  Hàm                              Làm gì                                                                       Trả về hoặc ghi ra
  -------------------------------- ---------------------------------------------------------------------------- ------------------------------
  `evaluate`                       chấm training và validation bằng cross-fit, chấm test bằng mô hình học hết   điểm từng cửa sổ, metadata
  `WeightedLM`                     mô hình học từ số đếm gram (`learn_counts`), kết quả như học từng lần        ---
  `lidds_token_crossfit.build`     mô hình từ mọi bản ghi trừ fold đang chấm                                    mô hình
  `lidds_token_crossfit.fold_of`   fold theo SHA-256 của tên bản ghi                                            fold
  `windows`                        bản ghi → 4-gram theo cửa sổ, cùng token như probe                           cửa sổ → gram
  `split_recordings`               chỉ đọc bản ghi của các phần được hỏi                                        (phần, tên, bytes)
  `normal_dev`                     30 % bản ghi normal dành cho development, seed cố định                       tập tên
  `part_filter`                    chọn bản ghi development hoặc official; phần kia không được chấm             hàm lọc
  `rows`                           mỗi bản ghi: có phát hiện, độ trễ, có báo nhầm                               dict
  `score`                          chấm mọi kịch bản                                                            (kết quả gộp, từng kịch bản)
  `metrics`                        recall, tỉ lệ báo nhầm, precision, độ trễ, kèm khoảng Wilson                 dict
  `wilson`                         khoảng tin cậy 95 % của một tỉ lệ                                            \[thấp, cao\]
  `lidds_scoring.threshold`        ngưỡng Gumbel ở mức α (cùng công thức với `load_threshold.threshold`)        số
  `write_once`                     ghi kết quả, từ chối ghi đè                                                  file
  `load`                           đọc JSON nén                                                                 dict

**Hàm của live_results.py**

  Hàm                       Làm gì                                                                                                         Trả về hoặc ghi ra
  ------------------------- -------------------------------------------------------------------------------------------------------------- ------------------------------------------
  `analyse`                 ghép tất cả thành báo cáo của một lượt live                                                                    dict, rồi JSON
  `load_trials`             đọc `INTERVALS.jsonl` và mốc kernel; bỏ lệnh quản trị image không có và hành động event-generator không chạy   danh sách trial
  `admin_failed`            lệnh quản trị có chạy được không                                                                               đúng/sai
  `read_decisions`          đọc mọi `decisions.jsonl` một lượt                                                                             thời điểm báo, replica-giây, độ trễ chấm
  `arms_of`                 một dòng quyết định tính là báo của những arm nào                                                              tuple
  `in_spans`                thời điểm có nằm trong khoảng bị loại không                                                                    đúng/sai
  `first_alarm`             cảnh báo sớm nhất trong 15 s từ lúc trial bắt đầu                                                              thời điểm hoặc `None`
  `trial_table`             làm việc đó cho mọi arm và trial                                                                               bảng
  `trial_metrics`           recall, control, precision, độ trễ của một tập trial                                                           dict
  `rate_row`                số trúng, tổng, tỉ lệ, khoảng tin cậy                                                                          dict
  `by_field`                recall theo tốc độ, kịch bản hoặc lệnh                                                                         dict
  `episodes_per_workload`   gộp cửa sổ báo cách nhau dưới 15 s thành đợt, chỉ trên normal                                                  workload → số đợt
  `burden`                  đợt trên replica-giờ, bootstrap theo workload                                                                  dict
  `quantiles`               p50, p95, p99, max                                                                                             dict
  `expectations`            so với bốn kỳ vọng đã đăng ký                                                                                  đúng/sai từng mục
  `worker_report`           issue, segment, số cửa sổ của mỗi worker                                                                       dict
  `drop_stalled`            bỏ cặp trùng khoảng hạ tầng bị đứng                                                                            trial còn lại, cặp bị bỏ

------------------------------------------------------------------------

### B.12 Script chưa nhắc ở trên {#b12-script-chưa-nhắc-ở-trên}

  Nhóm                                                                            Script
  ------------------------------------------------------------------------------- --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
  Luật exec không cần mô hình (có bảng trong đồ án)                               `scripts/analysis/exec_rule_baseline.py`
  Tấn công chậm và thống kê cộng dồn 30 giây (offline, không có trong hệ thống)   `lidds_slow_attack.py`, `lidds_slow_defence.py`, `lidds_slow_units.py`, `slow_defence_burden.py`, `slow_units_burden.py`
  Hai mức cảnh báo: bản live có bằng bản offline không                            `levels_check.py`
  Đang tạm dừng                                                                   `lidds_baselines.py`, `falco_comparison.py`
  Nghiên cứu trước, không có trong hệ thống                                       `burst_round.py`, `fit_regime_exceedance.py`, `lidds_token_rate.py`, `load_threshold_study.py`, `model_aging.py`, `rule_e_benefit.py`, `rule_intent.py`, `session_model.py`
  Vẽ một case RCA                                                                 `rca_case_graph.py`
  Chạy LID-DS trên .234                                                           `scripts/lidds_fetch.py`, `lidds2019_amendment1_run.sh`, `lidds2019_dev_run.sh`, `lidds2019_token_run.sh`, `lidds_token_crossfit_run.sh`, `lidds_token_study_run.sh`
  Phụ trợ lượt live                                                               `routine_operations.py`, `k8s_events_record.py`, `b3_audit_tail.sh`, `map_overflow_test.py`, `compress_raw_frames.py`, `tetra_orphan_reaper.sh`, `grafana_rca_setup.sh`, `sync_cluster_checkouts.sh`, `ssh_lab.py`
  Tài liệu tham khảo                                                              `fetch_references.py`, `scripts/audit/literature_numbers.py`


# Phần V. Cụm, lệnh và dữ liệu {#phần-v-cụm-lệnh-và-dữ-liệu}

## 11. Cụm hiện tại và công nghệ chạy AIMS {#11-cụm-hiện-tại-và-công-nghệ-chạy-aims}

### 11.1 Hạ tầng {#111-hạ-tầng}

Một host ESXi 256 GB RAM, quản lý bằng vCenter; vào lab qua VPN. Cụm dựng lại ngày 05--06/12/2026 bằng kubeadm: một control-plane và ba worker. Đây **không** phải cụm HA, vì chỉ có một control-plane.

  Node                           IP            Vai trò                                       Hệ điều hành / kernel               Tài nguyên cấp phát được
  ------------------------------ ------------- --------------------------------------------- ----------------------------------- --------------------------
  `master`                       10.1.16.234   control-plane, etcd; nơi chạy lệnh quản trị   Ubuntu 26.04.1 / 7.0.0-44-generic   16 CPU, 31,7 GB RAM
  `worker1`                      10.1.16.235   worker                                        Ubuntu 26.04.1 / 7.0.0-44-generic   16 CPU, 31,7 GB RAM
  `worker2`                      10.1.16.236   worker                                        Ubuntu 26.04.1 / 7.0.0-44-generic   16 CPU, 31,7 GB RAM
  `worker3`                      10.1.16.237   worker                                        Ubuntu 26.04.1 / 7.0.0-44-generic   16 CPU, 31,7 GB RAM
  `k8s-nfs` (hostname `tndat`)   10.1.16.233   NFS server, export `/srv/nfs` (685 GB)                                            

- Kubernetes v1.37.3, containerd 2.2.2. Người dùng lab là `dat`.

- **Lưu trữ:** mọi PVC nằm trên NFS `.233`, qua NFS CSI driver và StorageClass mặc định `nfs-aims`:

  - thư mục con `aims/<namespace>/<pvc>`;
  - `mountPermissions 0777`, reclaim `Retain`.

  Đây là một NFS server đơn, không phải lưu trữ HA. Cụm cũ dùng Longhorn.

- **Dữ liệu cũ của Pulse** vẫn nằm ở `/srv/nfs/sentinel-pulse` trên cùng NFS. Không xoá và không dời thư mục đó.

### 11.2 Ứng dụng AIMS {#112-ứng-dụng-aims}

AIMS (An Internet Media Store) là cửa hàng bán sách, CD, DVD và báo, do nhóm môn ISD.20252-18 (HUST) xây dựng.

- Nguồn: `https://github.com/tndat-dev/An-Internet-Media-Store`; bản dùng để dựng lại là commit `4b79184`, clone tại `/home/dat/An-Internet-Media-Store` trên master.
- Kiến trúc và lý do chọn công nghệ: `AIMS_KUBERNETES_DEPLOYMENT_REPORT.md` trong repo đó.

  Service                           Trách nhiệm                                Dữ liệu chính       Bất đồng bộ
  --------------------------------- ------------------------------------------ ------------------- ---------------------------------------
  `api-gateway`                     Điểm vào API, routing                      Redis               Kafka
  `auth-service`                    Đăng nhập, phân quyền, OIDC với Keycloak   PostgreSQL          Kafka audit
  `catalog-service`                 Sản phẩm, metadata media                   PostgreSQL          Kafka
  `cart-service`                    Giỏ hàng                                   Redis, PostgreSQL   Kafka
  `order-service`                   Vòng đời đơn hàng                          PostgreSQL          Kafka
  `payment-service`                 Điều phối thanh toán (PayPal, VietQR)      PostgreSQL          Kafka → RabbitMQ `payment.tasks`
  `inventory-service`               Tồn kho, giữ hàng                          PostgreSQL          Kafka
  `notification-service`            Email, thông báo                           PostgreSQL          Kafka → RabbitMQ `notification.tasks`
  `search-recommendation-service`   Tìm kiếm, gợi ý                            PostgreSQL          Kafka
  `security-telemetry-service`      Audit, đặc trưng bất thường                OpenSearch, Kafka   Topic `aims.security.telemetry.v1`

- Frontend Next.js; 10 microservice. Image `ghcr.io/tndat-dev/aims-*` ghim theo digest, ký bằng Cosign.
- Dữ liệu:
  - PostgreSQL (CloudNativePG, 3 instance), khôi phục từ dump ngày 04/12 (46 bảng);
  - Redis (3 replica, 3 Sentinel);
  - Kafka KRaft (3 broker/controller, qua Strimzi);
  - RabbitMQ (3 node);
  - OpenSearch (3 node);
  - MinIO (2 server, image Chainguard, xem 11.3).
- Ingress: Gateway `aims-ingress`, NodePort HTTP 30573 và HTTPS 32161 trên mọi node.

### 11.3 Các công nghệ trên cụm và phiên bản {#113-các-công-nghệ-trên-cụm-và-phiên-bản}

Phiên bản lấy từ `helm list -A` và image đang chạy, ngày 06/12/2026 (`testbed/cluster-restore/12-verify.sh`). Cột \"Cài ở\" chỉ mục lệnh trong mục 12.

  Nhóm                 Công nghệ (phiên bản)                                                                                                                                     Namespace                                   Vai trò                                                                                                              Cài ở
  -------------------- --------------------------------------------------------------------------------------------------------------------------------------------------------- ------------------------------------------- -------------------------------------------------------------------------------------------------------------------- ----------------------------
  Nền                  kubeadm / Kubernetes 1.37.3, containerd 2.2.2                                                                                                                                                         Control-plane, kubelet, container runtime                                                                            12.1 (2--3)
  Mạng                 Cilium 1.20.5 (chart 1.20.5), Hubble relay                                                                                                                `kube-system`                               CNI, NetworkPolicy L3/L4, quan sát luồng mạng                                                                        12.1 (4)
  Lưu trữ              NFS CSI 4.13.6, StorageClass `nfs-aims`                                                                                                                   `kube-system`                               PVC trên NFS `.233`                                                                                                  12.1 (5)
  Service mesh         Istio ambient 1.32.0 (base, istiod, istio-cni, ztunnel), Gateway API 1.6.1                                                                                `istio-system`, `kube-system`               mTLS STRICT qua ztunnel (HBONE 15008), waypoint L7, Gateway `aims-ingress`                                           12.1 (7)
  Chứng chỉ            cert-manager 1.21.3                                                                                                                                       `cert-manager`                              Chứng chỉ TLS nội bộ                                                                                                 12.1 (6)
  Operator dữ liệu     CloudNativePG 1.30.2 (chart 0.29.2), Strimzi 0.51.0, RabbitMQ cluster operator 2.23.3, Redis operator 0.27.0, MinIO operator 7.1.1                        các ns `*-system`                           Quản lý PostgreSQL, Kafka, RabbitMQ, Redis, MinIO                                                                    12.1 (6)
  Dữ liệu              PostgreSQL 17 (3 instance), Kafka 4.2.0 KRaft (3), RabbitMQ 4.3.4 (3), Redis 8.2.1 (3 + 3 Sentinel), OpenSearch 3.7.0 (3), MinIO RELEASE.2026-11-23 (2)   `production`, `opensearch`                  Dữ liệu của AIMS                                                                                                     12.1 (8--9), 12.2 (04, 09)
  Ứng dụng             AIMS chart `aims-0.3.0`, 10 Argo Rollout × 4 replica                                                                                                      `production`                                Frontend và 10 microservice                                                                                          12.1 (9), 12.2 (10)
  GitOps, triển khai   Argo CD 3.6.4 (chart 10.20.4), Argo Rollouts 1.10.2 (chart 2.43.12)                                                                                       `argocd`, `argo-rollouts`                   Đồng bộ chart AIMS từ GitHub `main`; canary có phân tích                                                             12.2 (06, 10)
  Danh tính            Keycloak 26.8.1 (keycloakx 7.4.0)                                                                                                                         `keycloak`                                  OIDC cho `auth-service`, realm AIMS                                                                                  12.2 (06)
  Bí mật               Vault 2.2.2 (chart 0.35.0, HA raft 3 pod), External Secrets 2.15.0                                                                                        `vault`, `external-secrets`                 Vault giữ bí mật ở kv-v2 `aims`; ESO đồng bộ 6 ExternalSecret về Kubernetes Secret                                   12.2 (05)
  Chính sách           Kyverno 1.19.2 (chart 3.9.2), Gatekeeper 3.23.1, Pod Security Admission `restricted`                                                                      `kyverno`, `gatekeeper-system`              Chỉ nhận image ký Cosign/SLSA, baseline và hardening production, seccomp cho waypoint; ràng buộc Gatekeeper `deny`   12.2 (03, 08)
  Runtime security     Tetragon 1.8.0, Falco 0.45.2 (chart 9.2.2, `modern_ebpf`), gVisor `runsc` release-20261130.0 (RuntimeClass `sandbox`), AppArmor `aims-restricted`         `kube-system`, `falco`                      Theo dõi exec nhạy cảm (TracingPolicy `aims-sensitive-exec`), luật Falco, sandbox cho pod chọn chạy gVisor           12.2 (02, 07, 08)
  Quét cấu hình        Trivy operator 0.36.1 (chart 0.38.1), kube-bench (DaemonSet control-plane và worker)                                                                      `trivy-system`, `security-system`           Trivy quét image và cấu hình workload; kube-bench chấm node theo CIS Benchmark                                       12.2 (03, 08)
  Audit                Audit log của kube-apiserver                                                                                                                              node `master`                               `/var/log/kubernetes/audit/audit.log` theo `audit-policy.yaml` của AIMS                                              12.2 (07)
  Giám sát             kube-prometheus-stack 94.5.0 (Prometheus operator 0.95.2, Grafana 13.3.2), Metrics Server 0.8.1                                                           `monitoring`, `kube-system`                 Metric, dashboard, HPA                                                                                               12.1 (10)
  Log, trace           Loki 3.6.8 (chart 7.1.0), Tempo 2.9.0 (chart 1.24.4), OpenTelemetry operator 0.164.0 (chart 0.130.0)                                                      `observability`, `opentelemetry-operator`   Log, trace và collector OTel của AIMS                                                                                12.2 (03, 04)
  Sao lưu              Velero 1.18.2 (chart 12.2.5), lịch `production-daily` 02:00                                                                                               `velero`                                    Sao lưu namespace production lên bucket `velero` của MinIO                                                           12.2 (09)

**Khác với cụm cũ.**

- Một control-plane thay vì HA; NFS thay Longhorn.
- Phiên bản chart mới hơn, trừ Kyverno: ghim chart 3.9.2, vì bản 1.20 bỏ `kyverno.io/v1 ClusterPolicy` mà chính sách AIMS còn dùng.
- Vault được khởi tạo lại, nên có root token và unseal key mới (file `600` trên master, ngoài repo).
- Mật khẩu admin Keycloak và OpenSearch sinh mới, và chỉ nằm trong Secret.
- **MinIO dùng image Chainguard** (`cgr.dev/chainguard/minio`, ghim digest, MinIO RELEASE.2026-11-23; chủ đồ án chọn ngày 06/12). Lý do: image `quay.io/minio/minio:RELEASE.2025-09-07T16-13-09Z` của AIMS kéo về bị từ chối (401), và Docker Hub, `dl.min.io` cũng không còn phát bản này.
- Bucket `velero` tạo qua `spec.buckets` của Tenant, thay cho Job `minio-create-velero-bucket`: Job đó dùng `quay.io/minio/mc`, cũng bị 401.

## 12. Các lệnh, từ dựng cụm tới kết quả {#12-các-lệnh-từ-dựng-cụm-tới-kết-quả}

### 12.0 Thứ tự {#120-thứ-tự}

1.  **Dựng cụm** (12.1): nâng hệ điều hành, kubeadm, Cilium, NFS CSI, operator, Istio, AIMS lần đầu.
2.  **Khôi phục nền tảng** (12.2): các công nghệ còn thiếu so với cụm cũ, mỗi bước một script trong `testbed/cluster-restore/`.
3.  **Kiểm tra** (12.3).
4.  **Pulse** (12.4): build probe, thu normal, fit, lượt live, phân tích ra con số cuối.

Quy ước: mật khẩu lab ghi `<mật khẩu lab>`; secret sinh trên cụm và không in ra.

### 12.1 Dựng cụm (05--06/12/2026) {#121-dựng-cụm-0506122026}

Trích từ log của phiên đã dựng cụm (phiên Codex trên máy host, 05/12 13:43--18:41 UTC, tức 20:43 ngày 05/12 đến 01:41 ngày 06/12 giờ Việt Nam; 626 lần gọi công cụ). Ở đây chỉ giữ các lệnh **làm thay đổi** cụm, ở dạng chạy trực tiếp trên node, nhóm theo hạng mục; thứ tự thời gian thật ở bảng cuối. Mọi lệnh và kết quả dưới đây đã đối chiếu với lệnh và output trong log. Trong log, phần lớn lệnh được gửi qua SSH bằng một script Python (paramiko) và `sudo -S`; mật khẩu, token join và giá trị secret không ghi lại ở đây. Các lệnh chỉ đọc (kiểm tra trạng thái, `get`, `logs`) và các lần thử lỗi đã bỏ, chỉ ghi lại bài học khi lần thử lỗi dẫn tới thay đổi cấu hình. Kết quả cuối: CLUSTER_REBUILD_REPORT.md.

Không có trong log: tạo VM trong vCenter và cài Ubuntu 24.04 ban đầu (chủ đồ án làm tay).

  Node        IP
  ----------- ----------------------------------------------------------------
  `master`    10.1.16.234
  `worker1`   10.1.16.235
  `worker2`   10.1.16.236
  `worker3`   10.1.16.237
  NFS         10.1.16.233 (không đổi cấu hình export; chỉ đọc `exportfs -v`)

#### 1. Nâng Ubuntu lên 26.04 (mọi node k8s) {#1-nâng-ubuntu-lên-2604-mọi-node-k8s}

``` bash
# trên node bị hỏi chỗ cài grub (worker1, worker3, master): khai trước ổ EFI để bản nâng cấp không dừng hỏi
printf "grub-efi-amd64 grub-efi/install_devices multiselect /dev/disk/by-id/<ổ>-part1\n" | sudo debconf-set-selections
# chạy nâng cấp không tương tác dưới systemd (mỗi node một tên unit, ví dụ ubuntu-release-upgrade-26-w3, -master), rồi khởi động lại khi xong
sudo systemd-run --no-block --unit=ubuntu-release-upgrade-26 --property=Type=oneshot \
  /usr/bin/env DEBIAN_FRONTEND=noninteractive /usr/bin/do-release-upgrade -m server -f DistUpgradeViewNonInteractive
sudo systemctl reboot
```

Trước nâng cấp các node chạy Ubuntu 24.04 (master 24.04.2, lên 24.04.5 sau `apt upgrade`). Lặp lại tới khi `/etc/os-release` ra Ubuntu 26.04.1 (kernel `7.0.0-44-generic`). Đổi hostname chỉ có một lần trong log, ở `.237` (đang tên `worker2`):

``` bash
sudo hostnamectl set-hostname worker3
sudo sed -i "s/worker2/worker3/g" /etc/hosts     # sửa dòng 127.0.1.1 theo tên mới
```

#### 2. Chuẩn bị node cho Kubernetes 1.37 (cả 4 node) {#2-chuẩn-bị-node-cho-kubernetes-137-cả-4-node}

``` bash
set -Eeuo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq ca-certificates curl gpg containerd open-iscsi nfs-common conntrack socat ethtool iptables ebtables ipset
install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://pkgs.k8s.io/core:/stable:/v1.37/deb/Release.key | gpg --dearmor --yes -o /etc/apt/keyrings/kubernetes-apt-keyring.gpg
chmod 0644 /etc/apt/keyrings/kubernetes-apt-keyring.gpg
echo 'deb [signed-by=/etc/apt/keyrings/kubernetes-apt-keyring.gpg] https://pkgs.k8s.io/core:/stable:/v1.37/deb/ /' > /etc/apt/sources.list.d/kubernetes.list
apt-get update -qq
KVER=$(apt-cache madison kubeadm | awk 'NR==1 {print $3}')
apt-get install -y -qq kubelet="$KVER" kubeadm="$KVER" kubectl="$KVER"
apt-mark hold kubelet kubeadm kubectl
install -d -m 0755 /etc/containerd
containerd config default > /etc/containerd/config.toml
sed -i 's/SystemdCgroup = false/SystemdCgroup = true/' /etc/containerd/config.toml
modprobe overlay; modprobe br_netfilter
printf '%s\n' overlay br_netfilter > /etc/modules-load.d/k8s.conf
cat > /etc/sysctl.d/99-kubernetes-cri.conf <<'EOF'
net.bridge.bridge-nf-call-iptables = 1
net.bridge.bridge-nf-call-ip6tables = 1
net.ipv4.ip_forward = 1
EOF
sysctl --system >/dev/null
swapoff -a
sed -ri '/\sswap\s/s/^#?/#/' /etc/fstab
systemctl enable --now containerd
systemctl enable --now iscsid || systemctl enable --now iscsid.socket || true
systemctl enable kubelet
```

(Lần đầu chạy với repo v1.36 trước khi nâng Ubuntu; bản cuối là v1.37 như trên.)

#### 3. Control-plane và join worker {#3-control-plane-và-join-worker}

Trên master:

``` bash
kubeadm init --kubernetes-version=v1.37.3 --apiserver-advertise-address=10.1.16.234 \
  --pod-network-cidr=10.244.0.0/16 --cri-socket=unix:///run/containerd/containerd.sock --node-name=master
install -d -m 0700 /root/.kube && cp -f /etc/kubernetes/admin.conf /root/.kube/config
# xoá token bootstrap mặc định, tạo token 30 phút để join
for id in $(kubeadm token list | awk 'NR>1 {print $1}'); do kubeadm token delete "$id"; done
kubeadm token create --ttl 30m --print-join-command
```

Trên mỗi worker: chạy lệnh `kubeadm join …` vừa in ra, thêm `--cri-socket unix:///run/containerd/containerd.sock`.

Mọi lệnh `kubectl`/`helm` dưới đây chạy trên master với `export KUBECONFIG=/etc/kubernetes/admin.conf`.

#### 4. Cilium 1.20.5 {#4-cilium-1205}

``` bash
helm repo add cilium https://helm.cilium.io/ --force-update && helm repo update cilium
helm upgrade --install cilium cilium/cilium --version 1.20.5 --namespace kube-system \
  --set ipam.mode=kubernetes --set kubeProxyReplacement=false \
  --set k8sServiceHost=10.1.16.234 --set k8sServicePort=6443 \
  --set operator.replicas=1 --set hubble.relay.enabled=true --set hubble.ui.enabled=true \
  --wait --timeout 15m
# hubble-relay cần TLS phía server
helm upgrade cilium cilium/cilium --version 1.20.5 -n kube-system --reuse-values \
  --set hubble.relay.tls.server.enabled=true --set hubble.relay.tls.server.mtls=false --wait --timeout 10m
```

Sau khi cài Istio CNI (mục 7) thêm `--set cni.exclusive=false` để Cilium không ghi đè cấu hình CNI của Istio:

``` bash
helm upgrade cilium cilium/cilium --version 1.20.5 -n kube-system --reuse-values --set cni.exclusive=false --wait --timeout 10m
```

Kiểm mạng giữa node: một pod busybox `httpd` trên worker2, một pod `wget` qua Service từ worker1 (namespace `net-smoke`, xoá sau khi đạt).

#### 5. Lưu trữ: NFS CSI và StorageClass `nfs-aims` {#5-lưu-trữ-nfs-csi-và-storageclass-nfs-aims}

Trên NFS `.233`: thư mục `/srv/nfs/aims` cho dữ liệu AIMS (không đụng thư mục dữ liệu cũ):

``` bash
test -d /srv/nfs/aims || mkdir /srv/nfs/aims; chmod 0777 /srv/nfs/aims
```

Trên master:

``` bash
helm repo add nfs-csi https://kubernetes-csi.github.io/csi-driver-nfs --force-update && helm repo update nfs-csi
helm upgrade --install csi-driver-nfs nfs-csi/csi-driver-nfs --version 4.13.6 -n kube-system --set controller.replicas=1 --wait --timeout 8m
cat <<'EOF' | kubectl apply -f -
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: nfs-aims
provisioner: nfs.csi.k8s.io
parameters:
  server: 10.1.16.233
  share: /
  subDir: "aims/${pvc.metadata.namespace}/${pvc.metadata.name}"
  mountPermissions: "0777"
reclaimPolicy: Retain
volumeBindingMode: Immediate
allowVolumeExpansion: true
mountOptions:
  - nfsvers=4.1
EOF
# kubelet không đổi được group trên export có root_squash ("applyFSGroup failed"), Postgres của CNPG không mount được ổ
kubectl patch csidriver nfs.csi.k8s.io --type=merge -p '{"spec":{"fsGroupPolicy":"None"}}'
```

Bài học: `share: /srv/nfs/aims` rồi `share: /srv/nfs` đều lỗi mount (\"reason given by server: No such file or directory\") vì export `/srv/nfs` của `.233` khai `fsid=0`, nên với NFSv4.1 phải mount gốc `:/`. `share` là `/` và dữ liệu nằm ở `/srv/nfs/aims/<namespace>/<pvc>`. Không sửa export, không nới `root_squash`. Kiểm bằng một PVC thử (`nfs-smoke`), xoá sau khi đạt; một PV mồ côi của lần thử được gỡ finalizer rồi xoá.

#### 6. Operator và CRD {#6-operator-và-crd}

``` bash
helm repo add cnpg https://cloudnative-pg.github.io/charts
helm repo add redis-operator https://ot-container-kit.github.io/helm-charts/
helm repo add argo https://argoproj.github.io/argo-helm
helm repo add minio https://operator.min.io/
helm repo update
helm upgrade --install cnpg cnpg/cloudnative-pg -n cnpg-system --create-namespace --wait --timeout 5m
helm upgrade --install redis-operator redis-operator/redis-operator -n redis-operator --create-namespace --wait --timeout 5m
helm upgrade --install argo-rollouts argo/argo-rollouts -n argo-rollouts --create-namespace --wait --timeout 5m
helm upgrade --install minio-operator minio/operator -n minio-operator --create-namespace --wait --timeout 5m
helm upgrade --install strimzi-operator oci://quay.io/strimzi-helm/strimzi-kafka-operator --version 0.51.0 \
  -n strimzi-system --create-namespace --wait --timeout 5m
helm upgrade strimzi-operator oci://quay.io/strimzi-helm/strimzi-kafka-operator --version 0.51.0 -n strimzi-system \
  --reuse-values --set watchAnyNamespace=true --wait --timeout 5m          # để operator thấy Kafka trong production
helm upgrade --install cert-manager oci://quay.io/jetstack/charts/cert-manager --version v1.21.3 \
  -n cert-manager --create-namespace --set crds.enabled=true --wait --timeout 5m
curl -fsSL -o /tmp/rabbitmq-cluster-operator-latest.yaml https://github.com/rabbitmq/cluster-operator/releases/latest/download/cluster-operator.yml
kubectl apply --server-side -f /tmp/rabbitmq-cluster-operator-latest.yaml
curl -fsSL -o /tmp/rabbitmq-topology-operator.yaml \
  https://github.com/rabbitmq/messaging-topology-operator/releases/latest/download/messaging-topology-operator-with-certmanager.yaml
kubectl apply --server-side -f /tmp/rabbitmq-topology-operator.yaml
```

Các chart không ghim `--version` (cnpg, redis-operator, argo-rollouts, minio) lấy bản mới nhất lúc cài; phiên bản thực tế ghi trong báo cáo dựng lại. Hai manifest RabbitMQ lấy `latest`.

#### 7. Gateway API và Istio ambient 1.32.0 {#7-gateway-api-và-istio-ambient-1320}

``` bash
curl -fsSL -o /tmp/gateway-api-standard.yaml https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.6.1/standard-install.yaml
kubectl apply --server-side -f /tmp/gateway-api-standard.yaml
helm repo add istio https://blob.istio.io/istio-release/charts && helm repo update istio
helm upgrade --install istio-base istio/base --version 1.32.0 -n istio-system --create-namespace --set defaultRevision=default --wait --timeout 5m
helm upgrade --install istiod istio/istiod --version 1.32.0 -n istio-system --set profile=ambient --wait --timeout 5m
helm upgrade --install istio-cni istio/cni --version 1.32.0 -n kube-system --set profile=ambient --wait --timeout 5m
helm upgrade --install ztunnel istio/ztunnel --version 1.32.0 -n istio-system --wait --timeout 5m
kubectl create namespace istio-ingress --dry-run=client -o yaml | kubectl apply -f -
```

`istio-cni` lần đầu ghi `failed` vì hết thời gian chờ trước khi DaemonSet lên; chạy lại đúng lệnh trên với `--timeout 180s` sau khi DaemonSet đủ 4/4 thì release về `deployed`.

#### 8. AIMS: namespace, secret, dữ liệu {#8-aims-namespace-secret-dữ-liệu}

Manifest lấy từ repo AIMS (`/home/tndat/An-Internet-Media-Store/Programming/k8s`, đọc, không sửa).

``` bash
kubectl apply -f platform/00-namespace.yaml
```

Secret khôi phục có chọn lọc từ `/home/tndat/lab-backup-20261204/k8s-master-234/cluster-export.tgz` (`lab-export-1204/cluster/secrets/secrets.yaml`), chỉ các secret của `production`: `ghcr-pull`, `aims-runtime`, `aims-rabbitmq-app-credentials`, `aims-redis-auth`, `aims-minio-env`, bỏ metadata cũ (uid, resourceVersion...), ghi ra file tạm quyền 0600 trên master, `kubectl apply -f` rồi xoá file. Không khôi phục secret của Vault, etcd hay PKI cũ.

``` bash
kubectl label secret aims-rabbitmq-app-credentials -n production rabbitmq.com/topology-operator=true --overwrite
```

Dữ liệu và messaging: `platform/10-data-messaging.yaml` sau khi đổi mọi `storageClassName: longhorn` thành `nfs-aims` (đổi trên bản tạm, không sửa repo):

``` bash
kubectl apply --server-side --force-conflicts -f /tmp/aims-data-nfs.yaml
```

Database `aims`: lấy riêng phần `\connect aims` trong `aims-postgres-cnpg-pg_dumpall.sql.gz` (kiểm có đúng 46 `CREATE TABLE`), nạp vào primary của CNPG; `DATABASE_URL` và mật khẩu Postgres trong `aims-runtime` được viết lại bằng mật khẩu của secret `aims-postgres-cnpg-app` mới:

``` bash
kubectl exec -i -n production aims-postgres-cnpg-1 -- psql -v ON_ERROR_STOP=1 -U postgres -d postgres < /tmp/aims-db.sql
kubectl exec -n production aims-postgres-cnpg-1 -- psql -U postgres -d aims -Atqc \
  "select count(*) from pg_tables where schemaname not in ('pg_catalog','information_schema')"     # 46
```

Kafka trong ambient: Kafka dùng TLS riêng, nên broker và Entity Operator ra khỏi mesh:

``` bash
kubectl patch kafkanodepool -n production dual-role --type=merge \
  -p '{"spec":{"template":{"pod":{"metadata":{"labels":{"istio.io/dataplane-mode":"none"}}}}}}'
kubectl patch kafka -n production aims-kafka --type=merge \
  -p '{"spec":{"entityOperator":{"template":{"pod":{"metadata":{"labels":{"istio.io/dataplane-mode":"none"}}}}}}}'
kubectl rollout restart deployment -n production aims-kafka-entity-operator
```

Topic mà security-telemetry thực sự đọc (manifest nền chỉ tạo `aims-security-telemetry`):

``` bash
cat <<'EOF' | kubectl apply -f -
apiVersion: kafka.strimzi.io/v1
kind: KafkaTopic
metadata:
  name: aims.security.telemetry.v1
  namespace: production
  labels:
    strimzi.io/cluster: aims-kafka
spec:
  topicName: aims.security.telemetry.v1
  partitions: 3
  replicas: 3
  config:
    min.insync.replicas: 2
    cleanup.policy: delete
    retention.ms: 604800000
EOF
```

#### 9. AIMS: nền production và Helm chart {#9-aims-nền-production-và-helm-chart}

``` bash
kubectl apply --server-side --force-conflicts -f platform/00-namespace.yaml
kubectl apply --server-side --force-conflicts -f platform/00-foundation.yaml
# chart đóng gói từ Programming/k8s/aims-chart (không sửa)
helm upgrade --install aims ./aims-chart -n production \
  --set workloadKind=Deployment --set autoscaling.enabled=false --set analysis.enabled=false --wait=false
# sau khi có Metrics Server: bật HPA
helm upgrade aims ./aims-chart -n production \
  --set workloadKind=Deployment --set autoscaling.enabled=true --set analysis.enabled=false --wait=false
```

`workloadKind=Deployment`: chưa dùng canary `Rollout`; `analysis.enabled=false`: chưa có truy vấn SLO đáng tin để làm cổng. Pod microservice kẹt `Pending` hoặc khởi động trước Kafka được xoá cho tạo lại (`kubectl delete pod -n production …`).

#### 10. Metrics Server và giám sát {#10-metrics-server-và-giám-sát}

``` bash
kubectl apply -f https://github.com/kubernetes-sigs/metrics-server/releases/download/v0.8.1/components.yaml
# certificate của kubelet không có IP SAN: nhượng bộ lab, cần thay bằng serving certificate hợp lệ
kubectl patch deployment metrics-server -n kube-system --type=json \
  -p '[{"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--kubelet-insecure-tls"}]'
helm repo add prometheus-community https://prometheus-community.github.io/helm-charts && helm repo update prometheus-community
helm upgrade --install monitoring prometheus-community/kube-prometheus-stack --version 94.5.0 -n monitoring --create-namespace \
  --set prometheus.prometheusSpec.retention=24h --set prometheus.prometheusSpec.retentionSize=8GB \
  --set prometheus.prometheusSpec.resources.requests.cpu=200m --set prometheus.prometheusSpec.resources.requests.memory=512Mi \
  --set prometheus.prometheusSpec.resources.limits.cpu=1 --set prometheus.prometheusSpec.resources.limits.memory=2Gi \
  --set grafana.persistence.enabled=false --wait=false
```

Khác cụm cũ: Prometheus chỉ giữ 24 giờ (8 GB), Grafana không có ổ lưu, không đặt NodePort 32090/32300 như trước.

#### Sau bước dựng cụm

Các công nghệ còn lại (Tetragon, Falco, Vault/External Secrets, Keycloak, Kyverno, Gatekeeper, Argo CD, Velero, Loki, Tempo, OpenSearch) và MinIO (image Chainguard) đã khôi phục ngày 06/12 bằng các script trong `testbed/cluster-restore/` (PROJECT_DETAIL.docx Phần V mục 12.2--12.3). Việc riêng cho Pulse: Phần V mục 13.

#### Thứ tự thời gian trong log

Giờ UTC ngày 05/12 (giờ Việt Nam cộng 7). Mỗi dòng là lần chạy thành công cuối cùng của bước đó.

  Giờ            Bước                                                                                                                                        Mục
  -------------- ------------------------------------------------------------------------------------------------------------------------------------------- -------
  13:43--13:51   Kiểm node (Ubuntu 24.04.2), thử repo Kubernetes v1.36                                                                                       2
  13:53--15:20   Nâng Ubuntu 26.04.1 từng node, khai grub cho worker1, worker3, master; đổi hostname `.237` (14:59)                                          1
  15:17--15:24   Chuẩn bị node với repo v1.37 (cả 4 node)                                                                                                    2
  15:29--15:30   `kubeadm init`, token 30 phút, 3 worker join                                                                                                3
  15:31--15:40   Cilium 1.20.5, TLS cho hubble-relay, thử mạng `net-smoke`                                                                                   4
  15:45--15:55   `/srv/nfs/aims` trên `.233`, NFS CSI 4.13.6, `nfs-aims` (sau hai lần mount lỗi), gỡ PV mồ côi                                               5
  17:00          Khôi phục 5 secret của `production`                                                                                                         8
  17:01--17:05   cnpg, redis-operator, argo-rollouts, minio-operator, Strimzi 0.51.0, cert-manager 1.21.3                                                    6
  17:06--17:08   Gateway API v1.6.1, Istio base/istiod/cni/ztunnel 1.32.0                                                                                    7
  17:07--17:09   RabbitMQ operator, nhãn secret RabbitMQ, `10-data-messaging.yaml` trên `nfs-aims`                                                           6, 8
  17:11          `fsGroupPolicy: None`, xoá pod Postgres cho tạo lại                                                                                         5
  17:12--17:15   Cilium `cni.exclusive=false`                                                                                                                4
  17:17          Strimzi `watchAnyNamespace=true`                                                                                                            6
  17:20--17:21   Viết lại `DATABASE_URL`, nạp database `aims` (`restore-ok`, 46 bảng)                                                                        8
  17:27          Kafka node pool ra khỏi ambient                                                                                                             8
  17:28          Namespace `istio-ingress`, Helm AIMS (HPA tắt)                                                                                              7, 9
  17:29--17:32   kube-prometheus-stack 94.5.0 (`deployed` 17:31), metrics-server v0.8.1 và `--kubelet-insecure-tls`, áp lại `00-namespace`/`00-foundation`   9, 10
  17:41          Helm AIMS bật HPA                                                                                                                           9
  17:45--17:50   Entity Operator ra khỏi ambient, restart, xoá pod kẹt                                                                                       8, 9
  17:53          KafkaTopic `aims.security.telemetry.v1`                                                                                                     8
  17:55          Chạy lại `istio-cni` với `--timeout 180s` (`Upgrade complete`)                                                                              7
  17:57--18:41   Viết `CLUSTER_REBUILD_REPORT.md`                                                                                                            

### 12.2 Khôi phục nền tảng (06/12/2026) {#122-khôi-phục-nền-tảng-06122026}

#### `testbed/cluster-restore/01-helm-repos.sh` {#testbedcluster-restore01-helm-repossh}

01: Helm repo cho các thành phần còn thiếu (theo danh sách repo của cụm cũ)

``` bash
#!/usr/bin/env bash
# 01: Helm repo cho các thành phần còn thiếu (theo danh sách repo của cụm cũ)
set -euo pipefail
helm repo add kyverno https://kyverno.github.io/kyverno/ --force-update
helm repo add gatekeeper https://open-policy-agent.github.io/gatekeeper/charts --force-update
helm repo add external-secrets https://charts.external-secrets.io --force-update
helm repo add hashicorp https://helm.releases.hashicorp.com --force-update
helm repo add cilium https://helm.cilium.io --force-update
helm repo add falcosecurity https://falcosecurity.github.io/charts --force-update
helm repo add grafana https://grafana.github.io/helm-charts --force-update
helm repo add open-telemetry https://open-telemetry.github.io/opentelemetry-helm-charts --force-update
helm repo add opensearch https://opensearch-project.github.io/helm-charts/ --force-update
helm repo add argo https://argoproj.github.io/argo-helm --force-update
helm repo add codecentric https://codecentric.github.io/helm-charts --force-update
helm repo add aqua https://aquasecurity.github.io/helm-charts/ --force-update
helm repo add vmware-tanzu https://vmware-tanzu.github.io/helm-charts --force-update
helm repo add minio-operator https://operator.min.io --force-update
helm repo update
```

#### `testbed/cluster-restore/02-runtime-security.sh` {#testbedcluster-restore02-runtime-securitysh}

02: Tetragon và Falco (cụm cũ: tetragon 1.6.1, falco 9.1.0 driver modern_ebpf). Cụm mới kernel 7.0 nên dùng chart mới nhất.

``` bash
#!/usr/bin/env bash
# 02: Tetragon và Falco (cụm cũ: tetragon 1.6.1, falco 9.1.0 driver modern_ebpf).
# Cụm mới kernel 7.0 nên dùng chart mới nhất.
set -euo pipefail
helm upgrade --install tetragon cilium/tetragon --version 1.8.0 -n kube-system --wait --timeout 10m
helm upgrade --install falco falcosecurity/falco --version 9.2.2 -n falco --create-namespace \
  --set driver.kind=modern_ebpf --set falcosidekick.enabled=false --set tty=true --wait --timeout 10m
```

#### `testbed/cluster-restore/03-policy-secrets-otel.sh` {#testbedcluster-restore03-policy-secrets-otelsh}

03: Kyverno, Gatekeeper, External Secrets, OpenTelemetry operator, Trivy operator. Giá trị theo cụm cũ và repo AIMS. Cụm mới không có pool aims.io/node-pool=system, nên gatekeeper-values.yaml dùng bản của repo AIMS bỏ hai dòng \"aims.io/node-pool: system\". Kyverno chart 3.9.2 (v1.19.2): v1.20 không còn nhận kyverno.io/v1 ClusterPolicy mà repo AIMS dùng.

``` bash
#!/usr/bin/env bash
# 03: Kyverno, Gatekeeper, External Secrets, OpenTelemetry operator, Trivy operator.
# Giá trị theo cụm cũ và repo AIMS. Cụm mới không có pool aims.io/node-pool=system,
# nên gatekeeper-values.yaml dùng bản của repo AIMS bỏ hai dòng "aims.io/node-pool: system".
# Kyverno chart 3.9.2 (v1.19.2): v1.20 không còn nhận kyverno.io/v1 ClusterPolicy mà repo AIMS dùng.
set -euo pipefail
P=~/An-Internet-Media-Store/Programming/k8s/platform
R=~/restore-1206
grep -v "aims.io/node-pool" $P/gatekeeper-values.yaml > $R/gatekeeper-values.yaml
helm upgrade --install kyverno kyverno/kyverno --version 3.9.2 -n kyverno --create-namespace \
  --set admissionController.replicas=2 --set backgroundController.replicas=2 \
  --set cleanupController.replicas=2 --set reportsController.replicas=2 --wait --timeout 10m
helm upgrade --install gatekeeper gatekeeper/gatekeeper --version 3.23.1 -n gatekeeper-system --create-namespace \
  -f $R/gatekeeper-values.yaml --set replicas=2 --wait --timeout 5m
helm upgrade --install external-secrets external-secrets/external-secrets --version 2.15.0 \
  -n external-secrets --create-namespace --set installCRDs=true --wait --timeout 5m
helm upgrade --install opentelemetry-operator open-telemetry/opentelemetry-operator --version 0.130.0 \
  -n opentelemetry-operator --create-namespace \
  --set manager.collectorImage.repository=otel/opentelemetry-collector-k8s --wait --timeout 5m
helm upgrade --install trivy-operator aqua/trivy-operator --version 0.38.1 -n trivy-system --create-namespace \
  -f $P/trivy-operator-values.yaml --history-max 10 --wait --timeout 5m
```

#### `testbed/cluster-restore/04-observability.sh` {#testbedcluster-restore04-observabilitysh}

04: Loki, Tempo, OpenSearch và OpenTelemetry Collector (platform/30-observability.yaml). Values của repo AIMS; cụm mới không có Longhorn nên storageClass longhorn -\> nfs-aims (NFS .233).

``` bash
#!/usr/bin/env bash
# 04: Loki, Tempo, OpenSearch và OpenTelemetry Collector (platform/30-observability.yaml).
# Values của repo AIMS; cụm mới không có Longhorn nên storageClass longhorn -> nfs-aims (NFS .233).
set -euo pipefail
P=~/An-Internet-Media-Store/Programming/k8s/platform
R=~/restore-1206
for f in loki tempo opensearch; do sed 's/longhorn/nfs-aims/' $P/$f-values.yaml > $R/$f-values.yaml; done
helm upgrade --install loki grafana/loki --version 7.1.0 -n observability --create-namespace \
  -f $R/loki-values.yaml --wait --timeout 10m
helm upgrade --install tempo grafana/tempo --version 1.24.4 -n observability \
  -f $R/tempo-values.yaml --wait --timeout 10m
# Mật khẩu admin OpenSearch: sinh mới trên cụm (không in ra, không ghi vào tài liệu)
kubectl create namespace opensearch --dry-run=client -o yaml | kubectl apply -f -
kubectl -n opensearch get secret aims-opensearch-admin >/dev/null 2>&1 || \
  kubectl -n opensearch create secret generic aims-opensearch-admin \
    --from-literal=OPENSEARCH_INITIAL_ADMIN_PASSWORD="$(openssl rand -base64 18 | tr -d '/+=')Aa1!"
helm upgrade --install opensearch opensearch/opensearch --version 3.7.0 -n opensearch --create-namespace \
  -f $R/opensearch-values.yaml --wait --timeout 15m
kubectl apply --server-side --force-conflicts -f $P/30-observability.yaml
```

#### `testbed/cluster-restore/05-vault-eso.sh` {#testbedcluster-restore05-vault-esosh}

05: Vault HA (raft, 3 pod) + nạp secret AIMS + ExternalSecrets (platform/15-external-secrets.yaml). Không khôi phục Vault cũ (khoá unseal của cụm cũ không dùng lại); khởi tạo Vault mới. Kết quả \"vault operator init\" chỉ lưu trên master, quyền 600, không ghi vào repo hay tài liệu.

``` bash
#!/usr/bin/env bash
# 05: Vault HA (raft, 3 pod) + nạp secret AIMS + ExternalSecrets (platform/15-external-secrets.yaml).
# Không khôi phục Vault cũ (khoá unseal của cụm cũ không dùng lại); khởi tạo Vault mới.
# Kết quả "vault operator init" chỉ lưu trên master, quyền 600, không ghi vào repo hay tài liệu.
set -euo pipefail
P=~/An-Internet-Media-Store/Programming/k8s/platform
R=~/restore-1206
INIT=${VAULT_INIT_FILE:?đặt VAULT_INIT_FILE tới file 600 ngoài repo}
grep -v "aims.io/" $P/vault-values.yaml | sed 's/longhorn/nfs-aims/' > $R/vault-values.yaml
helm upgrade --install vault hashicorp/vault --version 0.35.0 -n vault --create-namespace \
  -f $R/vault-values.yaml --timeout 10m
for i in 0 1 2; do kubectl -n vault wait --for=jsonpath='{.status.phase}'=Running pod/vault-$i --timeout=10m; done
v(){ kubectl -n vault exec -i "$1" -c vault -- "${@:2}"; }
if ! v vault-0 vault status -format=json | jq -e .initialized >/dev/null; then
  umask 077; v vault-0 vault operator init -key-shares=5 -key-threshold=3 -format=json > "$INIT"
fi
unseal(){ for k in 0 1 2; do v "$1" vault operator unseal "$(jq -r ".unseal_keys_b64[$k]" "$INIT")" >/dev/null; done; }
unseal vault-0
for i in 1 2; do
  v vault-$i vault status -format=json | jq -e '.initialized' >/dev/null || \
    v vault-$i vault operator raft join http://vault-0.vault-internal:8200 >/dev/null
  unseal vault-$i
done
T=$(jq -r .root_token "$INIT")
vt(){ kubectl -n vault exec -i vault-0 -c vault -- env VAULT_TOKEN="$T" vault "$@"; }
vt secrets list -format=json | jq -e '."aims/"' >/dev/null || vt secrets enable -path=aims kv-v2
vt auth list -format=json | jq -e '."kubernetes/"' >/dev/null || vt auth enable kubernetes
vt write auth/kubernetes/config kubernetes_host=https://kubernetes.default.svc:443 >/dev/null
printf 'path "aims/data/*" { capabilities = ["read"] }\npath "aims/metadata/*" { capabilities = ["read","list"] }\n' \
  | vt policy write external-secrets -
vt write auth/kubernetes/role/external-secrets bound_service_account_names=external-secrets \
  bound_service_account_namespaces=external-secrets policies=external-secrets ttl=1h >/dev/null
# Nạp aims/production từ secret đang chạy (giá trị đi qua pipe, không in ra)
{
  kubectl -n production get secret aims-runtime -o json | jq '.data | map_values(@base64d)'
  kubectl -n production get secret aims-minio-env -o json | jq -r '.data["config.env"] | @base64d' \
    | sed -n 's/^export \(MINIO_ROOT_[A-Z]*\)="\(.*\)"$/\1 \2/p' | jq -R 'split(" ") | {(.[0]): .[1]}'
  kubectl -n opensearch get secret aims-opensearch-admin -o json | jq '.data | map_values(@base64d)'
} | jq -s 'add' | vt kv put aims/production - >/dev/null
vt kv metadata get -format=json aims/production | jq '{current_version: .data.current_version}'
kubectl apply --server-side --force-conflicts -f $P/15-external-secrets.yaml
kubectl wait --for=condition=Ready clustersecretstore/vault --timeout=2m
kubectl get externalsecret -A
```

#### `testbed/cluster-restore/06-argocd-keycloak.sh` {#testbedcluster-restore06-argocd-keycloaksh}

06: Argo CD (UI NodePort 30081) và Keycloak (keycloakx, start-dev như cụm cũ) + realm aims. Mật khẩu admin Keycloak sinh mới, giữ trong Secret keycloak/keycloak-admin (không in ra).

``` bash
#!/usr/bin/env bash
# 06: Argo CD (UI NodePort 30081) và Keycloak (keycloakx, start-dev như cụm cũ) + realm aims.
# Mật khẩu admin Keycloak sinh mới, giữ trong Secret keycloak/keycloak-admin (không in ra).
set -euo pipefail
P=~/An-Internet-Media-Store/Programming/k8s/platform
S=~/An-Internet-Media-Store/Programming/k8s/scripts
R=~/restore-1206
grep -v "aims.io/" $P/argocd-values.yaml > $R/argocd-values.yaml
helm upgrade --install argocd argo/argo-cd --version 10.20.4 -n argocd --create-namespace \
  -f $R/argocd-values.yaml --history-max 10 --wait --timeout 10m
kubectl create namespace keycloak --dry-run=client -o yaml | kubectl apply -f -
kubectl -n keycloak get secret keycloak-admin >/dev/null 2>&1 || \
  kubectl -n keycloak create secret generic keycloak-admin \
    --from-literal=password="$(openssl rand -base64 24 | tr -d '/+=')"
cat > $R/keycloak-values.yaml <<'V'
args:
  - start-dev
extraEnv: |
  - name: KC_BOOTSTRAP_ADMIN_USERNAME
    value: admin
  - name: KC_BOOTSTRAP_ADMIN_PASSWORD
    valueFrom:
      secretKeyRef:
        name: keycloak-admin
        key: password
V
helm upgrade --install keycloak codecentric/keycloakx --version 7.4.0 -n keycloak \
  -f $R/keycloak-values.yaml --wait --timeout 10m
kubectl -n keycloak wait --for=condition=Ready pod/keycloak-keycloakx-0 --timeout=10m
# Realm aims + client aims-app dùng đúng KEYCLOAK_CLIENT_SECRET của aims-runtime
KEYCLOAK_ADMIN_PASSWORD="$(kubectl -n keycloak get secret keycloak-admin -o jsonpath='{.data.password}' | base64 -d)" \
AIMS_CLIENT_SECRET="$(kubectl -n production get secret aims-runtime -o jsonpath='{.data.KEYCLOAK_CLIENT_SECRET}' | base64 -d)" \
  bash $S/bootstrap-keycloak-realm.sh
```

#### `testbed/cluster-restore/07-node-runtime.sh` {#testbedcluster-restore07-node-runtimesh}

07: gVisor (runsc) trên 3 worker và audit log kube-apiserver trên master, như cụm cũ. Chạy từ máy trạm (ssh key tới 10.1.16.234-237); sudo đọc mật khẩu từ LAB_SUDO_PASSWORD. Script nút lấy từ repo AIMS: configure-gvisor-worker.sh, configure-audit-node.sh + audit/audit-policy.yaml. (configure-kube-apiserver-audit.sh của AIMS đòi \>= 3 control-plane nên gọi thẳng script nút.)

``` bash
#!/usr/bin/env bash
# 07: gVisor (runsc) trên 3 worker và audit log kube-apiserver trên master, như cụm cũ.
# Chạy từ máy trạm (ssh key tới 10.1.16.234-237); sudo đọc mật khẩu từ LAB_SUDO_PASSWORD.
# Script nút lấy từ repo AIMS: configure-gvisor-worker.sh, configure-audit-node.sh + audit/audit-policy.yaml.
# (configure-kube-apiserver-audit.sh của AIMS đòi >= 3 control-plane nên gọi thẳng script nút.)
set -euo pipefail
: "${LAB_SUDO_PASSWORD:?}"
K=An-Internet-Media-Store/Programming/k8s
rs(){ local ip=$1; shift; printf '%s\n' "$LAB_SUDO_PASSWORD" | ssh "10.1.16.$ip" "sudo -S -p '' $*"; }
# Ubuntu 26.04 chạy runc dưới profile AppArmor "runc"; profile aims-restricted của repo AIMS không cho nhận
# tín hiệu từ peer đó, nên kubelet không dừng được container (pod kẹt Terminating, dmesg: apparmor DENIED
# operation="signal" profile="aims-restricted" peer="runc"). Bản dẫn xuất thêm hai quy tắc nhận tín hiệu.
AA=/tmp/aims-restricted.apparmor
for ip in 235 236 237; do
  ssh 10.1.16.$ip "test -d $K || git clone -q https://github.com/tndat-dev/An-Internet-Media-Store; \
    sed 's#^  /proc/\*\* r,#&\n\n  signal (receive) peer=runc,\n  signal (receive) peer=unconfined,#' \
    $K/node-profiles/aims-restricted.apparmor > $AA"
  rs $ip bash $K/scripts/install-node-security-profiles.sh $K/node-profiles/aims-runtime.json $AA
done
declare -A NODE=([235]=worker1 [236]=worker2 [237]=worker3)
for ip in 235 236 237; do                       # lần lượt từng worker (restart containerd + kubelet)
  ssh 10.1.16.$ip "test -d $K || git clone -q https://github.com/tndat-dev/An-Internet-Media-Store"
  rs $ip bash $K/scripts/configure-gvisor-worker.sh
  ssh 10.1.16.234 "kubectl wait --for=condition=Ready node/${NODE[$ip]} --timeout=5m && \
    kubectl label node ${NODE[$ip]} runtime.gvisor.dev/enabled=true --overwrite"
  # restart containerd làm ztunnel mất pod của node (HBONE 15008 "Connection refused"): cho istio-cni
  # đồng bộ lại pod ambient với ztunnel (chi tiết: 11-recover-after-node-restart.sh)
  ssh 10.1.16.234 "kubectl -n kube-system delete pod -l k8s-app=istio-cni-node --field-selector spec.nodeName=${NODE[$ip]} --wait && \
    kubectl -n kube-system rollout status ds/istio-cni-node --timeout=3m"
done
rs 234 bash $K/scripts/configure-audit-node.sh /home/dat/$K/audit/audit-policy.yaml
for _ in $(seq 1 60); do ssh 10.1.16.234 'kubectl get --raw=/readyz' >/dev/null 2>&1 && break; sleep 5; done
ssh 10.1.16.234 'kubectl get --raw=/readyz; echo; kubectl get nodes'
```

#### `testbed/cluster-restore/08-policy-rbac.sh` {#testbedcluster-restore08-policy-rbacsh}

08: RBAC, Kyverno/Gatekeeper/Cilium/Tetragon policy, supply-chain policy, kube-bench, PSA restricted Enforce cho production và namespace CKS lab (thứ tự như deploy-aims-platform.sh).

``` bash
#!/usr/bin/env bash
# 08: RBAC, Kyverno/Gatekeeper/Cilium/Tetragon policy, supply-chain policy, kube-bench,
# PSA restricted Enforce cho production và namespace CKS lab (thứ tự như deploy-aims-platform.sh).
set -euo pipefail
K=~/An-Internet-Media-Store/Programming/k8s
P=$K/platform
ap(){ kubectl apply --server-side --force-conflicts -f "$1"; }
ap $P/05-rbac.yaml
# Tetragon 1.8 đòi returnArg khi return: true (1.6 của cụm cũ không đòi): bản dẫn xuất thêm returnArg int.
sed 's/^      return: true$/&\n      returnArg:\n        index: 0\n        type: int/' $P/20-policy-security.yaml \
  > ~/restore-1206/20-policy-security.yaml
ap ~/restore-1206/20-policy-security.yaml
ap $P/22-supply-chain-policy.yaml
ap $P/25-kube-bench.yaml
for _ in $(seq 1 40); do
  [[ "$(kubectl get constrainttemplate k8srequiredruntimehardening -o jsonpath='{.status.created}' 2>/dev/null)" == true ]] && break
  sleep 3
done
ap $P/21-gatekeeper-constraint.yaml
# waypoint tạo lại để policy production-waypoint-seccomp gắn seccomp RuntimeDefault (PSA restricted)
kubectl -n production rollout restart deployment/aims-waypoint
kubectl -n production rollout status deployment/aims-waypoint --timeout=5m
ap $P/40-production-enforcement.yaml
ap $K/cks-lab/00-lab-guardrails.yaml
kubectl get clusterpolicy
kubectl get constraints
```

#### `testbed/cluster-restore/09-velero.sh` {#testbedcluster-restore09-velerosh}

09: MinIO (S3 cho Velero) và Velero (backup production vào MinIO, hằng ngày 02:00, giữ 720 h). - Nhãn mesh như cụm cũ: các namespace operator/backup/observability ở ambient. Production STRICT mTLS reset mọi kết nối plaintext từ ngoài mesh, nên thiếu nhãn này thì operator MinIO không kiểm được health (Tenant kẹt \"Waiting for Tenant to be healthy\") và Velero không tới được MinIO. - Image quay.io/minio/\* trả 401 từ 2026, nên Tenant dùng cgr.dev/chainguard/minio ghim digest

``` bash
#!/usr/bin/env bash
# 09: MinIO (S3 cho Velero) và Velero (backup production vào MinIO, hằng ngày 02:00, giữ 720 h).
# - Nhãn mesh như cụm cũ: các namespace operator/backup/observability ở ambient. Production STRICT mTLS reset mọi
#   kết nối plaintext từ ngoài mesh, nên thiếu nhãn này thì operator MinIO không kiểm được health (Tenant kẹt
#   "Waiting for Tenant to be healthy") và Velero không tới được MinIO.
# - Image quay.io/minio/* trả 401 từ 2026, nên Tenant dùng cgr.dev/chainguard/minio ghim digest
#   (MinIO RELEASE.2026-11-23, chủ đồ án chọn 06/12). Operator chỉ đổi image "online" khi MinIO đang chạy,
#   nên StatefulSet được đổi image trực tiếp rồi xoá pod.
# - Bucket velero tạo qua spec.buckets của Tenant (Job 50-backup.yaml dùng quay.io/minio/mc nên không chạy được).
set -euo pipefail
P=~/An-Internet-Media-Store/Programming/k8s/platform
MINIO_IMAGE=cgr.dev/chainguard/minio@sha256:7cba7a29c46ea160cf4680fec4071732fb46837c2ef403bd322cd8ed8a7c2589

for ns in cnpg-system minio-operator observability opensearch rabbitmq-system redis-operator strimzi-system velero; do
  kubectl create namespace $ns --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  kubectl label ns $ns istio.io/dataplane-mode=ambient --overwrite
done
kubectl label ns default istio-injection=enabled --overwrite
kubectl label ns istio-system istio-injection=disabled --overwrite

# Operator nối tới Prometheus CR (minio-operator-values.yaml); thiếu thì Tenant báo "no Prometheus ... in namespace default".
helm upgrade --install minio-operator minio-operator/operator --version 7.1.1 -n minio-operator \
  --reuse-values -f $P/minio-operator-values.yaml --wait --timeout 5m
kubectl -n production patch tenant aims-minio --type merge \
  -p "{\"spec\":{\"image\":\"$MINIO_IMAGE\",\"buckets\":[{\"name\":\"velero\"}]}}"
if [[ $(kubectl -n production get sts aims-minio-pool-0 -o jsonpath='{.spec.template.spec.containers[?(@.name=="minio")].image}') != "$MINIO_IMAGE" ]]; then
  kubectl -n production set image sts/aims-minio-pool-0 minio=$MINIO_IMAGE
  kubectl -n production delete pod -l v1.min.io/tenant=aims-minio
fi
kubectl -n production rollout status sts/aims-minio-pool-0 --timeout=10m
for _ in $(seq 1 60); do
  s=$(kubectl -n production get tenant aims-minio -o jsonpath='{.status.currentState}/{.status.provisionedBuckets}')
  echo "$(date -u +%T) tenant $s"; [[ $s == Initialized/true ]] && break; sleep 10
done

kubectl apply --server-side --force-conflicts -f $P/15-external-secrets.yaml   # thêm ExternalSecret velero/cloud-credentials
kubectl -n velero wait --for=condition=Ready externalsecret/cloud-credentials --timeout=2m
helm upgrade --install velero vmware-tanzu/velero --version 12.2.5 -n velero \
  -f $P/velero-values.yaml --wait --timeout 10m
kubectl apply --server-side --force-conflicts -f $P/60-backup-schedule.yaml
for _ in $(seq 1 30); do
  [[ $(kubectl -n velero get backupstoragelocation default -o jsonpath='{.status.phase}') == Available ]] && break; sleep 10
done
kubectl -n velero get backupstoragelocation,schedule
```

#### `testbed/cluster-restore/10-gitops-aims.sh` {#testbedcluster-restore10-gitops-aimssh}

10: GitOps cho AIMS như cụm cũ: Argo CD Application aims-production theo dõi nhánh main của repo AIMS (Programming/k8s/aims-chart, mặc định workloadKind=Rollout, analysis bật). Argo CD thay Helm release \"aims\" (Deployment, analysis tắt) bằng 10 Argo Rollout canary 20 % -\> 50 % -\> 100 %.

``` bash
#!/usr/bin/env bash
# 10: GitOps cho AIMS như cụm cũ: Argo CD Application aims-production theo dõi nhánh main của repo AIMS
# (Programming/k8s/aims-chart, mặc định workloadKind=Rollout, analysis bật). Argo CD thay Helm release
# "aims" (Deployment, analysis tắt) bằng 10 Argo Rollout canary 20 % -> 50 % -> 100 %.
set -euo pipefail
K=~/An-Internet-Media-Store/Programming/k8s
kubectl -n argocd rollout status deployment/argocd-server --timeout=5m
kubectl -n argocd rollout status deployment/argocd-repo-server --timeout=5m
kubectl apply --server-side --force-conflicts -f $K/platform/argocd-application.yaml
for _ in $(seq 1 60); do
  s=$(kubectl -n argocd get application aims-production -o jsonpath='{.status.sync.status}/{.status.health.status}')
  echo "$(date -u +%T) $s"; [[ $s == Synced/Healthy ]] && break; sleep 20
done
kubectl -n production get rollouts
kubectl -n production get deploy
# Deployment cũ của Helm release "aims" (workloadKind=Deployment) không mang nhãn của Argo CD nên không bị
# prune; chúng chiếm quota production-guardrails (limits.cpu 70/70) và chặn Rollout scale. Xoá từng cái
# khi Rollout cùng tên đã có pod Available (Service chọn pod theo nhãn nên traffic chuyển sang pod Rollout).
for d in api-gateway auth-service cart-service catalog-service inventory-service notification-service \
         order-service payment-service search-recommendation-service security-telemetry-service; do
  kubectl -n production get deploy $d >/dev/null 2>&1 || continue
  [[ $(kubectl -n production get rollout $d -o jsonpath='{.status.availableReplicas}') -ge 1 ]] || { echo "rollout $d chưa sẵn sàng"; exit 1; }
  kubectl -n production delete deploy $d
done
for r in $(kubectl -n production get rollouts -o name); do kubectl -n production wait --for=condition=Available $r --timeout=10m; done
kubectl -n production get rollouts
```

#### `testbed/cluster-restore/11-recover-after-node-restart.sh` {#testbedcluster-restore11-recover-after-node-restartsh}

11: Phục hồi sau khi restart containerd/kubelet trên worker (đã gặp ở bước 07 ngày 06/12). Triệu chứng: CNPG failover; replica cũ kẹt vì pg_rewind \"permission denied for function pg_read_binary_file\"; service crash vì Postgres \"server closed the connection unexpectedly\" (log ztunnel: dst :15008 \"Connection refused\", tức pod rơi khỏi ambient mesh dù vẫn Ready).

``` bash
#!/usr/bin/env bash
# 11: Phục hồi sau khi restart containerd/kubelet trên worker (đã gặp ở bước 07 ngày 06/12).
# Triệu chứng: CNPG failover; replica cũ kẹt vì pg_rewind "permission denied for function
# pg_read_binary_file"; service crash vì Postgres "server closed the connection unexpectedly"
# (log ztunnel: dst :15008 "Connection refused", tức pod rơi khỏi ambient mesh dù vẫn Ready).
set -euo pipefail
R=~/restore-1206
# 1) Quyền pg_rewind cho streaming_replica (mất sau khi khôi phục pg_dumpall), chạy trên primary
PRIMARY=$(kubectl -n production get cluster.postgresql.cnpg.io aims-postgres-cnpg -o jsonpath='{.status.currentPrimary}')
kubectl -n production exec -i "$PRIMARY" -c postgres -- psql -U postgres -v ON_ERROR_STOP=1 < $R/cnpg-rewind-grants.sql
# 2) Đưa pod ambient trở lại ztunnel: restart istio-cni từng node
for n in $(kubectl get nodes -o name | cut -d/ -f2); do
  kubectl -n kube-system delete pod -l k8s-app=istio-cni-node --field-selector spec.nodeName=$n --wait
  kubectl -n kube-system rollout status ds/istio-cni-node --timeout=3m
done
# 3) Tạo lại pod đang crash, rồi kiểm tra
kubectl -n production get pods --no-headers | awk '/CrashLoop|Error/{print $1}' | xargs -r kubectl -n production delete pod --wait=false
kubectl -n production get cluster.postgresql.cnpg.io
for u in / /api/health/ /api/products/; do
  curl -sS -o /dev/null -w "$u HTTP %{http_code} %{time_total}s\n" http://10.1.16.234:30573$u
done
```

#### `testbed/cluster-restore/12-verify.sh` {#testbedcluster-restore12-verifysh}

12: Kiểm tra sau khôi phục (chỉ đọc, trừ một pod thử gVisor được xoá ngay). Chạy trên master.

``` bash
#!/usr/bin/env bash
# 12: Kiểm tra sau khôi phục (chỉ đọc, trừ một pod thử gVisor được xoá ngay). Chạy trên master.
set -uo pipefail
echo "== node";          kubectl get nodes -o wide --no-headers | awk '{print $1, $2, $5, $6, $9}'
echo "== helm";          helm list -A --no-headers | awk '{print $2"/"$1, $8, $9, $10}' | column -t
echo "== pod chưa Running/Completed"; kubectl get pods -A --no-headers | grep -vE 'Running|Completed' || echo "(không có)"
echo "== pod Running nhưng chưa Ready"; kubectl get pods -A --no-headers | awk '$4=="Running" {split($3,a,"/"); if (a[1]!=a[2]) print}' || true
echo "== Vault";         for i in 0 1 2; do kubectl -n vault exec vault-$i -c vault -- vault status -format=json | jq -r '"vault-'$i' sealed=\(.sealed) ha=\(.ha_enabled)"'; done
echo "== ESO";           kubectl get clustersecretstore,externalsecret -A --no-headers | awk '{print $1, $2, $(NF-1), $NF}'
echo "== dữ liệu";       kubectl -n production get cluster.postgresql.cnpg.io,kafka,rabbitmqcluster --no-headers 2>/dev/null
kubectl -n production get statefulset --no-headers | awk '{print "statefulset", $1, $2}'
echo "== policy";        kubectl get clusterpolicy --no-headers | awk '{print "kyverno", $1, $4}'; kubectl get constraints --no-headers 2>/dev/null | awk '{print "gatekeeper", $1, $2}'
kubectl get tracingpolicy,tracingpolicynamespaced -A --no-headers 2>/dev/null | awk '{print "tetragon", $1, $2}'
kubectl get ns production -o jsonpath='{"PSA enforce="}{.metadata.labels.pod-security\.kubernetes\.io/enforce}{"\n"}'
echo "== GitOps";        kubectl -n argocd get application --no-headers 2>/dev/null; kubectl -n production get rollouts --no-headers 2>/dev/null | awk '{print "rollout", $1, $2, $3, $4}'
echo "== Velero";        kubectl -n velero get backupstoragelocation,schedule --no-headers
echo "== gVisor";        kubectl -n default delete pod gvisor-check --ignore-not-found >/dev/null
kubectl -n default run gvisor-check --restart=Never --image=busybox:1.37 \
  --labels=sidecar.istio.io/inject=false \
  --overrides='{"spec":{"runtimeClassName":"sandbox","nodeSelector":{"runtime.gvisor.dev/enabled":"true"}}}' -- dmesg >/dev/null
kubectl -n default wait --for=jsonpath='{.status.phase}'=Succeeded pod/gvisor-check --timeout=120s >/dev/null
echo "node $(kubectl -n default get pod gvisor-check -o jsonpath='{.spec.nodeName}'): $(kubectl -n default logs gvisor-check | head -1)"
kubectl -n default delete pod gvisor-check --wait=false >/dev/null
echo "== audit";         kubectl -n kube-system get pod -l component=kube-apiserver -o jsonpath='{.items[0].spec.containers[0].command}' \
  | tr ',' '\n' | grep -E 'audit-(policy-file|log-path)' | tr -d '"'
echo "== HTTP";          for u in / /api/health/ /api/products/; do curl -sS -o /dev/null -w "$u HTTP %{http_code} %{time_total}s\n" http://10.1.16.234:30573$u; done
```

#### `testbed/cluster-restore/13-pulse-node-prep.sh` {#testbedcluster-restore13-pulse-node-prepsh}

13: Chuẩn bị node cho Pulse trên cụm mới (Phần V mục 12.4.1). Chạy từ máy trạm, cần LAB_SUDO_PASSWORD. Mọi node: gói nfs-common, python3-venv; NFS 10.1.16.233:/sentinel-pulse automount ở /mnt/sentinel-pulse-archive. Worker: /opt/sentinel-pulse (bản sao sentinel_pulse/ từ checkout \~/eBPF-project, venv cho resolver, runtime-venv có numpy theo sentinel_pulse/requirements-lock.txt), unit sentinel-pulse-resolver. Master: gcc (plan_run biên dịch fixture tĩnh), sshpass, /home/dat/ml-venv (launch_run.sh, install_services) và

``` bash
#!/usr/bin/env bash
# 13: Chuẩn bị node cho Pulse trên cụm mới (Phần V mục 12.4.1). Chạy từ máy trạm, cần LAB_SUDO_PASSWORD.
# Mọi node: gói nfs-common, python3-venv; NFS 10.1.16.233:/sentinel-pulse automount ở /mnt/sentinel-pulse-archive.
# Worker: /opt/sentinel-pulse (bản sao sentinel_pulse/ từ checkout ~/eBPF-project, venv cho resolver, runtime-venv có numpy
# theo sentinel_pulse/requirements-lock.txt), unit sentinel-pulse-resolver.
# Master: gcc (plan_run biên dịch fixture tĩnh), sshpass, /home/dat/ml-venv (launch_run.sh, install_services) và
# /home/dat/.venvs/sentinel-pulse (fit_final_models.sh, analyze_live_run.sh) theo requirements-lock.txt; known_hosts của
# dat có 3 worker (launch_run.sh dùng StrictHostKeyChecking=yes).
# Probe build và proof làm riêng (mục 12.4.2); unit của lượt chạy do launch_run.sh cài.
set -euo pipefail
: "${LAB_SUDO_PASSWORD:?đặt LAB_SUDO_PASSWORD}"
MASTER=234
WORKERS=(235 236 237)
FSTAB='10.1.16.233:/sentinel-pulse /mnt/sentinel-pulse-archive nfs4 noauto,x-systemd.automount,x-systemd.idle-timeout=0,_netdev,hard,timeo=600 0 0'

rs() { local ip=$1; shift; printf '%s\n' "$LAB_SUDO_PASSWORD" | ssh "10.1.16.$ip" "sudo -S -p '' bash -c $(printf '%q' "$*")"; }

nfs() {
  local ip=$1
  rs "$ip" "DEBIAN_FRONTEND=noninteractive apt-get install -y -q nfs-common python3-venv >/dev/null
    mkdir -p /mnt/sentinel-pulse-archive
    grep -q ' /mnt/sentinel-pulse-archive ' /etc/fstab || echo '$FSTAB' >> /etc/fstab
    systemctl daemon-reload
    u=\$(systemd-escape --path --suffix=automount /mnt/sentinel-pulse-archive)
    systemctl restart \"\$u\"
    ls /mnt/sentinel-pulse-archive >/dev/null && findmnt -n -o SOURCE,FSTYPE -T /mnt/sentinel-pulse-archive"
}

worker() {
  local ip=$1
  ssh "10.1.16.$ip" 'git -C ~/eBPF-project pull -q --ff-only'
  rs "$ip" "set -e
    install -d -m 0755 /opt/sentinel-pulse
    rm -rf /opt/sentinel-pulse/sentinel_pulse
    cp -r /home/dat/eBPF-project/sentinel_pulse /opt/sentinel-pulse/sentinel_pulse
    git -C /home/dat/eBPF-project rev-parse HEAD > /opt/sentinel-pulse/SOURCE_COMMIT
    test -x /opt/sentinel-pulse/venv/bin/python || python3 -m venv /opt/sentinel-pulse/venv
    test -x /opt/sentinel-pulse/runtime-venv/bin/python || python3 -m venv /opt/sentinel-pulse/runtime-venv
    /opt/sentinel-pulse/runtime-venv/bin/pip install -q --disable-pip-version-check \$(grep -E '^numpy==' /opt/sentinel-pulse/sentinel_pulse/requirements-lock.txt)
    install -m 0644 /opt/sentinel-pulse/sentinel_pulse/systemd/sentinel-pulse-resolver.service /etc/systemd/system/
    systemctl daemon-reload
    systemctl enable -q sentinel-pulse-resolver.service
    systemctl restart sentinel-pulse-resolver.service
    for _ in \$(seq 30); do test -s /run/sentinel-pulse/allowed-cgroups && break; sleep 1; done
    echo \"\$(hostname): commit \$(cut -c1-7 /opt/sentinel-pulse/SOURCE_COMMIT), numpy \$(/opt/sentinel-pulse/runtime-venv/bin/python -c 'import numpy; print(numpy.__version__)'), \$(wc -l < /run/sentinel-pulse/allowed-cgroups) cgroup production\""
}

master() {
  rs "$MASTER" "DEBIAN_FRONTEND=noninteractive apt-get install -y -q gcc libc6-dev sshpass >/dev/null"
  ssh "10.1.16.$MASTER" 'set -e; git -C ~/eBPF-project pull -q --ff-only
    lock=~/eBPF-project/sentinel_pulse/requirements-lock.txt
    for v in ~/ml-venv ~/.venvs/sentinel-pulse; do
      test -x $v/bin/python || python3 -m venv $v
      $v/bin/pip install -q --disable-pip-version-check -r $lock
    done
    install -d -m 700 ~/.ssh; touch ~/.ssh/known_hosts
    for w in '"${WORKERS[*]}"'; do ssh-keygen -F 10.1.16.$w >/dev/null || ssh-keyscan -t ed25519 10.1.16.$w 2>/dev/null >> ~/.ssh/known_hosts; done
    echo "master: gcc $(gcc -dumpversion), $(~/ml-venv/bin/python -c "import numpy, scipy; print(\"numpy\", numpy.__version__, \"scipy\", scipy.__version__)"), known_hosts $(grep -c . ~/.ssh/known_hosts)"'
}

for ip in "$MASTER" "${WORKERS[@]}"; do echo "== NFS .$ip"; nfs "$ip"; done
echo "== master .$MASTER"; master
for ip in "${WORKERS[@]}"; do echo "== worker .$ip"; worker "$ip"; done
```

#### `testbed/cluster-restore/vault-unseal.sh` {#testbedcluster-restorevault-unsealsh}

Unseal Vault sau khi pod khởi động lại (Vault không tự unseal). Chạy trên master. VAULT_INIT_FILE: file kết quả \"vault operator init\" của bước 05 (quyền 600, ngoài repo).

``` bash
#!/usr/bin/env bash
# Unseal Vault sau khi pod khởi động lại (Vault không tự unseal). Chạy trên master.
# VAULT_INIT_FILE: file kết quả "vault operator init" của bước 05 (quyền 600, ngoài repo).
set -euo pipefail
INIT=${VAULT_INIT_FILE:?}
for i in 0 1 2; do
  if kubectl -n vault exec vault-$i -c vault -- vault status -format=json | jq -e '.sealed == false' >/dev/null; then
    echo "vault-$i: đã unseal"; continue
  fi
  for k in 0 1 2; do
    kubectl -n vault exec vault-$i -c vault -- vault operator unseal "$(jq -r ".unseal_keys_b64[$k]" "$INIT")" >/dev/null || true
  done
  kubectl -n vault exec vault-$i -c vault -- vault status -format=json | jq -r '"vault-'$i': sealed=\(.sealed)"'
done
```

### 12.3 Kiểm tra sau khôi phục (06/12/2026, 07:45 UTC) {#123-kiểm-tra-sau-khôi-phục-06122026-0745-utc}

Chạy trên master: `bash ~/restore-1206/12-verify.sh` (nội dung ở 12.2). Kết quả:

  Hạng mục                            Kết quả
  ----------------------------------- -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
  Node                                4/4 `Ready`, v1.37.3, Ubuntu 26.04.1
  Helm                                28 release, tất cả `deployed` (phiên bản ở mục 11.3)
  Pod lỗi                             Không có; không pod `Running` nào chưa Ready
  Vault                               vault-0/1/2 `sealed=false`, HA
  External Secrets                    ClusterSecretStore `vault` Ready; 6/6 ExternalSecret `True`
  Dữ liệu                             CNPG `Cluster in healthy state` (3/3, primary `aims-postgres-cnpg-2`); Kafka `True`; RabbitMQ 3/3; Redis 3/3 và Sentinel 3/3; MinIO 2/2, Tenant `Initialized`
  Chính sách                          4 ClusterPolicy Kyverno `Ready`; Gatekeeper `production-runtime-hardening` ở chế độ `deny`; TracingPolicy `aims-sensitive-exec` và 4 TracingPolicy của Pulse (mục 13); PSA `enforce=restricted`
  GitOps                              Argo CD `aims-production` `Synced` / `Healthy`; 10 Rollout đều 4/4
  gVisor                              Pod `runtimeClassName: sandbox` trên `worker3` in `Starting gVisor...`
  Audit                               kube-apiserver chạy với `--audit-policy-file=/etc/kubernetes/audit-policy.yaml` và ghi `/var/log/kubernetes/audit/audit.log`
  Velero                              BackupStorageLocation `Available`; lịch `production-daily` `Enabled`; bản sao lưu thử ns `minio-operator` `Completed` (56 đối tượng, 0 lỗi), đã xoá sau khi kiểm
  HTTP qua Gateway (NodePort 30573)   `/`, `/api/health/`, `/api/products/` đều 200

#### 12.3.1 Sự cố gặp khi khôi phục và cách xử lý {#1231-sự-cố-gặp-khi-khôi-phục-và-cách-xử-lý}

Cách xử lý đã nằm sẵn trong các script ở 12.2. Chạy lại theo thứ tự thì không gặp lại.

  Sự cố                                                                        Nguyên nhân                                                                                                                                                                                                                                                                   Cách xử lý (script)
  ---------------------------------------------------------------------------- ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- ------------------------------------------------------------------------------------------------------------------------------------------------------
  Gatekeeper `Pending`                                                         Values của AIMS chọn node `aims.io/node-pool: system`; cụm mới không có nhãn này                                                                                                                                                                                              Bỏ các dòng `aims.io/node-pool` khỏi values (`03`)
  PVC của Trivy `Pending`                                                      Cụm chưa có StorageClass mặc định                                                                                                                                                                                                                                             Đặt `nfs-aims` làm mặc định (12.1, mục 5)
  Kyverno từ chối `ClusterPolicy`                                              Kyverno 1.20 bỏ `kyverno.io/v1 ClusterPolicy`                                                                                                                                                                                                                                 Ghim chart 3.9.2 / v1.19.2 (`03`)
  TracingPolicy bị từ chối                                                     Tetragon 1.8 bắt buộc `returnArg` khi `return: true`                                                                                                                                                                                                                          Sinh bản manifest có `returnArg: {index: 0, type: int}` (`08`)
  Pod kẹt `Terminating`                                                        Ubuntu 26.04 giam `runc` trong profile AppArmor `runc`; profile `aims-restricted` không cho nhận signal từ `runc`                                                                                                                                                             Thêm `signal (receive) peer=runc` vào profile dẫn xuất (`07`)
  Postgres đổi primary và một replica không lên lại                            Restart containerd/kubelet ở bước `07` làm CNPG failover; `pg_rewind` thiếu quyền trên hàm hệ thống                                                                                                                                                                           Cấp quyền cho `streaming_replica` (`cnpg-rewind-grants.sql`, `11`)
  Service lỗi kết nối Postgres, `/api/products/` trả 500                       Sau restart containerd, pod rời ambient mesh (ztunnel báo `:15008 Connection refused`)                                                                                                                                                                                        Xoá pod `istio-cni-node` trên từng node để enroll lại; xoá pod đang crash (`07`, `11`)
  Rollout kẹt 2/4                                                              Deployment cũ của Helm chưa bị xoá, nên quota `limits.cpu` 70 đã đầy                                                                                                                                                                                                          Xoá 10 Deployment cũ khi Rollout tương ứng đã có pod sẵn sàng (`10`)
  ExternalSecret `False`                                                       Vault bị seal lại sau khi pod khởi động lại                                                                                                                                                                                                                                   Chạy `vault-unseal.sh`, rồi annotate `force-sync` cho ClusterSecretStore và các ExternalSecret
  MinIO `ImagePullBackOff`                                                     Image `quay.io/minio/minio` của AIMS bị từ chối (401); Docker Hub và `dl.min.io` cũng không phát bản này                                                                                                                                                                      Dùng `cgr.dev/chainguard/minio` ghim digest. Operator chỉ đổi image khi MinIO đang chạy, nên đổi image trực tiếp trên StatefulSet rồi xoá pod (`09`)
  Tenant báo không thấy Prometheus                                             Operator thiếu `PROMETHEUS_NAMESPACE` / `PROMETHEUS_NAME`                                                                                                                                                                                                                     `helm upgrade` operator với `minio-operator-values.yaml` của AIMS (`09`)
  Tenant kẹt `Waiting for Tenant to be healthy`, Velero không tới được MinIO   Cụm cũ gắn ambient cho 8 namespace ngoài production (`cnpg-system`, `minio-operator`, `observability`, `opensearch`, `rabbitmq-system`, `redis-operator`, `strimzi-system`, `velero`); cụm mới thiếu. Production chạy mTLS STRICT nên reset kết nối plaintext từ ngoài mesh   Gắn lại nhãn `istio.io/dataplane-mode=ambient` như cụm cũ (`09`)
  Pod kiểm gVisor kẹt `PodInitializing`                                        Ns `default` có `istio-injection=enabled` (như cụm cũ), nên pod kiểm bị chèn sidecar                                                                                                                                                                                          Pod kiểm gắn `sidecar.istio.io/inject=false` (`12`)

#### 12.3.2 Sau khi một node hoặc cả cụm khởi động lại {#1232-sau-khi-một-node-hoặc-cả-cụm-khởi-động-lại}

``` bash
# trên master
VAULT_INIT_FILE=<file init Vault, quyền 600, ngoài repo> bash ~/restore-1206/vault-unseal.sh
kubectl annotate clustersecretstore vault force-sync=$(date +%s) --overwrite
kubectl annotate es -A --all force-sync=$(date +%s) --overwrite
bash ~/restore-1206/11-recover-after-node-restart.sh   # grant CNPG, enroll lại ambient, xoá pod crash, thử HTTP
bash ~/restore-1206/12-verify.sh
```

### 12.4 Chạy Pulse và lấy kết quả {#124-chạy-pulse-và-lấy-kết-quả}

#### 12.4.1 Chuẩn bị Pulse trên cụm {#1241-chuẩn-bị-pulse-trên-cụm}

**NFS** (trên master và mỗi worker): mount `10.1.16.233:/sentinel-pulse` vào `/mnt/sentinel-pulse-archive`, dạng automount systemd. Kiểm:

``` bash
u=$(systemd-escape --path --suffix=automount /mnt/sentinel-pulse-archive)
sudo systemctl start "$u"; findmnt -T /mnt/sentinel-pulse-archive
```

**Code và môi trường** trên mỗi worker: `/opt/sentinel-pulse` giữ bin, policy, `venv` (resolver) và `runtime-venv` (worker). Gói Python ghim trong `sentinel_pulse/requirements-lock.txt`.

**Resolver** (mỗi worker):

``` bash
sudo install -m 0644 sentinel_pulse/systemd/sentinel-pulse-resolver.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now sentinel-pulse-resolver.service
cat /run/sentinel-pulse/allowed-cgroups | wc -l      # số container production trên node
```

**Tetragon policy và tài nguyên:**

``` bash
kubectl apply -f sentinel_pulse/k8s/tetragon-rca-runtime-policy.yaml     # runtime + fork
kubectl apply -f sentinel_pulse/k8s/tetragon-rca-flow-policy.yaml
kubectl apply -f testbed/k8s/tetragon-sentinel-pulse-exec-provenance.yaml
kubectl -n kube-system patch ds tetragon --type strategic --patch-file testbed/k8s/tetragon-cpu-request.yaml   # từ 03/12; helm upgrade sau đó sẽ bỏ patch này
```

**Bộ phát tải và giám sát:**

``` bash
kubectl apply -f testbed/k8s/aims-sentinel-loadgen.yaml
kubectl apply -f testbed/k8s/production-loadgens.yaml
bash testbed/traffic/set_aims_traffic_regime.sh steady      # đặt tay một chế độ; lượt chạy tự áp theo lịch
kubectl apply -f testbed/k8s/monitoring/sentinel-pulse-alerting.yaml
kubectl apply -f testbed/k8s/monitoring/sentinel-pulse-infinity-datasource.yaml
python3 scripts/ops/build_pulse_dashboard.py --bridge http://10.1.16.234:9478 > testbed/k8s/monitoring/sentinel-pulse-dashboard.json
```

#### 12.4.2 Build và proof probe (mỗi worker) {#1242-build-và-proof-probe-mỗi-worker}

Cần `clang`, `bpftool`, `libbpf-dev` và BTF của kernel (`/sys/kernel/btf/vmlinux`).

``` bash
cd sentinel_pulse/ebpf
make tokens TOKENS_BUILD_DIR=/home/dat/pulse-tokens-prog-bee57bf/build
sudo python3 scripts/token_probe_proof.py --build /home/dat/pulse-tokens-prog-bee57bf/build \
     --proof /home/dat/pulse-tokens-prog-bee57bf/proof --source-commit <commit bee57bf…>
sudo python3 scripts/lineage_probe_proof.py ...          # 8 kiểm tra thẻ dòng dõi trên pod thử
```

Trên cụm mới (kernel 7.0), build `pulse-tokens-prog-efdf8c9` đạt proof token và proof dòng dõi trên cả 3 worker ngày 06/12 (mục 13). Trên cụm cũ, proof của build `pulse-tokens-prog-bee57bf` đạt trên cả 3 worker ngày 24/11. `CONFIG.json` của lượt cuối trỏ tới:

- `/home/dat/pulse-tokens-prog-bee57bf/build/pulse_counter_tokens_loader`;
- `.../build/pulse_counter_tokens.bpf.o`;
- `.../proof`.

#### 12.4.3 Snapshot code của lượt {#1243-snapshot-code-của-lượt}

Sau khi push commit lên `main`, tạo một bản clone của commit đó trên NFS tại `/mnt/sentinel-pulse-archive/runtime-<commit>-<ngày>/source` (lượt cuối: `runtime-da78519-20261128`). Checkout làm việc trên các VM được đồng bộ bằng:

``` bash
LAB_SSH_PASSWORD=<mật khẩu lab> bash scripts/sync_cluster_checkouts.sh
```

#### 12.4.4 Capture normal {#1244-capture-normal}

Trên .234, user `dat`, từ thư mục snapshot. Không đặt `TOKEN_MODELS` thì là capture; `traffic` chỉ chạy bộ sinh tải.

``` bash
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

``` bash
python3 scripts/compress_raw_frames.py ...
```

#### 12.4.5 Fit mô hình {#1245-fit-mô-hình}

Trên .234, root; mỗi bước là một unit `systemd-run` có giới hạn bộ nhớ, tổng khoảng 9 giờ.

``` bash
OUT=/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128 bash scripts/fit_final_models.sh
DRY=1 OUT=... bash scripts/fit_final_models.sh            # in lệnh, không chạy
```

Script:

1.  chạy `scripts/analysis/token_branch_fit.py` cho mô hình t3 theo workload (`--top 3 --trim 0.005 --alpha 0.0003 --block 60 --folds 5 --fold-seconds 1800`);
2.  chạy cùng script với `--part session --share 0.5` cho mô hình session gộp;
3.  chạy với `--by-prog` cho mô hình theo chương trình (B2);
4.  tính A6 bằng `scripts/analysis/improvement_round2.py a6`;
5.  ghi `SESSION-S1a-A6.json` bằng `scripts/analysis/session_branch_config.py`.

Dữ liệu học:

- capture 1124 (train và validation);
- capture 1121;
- đuôi normal của lượt 1119;
- capture sale 1127.

#### 12.4.6 Đăng ký protocol {#1246-đăng-ký-protocol}

Viết `sentinel_pulse/protocol/<tên>.json` (kỳ vọng, định nghĩa chỉ số, code phân tích), commit và push **trước** khi lượt bắt đầu. Lượt cuối: `pulse-live-diurnal-final-v1.json`, đăng ký 28/11 17:14 (+07), lượt bắt đầu 17:23.

#### 12.4.7 Lượt live cuối {#1247-lượt-live-cuối}

Biến môi trường suy ra từ `CONFIG.json` của lượt (945 cặp; tốc độ, PAD, bật--tắt, lệnh quản trị v6, LOTL, event-generator, diurnal):

``` bash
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

#### 12.4.8 Phân tích và biên nhận {#1248-phân-tích-và-biên-nhận}

Trên .234, root:

``` bash
RUN=pulse-live-diurnal-final-1128 FIT=/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128 \
  PROTOCOL=sentinel_pulse/protocol/pulse-live-diurnal-final-v1.json \
  PROG=/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128/session-prog \
  bash scripts/analyze_live_run.sh
```

Script:

1.  chờ `TERMINAL.json` của 3 worker;
2.  để bridge và RCA xả 10 phút;
3.  dừng các unit của lượt;
4.  chạy song song:
    - `live_results.py`: H0--H10 trên cảnh báo live;
    - `native_stream.py`;
    - `burden_context.py`, `burden_labels.py`;
    - `bridge_delivery.py`, `alert_delivery_latency.py`;
    - `session_stream.py`: S0, S1a, S1a + A6, B2 trên cùng cửa sổ;
    - `rca_coverage.py`, `rca_rank_diff.py`, `rca_tree_quality.py`.

Lượt cuối thực tế chạy chuỗi này dưới unit `final-analysis-1130` (log `chain.log` trong biên nhận). `scripts/analyze_live_run.sh` là bản gom lại cùng các bước. Kết quả chép vào `validation-evidence/results-20261201/pulse-live-diurnal-final-1128/`.

#### 12.4.9 Dataset {#1249-dataset}

``` bash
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

#### 12.4.10 Đo chi phí {#12410-đo-chi-phí}

``` bash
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

#### 12.4.11 Kiểm số, test và tài liệu {#12411-kiểm-số-test-và-tài-liệu}

``` bash
python3 scripts/audit/headline_numbers.py --markdown docs/AUDIT.md
uv run --with pytest --with numpy --with scikit-learn --with scipy python -m pytest -q tests
cd thesis && tectonic main.tex            # đồ án
cd paper/latex && tectonic paper.tex      # bài báo USENIX Security '27
```

## 13. Chạy Pulse trên cụm mới: việc còn lại {#13-chạy-pulse-trên-cụm-mới-việc-còn-lại}

Nền tảng đã khôi phục ở mục 12.2, gồm Tetragon. Pulse chưa chạy trên cụm mới. Có bốn nhóm việc, theo thứ tự; nhóm 1--3 đã xong, còn nhóm 4. MinIO là một trong 21 workload, nên phải chạy trước khi thu normal; MinIO chạy từ 06/12 (mục 11.3).

1.  **Sửa IP và hostname worker trong code: xong ngày 06/12/2026** (chủ đồ án đồng ý). Worker mới là `worker1/2/3` = `.235/.236/.237`; master vẫn là `.234`. File đã sửa:

    - `sentinel_pulse/pipeline/plan_run.py` (`WORKERS`);
    - `scripts/launch_run.sh` (IP và tên node);
    - `scripts/app_overhead_ab.py` (`WORKERS`, `NODE_NAMES`);
    - `scripts/ssh_lab.py`, `scripts/load_cost_run.sh`, `scripts/sync_cluster_checkouts.sh`.

    Các chỗ trỏ tới bridge `10.1.16.234:9478` giữ nguyên, vì master không đổi. Protocol đã đăng ký giữ nguyên IP cũ: đó là bản ghi của các lượt trên cụm cũ. Kiểm tra lại: `rg '10\.1\.16\.23[89]|k8s-worker' sentinel_pulse scripts testbed` chỉ còn khớp trong `sentinel_pulse/protocol/`. Test: 375 passed, 7 skipped.

2.  **Build và proof probe trên kernel 7.0: xong ngày 06/12/2026.**

    - Lỗi gặp phải: trên Linux 7.0, `__seccomp_filter` bỏ tham số `seccomp_data` (còn `this_syscall`, `recheck_after_trace`), nên verifier từ chối hook `fexit` viết cho 6.8.
    - Cách sửa (commit `efdf8c9`): `sentinel_pulse/ebpf/seccomp_filter_nargs.sh` đọc số tham số từ BTF; `Makefile` truyền `PULSE_SECCOMP_FILTER_NARGS`, và mặc định 3 giữ nguyên build của 6.8.
    - Build `/home/dat/pulse-tokens-prog-efdf8c9` trên mỗi worker (clang 21.1.8, libbpf 1.6.3).
    - Proof token đạt trên cả 3 worker: một token cho mỗi syscall (441.852, 456.188, 455.164 sự kiện, khớp từng cái), đường seccomp đúng, 5 token mẫu đúng.
    - Proof dòng dõi đạt 12/12 kiểm tra trên cả 3 worker (pod thử busybox, `crictl exec`).

3.  **Chuẩn bị node: xong ngày 06/12/2026** (`testbed/cluster-restore/13-pulse-node-prep.sh`):

    - NFS `10.1.16.233:/sentinel-pulse` automount ở `/mnt/sentinel-pulse-archive` trên master và 3 worker;
    - `/opt/sentinel-pulse` (mã nguồn `efdf8c9`, `venv`, `runtime-venv` với numpy 2.5.2) và resolver chạy trên 3 worker: sau khi MinIO chạy, cả 3 worker thấy đủ 21/21 workload, khớp danh sách `WORKLOADS` của `sentinel_pulse/pipeline/plan_run.py`;
    - đã áp các TracingPolicy RCA (`sentinel-rca-runtime-v1`, `sentinel-rca-fork-v1`, `sentinel-rca-flow-v1`, `sentinel-pulse-exec-provenance`), đều `enabled`, cùng `testbed/k8s/tetragon-cpu-request.yaml`;
    - đã áp bộ phát tải (chế độ `steady`) và luật cảnh báo (`sentinel-pulse-alerting.yaml`, datasource Infinity);
    - dashboard do `scripts/alert_bridge.sh` tạo khi chạy lượt;
    - master có `gcc`, `sshpass`, `/home/dat/ml-venv` và `/home/dat/.venvs/sentinel-pulse` (numpy, scipy theo `requirements-lock.txt`), known_hosts của `dat` có 3 worker.

4.  **Học lại mô hình.** Kernel, phiên bản nền tảng và ứng dụng đều đã khác, nên mô hình 1128 không dùng lại được. Protocol `sentinel_pulse/protocol/new-cluster-normal-capture-v1.json` (đăng ký 06/12 14:51 +07, chủ đồ án duyệt) gồm:

    - **thu normal** `pulse-token-capture-diurnal-newcluster-1206`: 24 giờ, profile diurnal, ghi event Kubernetes, lệnh vận hành định kỳ như capture 1124; không chạy việc nặng nào khác trong lúc thu;
    - **fit** bằng các bước của `scripts/fit_final_models.sh`, tham số đã đăng ký, chỉ trên capture này (80 % đầu để học, 20 % cuối để kiểm). Master có 30 GB nên các bước fit chạy lần lượt;
    - **kiểm capture:** đủ 21 workload trong ít nhất 95 % block 60 s; worker chạy hết lượt; số giờ mỗi chế độ tải; số lệnh vận hành.

    Lượt live trên cụm mới cần protocol riêng và phải đề xuất trước.

    Kết quả trên cụm mới là một môi trường thứ hai. Nó không thay số đo trên cụm cũ.

## 14. Dữ liệu và bản sao lưu {#14-dữ-liệu-và-bản-sao-lưu}

- **NFS `.233`** (`/srv/nfs/sentinel-pulse`, 378 GiB) giữ dữ liệu của cụm cũ: lượt cuối 1128, fit 1128, các lượt thu 1119/1121/1124/1127, các lượt sau 1128 (`pulse-live-b3-audit-1201`, `pulse-live-rca-ring-1202`, `pulse-live-rca-stream-1203`, `pulse-rca-rehearsal-1203`, `falco-logs-1203`), snapshot `runtime-*` của chúng, `pulse-live-v7-fit-1118`, `pulse-next-run-model`, `tools` (event-generator), `references`. Từ 06/12 cùng NFS này còn chứa PVC của AIMS trên cụm mới, nên không xoá hay dời thư mục dữ liệu cũ.
- **Bản sao lưu cụm cũ trên host** `/home/tndat/lab-backup-20261204/` (1,7 GB, ngoài repo):

  File                                                        Nội dung
  ----------------------------------------------------------- ---------------------------------------------------------------------------------------------------------------------------------------------------------------------
  `k8s-master-234/cluster-export.tgz`                         Helm (values, manifest, lịch sử của 34 release, danh sách repo), 274 loại tài nguyên k8s dạng YAML, secret tách riêng, danh sách node, pod, image
  `k8s-master-234/etcd-snapshot-and-pki.tgz`                  Snapshot etcd 04/12, `/etc/kubernetes/pki`, `admin.conf`, các bản sao lưu cụm cũ
  `k8s-master-234/home-dat.tgz`                               Home của .234 (gồm repo AIMS và `aims-deploy-20260729`), không có venv và cache
  `k8s-master-234/var-tmp-outputs.tgz`                        Kết quả phân tích trong `/var/tmp` của .234, CB-DS
  `k8s-master-234/var-tmp-exploit-scripts.tgz`                12 script và log verify-exploit cũ
  `aims-data/aims-postgres-cnpg-pg_dumpall.sql.gz`            Dump toàn bộ PostgreSQL của AIMS (đã dùng để khôi phục trên cụm mới)
  `nodes/etc-10.1.16.23x.tgz`, `nodes/info-10.1.16.23x.txt`   fstab, netplan, unit systemd, cấu hình kubelet và containerd, static pod; uname, lsblk, df của từng node cũ
  `worker-23x/pulse-and-home.tgz`                             `/opt/sentinel-pulse` (không venv), `sentinel-pulse-deploy`, `sentinel-pulse-stage`, probe `pulse-tokens-prog-bee57bf` (build cho 6.8), `aims-backend-prod-sim.tar`

- **Không sao lưu:** LID-DS 2021/2019 (công khai, phải tải lại để chạy lại), các bản Velero trong MinIO và `/srv/longhorn-backup` (sao lưu của chính cụm cũ), venv.
- **Đường lab → host qua VPN** đo được khoảng 1 MB/s (200 MB trong 191 s, 04/12), nên dataset để lại trên `.233`. Mô hình, CONFIG và snapshot runtime (khoảng 1 GB) nên được chép về host làm bản dự phòng.
- Mọi số của đồ án vẫn kiểm được từ repo (`scripts/audit/headline_numbers.py`); tính lại từ dữ liệu thô hay học lại mô hình thì cần `.233`.

## 15. Cấu trúc repo {#15-cấu-trúc-repo}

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


# Phụ lục

## Phụ lục A. Biên nhận của lượt live cuối (nguyên văn tiếng Anh, `validation-evidence/results-20261201/pulse-live-diurnal-final-1128/README.md`) {#phụ-lục-a-biên-nhận-của-lượt-live-cuối-nguyên-văn-tiếng-anh-validation-evidenceresults-20261201pulse-live-diurnal-final-1128readmemd}

### Setup

  Item         Value
  ------------ ------------------------------------------------------------------------------------------------------------------
  Protocol     `sentinel_pulse/protocol/pulse-live-diurnal-final-v1.json`, registered 28/11 17:14 (+07), before the run
  Run          28/11 17:23 to 30/11 19:23 (+07), 180,000 s
  Snapshot     `runtime-da78519-20261128`
  Alert path   S1a + A6. Models: `pulse-live-burst-fit-1128` (MODELS sha256 `d6d1aef4...`, `SESSION-S1a-A6.json` `bed55930...`)
  Probe        `pulse-tokens-prog-bee57bf`
  Traffic      load-diurnal-v1 profile for the whole run
  Campaign     the options of pulse-live-final-v1: 945 pairs

`CONFIG.json` is the run\'s frozen configuration. The analyses were run by `scripts/final_analysis_1130.sh` (unit `final-analysis-1130` on .234; log `chain.log`).

### Run health

**Workers.**

- Each worker ran 180,000 s and ended in `completed_capture`.
- Each worker recorded about 360,000 frames, which is the full 0.5 s cadence.
- `insert_fail` was 0 on all three workers, so the gram map never overflowed.
- 23.7 million token windows were scored live: p50 0.19 s and p95 0.32 s after the window closed.
- The only issues were `cadence_gap`: 324 on worker1, 714 on worker3, 26 on worker4. Those on worker3 cluster at the peak hours.

**Campaign.**

- 945/945 pairs; the campaign ended 30/11 06:35.
- Every trial pair ran to its end. None stopped midway, unlike the Kafka staging failure of 1119.
- The event generator gave 486 executed, 225 error, 219 skipped and 5 unknown outcomes. An action that cannot run skips only its own step.

**Traffic and records.**

- 37 diurnal phases were applied, none failed.
- 5,801 Kubernetes events were recorded.
- The offline rescoring of 155,845 trial windows matches the live scores; the largest difference is 0 (`live-attribution.json.gz`, gate).

### Registered hypotheses (all met)

The source is `pulse-live-final.json`, written by `scripts/analysis/pulse_live_v4.py` on the live alerts.

  Hypothesis                                                  Rule                                                                Result
  ----------------------------------------------------------- ------------------------------------------------------------------- --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
  H0 primary set (6, 12, 24 per s)                            recall \>= 95 %, control \<= 5 %, precision \>= 95 %, p95 \<= 3 s   311/311; control 0/311; precision 100 %; p95 kernel -\> end of alarm window 0.48 s (p50 0.24 s)
  H3 PAD 300                                                  \>= 95 %                                                            104/104 (p95 0.41 s)
  H7 slow rates                                               \>= 95 % each                                                       0.1 per s 105/105; 0.5 per s 103/103
  H8 on-off 10 s                                              \>= 95 %                                                            103/103 (control 1/103; p95 0.49 s)
  H9 recall per regime (regimes with \>= 30 primary trials)   \>= 95 % in each                                                    night 100/100, peak 67/67, steady 60/60, recovery 43/43, toolmix 35/35. Burst holds 6 primary trials (6/6), below 30, so it is not tested
  H10 burden per regime on the normal tail                    no regime above 3 x pooled                                          S1a + A6 (the alert path, recomputed offline): pooled 0.350 episodes per replica-hour. Largest is burst, 0.72 (2.07 x); then peak 0.54 (1.55 x), recovery 0.28, steady 0.28, toolmix 0.23. The tail holds no night

### Other results

**All rates, every trial.**

  Set                   Detected
  --------------------- --------------------------------------------------------------------------
  Attacks               728/728 (0.1 to 24 per s; every one of the five fixture scenarios 100 %)
  Idle control          0/728
  Living off the land   695/728 (95.5 %); primary 298/311
  Event generator       546/550

Three event-generator actions fell below 100 %:

- `CreateHiddenFilesOrDirectories`, 39/40;
- `FindAwsCredentials`, 38/39;
- `RemoveBulkDataFromDisk`, 37/39.

**Harmless behaviour flagged.**

- Harmless binary: 728/728.
- Operator commands: 490/662 (74.0 %). On pulse-live-final-1119 it was 585/606.

Operator commands by command (`pulse_live_v4`, H0 pairs):

  Group                             Command    Flagged
  --------------------------------- ---------- ---------
  Routine, learnt in capture 1124   sleep      11/69
                                    find       38/60
                                    stat       42/74
                                    grep       42/62
                                    wc         46/77
  Held out                          hostname   44/53
                                    head       72/72
                                    printenv   72/72
                                    whoami     54/54
                                    ls_tmp     69/69

**Burden on the normal tail.**

- The tail runs from 30/11 06:35 to 19:23: 297 episodes over 850.2 replica-hours, 0.349 episodes per replica-hour.
- 283 episodes are single-replica; 14 are multi-replica (`burden-context.json`).
- By stream: native 148, mixed 149 (`burden-labels.json`).
- 3 episodes fall near Kubernetes events, all `SuccessfulUpdate` on rabbitmq.

**Alert delivery** (`bridge-delivery.json`, `alert-delivery.json.gz`).

- The bridge delivered 5,615/5,615 episodes; decision to Alertmanager receipt took p95 0.084 s. There were no stalled spans.
- Kernel to Alertmanager push, attack trials: 934/935 alerted, p50 0.49 s, p95 0.75 s.
- On pulse-live-final-1119 this push took p95 3.04 s, before the bridge fix of 21/11.

**RCA** (`rca-coverage.json`).

- 846 attack cases.
- The stored rank puts the attack first in 65.0 % of cases and in the top 5 in 86.4 %.
- Preview to case: p95 2.75 s.

**Attribution** (`live-attribution.json.gz`). Of the primary trials, 308/311 are flagged on attack-specific windows; 2 only at the launch.

### Offline on the same windows

The source is `session-stream.json.gz`, from `scripts/analysis/session_stream.py`.

  System                                                                         Attacks (primary)   Lotl      Event generator   Control   Operator commands   Burden (tail)
  ------------------------------------------------------------------------------ ------------------- --------- ----------------- --------- ------------------- ---------------------------------------------
  S0, t3 whole window, same models                                               310/311             697/728   545/550           1/728     428/662             0.472 (burst 3.44 x pooled: H10 would fail)
  S1a without A6 (`session-stream-no-a6.json.gz`)                                311/311             695/728   546/550           0/728     490/662             0.362
  **S1a + A6 (alert path)**                                                      311/311             695/728   546/550           0/728     490/662             **0.350**
  B2, per-program models, 200-block minimum (registered)                         311/311             695/728   545/550           2/728     507/662             0.787
  B2, 50-block minimum (registered secondary; `session-stream-prog50.json.gz`)   311/311             695/728   545/550           2/728     381/662             0.787

**Operator commands under B2 (exec-identity-v1).**

  Commands   S1a + A6   B2, 200 blocks   B2, 50 blocks
  ---------- ---------- ---------------- ---------------
  Routine    226/423    233/423          73/423
  Held-out   410/421    420/421          420/421

- **With the 50-block minimum**, the routine commands get their own models: sleep falls to 1/86, and the other routine commands fall as well. Attacks are unchanged, and the held-out commands stay flagged as new programs.
- **The cost is burden.** Under both minimums the program models more than double the burden on the normal tail (0.350 → 0.787), and idle control rises to 2/728.
- **The extra episodes are concentrated in a few services:** inventory 82, order 80, catalog 55 episodes under B2, against 55, 35 and fewer under S1a + A6.
- **A likely cause, not yet attributed per program:** the program models are noisier than the pooled one; python\'s held-out exceedance in the fit is 1.16 %, against 0.26 % for the pooled session model.
- **B2 is reported as measured; it is not a candidate for the alert path.**

**Native stream** (`native-stream-h0pairs.json`, `scripts/analysis/native_stream.py --h0-pairs`, rerun at a 16 GB cap after an out-of-memory at 8 GB). The native part alone, each window against the workload\'s t3 threshold, flags:

  Set                   Flagged
  --------------------- ----------------
  Operator commands     0/662
  Harmless binaries     0/728
  Attacks               0/728
  Living off the land   0/728
  Event generator       0/550
  Idle control          1/728 (on-off)

H1 of pulse-live-v6-v1 is met, as on pulse-live-final-1119. The attacks enter through `kubectl exec`, so they belong to the session stream.


## Phụ lục B. Trạng thái và các quyết định đang áp dụng (06/12/2026)

Tổng hợp từ `notes/STATE.md` và `notes/WORKLOG.md`; chỉ giữ những gì còn hiệu lực.

### B.1 Hệ thống cuối và phạm vi

- **Hệ thống cuối:** t3 + S1a + A6:
  - mô hình fit `pulse-live-burst-fit-1128`;
  - probe `pulse-tokens-prog-bee57bf`;
  - lượt cuối `pulse-live-diurnal-final-1128` (28–30/11).
- **Phạm vi khoá từ 02/12.** Thứ tự đã chốt: lượt kiểm RCA → áp hai mức cảnh báo → đọc lại đồ án → khoá code.
  - Không sửa đồ án và bài báo tới khi chủ đồ án mở lại.
  - Không tìm cải thiện mới.
  - Sửa code đang khoá phải được chủ đồ án đồng ý. Ví dụ: sửa IP worker cho cụm mới, đồng ý ngày 06/12.
- **Mục tiêu:** ML học từ normal phát hiện tấn công blind, với recall ≥ 95 %, precision ≥ 95 % và p95 ≤ 3 s. Binary vô hại và gánh cảnh báo càng thấp càng tốt.
- **Luật** (tripwire, novelty, bỏ phiếu) chỉ để so sánh "có và không có luật", không thay mô hình.
- **Quy trình chọn:**
  1. chọn trên LID-DS 2021 development và CB-DS;
  2. xác nhận trên LID-DS 2021 official;
  3. chạy live blind trên cụm;
  4. LID-DS 2019 làm cuối cùng.

  Mọi kỳ vọng được đăng ký trước, bằng protocol JSON trong `sentinel_pulse/protocol/`.
- **Mô hình đếm cũ** (cây + support) đã gỡ khỏi code ngày 02/12; danh sách code đã gỡ ở `validation-evidence/REMOVED_CODE.md`.

### B.2 Việc đã xong sau lượt cuối

- **RCA theo luồng** (02–03/12). Lượt `pulse-live-rca-ring-1202` trượt R_ring (53/69). Sau ba bước sửa đăng ký trước, lượt `pulse-live-rca-stream-1203` đạt:
  - L_ring 0/32;
  - L_lag p95 0,12 s;
  - W_alerts 44/44.

  Hai mức cảnh báo đã áp và diễn tập đạt (`validation-evidence/results-20261203/`).
- **Luật exec** (`exec-rule-baseline-v1`, 03/12):
  - kết quả: 306/311 tấn công, control 0, gánh 0, so với 311/311 của đường cảnh báo;
  - điều kiện đăng ký "kém không quá 1 điểm" không đạt, vì luật kém 1,6 điểm;
  - đã đưa vào đồ án (mục luật exec, chương 6) và bài báo (`tab:exec-rule`).
- **Tấn công chậm, offline** (`slow-attack-v1`, `slow-attack-defence-v1/v2`):
  - một thao tác lạ mỗi cửa sổ còn được bắt 5,5 %;
  - chèn có hiểu biết về mô hình: 0/544.

  Ứng viên A(30 s, 5) chỉ dùng offline, chưa vào hệ thống. Riêng A thêm 0,055 đợt/replica-giờ trên đuôi normal của lượt 1128.
- **Chi phí theo mức tải** (`load-cost-v1`, 04/12): xem Phần I mục 9.5. Mức 24 req/s bão hoà, nên chưa kết luận chi phí có tăng theo tải hay không.

### B.3 Tạm dừng, chờ chủ đồ án mở lại

- Baseline STIDE, mô hình học sâu (LSTM, autoencoder) và Falco (`token-baseline-v2` và amendment 1). Pha development đã chạy; pha official chưa chấm.
- Đưa A(30 s, 5) vào hệ thống.
- Ứng dụng thứ hai. Mọi lượt live mới phải gộp nhiều mục tiêu và được đề xuất trước.
- Cập nhật bài báo theo hệ thống cuối (Phần III mục P.1).

### B.4 Lab

- **Cụm cũ** (.234–.239, kernel 6.8) đã xoá ngày 04/12. Mọi kết quả của đồ án đo trên cụm này. Dữ liệu ở lại trên NFS `.233`; bản sao lưu nằm trên host (Phần V mục 14).
- **Cụm mới** (master .234, worker .235–.237, kernel 7.0) dựng ngày 05–06/12. Nền tảng đã khôi phục ngày 06/12 (Phần V mục 12.2–12.3). MinIO chạy bằng image Chainguard (chủ đồ án chọn) và Velero sao lưu được từ cùng ngày.
- **Pulse trên cụm mới** (06/12): code đã trỏ sang worker mới; probe chạy trên kernel 7.0 và đạt proof ở cả 3 worker; node đã chuẩn bị. Resolver thấy đủ 21 workload. Còn lại: học lại mô hình, bắt đầu bằng một lượt thu normal 24 giờ, profile diurnal (chủ đồ án duyệt ngày 06/12; Phần V mục 13).
