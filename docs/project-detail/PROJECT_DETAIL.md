Hệ thống cuối, kết quả cuối, cụm hiện tại và các lệnh để dựng lại toàn bộ. Nội dung gồm:

- **Phần I. Tổng quan:**
  - bài toán, mục đích và mọi khái niệm dùng trong đồ án;
  - ý tưởng lấy từ bài báo nào, và phần nào là của đồ án;
  - kiến trúc và mô hình, chi tiết tới công thức;
  - kết quả và giới hạn của hệ thống cuối.
- **Phần II. Cụm, lệnh và dữ liệu:**
  - cụm hiện tại và các công nghệ chạy AIMS;
  - các lệnh, theo thứ tự: dựng cụm → cài từng công nghệ → kiểm tra → chạy Pulse → lấy kết quả;
  - Pulse trên cụm mới;
  - dữ liệu và bản sao lưu.
- **Phần III. Trạng thái và các quyết định đang áp dụng.**

**Hệ thống cuối** gồm ba phần, gọi theo tên dùng trong suốt tài liệu:

- **workload model**: mô hình ngôn ngữ trên token syscall, một mô hình cho mỗi workload;
- **split scoring**: tách mỗi cửa sổ thành luồng native và luồng session (process vào qua `kubectl exec`); luồng session được chấm bằng **exec-session model**, một mô hình chung cho mọi workload;
- **noisy-workload threshold**: ngưỡng riêng cho workload ồn hơn mức chung.

**Nguồn.** Mọi con số lấy từ biên nhận trong `validation-evidence/`. Kết quả của hệ thống được đo trên cụm cũ, nay đã xoá (04/12/2026). Cụm hiện tại dựng ngày 05--06/12 và khôi phục nền tảng ngày 06/12 (Phần II).


# Phần I. Tổng quan {#phần-i-tổng-quan}

## 1. Bài toán, mục đích và câu hỏi nghiên cứu {#1-bài-toán-mục-đích-và-câu-hỏi-nghiên-cứu}

### 1.1 Bối cảnh {#11-bối-cảnh}

Kubernetes chạy container của nhiều ứng dụng trên cùng một kernel Linux. Một container bị chiếm quyền có thể dò kernel, đổi namespace, chạy binary lạ, hay theo dõi process khác. Một exploit đi qua ứng dụng có thể đọc file ngoài thư mục quen hoặc ghi dữ liệu bất thường. Mọi hành vi đó phải đi qua **syscall**, nên syscall là điểm quan sát chung cho tấn công ở tầng process.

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

  Câu hỏi                                                                                                                                                  Trả lời ở
  -------------------------------------------------------------------------------------------------------------------------------------------------------- -----------
  Mô hình học từ normal, chỉ dùng thông tin probe eBPF thu được, có bắt được exploit thật của dataset công khai với recall và precision trên 95 % không?   mục 9.1
  Lựa chọn thiết kế nào mang kết quả (loại thông tin, syscall có hook, tham số, cách đặt ngưỡng)? Mô hình có hơn một luật đếm chuỗi chưa thấy không?       mục 9.2
  Trên cụm thật, mô hình có đạt bốn kỳ vọng không, gánh cảnh báo bao nhiêu?                                                                                mục 9.3
  Mô hình tách được tấn công khỏi một process vô hại mới đến đâu?                                                                                          mục 9.4
  Probe và worker tốn bao nhiêu?                                                                                                                           mục 9.5
  Cảnh báo tới người nhận nhanh đến đâu; RCA có chỉ ra process gây cảnh báo không?                                                                         mục 9.6

## 2. Khái niệm cơ bản {#2-khái-niệm-cơ-bản}

Mỗi khái niệm có nghĩa và lý do cần dùng.

### 2.1 Kernel và eBPF {#21-kernel-và-ebpf}

  Khái niệm                                     Giải thích
  --------------------------------------------- -----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
  **Syscall** (lời gọi hệ thống)                Cách process nhờ kernel làm việc: mở file (`openat`), đọc (`read`), tạo process (`clone`, `execve`), đổi namespace (`setns`), kết nối mạng (`connect`). Kernel 6.8 x86-64 của cụm cũ có 373 ID syscall. Một ứng dụng ổn định chỉ dùng một phần nhỏ, theo những chuỗi lặp lại.
  **eBPF**                                      Cơ chế nạp chương trình nhỏ vào kernel đang chạy. **Verifier** của kernel kiểm trước rằng chương trình kết thúc và chỉ truy cập bộ nhớ hợp lệ. Chương trình gắn vào một điểm móc (hook) và ghi kết quả vào **map** (bảng khoá--giá trị mà user space đọc được). eBPF không có số thực dấu phẩy động, nên mọi phép tính xác suất của Pulse nằm ở user space.
  **Raw tracepoint `sys_enter` / `sys_exit`**   Hai hook chạy trước và sau **mọi** syscall của node. Ở `sys_exit` có giá trị trả về (mã lỗi, số byte). Vì chạy cho mọi syscall, container không được theo dõi cũng trả một phần chi phí.
  **BTF, CO-RE**                                Thông tin kiểu của kernel. Nhờ nó, probe đọc được `struct file` và cây dentry mà không phải biên dịch lại cho từng kernel. Khi build, kiểu của kernel được đọc từ BTF của chính kernel đang chạy.
  **cgroup**                                    Nhóm tài nguyên của kernel. Mỗi container có một cgroup riêng, nên ID cgroup xác định duy nhất container trên node. Probe lọc theo ID này.
  **Probe**                                     Phần eBPF của Pulse. Biến mỗi syscall của container được theo dõi thành một token 32 bit và đếm 4-gram theo thread. Có bốn chương trình BPF: `raw_tp/sys_enter`, `raw_tp/sys_exit`, `fexit/__seccomp_filter`, `raw_tp/sched_process_fork`.
  **Loader**                                    Chương trình C ở user space. Nó attach probe, nạp allow-list cgroup vào map `pulse_cgroups` (đọc file mỗi 500 ms), và mỗi 0,5 s rút các cửa sổ đã đóng khỏi map thành một dòng JSON (frame).
  **Build probe**                               Một thư mục chứa object eBPF, loader, fixture và benchmark, tạo bằng `make tokens`. Tên build mang commit, ví dụ `pulse-tokens-prog-bee57bf` của lượt cuối trên cụm cũ, `pulse-tokens-prog-efdf8c9` trên cụm mới.
  **Proof probe**                               Bằng chứng rằng một build chạy đúng **trên đúng kernel đó**. Proof token chạy một fixture trong cgroup cô lập rồi kiểm: mỗi syscall cho đúng một token, token mẫu đúng giá trị mong đợi, đường seccomp đúng, không rơi sự kiện. Proof dòng dõi kiểm thẻ dòng dõi trên pod thật. Proof ghi SHA-256 của object, loader và phiên bản kernel. **Worker từ chối chạy** nếu kernel, object hay proof không khớp. Vì vậy đổi kernel (cụm mới chạy 7.0) là phải build và proof lại.
  **Resolver**                                  Unit thường trực trên mỗi worker. Cứ 15 s nó hỏi container runtime (`crictl`), không cần quyền Kubernetes API, để biết pod nào của namespace `production` đang chạy trên node. Nó ghi hai file: allow-list cgroup (`/run/sentinel-pulse/allowed-cgroups`) và metadata cgroup → pod, container, workload (`/run/sentinel-pulse/cgroups.json`). Pod tạo tải, runner tấn công và chính Pulse bị loại.

### 2.2 Kubernetes và công cụ quanh nó {#22-kubernetes-và-công-cụ-quanh-nó}

  Khái niệm                               Giải thích
  --------------------------------------- --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
  **Pod, controller, replica**            Pod là đơn vị chạy (một hoặc vài container). Controller (Deployment, StatefulSet, Argo Rollout) tạo nhiều pod giống nhau gọi là **replica**, trải trên nhiều node.
  **Workload**                            Cặp (controller, tên container), ví dụ `production/aims-redis:aims-redis`. Các replica cùng image và code, nên Pulse huấn luyện **một mô hình cho mỗi workload**, dùng chung cho mọi replica. Cả cụm cũ lẫn cụm mới có 21 workload trong `production`.
  **Namespace `production`**              Nơi chạy ứng dụng AIMS. Đây là phạm vi được bảo vệ. Pod hạ tầng, pod tạo tải và master không được chấm điểm.
  **`kubectl exec`**                      Lệnh chạy một process mới bên trong container đang chạy. Mọi tấn công, lệnh quản trị và binary vô hại của campaign đi vào container qua đường này.
  **Tetragon**                            Công cụ an ninh runtime dựa trên eBPF của dự án Cilium. Pulse dùng nó làm **nguồn sự kiện cho RCA** (exec, fork, file, mạng), không dùng để phát hiện.
  **Falco**                               Công cụ phát hiện bằng luật trên luồng syscall. Đồ án dùng bộ **event-generator** của Falco làm một loại tấn công mô phỏng độc lập.
  **Prometheus, Alertmanager, Grafana**   Prometheus thu metric. Alertmanager nhận cảnh báo và chuyển cho người trực. Grafana vẽ dashboard. Pulse **đẩy thẳng** cảnh báo vào Alertmanager (API v2), không chờ Prometheus kéo theo chu kỳ, vì chu kỳ kéo thêm tới hàng chục giây.

### 2.3 Mô hình {#23-mô-hình}

  Khái niệm                                               Giải thích
  ------------------------------------------------------- -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
  **Token**                                               Một lần syscall đã mã hoá, theo thứ tự ưu tiên của bảng chữ `select1f`: (1) **mã lỗi**, nếu syscall nằm trong 27 syscall được giữ mã lỗi và trả về lỗi, ví dụ `openat!2` (ENOENT); (2) **mở file thành công**: `tên:chế độ:thư mục đầu`, ví dụ `openat:r:/etc`; (3) **đọc ghi thành công**: `tên#b` với b = min(15, ⌊log₂ số byte⌋), ví dụ `read#12` cho 4.096 byte; (4) **còn lại**: chỉ tên, ví dụ `getpid`. Trong kernel, token là số 32 bit: số syscall ở bit 23--31, loại token ở bit 21--22, chi tiết ở các bit còn lại; thư mục đầu được băm FNV-1a.
  **Bảng chữ `probe1f`**                                  Mô phỏng trên dataset đúng thứ tự token mà probe phát. Syscall không cần giá trị trả về phát token lúc **vào**, nên token của lời gọi chặn lâu (ví dụ `epoll_wait`) đến sớm hơn. Cho cùng kết quả với `select1f` trên development.
  **4-gram**                                              Chuỗi 4 token liên tiếp **của cùng một thread**. Mỗi thread giữ 4 token gần nhất. Lịch sử không bị cắt ở biên cửa sổ.
  **Cửa sổ**                                              0,5 s. Kernel đếm số lần mỗi (cgroup, cửa sổ, 4-gram) xuất hiện. Mỗi cửa sổ của một container được chấm một điểm.
  **Mô hình ngôn ngữ n-gram**                             Ước lượng xác suất token tiếp theo khi biết 3 token trước nó (\`P(t_i
  **Làm mượt Witten--Bell**                               Dành một phần xác suất cho điều chưa thấy, theo số token **khác nhau** từng theo sau một ngữ cảnh. Nhờ vậy một 4-gram chưa thấy nhưng gồm các bước quen vẫn có xác suất vừa phải, còn 4-gram có token lạ thì xác suất rất nhỏ.
  **Độ bất ngờ**                                          `−ln P`. Sự kiện càng khó xảy ra dưới mô hình normal thì càng bất ngờ.
  **Điểm cửa sổ (top-K)**                                 Trung bình K độ bất ngờ lớn nhất trong cửa sổ. Lấy các giá trị lớn nhất để vài sự kiện lạ không bị loãng giữa hàng nghìn sự kiện quen; lấy nhiều hơn 1 để một sự kiện hiếm đơn lẻ không đủ làm báo. Hệ thống cuối dùng K = 3.
  **Khối cực đại**                                        Đơn vị normal để đặt ngưỡng: một bản ghi trên dataset, một khối 60 s của một container trên cụm. Lấy điểm cửa sổ lớn nhất của mỗi khối.
  **Phân bố Gumbel, α′**                                  Mô tả phân bố của các cực đại. Ngưỡng τ là mức mà một khối normal chỉ vượt với xác suất α′. Kiểm định bác giả thiết Gumbel trên cả dataset lẫn cụm, nên α′ là **núm chỉnh**, không phải tỉ lệ báo nhầm được bảo đảm.
  **Cross-fit, điểm giữ ra**                              Nếu chấm normal bằng chính mô hình đã học nó, điểm thấp hơn thực tế và ngưỡng sẽ quá thấp. Vì vậy dữ liệu học chia 5 phần: mỗi phần được chấm bằng mô hình học từ 4 phần còn lại. Trên cụm, mỗi phần là các đoạn 30 phút liền nhau. Mô hình dùng thật học trên toàn bộ dữ liệu.
  **Trim**                                                Bỏ 0,5 % cực đại cao nhất trước khi khớp Gumbel, vì vài khối giữ ra có sự kiện hiếm thật làm phình phân bố.
  **Workload model**                                      Mô hình n-gram của một workload với bộ tham số của hệ thống cuối: điểm là trung bình 3 độ bất ngờ lớn nhất, bỏ 0,5 % cực đại cao nhất, α′ = 0,0003.
  **Native / session**                                    Hai luồng process trong một container. **Native**: cây process của chính workload. **Session**: process vào qua runtime exec (`kubectl exec`) và mọi process con của nó.
  **Thẻ dòng dõi**                                        Probe gắn thẻ native hoặc session cho mỗi thread, chép từ cha sang con lúc fork. Nhờ đó cửa sổ được tách thành hai phần ngay trong kernel.
  **Danh tính chương trình**                              Khi một thread của luồng session `execve` thành công, probe băm tên lệnh (15 ký tự) và thread con thừa hưởng nó. Cảnh báo session vì vậy ghi được tên chương trình có sự kiện bất ngờ nhất.
  **Split scoring** (chấm tách luồng)                     Cách chấm của hệ thống cuối. Phần native của cửa sổ được chấm bằng workload model; phần session bằng **exec-session model**. Một trong hai vượt ngưỡng là báo.
  **Exec-session model**                                  Một mô hình chung cho phần session của mọi workload, học từ các phiên exec trong normal, ở α′ = 0,00015.
  **Noisy-workload threshold** (ngưỡng cho workload ồn)   Mỗi workload có α′ riêng, bằng α′ × min(1, mức vượt gộp / mức vượt của workload). Chỉ workload ồn hơn mức chung mới bị hạ mức báo.

### 2.4 Lượt chạy và dữ liệu {#24-lượt-chạy-và-dữ-liệu}

  Khái niệm                               Giải thích
  --------------------------------------- ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
  **Normal**                              Dữ liệu khi cụm chạy bình thường, không có tấn công. Mô hình chỉ học từ normal.
  **Capture (lượt thu normal)**           Một lượt chạy probe và worker **không có mô hình** và không có campaign, chỉ có tải normal; nó ghi token để học. Ví dụ `pulse-token-capture-diurnal2-1124` (2 ngày theo giờ, có lệnh vận hành định kỳ).
  **Fit**                                 Bước học mô hình từ một hoặc nhiều capture. Kết quả là bộ workload model (kèm SHA-256 và ngưỡng từng workload), exec-session model và các α′ của noisy-workload threshold.
  **Lượt live**                           Một lượt chạy có mô hình đã khoá, cảnh báo thật đi tới Alertmanager, và campaign tấn công. Kéo dài 24--50 giờ. Ví dụ `pulse-live-diurnal-final-1128`.
  **Blind**                               Lượt live không dùng để chỉnh gì. Mô hình và ngưỡng khoá trước khi lượt bắt đầu, không đổi trong lượt.
  **Snapshot runtime**                    Bản sao code của một commit đã push, đặt trên NFS ở `runtime-<commit>-<ngày>/source`. Lượt chạy chạy từ snapshot, không chạy từ checkout git, nên code của lượt không đổi được giữa chừng.
  **`CONFIG.json`**                       Cấu hình bất biến của một lượt, dựng ở bước plan. Chứa hash của mô hình, probe, proof và fixture, lịch tải, lịch trial đã xáo bằng seed, cấu hình từng worker.
  **Segment**                             Dữ liệu của worker được cắt thành đoạn 30 phút, mỗi đoạn được **niêm phong** bằng SHA-256 khi đóng.
  **`decisions.jsonl`, `tokens.jsonl`**   Quyết định của từng cửa sổ (điểm, ngưỡng, luồng gây báo, tên chương trình), và cửa sổ token để học hoặc phân tích lại.
  **Pha chọn**                            90 phút đầu của mỗi lượt live: tải normal chạy qua mọi chế độ, baseline binary của RCA được dựng rồi đóng băng. Tấn công chỉ bắt đầu sau mốc này 120 s.
  **Đuôi normal**                         Đoạn cuối lượt live không còn campaign. Gánh cảnh báo được đo trên đoạn này.

### 2.5 Tải normal: chế độ tải và diurnal {#25-tải-normal-chế-độ-tải-và-diurnal}

Tải normal do bốn Deployment phát trong `production`:

  Deployment                           Vai trò
  ------------------------------------ ----------------------------------------------------------------------------------------------------------------
  `aims-sentinel-loadgen`              Lưu lượng đông--tây giữa các service
  `aims-sentinel-ingress-loadgen`      Request từ ngoài vào qua Istio ingress và frontend. Pod này đứng ngoài ambient mesh để giống client bên ngoài.
  `aims-sentinel-readmix-loadgen`      Request chỉ đọc với hỗn hợp khác. Chỉ bật ở `toolmix` và `burst`, để biết chính xác lúc phân phối tải đổi.
  `aims-sentinel-dependency-loadgen`   Lưu lượng an toàn tới các thành phần dữ liệu (không ghi DB, không publish, không upload)

Ngoài ra còn ba bộ phát tải nhỏ: `loadgen`, `redis-loadgen` và `postgres-loadgen`.

**Chế độ tải:** đổi số replica và nhịp của bộ phát tải:

  Chế độ       Replica (base / readmix / dependency)   Nghỉ giữa vòng   Nhịp ingress / frontend   Ý nghĩa
  ------------ --------------------------------------- ---------------- ------------------------- ------------------------------------------------
  `night`      1 / 0 / 1                               4 s              1,00 / 1,20 s             Đêm vắng, chỉ vài người dùng và job nền
  `recovery`   1 / 0 / 1                               2 s              0,44 / 0,40 s             Tải đang tăng hoặc giảm
  `steady`     1 / 0 / 1                               1 s              0,22 / 0,30 s             Tải ổn định
  `toolmix`    2 / 4 / 2                               1 s              0,22 / 0,30 s             Giờ hành chính: công cụ báo cáo, bảo trì
  `peak`       4 / 2 / 3                               0,25 s           0,08 / 0,12 s             Cao điểm kéo dài
  `burst`      6 / 2 / 3                               0 s              0,04 / 0,06 s             Đợt dồn ngắn (đăng nhập đồng loạt, flash sale)
  `idle`       0 / 0 / 0                                                                          Không tải (chỉ dùng thử)

**Diurnal** (\"theo giờ trong ngày\") đặt các chế độ theo giờ Việt Nam như một cửa hàng thật:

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

**Lệnh vận hành định kỳ:** trong capture 1124 và capture của cụm mới, khoảng mỗi 10 phút một lệnh trong tập `find`, `grep`, `sleep`, `stat`, `wc` chạy qua `kubectl exec` ở một container ngẫu nhiên, như người vận hành kiểm tra định kỳ.

### 2.6 Campaign và trial {#26-campaign-và-trial}

  Khái niệm                        Giải thích
  -------------------------------- ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
  **Campaign**                     Chương trình chạy trên master, thực hiện lịch trial của `CONFIG.json` trên pod thật. Nó ghi mỗi khoảng thời gian cùng nhãn vào `INTERVALS.jsonl`, và **không đọc quyết định của detector**, nên không thể chỉnh theo kết quả.
  **Trial (cặp trial)**            Một lần thử nhắm một replica. Gồm các đoạn 15 s nối tiếp trên cùng container: control idle, rồi các bước khác theo thứ tự xáo bằng seed.
  **Control idle**                 17 s **không làm gì** trên container của trial. Container có bị báo trong đoạn này không là thước đo báo nhầm trực tiếp nhất. Nhãn `expected_normal/control`.
  **Binary vô hại**                Đối chứng: một binary chỉ gọi `getpid` rồi `clock_nanosleep` lặp lại, chạy qua **cùng đường `kubectl exec`** với tấn công. Đoạn này đo phần tín hiệu chỉ do có một process mới vào container. Nhãn `expected_normal/benign_exec`.
  **Lệnh quản trị**                Một lệnh thật chạy qua `kubectl exec`. Lượt cuối dùng 10 tool: `sleep`, `find`, `stat`, `grep`, `wc`, `hostname`, `head`, `printenv`, `whoami`, `ls_tmp`. Năm lệnh đầu cũng là lệnh vận hành định kỳ đã học trong capture 1124; năm lệnh sau là lệnh giữ ra. Lệnh mà image không có thì không tính. Nhãn `expected_normal/admin_exec`.
  **Tấn công fixture**             Một trong 5 kịch bản do đồ án viết. Mọi thao tác chỉ ảnh hưởng chính process, hoặc chắc chắn thất bại trước khi đổi trạng thái host. Nhãn `attack`.
  **5 kịch bản**                   `child_ptrace_handshake`: process con gọi `ptrace(PTRACE_TRACEME)`. `invalid_setns_burst`: `setns` với fd −1. `execveat_resolution_probe`: `execveat` tới file không tồn tại. `anonymous_mprotect_churn`: đổi qua lại quyền đọc và đọc--ghi của một trang nhớ ẩn danh. `seccomp_api_probe`: `seccomp` với thao tác không hợp lệ.
  **Tốc độ**                       Số lần lặp thao tác tấn công mỗi giây: 0,1; 0,5; 1; 3; 6; 12; 24.
  **Tập chính**                    Trial ở 6, 12 và 24 lần/s, dùng cho bốn kỳ vọng. Tốc độ thấp hơn đo kẻ tấn công chậm.
  **Bật--tắt**                     Tấn công 12 lần/s chạy rồi nghỉ xen kẽ theo chu kỳ 10 s (`ON_OFF=10`).
  **Pha loãng (PAD)**              Sau mỗi thao tác tấn công, fixture chèn 30 hoặc 300 cặp syscall quen (`getpid` + `sched_yield`), để thử xem tín hiệu tấn công có bị loãng không.
  **LOTL (living off the land)**   Tấn công chỉ dùng tool có sẵn trong image (`sh`, `cat`, `ls`): đọc token service account, `/proc`, socket và tài khoản, ghi rồi xoá một file trong `/tmp`. Nhãn `attack_lotl`.
  **Event-generator**              Bộ mô phỏng hành vi mà dự án Falco công bố (`event-generator-0.13.0-static`): đọc file nhạy cảm, ghi dưới `/etc`, xoá dữ liệu hàng loạt... Mỗi trial một hành động. Hành động bị bỏ qua vì image thiếu công cụ thì không tính. Đây là tấn công **không do đồ án viết**. Nhãn `attack_eventgen`.

Lượt cuối có 945 cặp trial: 21 workload × 5 kịch bản × 9 dạng. Bảy tốc độ (0,1; 0,5; 1; 3; 6; 12; 24 lần/s) mỗi tốc độ 105 cặp, thêm 105 cặp PAD 300 và 105 cặp bật--tắt 10 s, đều ở 12 lần/s (đếm từ lịch trial trong `CONFIG.json` của lượt).

**Một trial được tính là phát hiện** khi có một cửa sổ báo của **cùng container** nằm trong \[mốc bắt đầu, mốc bắt đầu + 15 s\] của đoạn đó. Mốc kernel của tấn công lấy từ sự kiện `execve` của Tetragon.

**Vì sao tin được nhãn:**

- campaign không đọc quyết định;
- chấm lại offline các cửa sổ trong khoảng trial cho đúng điểm live (chênh lớn nhất 0);
- 308/311 trial chính bị báo trên chính cửa sổ riêng của tấn công, không chỉ lúc khởi chạy process.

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
  ---------------------------- ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
  **Development / official**   Dữ liệu dataset được chia theo seed. **Development** dùng để chọn thiết kế. **Official** chỉ dùng để xác nhận một lần. Chỉ kết quả trên dữ liệu chưa dùng để chỉnh (official, lượt live) mới dùng để kết luận.
  **Đăng ký trước**            Mỗi phân tích chính và mỗi lượt live có một **protocol** JSON, commit vào git và băm SHA-256 **trước khi đọc dữ liệu liên quan**. Protocol ghi kỳ vọng, định nghĩa chỉ số, luật chọn và code phân tích.
  **Amendment**                Sửa đổi protocol sau khi đăng ký. Ghi giờ (lấy từ đồng hồ) và lý do, không sửa protocol gốc.
  **Giả thuyết H0...H10**      Các mệnh đề đo được trong protocol, ví dụ H0 = bốn kỳ vọng trên tập chính, H7 = hai tốc độ chậm ≥ 95 %.
  **Biên nhận**                Kết quả máy sinh (JSON) chép vào thư mục biên nhận theo ngày của repo, kèm README ghi cách sinh ra và dữ liệu gốc. File đã niêm phong không được sửa.
  **Kiểm toán**                Một script kiểm toán tính lại mọi số chủ chốt của đồ án từ biên nhận. Sửa một câu có số mà không cập nhật kiểm toán thì test thất bại.

### 2.9 Cảnh báo và RCA {#29-cảnh-báo-và-rca}

  Khái niệm               Giải thích
  ----------------------- ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
  **Bridge**              Dịch vụ trên master. Bám luồng decision trên đĩa local của ba worker qua SSH, gom thành đợt, đẩy vào Alertmanager. Đợt lỗi được giữ trên đĩa và thử lại tới 1 giờ. Có `/metrics` cho Prometheus và trang case ở cổng 9478.
  **Hai mức cảnh báo**    Từ 03/12, sau lượt cuối. Mọi đợt gửi ở mức **info**. Đợt không thuộc phiên exec, hoặc container có cảnh báo phiên khác trong 5 s trước, gửi thêm ở mức **critical**.
  **RCA**                 Truy nguyên nguyên nhân. Dựng cây bằng chứng process quanh mỗi cảnh báo từ sự kiện Tetragon, để trả lời: process nào đang chạy, nó làm gì, process nào nên điều tra trước.
  **Case**                Một hồ sơ điều tra. Mọi cảnh báo của cùng container trong 300 s vào một case. Nếu trong khoảng đó container chạy một binary mới thì mở case tiếp nối.
  **Nghi phạm, hạng 1**   Process được xếp hạng bằng một bảng điểm có lý do rõ ràng (mục 6.1). \"Hạng 1\" là tỉ lệ case mà binary tấn công đứng đầu danh sách.
  **Ring sự kiện**        Vùng đệm trong bộ nhớ chứa sự kiện Tetragon gần nhất (60 s, tối đa 400.000 sự kiện; lượt cuối dùng bản cũ 180 s, 120.000 sự kiện). Case lấy 30 s trước cảnh báo.

## 3. Ý tưởng đến từ đâu (tài liệu tham khảo) {#3-ý-tưởng-đến-từ-đâu-tài-liệu-tham-khảo}

Mô hình của Pulse là một **tổ hợp**: không bài nào đề xuất nguyên khối. Bảng dưới ghi mỗi ý tưởng lấy từ đâu và Pulse dùng nó thế nào.

### 3.1 Ý tưởng có nguồn {#31-ý-tưởng-có-nguồn}

  Ý tưởng trong Pulse                                                     Nguồn                                                            Nguồn nói gì                                                                                                Pulse dùng thế nào
  ----------------------------------------------------------------------- ---------------------------------------------------------------- ----------------------------------------------------------------------------------------------------------- --------------------------------------------------------------------------------------------------------------------------------------------------------------------
  Chuỗi syscall ngắn là \"bản ngã\" của process; chuỗi lạ là bất thường   Forrest và cộng sự 1996 (STIDE)                                  Tập các chuỗi syscall ngắn liên tiếp định nghĩa \"self\"; phát hiện xâm nhập vào sendmail, lpr              4-gram token theo thread là đơn vị quan sát; STIDE cũng là baseline duy nhất trên đủ 15 kịch bản LID-DS 2021
  So nhiều mô hình chuỗi syscall                                          Warrender, Forrest, Pearlmutter 1999                             STIDE, luật, HMM: không mô hình nào vượt hẳn                                                                Lý do giữ n-gram đơn giản; LSTM lớn trên development cũng không hơn
  Coi chuỗi syscall như ngôn ngữ, báo khi xác suất thấp                   Kim và cộng sự 2016 (LSTM)                                       Mô hình ngôn ngữ LSTM trên syscall cùng ensemble ngưỡng                                                     Điểm là độ bất ngờ −ln P dưới mô hình của normal
  n-gram so với mô hình ngôn ngữ lớn hơn                                  Fournier và cộng sự 2023                                         So n-gram, LSTM, Transformer cho phát hiện điều mới trong trace syscall                                     Chọn n-gram; đo lại bằng LSTM trên development
  Làm mượt cho điều chưa thấy                                             Witten & Bell 1991                                               Phần xác suất dành cho ký hiệu mới tỉ lệ với số ký hiệu khác nhau đã theo sau ngữ cảnh                      Làm mượt Witten--Bell nội suy cho 4-gram
  So sánh các phương pháp làm mượt                                        Chen & Goodman 1999                                              Nghiên cứu thực nghiệm các kiểu làm mượt n-gram                                                             Dạng nội suy; Kneser--Ney cũng đã thử và không tốt hơn
  Tham số syscall mang thông tin                                          CHIDS (El Khairi và cộng sự 2022); Zhou và cộng sự 2026          Syscall kèm tham số và ngữ cảnh tách hành vi tốt hơn tên syscall                                            Token mang mã lỗi, chế độ mở, thư mục đầu, cỡ đọc ghi
  Server có pha khởi tạo và pha phục vụ                                   Ghavamnia và cộng sự 2020 (Temporal specialization)              Hai pha cần hai tập syscall khác nhau                                                                       Nền cho việc ứng dụng ổn định dùng ít syscall theo chuỗi lặp lại (chương Nền tảng). Liên hệ với burst lúc khởi chạy process (mục 9.4) là nhận xét của tài liệu này
  Đặt ngưỡng bằng lý thuyết cực trị                                       Siffer và cộng sự 2017 (SPOT); Coles 2001                        Ngưỡng trên đuôi phân bố mà không cần giả thiết phân bố gốc; Gumbel là trường hợp đuôi mũ                   Ngưỡng Gumbel khớp theo moment trên cực đại khối
  Điểm giữ ra để đặt ngưỡng                                               Barber và cộng sự 2021 (jackknife+, CV+)                         Điểm giữ ra cho khoảng dự đoán có bảo đảm                                                                   Cross-fit 5 fold; Pulse **không** thừa hưởng bảo đảm vì cửa sổ cùng container không hoán đổi được
  Không tính số thực trong eBPF                                           Osaki và cộng sự 2024                                            eBPF không có dấu phẩy động                                                                                 Kernel chỉ dựng token và đếm; xác suất tính ở user space
  Thu syscall từ kernel host cho container                                Abed và cộng sự 2016 (BoSC)                                      Túi tần suất syscall theo epoch, MySQL trong container: phát hiện 100 %, FPR khoảng 2 %                     Công trình liên quan. Pulse dùng chuỗi token theo thread thay vì tần suất
  Cửa sổ trên syscall của container                                       Castanhel và cộng sự 2020                                        Cửa sổ nhỏ đã cho F1 chấp nhận được                                                                         Công trình liên quan. Cửa sổ 0,5 s của Pulse chọn theo mục tiêu độ trễ, không theo bài này
  So sánh các replica                                                     ReplicaWatcher (El Khairi và cộng sự 2024)                       Phát hiện bằng cách so các replica, không cần huấn luyện; precision 91,08 %, recall 98,35 %                 Công trình liên quan. Pulse không so các replica với nhau mà học một mô hình chung cho mọi replica của workload
  Dataset có exploit thật                                                 Grimmer và cộng sự 2022 (LID-DS 2021)                            15 kịch bản lỗ hổng thật, có tham số và giá trị trả về                                                      Dataset đánh giá chính (mục 9.1, 9.2)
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
- split scoring: tách native/session bằng thẻ dòng dõi trong kernel, và exec-session model cho phần session;
- noisy-workload threshold: α′ riêng cho workload ồn;
- đối chứng binary vô hại và lệnh quản trị trong mỗi trial;
- đo gánh cảnh báo theo chế độ tải.

Các bài trích dẫn không chứng minh những lựa chọn này là tối ưu.

### 3.3 Danh mục tài liệu {#33-danh-mục-tài-liệu}

Danh mục đầy đủ (44 mục) nằm trong phần tài liệu tham khảo của đồ án. Bảng dưới là các mục được nhắc trong tài liệu này.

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
  wei2025          B. Wei et al. CORTEX: Collaborative LLM Agents for High-Stakes Alert Triage. NeurIPS 2025

## 4. Kiến trúc hệ thống {#4-kiến-trúc-hệ-thống}

![Hình 1. Tổng quan Sentinel Pulse](docs/architecture/export/1-tong-quan.png){width="16cm"}

![Hình 2. Phần học máy](docs/architecture/export/5-tong-quan-phan-ml.png){width="16cm"}

Hình 1--5 là kiến trúc: toàn hệ thống, phần học máy, probe, worker và mô hình, học và đánh giá.

                           mỗi worker (worker1/2/3)                                       master .234
     ┌──────────────────────────────────────────────────────────────┐        ┌──────────────────────────────────────┐
     │ kernel: probe eBPF ── map 4-gram (cgroup, cửa sổ, 4 token)   │        │ alert bridge ── Alertmanager ── người│
     │            ▲ allow-list cgroup                                │        │      │ (đợt, info/critical)    trực  │
     │ resolver (crictl → cgroup → workload)                         │  SSH   │      ▼                               │
     │ loader: 0,5 s một frame ──► worker: split scoring ───────────┼───────►│ RCA: case + cây bằng chứng (Tetragon)│
     │                              decisions (đĩa local + NFS)      │        │ campaign (chỉ khi đánh giá)          │
     │ Tetragon (exec, fork, file, mạng) ────────────────────────────┼───────►│ traffic: chế độ tải theo lịch        │
     └──────────────────────────────────────────────────────────────┘        └──────────────────────────────────────┘
                         NFS .233: /mnt/sentinel-pulse-archive (CONFIG, segment, token, decision, mô hình, snapshot)

  Thành phần                 Chạy ở đâu                                         Làm gì
  -------------------------- -------------------------------------------------- --------------------------------------------------------------------------------------
  Probe eBPF                 kernel mỗi worker                                  Lọc cgroup, dựng token, đếm 4-gram theo thread, gắn thẻ dòng dõi và tên chương trình
  Loader                     user space mỗi worker                              Attach, nạp allow-list, mỗi 0,5 s đọc map theo lô, xoá cửa sổ đã đóng, in frame JSON
  Resolver                   unit thường trực mỗi worker                        cgroup → pod → workload, mỗi 15 s
  Worker chấm điểm           unit theo lượt mỗi worker, giới hạn 3 core, 3 GB   Kiểm hợp đồng frame, gắn metadata, chấm, ghi decision
  Alert bridge               master                                             Đợt, Alertmanager, `/metrics`, trang case (9478)
  RCA                        master                                             Case, nghi phạm, cây bằng chứng
  Tetragon policy            DaemonSet Tetragon                                 Sự kiện runtime, fork, flow, exec-provenance trong `production`
  Campaign                   master, chỉ khi đánh giá                           Thực hiện lịch trial
  Traffic                    master                                             Áp chế độ tải theo lịch
  Planner, installer         master                                             Dựng `CONFIG.json`, cài unit
  Dashboard, luật cảnh báo   kube-prometheus-stack                              Dashboard Pulse (uid `sentinel-pulse-alerts`), luật Prometheus

### 4.1 Đường đi của một syscall {#41-đường-đi-của-một-syscall}

![Hình 3. Probe eBPF](docs/architecture/export/2-probe-ebpf.png){width="16cm"}

1.  Process trong container gọi `openat`. `raw_tp/sys_enter` chạy, tra cgroup của task trong allow-list. Process ngoài allow-list thoát sau một lần tra map.
2.  `openat` cần giá trị trả về, nên probe chờ `raw_tp/sys_exit`. Ở đó nó lấy fd vừa mở, đi ngược cây dentry tới gốc của container (tối đa 64 bước qua `bpf_loop`), băm thư mục đầu, dựng token `openat:r:/etc`.
3.  Syscall bị seccomp chặn không bao giờ tới `sys_exit`, nên `fexit/__seccomp_filter` phát tên của nó. Mỗi syscall vì vậy cho đúng một token.
4.  Token đẩy vào 4 ô lịch sử của thread. 4-gram (3 token trước + token này) được cộng 1 vào map với khoá (cgroup, cửa sổ 0,5 s, 4 token, thẻ dòng dõi, mã chương trình).
5.  Cứ 0,5 s loader đọc map theo lô, lấy các cửa sổ đã đóng, xoá chúng, in một dòng JSON cho mỗi (cgroup, cửa sổ).
6.  Worker đọc dòng đó, gắn workload từ metadata của resolver, chấm phần native và phần session, ghi decision vào đĩa local và NFS.
7.  Bridge thấy decision vượt ngưỡng, mở hoặc nối đợt, đẩy vào Alertmanager.
8.  RCA nhận cảnh báo từ Alertmanager, lấy sự kiện Tetragon 30 s trước đó, dựng case.

### 4.2 Ghi dữ liệu ngoài vòng chấm {#42-ghi-dữ-liệu-ngoài-vòng-chấm}

NFS có lúc chậm nhiều giây, nên vòng chấm không bao giờ chờ NFS:

- mỗi file chia sẻ ghi qua một hàng đợi và thread riêng, `fdatasync` mỗi 30 s;
- decision có bản trên đĩa local của worker cho bridge, RCA và campaign đọc;
- segment 30 phút được niêm phong bằng SHA-256.

Token để phân tích chiếm khoảng 17--23 GB mỗi worker mỗi ngày (đo trên cụm cũ). Đây là chi phí của việc đánh giá; worker phát hiện chỉ cần mô hình và cửa sổ hiện tại.

## 5. Mô hình phát hiện, chi tiết {#5-mô-hình-phát-hiện-chi-tiết}

![Hình 4. Worker và mô hình token](docs/architecture/export/3-worker-mo-hinh-token.png){width="16cm"}

Bản chấm trên cụm và bản chấm trên dataset cho cùng xác suất tới sai số 10⁻¹², có test kiểm.

### 5.1 Vì sao chọn thiết kế này {#51-vì-sao-chọn-thiết-kế-này}

Ba quan sát trên development của LID-DS 2021:

1.  **Thông tin phân biệt nằm ở tham số và giá trị trả về.** Nhiều exploit giữ nguyên tập syscall và chỉ đổi đường dẫn, số byte, mã lỗi. Token chỉ là tên syscall bắt 89,5 % bản ghi tấn công development; token mang cỡ đọc ghi, chế độ mở và thư mục bắt 97,4 %.
2.  **Thứ tự trong thread mang tín hiệu.** Thứ tự mở, đọc, đóng chỉ có nghĩa trong cùng thread, nên mô hình học chuỗi theo thread.
3.  **Nhiều exploit chỉ lộ trong một cửa sổ, và lộ sớm.** Vì vậy một cửa sổ vượt ngưỡng là đủ để báo.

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

- **Điểm:** `s(W) = (1/K) Σ (K sự kiện bất ngờ nhất của W) −ln P_3(e)`, mỗi gram tính theo số lần xuất hiện; K = 3. Cửa sổ ít hơn K sự kiện thì lấy trung bình mọi sự kiện; cửa sổ rỗng có s = 0.
- **Ngưỡng:**
  1.  Cross-fit 5 fold lấy điểm giữ ra. Dataset: fold = sha256(tên bản ghi) mod 5. Cụm: các đoạn 30 phút chia lần lượt vào 5 fold.
  2.  Lấy cực đại mỗi khối (bản ghi, hoặc 60 s của một container).
  3.  Bỏ 0,5 % cực đại cao nhất.
  4.  Khớp Gumbel theo moment: β = (√6/π)·σ_M, μ = M̄ − 0,5772·β.
  5.  τ = μ − β·ln(−ln(1 − α′)), α′ = 0,0003.

  - Viết cách khác: τ = M̄ + 5,87·σ_M.
- **Quyết định:** s(W) \> τ là báo; thời điểm báo là cuối cửa sổ.

Mô hình đo độ lạ và mật độ của độ lạ, không đo ý đồ.

### 5.4 Tham số và nguồn gốc {#54-tham-số-và-nguồn-gốc}

  Tham số                     Giá trị      Chọn thế nào
  --------------------------- ------------ ----------------------------------------------------------------------------------------------------------------------
  Độ dài gram                 4            Development; LSTM lớn không hơn
  Cửa sổ                      0,5 s        Cố định từ đầu, theo mục tiêu độ trễ
  K                           3            LID-DS 2021 development (so 1, 3, 5, 10, 20), rồi LID-DS 2019 development; K = 3 bắt được Heartbleed của LID-DS 2019
  Bảng chữ                    `select1f`   Development có nhãn tấn công
  Nhóm cỡ đọc ghi             16 (log₂)    Development
  α′                          0,0003       Development, theo báo nhầm đo được
  Fold, phần bỏ               5; 0,5 %     Development và CB-DS
  Khối cực đại trên cụm       60 s         Cố định trong protocol, trước khi có dữ liệu cụm
  Đoạn cross-fit trên cụm     30 phút      Cố định trước khi tính ngưỡng trên cụm
  α′ của exec-session model   0,00015      Đăng ký trước khi tính trên dữ liệu cụm

Quanh bộ tham số đang dùng kết quả phẳng; chỉ hỏng ở các cực (trung bình 1 hoặc 20 giá trị, gram dài 2 hoặc 6).

### 5.5 Khác nhau giữa LID-DS và cụm {#55-khác-nhau-giữa-lid-ds-và-cụm}

- **Đơn vị học:** LID-DS có một mô hình mỗi kịch bản (học từ training + validation); cụm có một mô hình mỗi workload (học từ normal của cụm).
- **Đơn vị cực đại:** bản ghi trên LID-DS, khối 60 s trên cụm.
- **Thứ tự token:** khác như mô tả ở `probe1f`.
- **Kích thước:** bộ mô hình cuối có 21 workload model, 2,0 MB.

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

Pulse không dùng đường Prometheus kéo theo chu kỳ. Đo trên cụm cũ, đường kéo chu kỳ nhanh có p50 5,29 s; chu kỳ mặc định có p50 60,3 s và chỉ kịp ở 143/522 trial. Đường đẩy có p50 0,51 s.

## 7. Dữ liệu {#7-dữ-liệu}

  Dữ liệu                                     Nội dung                                                                                                                                                                                                                                                                                                  Dùng để                                                                                                                             Ở đâu
  ------------------------------------------- --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- ----------------------------------------------------------------------------------------------------------------------------------- -----------------------------------------------------------------------------------------------
  **LID-DS 2021** (Grimmer và cộng sự 2022)   15 kịch bản lỗ hổng thật. Mỗi kịch bản có ba vai container: kẻ tấn công, nạn nhân, người dùng. Syscall kèm tham số và giá trị trả về. Chia sẵn training, validation, test normal, test có tấn công; file `.json` của mỗi bản ghi có `exploit` và `time.exploit`                                           Development (30 % test: 544 tấn công, 3.403 normal) và official (70 %: 1.271 tấn công, 7.938 normal), chia theo seed của protocol   Công khai, phải tải lại; bản trên master cũ đã mất cùng VM
  **CB-DS** (CHIDS, 2022)                     1.700 bản ghi normal của container E-shop; 9 kịch bản thoát container, mỗi kịch bản 99 bản ghi. Normal chia 210 training, 60 validation, còn lại test (1.410 có cửa sổ). Không có thời điểm exploit                                                                                                       Đánh giá; tính phát hiện khi có bất kỳ cửa sổ nào báo, không đo độ trễ                                                              Công khai; bản sao trong `/home/tndat/lab-backup-20261204/k8s-master-234/var-tmp-outputs.tgz`
  **LID-DS 2019**                             10 kịch bản, bố cục khác (được chuyển sang bố cục 2021)                                                                                                                                                                                                                                                   Bằng chứng trên dataset thứ hai: 30 % development, 70 % chấm một lần                                                                Công khai; phải tải lại
  **Capture của cụm**                         Cụm cũ, dùng cho fit cuối: `pulse-token-capture-diurnal-1121` (24 h diurnal, 22 GB), `pulse-token-capture-diurnal2-1124` (48 h diurnal + lệnh định kỳ, 53 GB), `pulse-token-capture-sale-1127` (8 h ngày sale, 9,8 GB). Cụm mới: `pulse-token-capture-diurnal-newcluster-1206` (24 h diurnal, đang thu)   Học mô hình cụm                                                                                                                     NFS `.233`
  **Lượt live**                               Mục 9.3; lượt cuối 63 GB                                                                                                                                                                                                                                                                                  Đánh giá blind trên cụm, và đuôi normal để học tiếp                                                                                 NFS `.233`

**Nhãn trên LID-DS:**

- Bản ghi tấn công được tính là bắt khi có một cửa sổ báo **kết thúc sau** `time.exploit`. Cửa sổ báo trước thời điểm exploit không tính là TP.
- Bản ghi normal có bất kỳ cửa sổ báo nào là FP.

## 8. Phương pháp đánh giá {#8-phương-pháp-đánh-giá}

![Hình 5. Học và đánh giá](docs/architecture/export/4-hoc-va-danh-gia.png){width="16cm"}

Hình quy trình: Hình 5.

1.  **Chọn trên development** của dataset: bảng chữ, tham số, ngưỡng.
2.  **Xác nhận một lần trên official**, theo protocol đã đăng ký.
3.  **Học mô hình cụm** từ capture normal, khoá bằng SHA-256.
4.  **Chạy live blind 24--50 giờ** với campaign, protocol đăng ký trước khi lượt bắt đầu.
5.  **Phân tích** theo đúng code trong protocol, chép biên nhận vào repo.
6.  **Kiểm toán** mọi số bằng script kiểm toán.

Protocol chính của hệ thống cuối:

  Protocol                                                                                       Dùng cho
  ---------------------------------------------------------------------------------------------- ------------------------------------------------------------------
  Hai protocol của LID-DS 2021 và LID-DS 2019                                                    Chia development/official và chọn bộ tham số của workload model
  `token-design-study-v1`                                                                        Nghiên cứu thiết kế (mục 9.2)
  `pulse-live-diurnal-final-v1`                                                                  Lượt live cuối
  `load-diurnal-v1`, `session-stream-v1`, `burst-round-v1`, `exec-identity-v1`                   Tải diurnal, split scoring, dữ liệu burst, lệnh vận hành định kỳ
  `token-probe-overhead-v1`, `app-overhead-v1`, `map-capacity-v1`, `load-cost-v1`                Chi phí
  `rca-tree-quality-v1`, `rca-attribution-v1`, `rca-ring-check-v1`, `rca-stream-throughput-v1`   RCA
  `exec-rule-baseline-v1`                                                                        So với luật
  `new-cluster-normal-capture-v1`                                                                Lượt thu normal và fit trên cụm mới

Không job nặng nào chạy cùng lúc với lượt live, để điều kiện đo không đổi.

## 9. Kết quả của hệ thống cuối {#9-kết-quả-của-hệ-thống-cuối}

Hệ thống cuối gồm ba phần: **workload model** cho từng workload, **split scoring** (phần session chấm bằng **exec-session model**) và **noisy-workload threshold**. Mô hình lấy từ fit `pulse-live-burst-fit-1128`, probe từ build `pulse-tokens-prog-bee57bf`. Mọi số dưới đây đo trên cụm cũ (sáu VM, kernel 6.8, đã xoá ngày 04/12/2026) và có biên nhận trong repo.

### 9.1 Exploit thật trên dataset công khai {#91-exploit-thật-trên-dataset-công-khai}

**LID-DS 2021 official.** Trên dataset chỉ có phần n-gram với bộ tham số của workload model, một mô hình cho mỗi kịch bản; dataset không có phiên exec nên không có split scoring.

  Chỉ số                         Kỳ vọng     Hệ thống cuối
  ------------------------------ ----------- ---------------------------
  Recall                         ≥ 95 %      **97,25 %** (1.236/1.271)
  Bản ghi normal bị báo nhầm     báo kèm     **0,19 %** (15/7.938)
  Precision theo tỉ lệ dataset   ≥ 95 %      **98,8 %**
  Độ trễ p50 / p95               p95 ≤ 3 s   0,40 s / **1,54 s**

Ma trận nhầm lẫn trên official:

                     Báo        Không báo
  ------------------ ---------- -----------
  Bản ghi tấn công   TP 1.236   FN 35
  Bản ghi normal     FP 15      TN 7.923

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

### 9.2 Những lựa chọn thiết kế được giữ {#92-những-lựa-chọn-thiết-kế-được-giữ}

- **Cỡ đọc/ghi lúc syscall trả về** mang nhiều thông tin nhất. Bỏ nó thì mất 37/544 bản ghi tấn công của tập development.
- **Chỉ cần 5 trong 39 syscall có hook.** Trên official, tập 5 syscall cho cùng 1.238 phát hiện, với 17 thay vì 26 báo nhầm.
- **Ngưỡng Gumbel.** Gumbel không khớp đúng như một phân bố. Dù vậy, nó là quy tắc ngưỡng tốt nhất trong các quy tắc chỉ dùng dữ liệu normal đã thử.
- **Mô hình hơn luật đếm 4-gram chưa thấy** khi ngân sách báo nhầm thấp. Với 6 báo nhầm, mô hình bắt 530 bản ghi và luật đếm bắt 444.

### 9.3 Lượt live cuối `pulse-live-diurnal-final-1128` {#93-lượt-live-cuối-pulse-live-diurnal-final-1128}

- **Thời gian:** 28/11 17:23 → 30/11 19:23 (+07), tức 180.000 s.
- **Protocol:** `pulse-live-diurnal-final-v1`.
- **Cấu hình:** hệ thống cuối, fit `pulse-live-burst-fit-1128`, probe `pulse-tokens-prog-bee57bf`, snapshot `runtime-da78519-20261128`; tải diurnal suốt lượt.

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

### 9.4 Process vô hại mới {#94-process-vô-hại-mới}

- **Binary vô hại hầu như luôn bị gắn cờ:** 728/728 ở lượt cuối. Lệnh quản trị bị gắn cờ 490/662 (74 %).
- **Nguyên nhân** có hai phần:
  - đợt syscall dựng process lúc khởi chạy (`mprotect`, `prlimit64`, `arch_prctl`, `brk`, `seccomp`, `setuid`...);
  - chính vòng lặp `getpid`/`clock_nanosleep` của binary, chưa từng xuất hiện trong normal.
- **Chỉ xét phần native:** lệnh quản trị 0/662 và binary vô hại 0/728. Nhưng tấn công cũng 0/728, vì tấn công vào qua exec nên thuộc luồng session.
- **So với luật tên chương trình trong phiên exec** (`exec-rule-baseline-v1`; hai luật chỉ để so sánh, không đưa vào hệ thống), đo trên tập chính:

                  Hệ thống cuối   Luật: báo chương trình mà workload chưa từng chạy   Luật: báo mọi phiên exec
  --------------- --------------- --------------------------------------------------- --------------------------
  Tấn công        311/311         306/311                                             311/311
  Control idle    0/311           0/311                                               191/311
  Lệnh quản trị   209/282         156/282                                             282/282
  Gánh            0,349           0                                                   1,44

Vì vậy recall trên cụm chỉ là bằng chứng **yếu** cho việc cần mô hình: với tấn công vào qua exec, một tên chương trình lạ đã đủ trong hầu hết trial. Bằng chứng chính cho mô hình là LID-DS, nơi exploit đi qua chính process của dịch vụ.

### 9.5 Chi phí {#95-chi-phí}

- **Microbenchmark** (`token-probe-overhead-v1`):
  - container được theo dõi: mỗi syscall đơn giản thêm 0,4--0,5 µs; `open` + `close` thêm 1,8--2,1 µs;
  - container **không** được theo dõi vẫn thêm 0,2--0,3 µs mỗi syscall.
- **Thẻ dòng dõi:** không có chi phí đo được.
- **Map 4-gram** (262.144 mục): không rơi gram nào cho tới 300.000 syscall/s trên một cgroup. Cửa sổ nặng nhất của tải thật chỉ có 6.901 gram, cách giới hạn khoảng 20 lần.
- **Request của ứng dụng thật** (8 req/s, 12 vòng tắt/bật): p50 thêm 10,5 ms, p95 thêm 15,9 ms (+5,7 %).
- **Toàn bộ worker theo mức tải** (`load-cost-v1`, 04/12):
  - worker dùng 0,29--0,39 core mỗi node;
  - chấm điểm p95 0,25--0,28 s;
  - ở 8 req/s, p95 của `/` thêm 0,8 ms và của `/api/products/` thêm 50 ms;
  - không mức tải nào thêm dưới 5 %; ở 24 req/s ứng dụng bão hoà.

### 9.6 Đường tới người nhận và RCA (lượt cuối) {#96-đường-tới-người-nhận-và-rca-lượt-cuối}

- **Kernel → Alertmanager:** p95 0,75 s.
- **Case riêng:** 846/935 tấn công có case của riêng nó.
- **Binary tấn công đứng hạng 1:** 65,0 % (lọt top 5: 86,4 %).
- Các case thiếu bằng chứng dồn vào hai chế độ peak và burst. Khi đó ring 120.000 sự kiện bị đầy và xoá mất sự kiện exec.
- Hai lượt kiểm ngắn sau đó (cách sửa đã đưa vào hệ thống):
  - `rca-ring-1202`: 53/69 case ở peak/burst vẫn thiếu binary tấn công;
  - `rca-stream-1203`: 0/32 case thiếu, sau khi sửa bộ đọc sự kiện (pipe 1 MB, mỗi luồng một process phân tích) và đặt `requests.cpu: 2` cho Tetragon.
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

Phân tích đầy đủ ở chương Thảo luận của đồ án.


# Phần II. Cụm, lệnh và dữ liệu {#phần-ii-cụm-lệnh-và-dữ-liệu}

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

Phiên bản lấy từ `helm list -A` và image đang chạy, ngày 06/12/2026 (script kiểm tra ở mục 12.3). Cột \"Cài ở\" chỉ mục lệnh trong mục 12.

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
2.  **Khôi phục nền tảng** (12.2): các công nghệ còn thiếu so với cụm cũ, mỗi bước một script.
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

Các công nghệ còn lại (Tetragon, Falco, Vault/External Secrets, Keycloak, Kyverno, Gatekeeper, Argo CD, Velero, Loki, Tempo, OpenSearch) và MinIO (image Chainguard) đã khôi phục ngày 06/12 bằng các script trong `testbed/cluster-restore/` (PROJECT_DETAIL.docx Phần II mục 12.2--12.3). Việc riêng cho Pulse: Phần II mục 13.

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

02: Tetragon và Falco (cụm cũ: tetragon 1.6.1, falco 9.1.0 driver modern_ebpf).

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

03: Kyverno, Gatekeeper, External Secrets, OpenTelemetry operator, Trivy operator.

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

04: Loki, Tempo, OpenSearch và OpenTelemetry Collector (platform/30-observability.yaml).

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

05: Vault HA (raft, 3 pod) + nạp secret AIMS + ExternalSecrets (platform/15-external-secrets.yaml).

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

06: Argo CD (UI NodePort 30081) và Keycloak (keycloakx, start-dev như cụm cũ) + realm aims.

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

07: gVisor (runsc) trên 3 worker và audit log kube-apiserver trên master, như cụm cũ.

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

08: RBAC, Kyverno/Gatekeeper/Cilium/Tetragon policy, supply-chain policy, kube-bench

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

09: MinIO (S3 cho Velero) và Velero (backup production vào MinIO, hằng ngày 02:00, giữ 720 h).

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

10: GitOps cho AIMS như cụm cũ: Argo CD Application aims-production theo dõi nhánh main của repo AIMS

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

11: Phục hồi sau khi restart containerd/kubelet trên worker (đã gặp ở bước 07 ngày 06/12).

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

13: Chuẩn bị node cho Pulse trên cụm mới (Phần II mục 12.4.1). Chạy từ máy trạm, cần LAB_SUDO_PASSWORD.

``` bash
#!/usr/bin/env bash
# 13: Chuẩn bị node cho Pulse trên cụm mới (Phần II mục 12.4.1). Chạy từ máy trạm, cần LAB_SUDO_PASSWORD.
# Mọi node: gói nfs-common, python3-venv; NFS 10.1.16.233:/sentinel-pulse automount ở /mnt/sentinel-pulse-archive.
# Worker: /etc/sentinel-pulse (config worker của lượt), /opt/sentinel-pulse (bản sao sentinel_pulse/ từ checkout ~/eBPF-project, venv cho resolver, runtime-venv có numpy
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
    install -d -m 0755 /etc/sentinel-pulse   # install_services.py ghi config worker của lượt vào đây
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

Unseal Vault sau khi pod khởi động lại (Vault không tự unseal). Chạy trên master.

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

**Code và môi trường** trên mỗi worker: `/opt/sentinel-pulse` giữ mã nguồn, `venv` (resolver) và `runtime-venv` (worker), gói Python theo bản ghim của repo.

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

Trên .234, user `dat`, từ thư mục snapshot. Không đặt `TOKEN_MODELS` thì là capture; `traffic` chỉ chạy bộ sinh tải. Lệnh của lượt thu trên cụm mới:

``` bash
cd /mnt/sentinel-pulse-archive/runtime-e89ad5a-20261206/source
export LAB_SSH_PASSWORD=<mật khẩu lab> RUN=pulse-token-capture-diurnal-newcluster-1206 SNAP=$PWD \
  TOKEN_BUILD=/home/dat/pulse-tokens-prog-efdf8c9 SECONDS_TOTAL=86400 TRAFFIC_PROFILE=diurnal K8S_EVENTS=1
bash scripts/launch_run.sh plan
bash scripts/launch_run.sh workers
bash scripts/launch_run.sh traffic
# lệnh vận hành định kỳ chạy song song, làm unit có giới hạn bộ nhớ:
sudo systemd-run --unit=pulse-routine-$RUN --uid=dat --gid=dat -p Environment=HOME=/home/dat \
  -p Environment=KUBECONFIG=/home/dat/.kube/config -p MemoryMax=300M -p OOMPolicy=continue --collect \
  /usr/bin/python3 -u $SNAP/scripts/routine_operations.py \
  --output /mnt/sentinel-pulse-archive/$RUN/ROUTINE.jsonl --seconds 86400 --seed 20261206
```

Lượt này chạy 06/12 14:57:53 → 07/12 14:57:53 (+07), diurnal seed 43873. Trên cụm cũ, capture 1124 chạy 48 giờ (`SECONDS_TOTAL=172800`); capture ngày sale dùng `TRAFFIC_PROFILE=sale`.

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

Script làm lần lượt:

1.  fit workload model cho từng workload (top 3, bỏ 0,5 %, α′ = 0,0003, khối 60 s, cross-fit 5 fold theo đoạn 30 phút);
2.  fit exec-session model (α′ = 0,00015);
3.  tính α′ riêng cho noisy-workload threshold;
4.  ghi cấu hình split scoring cho worker.

Dữ liệu học của fit cuối trên cụm cũ: capture 1124 (học và kiểm), capture 1121, đuôi normal của lượt 1119, capture ngày sale 1127. Trên cụm mới chỉ có capture `pulse-token-capture-diurnal-newcluster-1206` (mục 13).

#### 12.4.6 Đăng ký protocol {#1246-đăng-ký-protocol}

Viết protocol JSON (kỳ vọng, định nghĩa chỉ số, code phân tích), commit và push **trước** khi lượt bắt đầu. Lượt cuối: `pulse-live-diurnal-final-v1`, đăng ký 28/11 17:14 (+07), lượt bắt đầu 17:23. Lượt thu trên cụm mới: `new-cluster-normal-capture-v1`, đăng ký 06/12 14:51, lượt bắt đầu 14:57.

#### 12.4.7 Lượt live cuối {#1247-lượt-live-cuối}

Biến môi trường suy ra từ `CONFIG.json` của lượt (945 cặp; tốc độ, PAD, bật--tắt, 10 lệnh quản trị, LOTL, event-generator, diurnal):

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

Bước `all` làm lần lượt:

- `plan`: dựng `CONFIG.json`, biên dịch fixture;
- `workers`: cài unit worker trên 3 node;
- `rca`: chờ worker chạy, cài unit `rca-<run>`;
- `bridge`: dựng alert bridge;
- `master`: unit traffic và campaign.

Lượt thu normal chỉ chạy `plan`, `workers` và `traffic` (không mô hình, không campaign).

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

1.  chờ 3 worker kết thúc;
2.  để bridge và RCA xả 10 phút;
3.  dừng các unit của lượt;
4.  chạy song song các phân tích: giả thuyết H0--H10 trên cảnh báo live, gánh cảnh báo theo chế độ tải và nhãn, độ trễ tới Alertmanager, chấm lại offline cùng cửa sổ, độ phủ và thứ hạng của RCA.

Kết quả chép vào thư mục biên nhận của lượt trong `validation-evidence/`.

#### 12.4.9 Dataset {#1249-dataset}

``` bash
python scripts/lidds_fetch.py <URL chia sẻ> list                       # liệt kê archive LID-DS
python scripts/lidds_fetch.py <URL chia sẻ> get <tên archive>...       # tải
# nghiên cứu thiết kế (mục 9.2), development:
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

Bản chấm trên dataset cho cùng xác suất với bản trên cụm (mục 5).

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

## 13. Pulse trên cụm mới {#13-pulse-trên-cụm-mới}

Nền tảng đã khôi phục ở mục 12.2, gồm Tetragon và MinIO. Có bốn nhóm việc, theo thứ tự; nhóm 1--3 đã xong, nhóm 4 đang chạy.

1.  **Sửa IP và hostname worker trong code: xong ngày 06/12/2026** (chủ đồ án đồng ý). Worker mới là `worker1/2/3` = `.235/.236/.237`; master vẫn là `.234`. Bridge cảnh báo vẫn ở `10.1.16.234:9478`, vì master không đổi. Protocol đã đăng ký giữ nguyên IP cũ: đó là bản ghi của các lượt trên cụm cũ.

2.  **Build và proof probe trên kernel 7.0: xong ngày 06/12/2026.**

    - Lỗi gặp phải: trên Linux 7.0, hàm kernel `__seccomp_filter` bỏ tham số `seccomp_data` (còn `this_syscall`, `recheck_after_trace`), nên verifier từ chối hook `fexit` viết cho 6.8.
    - Cách sửa (commit `efdf8c9`): lúc build, số tham số được đọc từ BTF của kernel đang chạy và probe chọn đúng chữ ký hook; trên 6.8 build không đổi.
    - Build `/home/dat/pulse-tokens-prog-efdf8c9` trên mỗi worker (clang 21.1.8, libbpf 1.6.3).
    - Proof token đạt trên cả 3 worker: một token cho mỗi syscall (441.852, 456.188, 455.164 sự kiện, khớp từng cái), đường seccomp đúng, 5 token mẫu đúng.
    - Proof dòng dõi đạt 12/12 kiểm tra trên cả 3 worker (pod thử busybox, `crictl exec`).

3.  **Chuẩn bị node: xong ngày 06/12/2026** (script 13 ở mục 12.2):

    - NFS `10.1.16.233:/sentinel-pulse` automount ở `/mnt/sentinel-pulse-archive` trên master và 3 worker;
    - `/opt/sentinel-pulse` (mã nguồn, `venv`, `runtime-venv` với numpy 2.5.2) và resolver chạy trên 3 worker; cả 3 worker thấy đủ 21/21 workload của hệ thống cuối;
    - đã áp các TracingPolicy RCA (`sentinel-rca-runtime-v1`, `sentinel-rca-fork-v1`, `sentinel-rca-flow-v1`, `sentinel-pulse-exec-provenance`), đều `enabled`, và `requests.cpu` của Tetragon;
    - đã áp bộ phát tải và luật cảnh báo (datasource Infinity); dashboard được tạo khi chạy lượt live;
    - master có `gcc`, `sshpass`, hai venv phân tích (numpy, scipy) và known_hosts của `dat` có 3 worker.

4.  **Học lại mô hình.** Kernel, phiên bản nền tảng và ứng dụng đều đã khác, nên mô hình 1128 không dùng lại được. Protocol `new-cluster-normal-capture-v1` (đăng ký 06/12 14:51 +07, chủ đồ án duyệt) gồm:

    - **thu normal** `pulse-token-capture-diurnal-newcluster-1206`: 24 giờ, profile diurnal, ghi event Kubernetes, lệnh vận hành định kỳ; không chạy việc nặng nào khác trong lúc thu;
    - **fit** workload model, exec-session model và noisy-workload threshold, tham số đã đăng ký, chỉ trên capture này (80 % đầu để học, 20 % cuối để kiểm). Master có 30 GB nên các bước fit chạy lần lượt;
    - **kiểm capture:** đủ 21 workload trong ít nhất 95 % block 60 s; worker chạy hết lượt; số giờ mỗi chế độ tải; số lệnh vận hành.

    **Lượt thu đang chạy** từ 06/12 14:57:53 tới 07/12 14:57:53 (+07), code `e89ad5a` (snapshot `runtime-e89ad5a-20261206`), diurnal seed 43873. Lúc 17:07 (+07): 3 worker chạy, chưa restart lần nào, mỗi worker khoảng 4--5 GB dữ liệu; bộ sinh tải, bộ ghi event Kubernetes và lệnh vận hành định kỳ đều chạy.

    Kết quả trên cụm mới là một môi trường thứ hai, không thay số đo trên cụm cũ. Lượt live trên cụm mới cần protocol riêng và phải đề xuất trước.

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
- Mọi số của đồ án vẫn kiểm được từ biên nhận trong repo; tính lại từ dữ liệu thô hay học lại mô hình thì cần `.233`.


# Phần III. Trạng thái và các quyết định đang áp dụng (06/12/2026) {#phần-iii-trạng-thái-và-các-quyết-định-đang-áp-dụng-06122026}

Chỉ giữ những gì còn hiệu lực.

## 15. Hệ thống cuối và phạm vi {#15-hệ-thống-cuối-và-phạm-vi}

- **Hệ thống cuối:** workload model + split scoring (exec-session model cho luồng session) + noisy-workload threshold:

  - mô hình fit `pulse-live-burst-fit-1128`;
  - probe `pulse-tokens-prog-bee57bf`;
  - lượt cuối `pulse-live-diurnal-final-1128` (28--30/11).

- **Phạm vi khoá từ 02/12.** Thứ tự đã chốt: lượt kiểm RCA → áp hai mức cảnh báo → đọc lại đồ án → khoá code.

  - Không sửa đồ án và bài báo tới khi chủ đồ án mở lại.
  - Không tìm cải thiện mới.
  - Sửa code đang khoá phải được chủ đồ án đồng ý. Ví dụ: sửa IP worker cho cụm mới, đồng ý ngày 06/12.

- **Mục tiêu:** ML học từ normal phát hiện tấn công blind, với recall ≥ 95 %, precision ≥ 95 % và p95 ≤ 3 s. Binary vô hại và gánh cảnh báo càng thấp càng tốt.

- **Luật** (tripwire, novelty, bỏ phiếu) chỉ để so sánh \"có và không có luật\", không thay mô hình.

- **Quy trình chọn:**

  1.  chọn trên LID-DS 2021 development và CB-DS;
  2.  xác nhận trên LID-DS 2021 official;
  3.  chạy live blind trên cụm;
  4.  LID-DS 2019 làm cuối cùng.

  Mọi kỳ vọng được đăng ký trước bằng protocol JSON.

## 16. Việc đã xong sau lượt cuối {#16-việc-đã-xong-sau-lượt-cuối}

- **RCA theo luồng** (02--03/12). Lượt `pulse-live-rca-ring-1202` không đạt: 53/69 case ở peak và burst thiếu binary tấn công. Sau ba bước sửa đăng ký trước, lượt `pulse-live-rca-stream-1203` đạt:

  - 0/32 case ở peak và burst thiếu binary tấn công;
  - sự kiện exec, fork của Tetragon tới RCA trễ p95 0,12 s;
  - đường cảnh báo vẫn bắt 44/44 tấn công fixture.

  Hai mức cảnh báo đã áp và diễn tập đạt.

- **Luật exec** (`exec-rule-baseline-v1`, 03/12):

  - kết quả: 306/311 tấn công, control 0, gánh 0, so với 311/311 của hệ thống cuối;
  - điều kiện đăng ký \"kém không quá 1 điểm\" không đạt, vì luật kém 1,6 điểm;
  - đã đưa vào đồ án và bài báo.

- **Tấn công chậm, offline** (`slow-attack-v1`, `slow-attack-defence-v1/v2`):

  - một thao tác lạ mỗi cửa sổ còn được bắt 5,5 %;
  - chèn có hiểu biết về mô hình: 0/544.

  Một ứng viên phòng thủ (điểm lấy trung bình 5 độ bất ngờ lớn nhất trên các 4-gram khác nhau trong 30 s gần nhất, thay vì một cửa sổ 0,5 s) chỉ dùng offline, chưa vào hệ thống. Riêng nó thêm 0,055 đợt/replica-giờ trên đuôi normal của lượt 1128.

- **Chi phí theo mức tải** (`load-cost-v1`, 04/12): xem Phần I mục 9.5. Mức 24 req/s bão hoà, nên chưa kết luận chi phí có tăng theo tải hay không.

## 17. Tạm dừng, chờ chủ đồ án mở lại {#17-tạm-dừng-chờ-chủ-đồ-án-mở-lại}

- So sánh với các baseline khác (STIDE, mô hình học sâu, Falco). Pha development đã chạy; pha official chưa chấm.
- Đưa phòng thủ tấn công chậm vào hệ thống.
- Ứng dụng thứ hai. Mọi lượt live mới phải gộp nhiều mục tiêu và được đề xuất trước.
- Cập nhật bài báo theo hệ thống cuối.

## 18. Lab {#18-lab}

- **Cụm cũ** (.234--.239, kernel 6.8) đã xoá ngày 04/12. Mọi kết quả của đồ án đo trên cụm này. Dữ liệu ở lại trên NFS `.233`; bản sao lưu nằm trên host (Phần II mục 14).
- **Cụm mới** (master .234, worker .235--.237, kernel 7.0) dựng ngày 05--06/12. Nền tảng đã khôi phục ngày 06/12 (Phần II mục 12.2--12.3). MinIO chạy bằng image Chainguard (chủ đồ án chọn) và Velero sao lưu được từ cùng ngày.
- **Pulse trên cụm mới** (06/12): code đã trỏ sang worker mới; probe chạy trên kernel 7.0 và đạt proof ở cả 3 worker; resolver thấy đủ 21 workload. Lượt thu normal 24 giờ diurnal chạy từ 06/12 14:57 tới 07/12 14:57 (+07); sau đó fit mô hình cho cụm mới (Phần II mục 13).
