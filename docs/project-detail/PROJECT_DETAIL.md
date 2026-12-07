Hệ thống cuối, kết quả cuối, cụm hiện tại và các lệnh để dựng lại toàn bộ. Nội dung gồm:

- **Phần I. Tổng quan:**
  - bài toán, mục đích và mọi khái niệm dùng trong đồ án;
  - ý tưởng lấy từ bài báo nào, và phần nào là của đồ án;
  - kiến trúc và mô hình, chi tiết tới công thức;
  - kết quả và giới hạn của hệ thống cuối.
- **Phần II. Cụm, lệnh và dữ liệu:**
  - dựng cụm và cài nền tảng, có bước kiểm tra;
  - cụm hiện tại và các công nghệ chạy AIMS;
  - chạy Pulse và lấy kết quả: build probe, thu normal, huấn luyện, lượt live, phân tích, Pulse trên cụm mới, dữ liệu và bản sao lưu, ảnh chụp cho demo.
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

  Hướng                             Cách làm                                            Mạnh                          Yếu
  --------------------------------- --------------------------------------------------- ----------------------------- ---------------------------------------------------
  Luật runtime (Falco, Tetragon)    So sự kiện với mẫu đã viết sẵn                      Nhanh, dễ giải thích          Chỉ bắt hành vi mà người viết luật đã lường trước
  Phát hiện bất thường từ syscall   Huấn luyện trên hành vi bình thường, báo khi lệch   Bắt cả hành vi chưa có luật   Nhiều báo nhầm; ít được đo khi vận hành thật

Hướng thứ hai có từ năm 1996   [@forrest1996]. Đồ án chỉ ra ba khoảng trống khi đưa hướng này vào vận hành:

1.  **Phần lớn công trình đánh giá offline**, trên trace ghi sẵn có đủ tham số. Chưa biết mô hình còn đúng không khi chỉ có thông tin mà một probe chi phí thấp thu được trên cụm, và chưa ai đo độ trễ từ kernel tới người nhận cảnh báo.
2.  **Hiếm công trình đo gánh cảnh báo** trên tải thật kéo dài nhiều giờ. Gánh này mới quyết định người vận hành có dùng hệ thống hay không.
3.  **Gần như không có đối chứng là một process vô hại mới** chạy cùng đường exec với tấn công. Thiếu nó, không biết detector bắt ác ý hay chỉ bắt sự mới lạ.

### 1.2 Mục đích {#12-mục-đích}

Xây và đánh giá live một hệ thống phát hiện bất thường runtime cho container, gọi là **Sentinel Pulse**:

- thu syscall bằng eBPF;
- huấn luyện một mô hình ngôn ngữ trên token syscall cho từng workload, **chỉ từ dữ liệu bình thường**, không dùng nhãn tấn công, để bắt được cả tấn công chưa biết;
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

- **gánh cảnh báo** trên normal (số đợt cảnh báo mỗi replica-giờ);
- **tỉ lệ process vô hại mới bị gắn cờ**.

### 1.4 Sáu câu hỏi nghiên cứu {#14-sáu-câu-hỏi-nghiên-cứu}

  Câu hỏi                                                                                                                               Trả lời ở
  ------------------------------------------------------------------------------------------------------------------------------------- --------------
  Mô hình huấn luyện trên normal, chỉ dùng thông tin probe eBPF thu được, có bắt được exploit thật với recall và precision bao nhiêu?   mục 9.1, 9.7
  Lựa chọn thiết kế nào mang kết quả (loại thông tin, tham số, cách đặt ngưỡng)?                                                        mục 9.2
  Trên cụm thật, mô hình có đạt bốn kỳ vọng không, gánh cảnh báo bao nhiêu?                                                             mục 9.3
  Mô hình tách được tấn công khỏi một process vô hại mới đến đâu?                                                                       mục 9.4
  Probe và worker tốn bao nhiêu tài nguyên?                                                                                             mục 9.5
  Cảnh báo tới người nhận nhanh đến đâu; RCA có chỉ ra process gây cảnh báo không?                                                      mục 9.6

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
  **Probe**                                     Phần eBPF của đồ án. Biến mỗi syscall của container được theo dõi thành một token 32 bit và đếm 4-gram theo thread. Có bốn chương trình BPF: `raw_tp/sys_enter`, `raw_tp/sys_exit`, `fexit/__seccomp_filter`, `raw_tp/sched_process_fork`.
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
  **Cross-fit, điểm giữ ra**                              Nếu chấm normal bằng chính mô hình đã huấn luyện trên nó, điểm thấp hơn thực tế và ngưỡng sẽ quá thấp. Vì vậy dữ liệu huấn luyện chia 5 phần: mỗi phần được chấm bằng mô hình huấn luyện trên 4 phần còn lại. Trên cụm, mỗi phần là các đoạn 30 phút liền nhau. Mô hình dùng thật được huấn luyện trên toàn bộ dữ liệu.
  **Trim**                                                Bỏ 0,5 % cực đại cao nhất trước khi khớp Gumbel, vì vài khối giữ ra có sự kiện hiếm thật làm phình phân bố.
  **Workload model**                                      Mô hình n-gram của một workload với bộ tham số của hệ thống cuối: điểm là trung bình 3 độ bất ngờ lớn nhất, bỏ 0,5 % cực đại cao nhất, α′ = 0,0003.
  **Native / session**                                    Hai luồng process trong một container. **Native**: cây process của chính workload. **Session**: process vào qua runtime exec (`kubectl exec`) và mọi process con của nó.
  **Thẻ dòng dõi**                                        Probe gắn thẻ native hoặc session cho mỗi thread, chép từ cha sang con lúc fork. Nhờ đó cửa sổ được tách thành hai phần ngay trong kernel.
  **Danh tính chương trình**                              Khi một thread của luồng session `execve` thành công, probe băm tên lệnh (15 ký tự) và thread con thừa hưởng nó. Cảnh báo session vì vậy ghi được tên chương trình có sự kiện bất ngờ nhất.
  **Split scoring** (chấm tách luồng)                     Cách chấm của hệ thống cuối. Phần native của cửa sổ được chấm bằng workload model; phần session bằng **exec-session model**. Một trong hai vượt ngưỡng là báo.
  **Exec-session model**                                  Một mô hình chung cho phần session của mọi workload, huấn luyện trên các phiên exec trong normal, ở α′ = 0,00015.
  **Noisy-workload threshold** (ngưỡng cho workload ồn)   Sau khi huấn luyện, đo **mức vượt** của từng workload: tỉ lệ khối 60 s giữ ra (cross-fit) có điểm vượt ngưỡng của chính workload đó. Workload có mức vượt cao hơn mức vượt gộp của cả 21 workload thì α′ của phần native được nhân với (mức vượt gộp / mức vượt của workload): ngưỡng cao hơn, ít báo hơn. Workload khác giữ nguyên α′. Trong hệ thống cuối, 9/21 workload bị hạ, hệ số 0,71--0,96 (Kafka, RabbitMQ, Redis, MinIO, order, payment, inventory). Mục đích: vài workload ồn không chiếm phần lớn gánh cảnh báo.

### 2.4 Lượt chạy và dữ liệu {#24-lượt-chạy-và-dữ-liệu}

  Khái niệm                               Giải thích
  --------------------------------------- ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
  **Normal**                              Dữ liệu khi cụm chạy bình thường, không có tấn công. Mô hình chỉ được huấn luyện trên normal.
  **Capture (lượt thu normal)**           Một lượt chạy probe và worker **không có mô hình** và không có campaign, chỉ có tải normal; nó ghi token để huấn luyện. Ví dụ `pulse-token-capture-diurnal2-1124` (2 ngày theo giờ, có lệnh vận hành định kỳ).
  **Fit**                                 Bước huấn luyện mô hình từ một hoặc nhiều capture. Kết quả là bộ workload model (kèm SHA-256 và ngưỡng từng workload), exec-session model và các α′ của noisy-workload threshold.
  **Lượt live**                           Một lượt chạy có mô hình đã khoá, cảnh báo thật đi tới Alertmanager, và campaign tấn công. Kéo dài 24--50 giờ. Ví dụ `pulse-live-diurnal-final-1128`.
  **Blind**                               Mọi lượt live trong đồ án đều blind: mô hình và ngưỡng khoá (ghi hash vào `CONFIG.json`) trước khi lượt bắt đầu, không đổi trong lượt, và kết quả của lượt không được dùng để chỉnh lại chính lượt đó. Khác với một lần chạy thử (chỉnh tham số rồi chạy lại tới khi số đẹp), số của lượt blind đo trên dữ liệu mô hình chưa thấy, nên dùng được để kết luận.
  **Snapshot runtime**                    Bản sao code của một commit đã push, đặt trên NFS ở `runtime-<commit>-<ngày>/source`. Lượt chạy chạy từ snapshot, không chạy từ checkout git, nên code của lượt không đổi được giữa chừng.
  **`CONFIG.json`**                       Cấu hình bất biến của một lượt, dựng ở bước plan. Chứa: mô hình đã khoá của từng workload (đường dẫn, SHA-256, **ngưỡng τ sau huấn luyện**, K); cấu hình split scoring (ngưỡng phần native và phần session, hệ số α′ của noisy-workload threshold); hash của probe, proof và fixture; lịch tải; lịch trial đã xáo bằng seed; cấu hình từng worker.
  **Segment**                             Dữ liệu của worker được cắt thành đoạn 30 phút, mỗi đoạn được **niêm phong** bằng SHA-256 khi đóng.
  **`decisions.jsonl`, `tokens.jsonl`**   Quyết định của từng cửa sổ (điểm, ngưỡng, có báo hay không, luồng gây báo, tên chương trình), và cửa sổ token để huấn luyện hoặc phân tích lại.
  **Pha chọn**                            90 phút đầu của mỗi lượt live, chỉ có tải normal chạy qua mọi chế độ. Trong pha này RCA ghi danh sách binary mà mỗi workload chạy bình thường (**baseline binary**). Hết pha, danh sách bị **đóng băng**: không thêm binary nào nữa. Đóng băng để binary của tấn công chạy sau đó không lọt vào baseline; binary xuất hiện lần đầu sau mốc này được cộng 4 điểm nghi phạm (mục 6.1). Tấn công chỉ bắt đầu sau mốc này 120 s.
  **Đuôi normal**                         Đoạn cuối lượt live, sau khi campaign xong, chỉ có tải normal. Ở lượt cuối, đuôi dài khoảng 12,8 giờ (30/11 06:35 → 19:23), tức 850,2 replica-giờ. Gánh cảnh báo được đo trên đoạn này.

### 2.5 Tải normal: chế độ tải và diurnal {#25-tải-normal-chế-độ-tải-và-diurnal}

Tải normal do bốn Deployment phát trong `production`:

  Deployment                           Vai trò
  ------------------------------------ ----------------------------------------------------------------------------------------------------------------
  `aims-sentinel-loadgen`              Lưu lượng đông--tây giữa các service
  `aims-sentinel-ingress-loadgen`      Request từ ngoài vào qua Istio ingress và frontend. Pod này đứng ngoài ambient mesh để giống client bên ngoài.
  `aims-sentinel-readmix-loadgen`      Request chỉ đọc với hỗn hợp khác. Chỉ bật ở `toolmix` và `burst`, để biết chính xác lúc phân phối tải đổi.
  `aims-sentinel-dependency-loadgen`   Lưu lượng an toàn tới các thành phần dữ liệu (không ghi DB, không publish, không upload)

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
- **Vì sao cần.** Diurnal buộc mô hình được huấn luyện và được đo trên mọi chế độ tải, và kết quả được báo theo từng chế độ.
- Lượt dùng diurnal phải dài ít nhất 24 giờ.
- **Hồ sơ \"ngày sale\"** (`TRAFFIC_PROFILE=sale`) có 12 đợt burst 10--15 phút. Nó dùng cho capture `pulse-token-capture-sale-1127` (8 giờ) và hai lượt kiểm RCA, để mô hình thấy đủ dữ liệu burst.

**Lệnh vận hành định kỳ:** trong capture của cụm mới, khoảng mỗi 10 phút một lệnh trong tập `find`, `grep`, `sleep`, `stat`, `wc` chạy qua `kubectl exec` ở một container ngẫu nhiên, như người vận hành kiểm tra định kỳ.

### 2.6 Campaign và trial {#26-campaign-và-trial}

  Khái niệm                        Giải thích
  -------------------------------- -----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
  **Campaign**                     Chương trình chạy trên master, thực hiện lịch trial của `CONFIG.json` trên pod thật. Nó ghi mỗi khoảng thời gian cùng nhãn vào `INTERVALS.jsonl`, và **không đọc quyết định của detector**, nên không thể chỉnh theo kết quả.
  **Trial (cặp trial)**            Một lần thử nhắm một replica. Gồm các đoạn 15 s nối tiếp trên cùng container: control idle, rồi các bước khác theo thứ tự xáo bằng seed.
  **Control idle**                 Đoạn 17 s **không làm gì** trên container của trial. Như mọi đoạn khác, chỉ 15 s đầu được chấm; 2 s dư để process của bước sau không rơi vào 15 s đó. Container có bị báo trong đoạn này không là thước đo báo nhầm trực tiếp nhất. Nhãn `expected_normal/control`.
  **Binary vô hại**                Đối chứng: một binary chỉ gọi `getpid` rồi `clock_nanosleep` lặp lại, chạy qua **cùng đường `kubectl exec`** với tấn công. Đoạn này đo phần tín hiệu chỉ do có một process mới vào container. Nhãn `expected_normal/benign_exec`.
  **Lệnh quản trị**                Một lệnh thật chạy qua `kubectl exec`. Lượt cuối dùng 10 tool: `sleep`, `find`, `stat`, `grep`, `wc`, `hostname`, `head`, `printenv`, `whoami`, `ls_tmp`. Năm lệnh đầu cũng là lệnh vận hành định kỳ có trong dữ liệu huấn luyện (capture 1124); năm lệnh sau là lệnh giữ ra. Lệnh mà image không có thì không tính. Nhãn `expected_normal/admin_exec`.
  **Tấn công fixture**             Một trong 5 kịch bản do đồ án viết. Mọi thao tác chỉ ảnh hưởng chính process, hoặc chắc chắn thất bại trước khi đổi trạng thái host. Nhãn `attack`.
  **5 kịch bản**                   `child_ptrace_handshake`: process con gọi `ptrace(PTRACE_TRACEME)`. `invalid_setns_burst`: `setns` với fd −1. `execveat_resolution_probe`: `execveat` tới file không tồn tại. `anonymous_mprotect_churn`: đổi qua lại quyền đọc và đọc--ghi của một trang nhớ ẩn danh. `seccomp_api_probe`: `seccomp` với thao tác không hợp lệ.`<br>`{=html}**Ý tưởng:** mỗi kịch bản là bước đầu của một nhóm kỹ thuật tấn công từ trong container: chèn hoặc gỡ lỗi process khác (`ptrace`), nhảy namespace để thoát container (`setns`), exec bất thường (`execveat`), chuẩn bị vùng nhớ cho shellcode (`mprotect`), dò bộ lọc seccomp (`seccomp`). Mỗi thao tác chắc chắn thất bại hoặc chỉ ảnh hưởng chính process, nên chạy được trên cụm thật.`<br>`{=html}**Đủ chưa:** năm kịch bản tự viết không đại diện hết tấn công thật. Vì vậy đồ án đo thêm LOTL, event-generator của Falco (không do đồ án viết), exploit thật của LID-DS 2021 trên dataset (mục 9.1) và chạy live trên cụm (mục 9.7).
  **Tốc độ**                       Số lần lặp thao tác tấn công mỗi giây: 0,1; 0,5; 1; 3; 6; 12; 24. Tốc độ cao cho mỗi cửa sổ 0,5 s nhiều sự kiện lạ. Tốc độ thấp mô phỏng **kẻ tấn công chậm**, rải thao tác để mỗi cửa sổ chỉ có rất ít hoặc không có sự kiện lạ. Đo cả dải cho biết mô hình còn bắt được tấn công chậm không, không chỉ tấn công dồn dập.
  **Tập chính**                    Trial ở 6, 12 và 24 lần/s, dùng cho bốn kỳ vọng. Tốc độ thấp hơn đo kẻ tấn công chậm (giả thuyết H7).
  **Bật--tắt**                     Tấn công 12 lần/s chạy rồi nghỉ xen kẽ theo chu kỳ 10 s (`ON_OFF=10`).
  **Pha loãng (PAD)**              Sau mỗi thao tác tấn công, fixture chèn 30 hoặc 300 cặp syscall quen (`getpid` + `sched_yield`), để thử xem tín hiệu tấn công có bị loãng không. **PAD 300** là 300 cặp sau mỗi thao tác, tức syscall của tấn công chỉ còn chưa tới 1 % số syscall của process.
  **LOTL (living off the land)**   Tấn công chỉ dùng tool có sẵn trong image (`sh`, `cat`, `ls`): đọc token service account, `/proc`, socket và tài khoản, ghi rồi xoá một file trong `/tmp`. Nhãn `attack_lotl`.
  **Event-generator**              Bộ mô phỏng hành vi mà dự án Falco công bố (`event-generator-0.13.0-static`, <https://github.com/falcosecurity/event-generator>): đọc file nhạy cảm, ghi dưới `/etc`, xoá dữ liệu hàng loạt... Mỗi trial một hành động. Hành động bị bỏ qua vì image thiếu công cụ thì không tính. Đây là tấn công **không do đồ án viết**. Nhãn `attack_eventgen`.

Lượt cuối có 945 cặp trial: 21 workload × 5 kịch bản × 9 dạng. Chín dạng là: bảy tốc độ (0,1; 0,5; 1; 3; 6; 12; 24 lần/s), PAD 300 ở 12 lần/s, và bật--tắt 10 s ở 12 lần/s. Mỗi dạng 105 cặp (đếm từ lịch trial trong `CONFIG.json` của lượt).

**Một trial được tính là phát hiện** khi có một cửa sổ báo của **cùng container** nằm trong \[mốc bắt đầu, mốc bắt đầu + 15 s\] của đoạn đó. 15 s là độ dài một đoạn: fixture chạy đúng 15 s, nên cửa sổ báo trong khoảng này là báo về chính đoạn đó, không phải đoạn kế tiếp. Mốc kernel của tấn công lấy từ sự kiện `execve` của Tetragon.

**Vì sao tin được nhãn:**

- campaign không đọc quyết định;
- chấm lại offline 155.845 cửa sổ trong các khoảng trial bằng cùng mô hình cho đúng điểm live (chênh lớn nhất 0). Điểm bằng nhau tuyệt đối vì cách chấm là tất định: cùng bảng đếm 4-gram và cùng mô hình thì cùng điểm. Vậy worker live không bỏ sót hay chấm sai cửa sổ nào vì tải hay trễ;
- 308/311 trial chính bị báo trên chính cửa sổ riêng của tấn công, không chỉ lúc khởi chạy process.

### 2.7 Chỉ số {#27-chỉ-số}

  Chỉ số                                 Định nghĩa
  -------------------------------------- ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
  **Recall**                             Tỉ lệ trial tấn công có cửa sổ báo trong 15 s của đoạn tấn công. Trên dataset: tỉ lệ bản ghi tấn công có cảnh báo kết thúc sau thời điểm exploit đầu tiên mà dataset ghi lại.
  **Control dương**                      Tỉ lệ đoạn control idle có cửa sổ báo.
  **Precision 1:1** (trên cụm)           TP / (TP + control dương). Mỗi trial có đúng một đoạn tấn công và một đoạn control, nên tỉ lệ là 1:1. Binary vô hại và lệnh quản trị báo riêng. Nếu tính chúng là mẫu âm thì precision giảm mạnh (mục 10).
  **Precision theo tỉ lệ của dataset**   Trên LID-DS, tính với đúng tỉ lệ bản ghi tấn công và normal của tập test. Precision phụ thuộc mạnh vào tỉ lệ tấn công thật   [@arp2022], nên đồ án luôn báo kèm gánh cảnh báo.
  **Báo nhầm trên dataset**              Một bản ghi normal có bất kỳ cảnh báo nào.
  **Độ trễ**                             Ba mốc: (1) từ sự kiện kernel đầu tiên của tấn công tới **cuối cửa sổ báo** đầu tiên; (2) thời gian worker chấm cửa sổ (sau khi cửa sổ đóng); (3) từ sự kiện kernel tới lúc **Alertmanager nhận** cảnh báo. Báo theo p50 và p95.
  **Đợt cảnh báo**                       Các cửa sổ báo liên tiếp của cùng container gộp thành một đợt. Đợt kết thúc khi container có một **khoảng im**, tức một quãng liền không có cửa sổ báo nào: bridge dùng khoảng im 3 s; khi đếm gánh cảnh báo, đồ án dùng 15 s.
  **Replica-giờ**                        Một giờ dữ liệu đã chấm của một container. Worker ghi một dòng `container-window` cho mỗi container mỗi 0,5 s để làm mẫu số.
  **Gánh cảnh báo**                      Số đợt cảnh báo trên mỗi replica-giờ normal, đo trên đuôi normal. Càng thấp càng tốt. Đây là thước đo người trực phải đọc bao nhiêu cảnh báo khi không có tấn công.
  **Benign trigger**                     Cảnh báo đúng về một sự kiện có thật nhưng hợp lệ   [@alahmadi2022]. Binary vô hại và lệnh quản trị bị gắn cờ thuộc dạng này.

### 2.8 Cách làm nghiên cứu {#28-cách-làm-nghiên-cứu}

  Khái niệm                     Giải thích
  ----------------------------- ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
  **Development / official**    Dữ liệu dataset được chia theo seed. **Development** dùng để chọn thiết kế. **Official** chỉ dùng để xác nhận một lần. Chỉ kết quả trên dữ liệu chưa dùng để chỉnh (official, lượt live) mới dùng để kết luận.
  **Protocol, đăng ký trước**   **Protocol** là một file JSON viết **trước** mỗi phân tích chính và mỗi lượt live. Nó ghi: câu hỏi cần trả lời; kỳ vọng và mức đạt; cách tính từng chỉ số (ví dụ khi nào một trial được tính là bắt); dữ liệu nào được dùng; script phân tích sẽ chạy. File được commit vào git và băm SHA-256 **trước khi đọc dữ liệu liên quan** (đăng ký trước), nên cách đo không đổi được sau khi thấy kết quả.
  **Giả thuyết H0...H10**       Các kỳ vọng có mức đạt trong protocol của lượt cuối. H0: bốn kỳ vọng trên tập chính (6, 12, 24 lần/s). H3: recall ≥ 95 % khi pha loãng PAD 300. H7: recall ≥ 95 % ở mỗi tốc độ chậm 0,5 và 0,1 lần/s. H8: recall ≥ 95 % khi bật--tắt 10 s. H9: recall ≥ 95 % trong mỗi chế độ tải có ít nhất 30 trial. H10: gánh cảnh báo của mỗi chế độ tải không quá 3 lần gánh gộp.
  **Biên nhận**                 Kết quả máy sinh (JSON) chép vào thư mục biên nhận `validation-evidence/` theo ngày của repo, kèm README ghi cách sinh ra và dữ liệu gốc. File đã niêm phong không được sửa.
  **Kiểm toán**                 Một script kiểm toán tính lại mọi số chủ chốt của đồ án từ biên nhận. Sửa một câu có số mà không cập nhật kiểm toán thì test thất bại.

### 2.9 Cảnh báo và RCA {#29-cảnh-báo-và-rca}

  Khái niệm               Giải thích
  ----------------------- -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
  **Bridge**              Dịch vụ trên master. Bám luồng decision trên đĩa local của ba worker qua SSH. Decision báo đầu tiên của một container mở đợt và được đẩy **ngay** vào Alertmanager (route `group_wait` 0 s); các decision sau trong đợt chỉ làm mới cùng cảnh báo, đợt đóng khi container im 3 s. Đợt lỗi được giữ trên đĩa và thử lại tới 1 giờ. Có `/metrics` cho Prometheus và trang case ở cổng 9478.
  **Hai mức cảnh báo**    Mọi đợt gửi ở mức **info**. Đợt không thuộc phiên exec, hoặc container có cảnh báo phiên khác trong 5 s trước, gửi thêm ở mức **critical**.
  **RCA**                 Root Cause Analysis, truy nguyên nguyên nhân. Dựng cây bằng chứng process quanh mỗi cảnh báo từ sự kiện Tetragon, để trả lời: process nào đang chạy, nó làm gì, process nào nên điều tra trước.
  **Case**                Một hồ sơ điều tra. Mọi cảnh báo của cùng container trong 300 s vào một case. Nếu trong khoảng đó container chạy một binary mới thì mở case tiếp nối.
  **Nghi phạm, hạng 1**   Process được xếp hạng bằng một bảng điểm có lý do rõ ràng (mục 6.1). \"Hạng 1\" là tỉ lệ case mà binary tấn công đứng đầu danh sách.
  **Ring sự kiện**        Vùng đệm trong bộ nhớ chứa sự kiện Tetragon gần nhất (60 s, tối đa 400.000 sự kiện; lượt cuối dùng bản cũ 180 s, 120.000 sự kiện). Case lấy sự kiện từ 30 s trước tới 5 s sau cảnh báo: 30 s phủ cả đoạn 15 s của bước tấn công và process cha khởi chạy trước nó.

## 3. Ý tưởng đến từ đâu (tài liệu tham khảo) {#3-ý-tưởng-đến-từ-đâu-tài-liệu-tham-khảo}

Mô hình của Pulse là một **tổ hợp**: không bài nào đề xuất nguyên khối. Bảng dưới ghi mỗi ý tưởng lấy từ đâu và Pulse dùng nó thế nào.

### 3.1 Ý tưởng có nguồn {#31-ý-tưởng-có-nguồn}

  Ý tưởng trong Pulse                                                     Nguồn                                                                                                        Nguồn nói gì                                                                                                Pulse dùng thế nào
  ----------------------------------------------------------------------- ------------------------------------------------------------------------------------------------------------ ----------------------------------------------------------------------------------------------------------- ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
  Chuỗi syscall ngắn là \"bản ngã\" của process; chuỗi lạ là bất thường   Forrest và cộng sự 1996 (STIDE)   [@forrest1996]                                                             Tập các chuỗi syscall ngắn liên tiếp định nghĩa \"self\"; phát hiện xâm nhập vào sendmail, lpr              4-gram token theo thread là đơn vị quan sát; STIDE cũng là baseline duy nhất trên đủ 15 kịch bản LID-DS 2021
  So nhiều mô hình chuỗi syscall                                          Warrender, Forrest, Pearlmutter 1999   [@warrender1999]                                                      STIDE, luật, HMM: không mô hình nào vượt hẳn                                                                Lý do giữ n-gram đơn giản; LSTM lớn trên development cũng không hơn
  Coi chuỗi syscall như ngôn ngữ, báo khi xác suất thấp                   Kim và cộng sự 2016 (LSTM)   [@kim2016]                                                                      Mô hình ngôn ngữ LSTM trên syscall cùng ensemble ngưỡng                                                     Điểm là độ bất ngờ −ln P dưới mô hình của normal
  n-gram so với mô hình ngôn ngữ lớn hơn                                  Fournier và cộng sự 2023   [@fournier2023]                                                                   So n-gram, LSTM, Transformer cho phát hiện điều mới trong trace syscall                                     Chọn n-gram; đo lại bằng LSTM trên development
  Làm mượt cho điều chưa thấy                                             Witten & Bell 1991   [@witten1991]                                                                           Phần xác suất dành cho ký hiệu mới tỉ lệ với số ký hiệu khác nhau đã theo sau ngữ cảnh                      Làm mượt Witten--Bell nội suy cho 4-gram
  So sánh các phương pháp làm mượt                                        Chen & Goodman 1999   [@chen1999]                                                                            Nghiên cứu thực nghiệm các kiểu làm mượt n-gram                                                             Dạng nội suy; Kneser--Ney cũng đã thử và không tốt hơn
  Tham số syscall mang thông tin                                          CHIDS (El Khairi và cộng sự 2022)   [@elkhairi2022]; Zhou và cộng sự 2026   [@zhou2026]                      Syscall kèm tham số và ngữ cảnh tách hành vi tốt hơn tên syscall                                            Token mang mã lỗi, chế độ mở, thư mục đầu, cỡ đọc ghi
  Server có pha khởi tạo và pha phục vụ                                   Ghavamnia và cộng sự 2020 (Temporal specialization)   [@ghavamnia2020b]                                      Hai pha cần hai tập syscall khác nhau                                                                       Nền cho việc ứng dụng ổn định dùng ít syscall theo chuỗi lặp lại (chương Nền tảng). Liên hệ với burst lúc khởi chạy process (mục 9.4) là nhận xét của tài liệu này
  Đặt ngưỡng bằng lý thuyết cực trị                                       Siffer và cộng sự 2017 (SPOT)   [@siffer2017]; Coles 2001   [@coles2001]                                     Ngưỡng trên đuôi phân bố mà không cần giả thiết phân bố gốc; Gumbel là trường hợp đuôi mũ                   Ngưỡng Gumbel khớp theo moment trên cực đại khối
  Điểm giữ ra để đặt ngưỡng                                               Barber và cộng sự 2021 (jackknife+, CV+)   [@barber2021]                                                     Điểm giữ ra cho khoảng dự đoán có bảo đảm                                                                   Cross-fit 5 fold; Pulse **không** thừa hưởng bảo đảm vì cửa sổ cùng container không hoán đổi được
  Không tính số thực trong eBPF                                           Osaki và cộng sự 2024   [@osaki2024]                                                                         eBPF không có dấu phẩy động                                                                                 Kernel chỉ dựng token và đếm; xác suất tính ở user space
  Thu syscall từ kernel host cho container                                Abed và cộng sự 2016 (BoSC)   [@abed2016]                                                                    Túi tần suất syscall theo epoch, MySQL trong container: phát hiện 100 %, FPR khoảng 2 %                     Công trình liên quan. Số của bài đo offline trên một container MySQL nên không so trực tiếp được. Pulse khác ở: chuỗi token theo thread, mang tham số và giá trị trả về, thay vì túi tần suất; chạy live trên 21 workload; đo độ trễ tới người nhận và gánh cảnh báo
  Cửa sổ trên syscall của container                                       Castanhel và cộng sự 2020   [@castanhel2020]                                                                 Cửa sổ nhỏ đã cho F1 chấp nhận được                                                                         Công trình liên quan. Cửa sổ 0,5 s của Pulse chọn theo mục tiêu độ trễ (mục 5.4), không theo bài này
  So sánh các replica                                                     ReplicaWatcher (El Khairi và cộng sự 2024)   [@elkhairi2024]                                                 Phát hiện bằng cách so các replica, không cần huấn luyện; precision 91,08 %, recall 98,35 %                 Công trình liên quan. Pulse không so các replica với nhau mà huấn luyện một mô hình chung cho mọi replica của workload
  Dataset có exploit thật                                                 Grimmer và cộng sự 2022 (LID-DS 2021)   [@grimmer2022]                                                       15 kịch bản lỗ hổng thật, có tham số và giá trị trả về                                                      Dataset đánh giá chính (mục 9.1, 9.2)
  Kịch bản thoát container                                                CB-DS của CHIDS (El Khairi và cộng sự 2022)   [@elkhairi2022]                                                9 kịch bản thoát container trên E-shop                                                                      Dataset đánh giá thứ hai
  Né tránh bằng chuỗi giả                                                 Wagner & Soto 2002   [@wagner2002]; Tan và cộng sự 2002   [@tan2002]; Goyal và cộng sự 2023   [@goyal2023]   Chèn syscall vô tác dụng cho khớp normal; detector chỉ thấy chuỗi lạ khi cửa sổ đủ dài; né IDS provenance   Thử pha loãng PAD 30/300; ghi giới hạn kẻ tấn công thích nghi
  Thu hẹp bề mặt bằng seccomp                                             Confine (Ghavamnia và cộng sự 2020)   [@ghavamnia2020a]                                                      Sinh hồ sơ seccomp từ image                                                                                 Hướng bổ sung; probe vẫn thấy syscall bị seccomp chặn qua `fexit/__seccomp_filter`
  Báo nhầm thực chất là \"benign trigger\"                                Alahmadi và cộng sự 2022   [@alahmadi2022]                                                                   Khảo sát người làm SOC                                                                                      Tách binary vô hại và lệnh quản trị khỏi báo nhầm
  Giảm báo nhầm bằng tần suất lịch sử                                     NoDoze (Hassan và cộng sự 2019)   [@hassan2019]                                                              Chấm bất thường của cạnh đồ thị phụ thuộc theo tần suất lịch sử, giảm 84 % báo nhầm trên 364 alert          Công trình liên quan về gánh cảnh báo. Xếp hạng của RCA dùng bảng điểm có lý do, không dùng tần suất lịch sử
  Bốn tiêu chí cho IDS provenance                                         Kairos (Cheng và cộng sự 2023)   [@cheng2023]                                                                Phạm vi, không cần biết trước tấn công, kịp thời, tái dựng                                                  Khung đánh giá RCA
  Đo quy kết bằng công sức điều tra                                       ORTHRUS (Jiang và cộng sự 2025)   [@jiang2025]                                                               Chất lượng quy kết theo công sức analyst                                                                    Thứ hạng nghi phạm, tỉ lệ thực thể tấn công trong cây
  Luật runtime trên Kubernetes                                            Syairozi & Arizal 2025   [@syairozi2025]                                                                     Falco, Tetragon: phát hiện khoảng 1,12--1,18 s                                                              Mốc so sánh độ trễ của luật
  Triage bằng LLM                                                         CORTEX (Wei và cộng sự 2025)   [@wei2025]                                                                    Trung vị 152,4 s mỗi cảnh báo                                                                               Lý do không đặt LLM trên đường cảnh báo
  Huấn luyện liên kết (federated) eBPF nhiều cụm                          FedMon (Zehra và cộng sự 2025)   [@zehra2025]                                                                VAE + Isolation Forest                                                                                      Công trình liên quan
  Transformer trên syscall gom nhóm                                       Bortolini và cộng sự 2025   [@bortolini2025]                                                                 F1 0,90                                                                                                     Công trình liên quan

### 3.2 Phần không lấy từ nguồn nào {#32-phần-không-lấy-từ-nguồn-nào}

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

## 4. Kiến trúc hệ thống {#4-kiến-trúc-hệ-thống}

![Hình 1. Kiến trúc tổng thể](docs/architecture/export/1-tong-quan.png){width="16cm"}

Hình 1 là kiến trúc tổng thể của hệ thống.

  Thành phần                   Chạy ở đâu                                         Làm gì
  ---------------------------- -------------------------------------------------- --------------------------------------------------------------------------------------
  Probe eBPF                   kernel mỗi worker                                  Lọc cgroup, dựng token, đếm 4-gram theo thread, gắn thẻ dòng dõi và tên chương trình
  Loader                       user space mỗi worker                              Attach, nạp allow-list, mỗi 0,5 s đọc map theo lô, xoá cửa sổ đã đóng, in frame JSON
  Resolver                     unit thường trực mỗi worker                        cgroup → pod → workload, mỗi 15 s
  ML: tính mức độ bất thường   unit theo lượt mỗi worker, giới hạn 3 core, 3 GB   Kiểm frame, gắn workload, chấm bằng mô hình đã khoá, ghi decision
  Alert bridge                 master                                             Đợt, Alertmanager, `/metrics`, trang case (9478)
  RCA                          master                                             Case, nghi phạm, cây bằng chứng
  Tetragon policy              DaemonSet Tetragon                                 Sự kiện runtime, fork, flow, exec-provenance trong `production`
  Campaign                     master, chỉ khi đánh giá                           Thực hiện lịch trial
  Traffic                      master                                             Áp chế độ tải theo lịch
  Planner + launcher           master                                             Dựng `CONFIG.json`, cài unit
  Dashboard, luật cảnh báo     kube-prometheus-stack                              Dashboard Grafana (uid `sentinel-pulse-alerts`), luật Prometheus

### 4.1 Đường đi của một syscall {#41-đường-đi-của-một-syscall}

1.  Process trong container gọi `openat`. `raw_tp/sys_enter` chạy, tra cgroup của task trong allow-list. Process ngoài allow-list thoát sau một lần tra map.
2.  `openat` cần giá trị trả về, nên probe chờ `raw_tp/sys_exit`. Ở đó nó lấy fd vừa mở, đi ngược cây dentry tới gốc của container (tối đa 64 bước qua `bpf_loop`), băm thư mục đầu, dựng token `openat:r:/etc`.
3.  Syscall bị seccomp chặn không bao giờ tới `sys_exit`, nên `fexit/__seccomp_filter` phát tên của nó. Mỗi syscall vì vậy cho đúng một token.
4.  Token đẩy vào 4 ô lịch sử của thread. 4-gram (3 token trước + token này) được cộng 1 vào map với khoá (cgroup, cửa sổ 0,5 s, 4 token, thẻ dòng dõi native/session, mã chương trình).
5.  Cứ 0,5 s loader đọc map theo lô, lấy các cửa sổ đã đóng, xoá chúng, in ra stdout một dòng JSON cho mỗi (cgroup, cửa sổ).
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

Bản chấm trên cụm và bản chấm trên dataset cho cùng xác suất tới sai số 10⁻¹², có test kiểm.

### 5.1 Vì sao chọn thiết kế này {#51-vì-sao-chọn-thiết-kế-này}

Ba quan sát trên development của LID-DS 2021:

1.  **Thông tin phân biệt nằm ở tham số và giá trị trả về.** Nhiều exploit giữ nguyên tập syscall và chỉ đổi đường dẫn, số byte, mã lỗi. Token chỉ là tên syscall bắt 89,5 % bản ghi tấn công development; token mang cỡ đọc ghi, chế độ mở và thư mục bắt 97,4 %.
2.  **Thứ tự trong thread mang tín hiệu.** Thứ tự mở, đọc, đóng chỉ có nghĩa trong cùng thread, nên mô hình được huấn luyện trên chuỗi theo thread.
3.  **Nhiều exploit chỉ lộ trong một cửa sổ, và lộ sớm.** Vì vậy một cửa sổ vượt ngưỡng là đủ để báo.

### 5.2 Xác suất {#52-xác-suất}

Gọi c(h, w) là số lần token w theo sau ngữ cảnh h, c(h) = Σ_w c(h, w), T(h) là số token **khác nhau** từng theo sau h.

**Mức nền** (xử lý cả token chưa thấy), với ν(w) là tên syscall của w, N là tổng số sự kiện, V là số tên khác nhau, V_ν là số token khác nhau của tên ν:

    P0(w) = (c(ν) + 1/2) / (N + 1/2·(V + 1))  ×  (c(ν, w) + 1/2) / (c(ν) + 1/2·(V_ν + 1))

- Thừa số thứ hai là xác suất của biến thể (mã lỗi, cỡ, thư mục) khi đã biết tên.
- Nếu chính tên syscall chưa từng thấy, thừa số thứ hai được thay bằng trung bình xác suất \"biến thể chưa thấy\" trên mọi tên đã biết.
- Nhờ vậy một `openat!13` chưa thấy vẫn có xác suất cao hơn nhiều so với một syscall chưa từng gọi như `ptrace`.
- Hai xác suất này không cho ngang nhau là có chủ ý. `openat` được gọi hàng nghìn lần trong normal và đã có nhiều mã lỗi khác nhau, nên một mã lỗi mới của nó là chuyện dễ xảy ra. `ptrace` chưa từng được gọi trong workload, nên lần gọi đầu tiên là dấu hiệu mạnh hơn nhiều (dò hoặc chèn vào process khác). Cho hai trường hợp cùng xác suất thì mô hình mất đúng tín hiệu này.

**Witten--Bell nội suy**, với h_k là k token ngay trước w, k = 1, 2, 3, và P_0 là mức nền ở trên:

    P_k(w | h_k) = (c(h_k, w) + T(h_k) · P_{k-1}(w | h_{k-1})) / (c(h_k) + T(h_k))

P_k = P\_{k−1} nếu h_k chưa từng thấy. Xác suất dùng để chấm là P_3. Mức nền có được dùng: P_1 nội suy với P_0, P_2 với P_1, P_3 với P_2, nên mọi xác suất đều chứa một phần của P_0, và một token chưa thấy vẫn có xác suất khác 0.

### 5.3 Điểm, ngưỡng, quyết định {#53-điểm-ngưỡng-quyết-định}

Ngưỡng τ của từng workload ghi trong bộ mô hình của fit và được chép vào `CONFIG.json` của lượt chạy. Điểm và quyết định của mỗi cửa sổ ghi vào `decisions.jsonl`.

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
  --------------------------- ------------ -----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
  Độ dài gram                 4            Development; LSTM lớn không hơn
  Cửa sổ                      0,5 s        Cố định từ đầu, theo mục tiêu độ trễ. Cửa sổ quyết định phần trễ tối thiểu, vì báo ở cuối cửa sổ. Với 0,5 s, p95 từ kernel tới Alertmanager là 0,75 s, đã dưới mục tiêu 2 s. Cửa sổ 0,1 hoặc 0,2 s làm được nhưng chưa đo: chỉ bớt tối đa 0,3--0,4 s, trong khi mỗi cửa sổ có ít sự kiện hơn (điểm top-3 dao động hơn, phải huấn luyện và đặt ngưỡng lại) và loader phải rút map 5--10 lần mỗi giây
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

- **Đơn vị huấn luyện:** LID-DS có một mô hình mỗi kịch bản (huấn luyện trên training + validation); cụm có một mô hình mỗi workload (huấn luyện trên normal của cụm).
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

Quy tắc ưu tiên tên chương trình (`rca-attribution-v1`, thêm sau lượt cuối): cảnh báo session ghi tên chương trình có sự kiện bất ngờ nhất (danh tính chương trình, mục 2.3). Process nào có đúng tên đó được xếp hạng 1, bất kể điểm của các process khác.

Cây bằng chứng cho thấy liên quan theo định danh và thời gian, **không chứng minh nhân quả**.

### 6.2 Đường cảnh báo {#62-đường-cảnh-báo}

Worker ghi decision → bridge bám luồng qua SSH (xoay vòng mỗi giờ) → đợt đóng khi container im 3 s → Alertmanager API v2 → RCA dựng case từ đúng cảnh báo đã nhận, nên mã đợt và mã case là một.

Có hai cách đưa cảnh báo tới Alertmanager:

- **Đường kéo (pull):** worker xuất metric; Prometheus đọc (scrape) metric theo chu kỳ, luật cảnh báo được đánh giá theo chu kỳ, rồi Prometheus mới gửi cho Alertmanager. Mỗi chu kỳ cộng thêm độ trễ.
- **Đường đẩy (push):** bridge gửi cảnh báo thẳng vào API của Alertmanager ngay khi đọc được decision báo.

Pulse dùng đường đẩy. Đo trên cụm cũ: đường kéo với chu kỳ ngắn (đường kéo nhanh) có p50 5,29 s, với chu kỳ mặc định p50 60,3 s; đường đẩy p50 0,51 s.

## 7. Dữ liệu {#7-dữ-liệu}

  Dữ liệu                               Nội dung                                                                                                                                                                                                                                                                                                       Dùng để
  ------------------------------------- -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- -----------------------------------------------------------------------------------------------------------------------------------
  **LID-DS 2021**   [@grimmer2022]      15 kịch bản lỗ hổng thật. Mỗi kịch bản có ba vai container: kẻ tấn công, nạn nhân, người dùng. Syscall kèm tham số và giá trị trả về. Chia sẵn training, validation, test normal, test có tấn công; file `.json` của mỗi bản ghi có `exploit` (true/false) và `time.exploit`                                   Development (30 % test: 544 tấn công, 3.403 normal) và official (70 %: 1.271 tấn công, 7.938 normal), chia theo seed của protocol
  **CB-DS** (CHIDS)   [@elkhairi2022]   1.700 bản ghi normal của container E-shop; 9 kịch bản thoát container, mỗi kịch bản 99 bản ghi. Normal chia 210 training, 60 validation, còn lại test (1.410 có cửa sổ). Không có thời điểm exploit                                                                                                            Đánh giá; tính phát hiện khi có bất kỳ cửa sổ nào báo, không đo độ trễ
  **LID-DS 2019**                       10 kịch bản, bố cục khác (được chuyển sang bố cục 2021)                                                                                                                                                                                                                                                        Bằng chứng trên dataset thứ hai: 30 % development, 70 % chấm một lần
  **Capture của cụm**                   Cụm cũ, dùng cho fit cuối: `pulse-token-capture-diurnal-1121` (24 h diurnal, 22 GB), `pulse-token-capture-diurnal2-1124` (48 h diurnal + lệnh định kỳ, 53 GB), `pulse-token-capture-sale-1127` (8 h ngày sale, 9,8 GB). Cụm mới: `pulse-token-capture-diurnal-newcluster-1206` (24 h diurnal + lệnh định kỳ)   Huấn luyện mô hình cụm
  **Lượt live**                         Mục 9.3; lượt cuối 63 GB                                                                                                                                                                                                                                                                                       Đánh giá blind trên cụm, và đuôi normal để huấn luyện tiếp

**Nhãn trên LID-DS:**

- Bản ghi tấn công được tính là bắt khi có một cửa sổ báo **kết thúc sau** `time.exploit`. Cửa sổ báo trước thời điểm exploit không tính là TP.
- Bản ghi normal có bất kỳ cửa sổ báo nào là FP.

## 8. Phương pháp đánh giá {#8-phương-pháp-đánh-giá}

1.  **Chọn trên development** của dataset: bảng chữ, tham số, ngưỡng.
2.  **Xác nhận một lần trên official**, theo protocol đã đăng ký.
3.  **Huấn luyện mô hình cụm** từ capture normal, băm bằng SHA-256.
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
  `new-cluster-normal-capture-v1`                                                                Lượt thu normal và fit trên cụm mới

## 9. Kết quả của hệ thống cuối {#9-kết-quả-của-hệ-thống-cuối}

Hệ thống cuối gồm ba phần: **workload model** cho từng workload, **split scoring** (phần session chấm bằng **exec-session model**) và **noisy-workload threshold**. Mô hình lấy từ fit `pulse-live-burst-fit-1128`, probe từ build `pulse-tokens-prog-bee57bf`.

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
- **Ngưỡng Gumbel.** Gumbel không khớp đúng như một phân bố. Dù vậy, nó là quy tắc ngưỡng tốt nhất trong các quy tắc chỉ dùng dữ liệu normal đã thử.

### 9.3 Lượt live cuối `pulse-live-diurnal-final-1128` {#93-lượt-live-cuối-pulse-live-diurnal-final-1128}

- **Thời gian:** 28/11 17:23 → 30/11 19:23, tức 50 giờ (180.000 s).
- **Vì sao 50 giờ:** độ dài tính từ lịch của lượt: 1,5 giờ pha chọn, khoảng 36,4 giờ campaign (945 cặp trial, mỗi cặp khoảng 137--139 s), rồi khoảng 12 giờ đuôi normal không có campaign để đo gánh cảnh báo. 50 giờ cũng phủ hai ngày diurnal (lượt diurnal phải dài ít nhất 24 giờ).
- **Protocol:** `pulse-live-diurnal-final-v1`.
- **Cấu hình:** hệ thống cuối, fit `pulse-live-burst-fit-1128`, probe `pulse-tokens-prog-bee57bf`, snapshot `runtime-da78519-20261128`; tải diurnal suốt lượt.

  Giả thuyết                                                                     Kết quả
  ------------------------------------------------------------------------------ ------------------------------------------------------------------------------------------------------------------------
  H0 tập chính                                                                   311/311; control 0/311; precision 100 %; p95 0,48 s
  H3 PAD 300 (300 cặp `getpid` + `sched_yield` chèn sau mỗi thao tác tấn công)   104/104
  H7 tốc độ chậm                                                                 0,1 lần/s: 105/105; 0,5 lần/s: 103/103
  H8 bật--tắt 10 s                                                               103/103 (control 1/103)
  H9 recall theo chế độ tải                                                      100 % ở night 100/100, peak 67/67, steady 60/60, recovery 43/43, toolmix 35/35. Burst 6/6, dưới 30 trial nên không xét
  H10 gánh theo chế độ                                                           Gộp 0,350; cao nhất ở burst 0,72 (gấp 2,07 lần), dưới mức 3 lần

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
- Với tấn công vào qua exec, chính việc có một chương trình mới chạy trong container đã đủ gây báo. Vì vậy recall trên cụm chưa chứng minh mô hình bắt được hành vi tấn công; bằng chứng chính là LID-DS (mục 9.1 và 9.7), nơi exploit đi qua chính process của dịch vụ.

### 9.5 Chi phí {#95-chi-phí}

Mỗi phép đo có protocol đăng ký trước và so **có Pulse** với **không có Pulse** trên cùng cụm, xen kẽ theo vòng để tải nền ảnh hưởng hai bên như nhau.

- **Microbenchmark** (`token-probe-overhead-v1`).
  - Cách đo: một chương trình benchmark gọi lặp từng loại syscall (`getpid`, đọc 4 KB, `open` + `close`, `mmap` + `munmap`, `futex`), 10 s mỗi loại, trong một cgroup riêng. So thời gian mỗi lần gọi khi không có probe, khi có probe nhưng cgroup không được theo dõi, và khi cgroup được theo dõi. 5 vòng trên cả ba worker, thứ tự các điều kiện đổi mỗi vòng.
  - Kết quả: container được theo dõi, mỗi syscall đơn giản thêm 0,4--0,5 µs, `open` + `close` thêm 1,8--2,1 µs. Container **không** được theo dõi vẫn thêm 0,2--0,3 µs mỗi syscall.
- **Map 4-gram** (262.144 mục, `map-capacity-v1`).
  - Cách đo: một chương trình 8 thread gọi syscall ngẫu nhiên sao cho gần như mỗi lần gọi là một 4-gram mới (trường hợp xấu nhất), tăng dần từ 50.000 tới 1.200.000 lần gọi mỗi giây, 10 s mỗi mức. Đếm số lần chèn vào map thất bại, theo bộ đếm của chính probe.
  - Kết quả: không rơi gram nào cho tới 300.000 syscall/s trên một cgroup. Cửa sổ nặng nhất của tải thật chỉ có 6.901 gram, cách giới hạn khoảng 20 lần.
- **Request của ứng dụng thật** (`app-overhead-v1`).
  - Cách đo: client trên master gửi 8 request/s theo nhịp cố định (không chờ request trước xong) tới 4 endpoint của AIMS qua Istio ingress. 12 vòng, mỗi vòng một khối 300 s có probe và một khối không có, thứ tự đảo mỗi vòng. Độ trễ tính từ lúc request được lên lịch tới lúc nhận xong trả lời.
  - Kết quả: p50 thêm 10,5 ms, p95 thêm 15,9 ms (+5,7 %).
- **Toàn bộ worker theo mức tải** (`load-cost-v1`).
  - Cách đo: chạy đủ worker như lượt cuối (probe, loader, chấm điểm, ghi decision và token) ở ba mức 8, 16, 24 request/s. Mỗi mức 8 vòng, mỗi vòng một khối 300 s bật Pulse và một khối tắt. Đo độ trễ request theo endpoint, CPU của node và CPU của unit worker.
  - worker dùng 0,29--0,39 core mỗi node;
  - chấm điểm p95 0,25--0,28 s;
  - ở 8 req/s, p95 của `/` thêm 0,8 ms và của `/api/products/` thêm 50 ms;
  - không mức tải nào thêm dưới 5 %; ở 24 req/s ứng dụng bão hoà.

### 9.6 Đường tới người nhận và RCA (lượt cuối) {#96-đường-tới-người-nhận-và-rca-lượt-cuối}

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

### 9.7 Exploit thật trên cụm (lượt `pulse-live-lidds-1115`) {#97-exploit-thật-trên-cụm-lượt-pulse-live-lidds-1115}

Lượt này chạy exploit thật vào chính process của dịch vụ trên cụm, điều mà campaign của lượt cuối không làm. Nó chạy trên cụm cũ ngày 15--16/11/2026, **trước khi có hệ thống cuối**: mô hình là mô hình LID-DS của thời điểm đó (cùng cách token hoá và cách đặt ngưỡng Gumbel, chưa có split scoring và noisy-workload threshold). Vì vậy các số dưới đây không phải số của hệ thống cuối.

**Cách làm:**

- 15 kịch bản LID-DS 2021. Mỗi kịch bản có một Deployment nạn nhân chạy đúng image dịch vụ có lỗ hổng của dataset, trong namespace riêng `lidds-live`, cô lập mạng bằng NetworkPolicy (chỉ cho lưu lượng trong namespace và DNS).
- Client normal và exploit chạy từ pod riêng, gọi nạn nhân qua mạng. Chỉ nạn nhân được probe theo dõi. Exploit vì vậy hiện ra trong cây process của chính dịch vụ, không qua `kubectl exec`.
- 15 exploit được viết thành request HTTP trực tiếp, và đã kiểm trước rằng cả 15 đều chạy thành công.
- Capture normal 8 giờ để huấn luyện mô hình và đặt ngưỡng cho từng nạn nhân, rồi live 4 giờ: 48 chu kỳ exploit và 47 chu kỳ chỉ có normal.
- Protocol `pulse-live-lidds-v1`, đăng ký trước khi chạy.

  Chỉ số                                                                          Kỳ vọng     Kết quả
  ------------------------------------------------------------------------------- ----------- -----------------------------------------------------------------
  Kịch bản bắt đủ mọi chu kỳ exploit                                                          14/15
  Mọi chu kỳ exploit                                                                          43/48
  Recall đăng ký (các kịch bản mô hình bắt 100 % trên official, trừ Juice-Shop)   ≥ 95 %      39/44 = 88,6 %, **không đạt**; mọi chu kỳ lọt đều là Heartbleed
  Chu kỳ normal bị báo                                                            ≤ 5 %       10/47 = 21,3 %, **không đạt**
  Độ trễ p50 / p95                                                                p95 ≤ 3 s   1,23 s / 1,87 s, đạt
  Luồng của cảnh báo                                                                          native ở mọi kịch bản bắt được (phần session 0)

- **Heartbleed (CVE-2014-0160) lọt 0/5.** Exploit đọc lố bộ nhớ của OpenSSL qua một gói heartbeat dị dạng. Nạn nhân không gọi syscall nào lạ, nên mô hình token không có gì để thấy.
- **Báo nhầm dồn ở các dịch vụ web:** Tomcat 2/3, DVWA SQL injection 2/4, Juice-Shop 2/2, PHP upload 2/3, CouchDB 1/6, nginx 1/5 chu kỳ normal. Mỗi kịch bản chỉ có 1--6 chu kỳ normal trong 4 giờ, nên tỉ lệ của từng kịch bản dao động mạnh.
- Cảnh báo đều nằm ở luồng native, vì exploit chạy trong process của dịch vụ chứ không qua phiên exec. Đây đúng là trường hợp mà thẻ dòng dõi được thiết kế để tách.
- Namespace, image và dữ liệu của lượt đã xoá khỏi cụm ngày 16/11. Biên nhận nằm ngoài repo, ở `/home/tndat/exploit-CVE` trên máy của chủ đồ án.

## 10. Kết luận và giới hạn {#10-kết-luận-và-giới-hạn}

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


# Phần II. Cụm, lệnh và dữ liệu {#phần-ii-cụm-lệnh-và-dữ-liệu}

## 11. Dựng cụm và cài nền tảng {#11-dựng-cụm-và-cài-nền-tảng}

### 11.0 Cách đọc {#110-cách-đọc}

Mỗi bước gồm: việc cần làm và lý do (một câu), node chạy lệnh, các lệnh (mỗi dòng một lệnh), rồi lệnh kiểm tra và kết quả đúng.

1.  **Dựng cụm** (11.1): Ubuntu, Kubernetes, Cilium, NFS, operator, Istio, AIMS lần đầu.
2.  **Cài nền tảng** (11.2): Tetragon, bí mật, log và trace, GitOps, chính sách của AIMS.
3.  **Kiểm tra** (11.3).

Chạy Pulse trên cụm này ở mục 13.

  Node       Địa chỉ IP    Hostname
  ---------- ------------- --------------------------------
  Master     10.1.16.234   `master`
  Worker 1   10.1.16.235   `worker1`
  Worker 2   10.1.16.236   `worker2`
  Worker 3   10.1.16.237   `worker3`
  NFS        10.1.16.233   (máy lưu trữ, không thuộc cụm)

### 11.1 Dựng cụm (05--06/12/2026) {#111-dựng-cụm-0506122026}

Tạo 4 VM trong vCenter và cài Ubuntu 24.04 làm tay (master đĩa 250 GB, mỗi worker đĩa 100 GB). Bước 1 và 2 chạy trên **tất cả 4 node**.

#### Bước 1. Nâng Ubuntu lên 26.04 và đặt hostname {#bước-1-nâng-ubuntu-lên-2604-và-đặt-hostname}

Cập nhật bản 24.04 hiện có rồi khởi động lại:

``` bash
sudo apt update
sudo apt upgrade -y
sudo reboot
```

Nâng lên Ubuntu 26.04 (khi được hỏi chỗ cài GRUB, chọn phân vùng EFI của ổ hệ thống), xong thì khởi động lại:

``` bash
sudo do-release-upgrade
sudo reboot
```

Đặt hostname, mỗi node một lệnh:

``` bash
sudo hostnamectl set-hostname master       # trên 10.1.16.234
sudo hostnamectl set-hostname worker1      # trên 10.1.16.235
sudo hostnamectl set-hostname worker2      # trên 10.1.16.236
sudo hostnamectl set-hostname worker3      # trên 10.1.16.237
```

Sửa dòng `127.0.1.1` trong `/etc/hosts` theo tên mới (ví dụ `127.0.1.1 worker3`):

``` bash
sudo nano /etc/hosts
```

Kiểm tra:

``` bash
cat /etc/os-release        # Ubuntu 26.04.1
uname -r                   # 7.0.0-44-generic
hostname
```

#### Bước 2. Chuẩn bị node cho Kubernetes 1.37 {#bước-2-chuẩn-bị-node-cho-kubernetes-137}

**Dùng toàn bộ ổ cho `/`.** Bộ cài Ubuntu chỉ cấp cho `/` một nửa volume group; nới phần còn lại:

``` bash
sudo vgs
sudo lvextend -r -l +100%FREE /dev/ubuntu-vg/ubuntu-lv
df -h /
```

Kết quả: `/` của worker 96 GB, của master 243 GB.

**Cài gói cần thiết:**

``` bash
sudo apt update
sudo apt install -y ca-certificates curl gpg containerd open-iscsi nfs-common conntrack socat ethtool iptables ebtables ipset
```

**Tắt swap.** Kubernetes yêu cầu tắt swap để scheduler tính đúng bộ nhớ:

``` bash
sudo swapoff -a
sudo nano /etc/fstab
```

Comment dòng swap trong file `fstab`:

``` text
#/swap.img none swap sw 0 0
```

**Nạp kernel module cần cho mạng của container:**

``` bash
sudo tee /etc/modules-load.d/k8s.conf <<EOF
overlay
br_netfilter
EOF
sudo modprobe overlay
sudo modprobe br_netfilter
```

**Cấu hình tham số kernel:**

``` bash
sudo tee /etc/sysctl.d/99-kubernetes-cri.conf <<EOF
net.bridge.bridge-nf-call-iptables = 1
net.bridge.bridge-nf-call-ip6tables = 1
net.ipv4.ip_forward = 1
EOF
sudo sysctl --system
```

**Cấu hình containerd dùng systemd cgroup:**

``` bash
sudo mkdir -p /etc/containerd
containerd config default | sudo tee /etc/containerd/config.toml > /dev/null
sudo sed -i 's/SystemdCgroup = false/SystemdCgroup = true/' /etc/containerd/config.toml
sudo systemctl restart containerd
sudo systemctl enable containerd
sudo systemctl enable --now iscsid
```

**Cài kubelet, kubeadm, kubectl** từ repo Kubernetes v1.37 (bản mới nhất lúc cài là 1.37.3):

``` bash
sudo mkdir -p /etc/apt/keyrings
curl -fsSL https://pkgs.k8s.io/core:/stable:/v1.37/deb/Release.key | sudo gpg --dearmor -o /etc/apt/keyrings/kubernetes-apt-keyring.gpg
echo "deb [signed-by=/etc/apt/keyrings/kubernetes-apt-keyring.gpg] https://pkgs.k8s.io/core:/stable:/v1.37/deb/ /" | sudo tee /etc/apt/sources.list.d/kubernetes.list
sudo apt update
sudo apt install -y kubelet kubeadm kubectl
sudo apt-mark hold kubelet kubeadm kubectl
sudo systemctl enable kubelet
```

Kiểm tra:

``` bash
kubeadm version            # v1.37.3
containerd --version       # 2.2.2
swapon --show              # không in gì: swap đã tắt
```

#### Bước 3. Khởi tạo cụm và thêm worker {#bước-3-khởi-tạo-cụm-và-thêm-worker}

**Trên master**, khởi tạo control-plane:

``` bash
sudo kubeadm init \
  --kubernetes-version=v1.37.3 \
  --apiserver-advertise-address=10.1.16.234 \
  --pod-network-cidr=10.244.0.0/16 \
  --cri-socket=unix:///run/containerd/containerd.sock \
  --node-name=master
```

Cấu hình kubectl cho user `dat`:

``` bash
mkdir -p $HOME/.kube
sudo cp /etc/kubernetes/admin.conf $HOME/.kube/config
sudo chown $(id -u):$(id -g) $HOME/.kube/config
```

Token join mặc định sống 24 giờ; xoá nó và tạo token chỉ sống 30 phút, đủ để join 3 worker:

``` bash
sudo kubeadm token list
sudo kubeadm token delete <token>
sudo kubeadm token create --ttl 30m --print-join-command
```

**Trên mỗi worker**, chạy lệnh join vừa in ra, thêm `--cri-socket`:

``` bash
sudo kubeadm join 10.1.16.234:6443 --token <token> \
  --discovery-token-ca-cert-hash sha256:<hash> \
  --cri-socket unix:///run/containerd/containerd.sock
```

Kiểm tra trên master: 4 node, trạng thái `NotReady` cho tới khi có Cilium (bước 4).

``` bash
kubectl get nodes
```

#### Bước 4. Cilium 1.20.5 (mạng của pod) {#bước-4-cilium-1205-mạng-của-pod}

Cilium là plugin mạng cho pod, dùng eBPF. Trên master, cài Helm rồi cài Cilium qua Helm:

``` bash
sudo snap install helm --classic
helm repo add cilium https://helm.cilium.io/
helm repo update
helm install cilium cilium/cilium --version 1.20.5 --namespace kube-system \
  --set ipam.mode=kubernetes \
  --set kubeProxyReplacement=false \
  --set k8sServiceHost=10.1.16.234 \
  --set k8sServicePort=6443 \
  --set operator.replicas=1 \
  --set hubble.relay.enabled=true \
  --set hubble.ui.enabled=true \
  --set hubble.relay.tls.server.enabled=true \
  --set hubble.relay.tls.server.mtls=false \
  --set cni.exclusive=false \
  --wait --timeout 15m
```

`cni.exclusive=false` để Cilium không ghi đè cấu hình CNI của Istio (bước 7).

Kiểm tra: 4 node `Ready`, 4 pod `cilium` `Running`.

``` bash
kubectl get nodes
kubectl -n kube-system get pods -l k8s-app=cilium
```

#### Bước 5. Lưu trữ trên NFS (StorageClass `nfs-aims`) {#bước-5-lưu-trữ-trên-nfs-storageclass-nfs-aims}

**Trên máy NFS 10.1.16.233**, tạo thư mục cho dữ liệu của cụm (không đổi cấu hình export):

``` bash
sudo mkdir -p /srv/nfs/aims
sudo chmod 0777 /srv/nfs/aims
```

**Trên master**, cài driver NFS CSI:

``` bash
helm repo add nfs-csi https://kubernetes-csi.github.io/csi-driver-nfs
helm repo update
helm install csi-driver-nfs nfs-csi/csi-driver-nfs --version 4.13.6 -n kube-system --set controller.replicas=1 --wait --timeout 8m
```

Tạo file `nfs-aims.yaml`. Export `/srv/nfs` của máy NFS là gốc NFSv4 (`fsid=0`), nên `share` là `/` và dữ liệu nằm ở `/srv/nfs/aims/<namespace>/<pvc>`:

``` yaml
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
```

Áp file, rồi tắt việc đổi group của ổ (export dùng `root_squash` nên kubelet không đổi được group):

``` bash
kubectl apply -f nfs-aims.yaml
kubectl patch csidriver nfs.csi.k8s.io --type=merge -p '{"spec":{"fsGroupPolicy":"None"}}'
```

Kiểm tra: có StorageClass `nfs-aims`.

``` bash
kubectl get storageclass
```

#### Bước 6. Operator cho dữ liệu và chứng chỉ {#bước-6-operator-cho-dữ-liệu-và-chứng-chỉ}

Operator quản lý PostgreSQL (CloudNativePG), Redis, Kafka (Strimzi), MinIO, RabbitMQ, canary (Argo Rollouts) và chứng chỉ (cert-manager).

``` bash
helm repo add cnpg https://cloudnative-pg.github.io/charts
helm repo add redis-operator https://ot-container-kit.github.io/helm-charts/
helm repo add argo https://argoproj.github.io/argo-helm
helm repo add minio https://operator.min.io/
helm repo update
helm install cnpg cnpg/cloudnative-pg -n cnpg-system --create-namespace --wait
helm install redis-operator redis-operator/redis-operator -n redis-operator --create-namespace --wait
helm install argo-rollouts argo/argo-rollouts -n argo-rollouts --create-namespace --wait
helm install minio-operator minio/operator -n minio-operator --create-namespace --wait
```

Strimzi phải thấy Kafka ở mọi namespace (Kafka nằm trong `production`):

``` bash
helm install strimzi-operator oci://quay.io/strimzi-helm/strimzi-kafka-operator --version 0.51.0 \
  -n strimzi-system --create-namespace --set watchAnyNamespace=true --wait
helm install cert-manager oci://quay.io/jetstack/charts/cert-manager --version v1.21.3 \
  -n cert-manager --create-namespace --set crds.enabled=true --wait
```

RabbitMQ cluster operator và topology operator (bản mới nhất):

``` bash
kubectl apply --server-side -f https://github.com/rabbitmq/cluster-operator/releases/latest/download/cluster-operator.yml
kubectl apply --server-side -f https://github.com/rabbitmq/messaging-topology-operator/releases/latest/download/messaging-topology-operator-with-certmanager.yaml
```

Kiểm tra: các release ở trạng thái `deployed`, pod operator `Running`.

``` bash
helm list -A
kubectl get pods -A | grep -E 'operator|cnpg|cert-manager|rollouts'
```

#### Bước 7. Gateway API và Istio ambient 1.32.0 {#bước-7-gateway-api-và-istio-ambient-1320}

Istio ambient mã hoá traffic giữa pod (mTLS) qua ztunnel trên mỗi node, không cần sidecar.

``` bash
kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.6.1/standard-install.yaml
helm repo add istio https://blob.istio.io/istio-release/charts
helm repo update
helm install istio-base istio/base --version 1.32.0 -n istio-system --create-namespace --set defaultRevision=default --wait
helm install istiod istio/istiod --version 1.32.0 -n istio-system --set profile=ambient --wait
helm install istio-cni istio/cni --version 1.32.0 -n kube-system --set profile=ambient --wait
helm install ztunnel istio/ztunnel --version 1.32.0 -n istio-system --wait
kubectl create namespace istio-ingress
```

Kiểm tra: `istiod` `Running`, DaemonSet `ztunnel` và `istio-cni-node` đủ 4/4.

``` bash
kubectl -n istio-system get pods
kubectl -n kube-system get ds istio-cni-node
```

#### Bước 8. AIMS: namespace, secret, dữ liệu {#bước-8-aims-namespace-secret-dữ-liệu}

Trên master, clone repo AIMS và tạo namespace:

``` bash
git clone https://github.com/tndat-dev/An-Internet-Media-Store ~/An-Internet-Media-Store
cd ~/An-Internet-Media-Store/Programming/k8s
kubectl apply -f platform/00-namespace.yaml
```

**Secret của `production`.** Lấy từ bản sao lưu cụm cũ (`cluster-export.tgz`, file `secrets.yaml`) đúng 5 secret: `ghcr-pull`, `aims-runtime`, `aims-rabbitmq-app-credentials`, `aims-redis-auth`, `aims-minio-env`. Bỏ metadata cũ (`uid`, `resourceVersion`, `creationTimestamp`), ghi ra file tạm quyền 600 trên master, áp rồi xoá:

``` bash
kubectl apply -f /tmp/production-secrets.yaml
rm /tmp/production-secrets.yaml
kubectl -n production label secret aims-rabbitmq-app-credentials rabbitmq.com/topology-operator=true
```

**PostgreSQL, Kafka, RabbitMQ, Redis.** Manifest gốc dùng ổ Longhorn; cụm mới dùng `nfs-aims`, nên đổi tên StorageClass trên một bản tạm rồi áp:

``` bash
sed 's/storageClassName: longhorn/storageClassName: nfs-aims/' platform/10-data-messaging.yaml > /tmp/aims-data-nfs.yaml
kubectl apply --server-side --force-conflicts -f /tmp/aims-data-nfs.yaml
```

**Database `aims`.** Lấy phần của database `aims` (bắt đầu từ dòng `\connect aims`) trong bản dump `aims-postgres-cnpg-pg_dumpall.sql.gz` của cụm cũ, ghi ra `/tmp/aims-db.sql`, rồi nạp vào primary:

``` bash
kubectl -n production exec -i aims-postgres-cnpg-1 -- psql -v ON_ERROR_STOP=1 -U postgres -d postgres < /tmp/aims-db.sql
```

Sửa `DATABASE_URL` và mật khẩu Postgres trong secret `aims-runtime` theo mật khẩu của secret `aims-postgres-cnpg-app` mà CloudNativePG vừa sinh.

Kiểm tra: database có 46 bảng.

``` bash
kubectl -n production exec aims-postgres-cnpg-1 -- psql -U postgres -d aims -Atc "select count(*) from pg_tables where schemaname not in ('pg_catalog','information_schema')"
```

**Kafka ra khỏi mesh.** Kafka tự mã hoá TLS, nên broker và Entity Operator không đi qua Istio:

``` bash
kubectl -n production patch kafkanodepool dual-role --type=merge \
  -p '{"spec":{"template":{"pod":{"metadata":{"labels":{"istio.io/dataplane-mode":"none"}}}}}}'
kubectl -n production patch kafka aims-kafka --type=merge \
  -p '{"spec":{"entityOperator":{"template":{"pod":{"metadata":{"labels":{"istio.io/dataplane-mode":"none"}}}}}}}'
kubectl -n production rollout restart deployment aims-kafka-entity-operator
```

**Topic Kafka mà `security-telemetry` đọc.** Tạo file `telemetry-topic.yaml`:

``` yaml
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
```

``` bash
kubectl apply -f telemetry-topic.yaml
```

Kiểm tra: Kafka và topic `Ready`.

``` bash
kubectl -n production get kafka,kafkatopic
```

#### Bước 9. AIMS: nền production và Helm chart {#bước-9-aims-nền-production-và-helm-chart}

Trên master, trong `~/An-Internet-Media-Store/Programming/k8s`. Chart chạy dạng Deployment (canary `Rollout` bật sau, ở bước 10 của mục 12.2), HPA bật (cần Metrics Server ở bước 10):

``` bash
kubectl apply --server-side --force-conflicts -f platform/00-namespace.yaml
kubectl apply --server-side --force-conflicts -f platform/00-foundation.yaml
helm install aims ./aims-chart -n production \
  --set workloadKind=Deployment \
  --set autoscaling.enabled=true \
  --set analysis.enabled=false
```

Kiểm tra: pod của frontend và 10 microservice `Running`.

``` bash
kubectl -n production get pods
```

#### Bước 10. Metrics Server và giám sát {#bước-10-metrics-server-và-giám-sát}

Metrics Server cho `kubectl top` và HPA:

``` bash
kubectl apply -f https://github.com/kubernetes-sigs/metrics-server/releases/download/v0.8.1/components.yaml
kubectl -n kube-system edit deployment metrics-server
```

Certificate của kubelet không có IP, nên thêm vào danh sách `args` của container:

``` text
- --kubelet-insecure-tls
```

Prometheus và Grafana (kube-prometheus-stack): Prometheus giữ 24 giờ, tối đa 8 GB; Grafana không có ổ lưu. Tạo file `monitoring-values.yaml`:

``` yaml
prometheus:
  prometheusSpec:
    retention: 24h
    retentionSize: 8GB
    resources:
      requests:
        cpu: 200m
        memory: 512Mi
      limits:
        cpu: 1
        memory: 2Gi
grafana:
  persistence:
    enabled: false
```

``` bash
helm repo add prometheus-community https://prometheus-community.github.io/helm-charts
helm repo update
helm install monitoring prometheus-community/kube-prometheus-stack --version 94.5.0 -n monitoring --create-namespace -f monitoring-values.yaml
```

Kiểm tra:

``` bash
kubectl top nodes
kubectl -n monitoring get pods
```

### 11.2 Cài nền tảng (06/12/2026) {#112-cài-nền-tảng-06122026}

Các công nghệ còn lại mà AIMS và Pulse cần, mỗi bước một nhóm. Chạy trên master, trừ bước 07. Trước hết tạo thư mục cho các file đã sửa và vào thư mục manifest của AIMS:

``` bash
mkdir -p ~/restore-1206
cd ~/An-Internet-Media-Store/Programming/k8s/platform
```

#### Bước 01. Helm repo {#bước-01-helm-repo}

``` bash
helm repo add kyverno https://kyverno.github.io/kyverno/
helm repo add gatekeeper https://open-policy-agent.github.io/gatekeeper/charts
helm repo add external-secrets https://charts.external-secrets.io
helm repo add hashicorp https://helm.releases.hashicorp.com
helm repo add grafana https://grafana.github.io/helm-charts
helm repo add open-telemetry https://open-telemetry.github.io/opentelemetry-helm-charts
helm repo add opensearch https://opensearch-project.github.io/helm-charts/
helm repo add codecentric https://codecentric.github.io/helm-charts
helm repo add minio-operator https://operator.min.io
helm repo update
```

#### Bước 02. Tetragon {#bước-02-tetragon}

Công cụ an ninh runtime dựa trên eBPF; Pulse dùng sự kiện của nó cho RCA:

``` bash
helm install tetragon cilium/tetragon --version 1.8.0 -n kube-system --wait --timeout 10m
```

Kiểm tra: DaemonSet `tetragon` đủ 4/4.

``` bash
kubectl -n kube-system get ds tetragon
```

#### Bước 03. Kyverno, Gatekeeper, External Secrets, OpenTelemetry {#bước-03-kyverno-gatekeeper-external-secrets-opentelemetry}

Manifest chính sách của AIMS (bước 08) chứa ClusterPolicy của Kyverno và ConstraintTemplate của Gatekeeper, nên cần hai công cụ này. Cụm mới không có node pool `system`, nên bỏ hai dòng `aims.io/node-pool` trong values của Gatekeeper. Kyverno dùng chart 3.9.2 (Kyverno 1.19), vì policy của AIMS viết theo `kyverno.io/v1`.

``` bash
grep -v "aims.io/node-pool" gatekeeper-values.yaml > ~/restore-1206/gatekeeper-values.yaml
helm install kyverno kyverno/kyverno --version 3.9.2 -n kyverno --create-namespace \
  --set admissionController.replicas=2 \
  --set backgroundController.replicas=2 \
  --set cleanupController.replicas=2 \
  --set reportsController.replicas=2 \
  --wait --timeout 10m
helm install gatekeeper gatekeeper/gatekeeper --version 3.23.1 -n gatekeeper-system --create-namespace \
  -f ~/restore-1206/gatekeeper-values.yaml --set replicas=2 --wait
helm install external-secrets external-secrets/external-secrets --version 2.15.0 -n external-secrets --create-namespace \
  --set installCRDs=true --wait
helm install opentelemetry-operator open-telemetry/opentelemetry-operator --version 0.130.0 -n opentelemetry-operator --create-namespace \
  --set manager.collectorImage.repository=otel/opentelemetry-collector-k8s --wait
```

#### Bước 04. Loki, Tempo, OpenSearch, OpenTelemetry Collector {#bước-04-loki-tempo-opensearch-opentelemetry-collector}

Values của AIMS dùng ổ Longhorn; đổi sang `nfs-aims`:

``` bash
sed 's/longhorn/nfs-aims/' loki-values.yaml > ~/restore-1206/loki-values.yaml
sed 's/longhorn/nfs-aims/' tempo-values.yaml > ~/restore-1206/tempo-values.yaml
sed 's/longhorn/nfs-aims/' opensearch-values.yaml > ~/restore-1206/opensearch-values.yaml
helm install loki grafana/loki --version 7.1.0 -n observability --create-namespace -f ~/restore-1206/loki-values.yaml --wait --timeout 10m
helm install tempo grafana/tempo --version 1.24.4 -n observability -f ~/restore-1206/tempo-values.yaml --wait --timeout 10m
```

OpenSearch cần mật khẩu admin; sinh ngẫu nhiên và giữ trong Secret:

``` bash
kubectl create namespace opensearch
kubectl -n opensearch create secret generic aims-opensearch-admin \
  --from-literal=OPENSEARCH_INITIAL_ADMIN_PASSWORD="$(openssl rand -base64 18 | tr -d '/+=')Aa1!"
helm install opensearch opensearch/opensearch --version 3.7.0 -n opensearch -f ~/restore-1206/opensearch-values.yaml --wait --timeout 15m
kubectl apply --server-side --force-conflicts -f 30-observability.yaml
```

Kiểm tra:

``` bash
kubectl -n observability get pods
kubectl -n opensearch get pods
```

#### Bước 05. Vault và External Secrets {#bước-05-vault-và-external-secrets}

Vault giữ bí mật của AIMS; External Secrets chép chúng thành Secret của Kubernetes. Vault cụm mới được khởi tạo mới (không dùng lại khoá của cụm cũ).

**Cài Vault** (3 pod, lưu trữ raft):

``` bash
grep -v "aims.io/" vault-values.yaml | sed 's/longhorn/nfs-aims/' > ~/restore-1206/vault-values.yaml
helm install vault hashicorp/vault --version 0.35.0 -n vault --create-namespace -f ~/restore-1206/vault-values.yaml --timeout 10m
kubectl -n vault get pods
```

Đợi `vault-0`, `vault-1`, `vault-2` ở `Running` (chưa Ready vì chưa unseal).

**Khởi tạo Vault** (chỉ lần đầu). File kết quả chứa 5 khoá unseal và root token: chỉ lưu trên master, quyền 600, ngoài repo.

``` bash
umask 077
kubectl -n vault exec vault-0 -c vault -- vault operator init -key-shares=5 -key-threshold=3 -format=json > <file init Vault>
```

**Unseal.**

``` bash
jq -r '.unseal_keys_b64[0]' <file init Vault>
```

Chạy lệnh unseal 3 lần, mỗi lần dán một khoá:

``` bash
kubectl -n vault exec -it vault-0 -c vault -- vault operator unseal
```

`vault-1` và `vault-2` nhập vào cụm raft của `vault-0`, rồi unseal như trên (mỗi pod 3 lần):

``` bash
kubectl -n vault exec vault-1 -c vault -- vault operator raft join http://vault-0.vault-internal:8200
kubectl -n vault exec -it vault-1 -c vault -- vault operator unseal
kubectl -n vault exec vault-2 -c vault -- vault operator raft join http://vault-0.vault-internal:8200
kubectl -n vault exec -it vault-2 -c vault -- vault operator unseal
```

**Cấu hình Vault.** Vào shell của `vault-0`:

``` bash
kubectl -n vault exec -it vault-0 -c vault -- sh
```

Trong shell của pod: đăng nhập bằng root token (trong file init), bật kho `aims`, cho External Secrets đăng nhập bằng service account của nó và chỉ được đọc:

``` bash
vault login
vault secrets enable -path=aims kv-v2
vault auth enable kubernetes
vault write auth/kubernetes/config kubernetes_host=https://kubernetes.default.svc:443
vault policy write external-secrets - <<EOF
path "aims/data/*" { capabilities = ["read"] }
path "aims/metadata/*" { capabilities = ["read","list"] }
EOF
vault write auth/kubernetes/role/external-secrets \
  bound_service_account_names=external-secrets \
  bound_service_account_namespaces=external-secrets \
  policies=external-secrets ttl=1h
rm ~/.vault-token
exit
```

**Nạp bí mật vào Vault** (`aims/production`): gộp các khoá của secret `aims-runtime`, tài khoản root của MinIO và mật khẩu admin OpenSearch vào một file tạm quyền 600, nạp, rồi xoá file:

``` bash
umask 077
kubectl -n production get secret aims-runtime -o json | jq '.data | map_values(@base64d)' > /tmp/v-runtime.json
kubectl -n production get secret aims-minio-env -o jsonpath='{.data.config\.env}' | base64 -d \
  | sed -n 's/^export \(MINIO_ROOT_[A-Z]*\)="\(.*\)"$/\1 \2/p' | jq -R 'split(" ") | {(.[0]): .[1]}' > /tmp/v-minio.json
kubectl -n opensearch get secret aims-opensearch-admin -o json | jq '.data | map_values(@base64d)' > /tmp/v-opensearch.json
jq -s add /tmp/v-runtime.json /tmp/v-minio.json /tmp/v-opensearch.json > /tmp/aims-production.json
kubectl -n vault exec -i vault-0 -c vault -- env VAULT_TOKEN="$(jq -r .root_token <file init Vault>)" \
  vault kv put aims/production - < /tmp/aims-production.json
rm /tmp/v-runtime.json /tmp/v-minio.json /tmp/v-opensearch.json /tmp/aims-production.json
```

**Áp ExternalSecret của AIMS.** File còn một ExternalSecret `velero/cloud-credentials` cho công cụ sao lưu Velero, không cài trong hướng dẫn này; lệnh báo lỗi namespace `velero` không tồn tại cho riêng đối tượng đó, các đối tượng khác vẫn được tạo:

``` bash
kubectl apply --server-side --force-conflicts -f 15-external-secrets.yaml
```

Kiểm tra: ClusterSecretStore `vault` `Ready`, mọi ExternalSecret `SecretSynced` / `True`.

``` bash
kubectl get clustersecretstore vault
kubectl get externalsecret -A
```

#### Bước 06. Argo CD và Keycloak {#bước-06-argo-cd-và-keycloak}

Argo CD (giao diện ở NodePort 30081):

``` bash
grep -v "aims.io/" argocd-values.yaml > ~/restore-1206/argocd-values.yaml
helm install argocd argo/argo-cd --version 10.20.4 -n argocd --create-namespace -f ~/restore-1206/argocd-values.yaml --history-max 10 --wait --timeout 10m
```

Keycloak (đăng nhập OIDC cho AIMS) chạy `start-dev` như cụm cũ. Mật khẩu admin sinh ngẫu nhiên, giữ trong Secret:

``` bash
kubectl create namespace keycloak
kubectl -n keycloak create secret generic keycloak-admin --from-literal=password="$(openssl rand -base64 24 | tr -d '/+=')"
```

Tạo file `~/restore-1206/keycloak-values.yaml`:

``` yaml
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
```

``` bash
helm install keycloak codecentric/keycloakx --version 7.4.0 -n keycloak -f ~/restore-1206/keycloak-values.yaml --wait --timeout 10m
kubectl -n keycloak wait --for=condition=Ready pod/keycloak-keycloakx-0 --timeout=10m
```

Tạo realm `aims` và client `aims-app` bằng script của AIMS; client secret phải trùng `KEYCLOAK_CLIENT_SECRET` trong `aims-runtime`:

``` bash
export KEYCLOAK_ADMIN_PASSWORD="$(kubectl -n keycloak get secret keycloak-admin -o jsonpath='{.data.password}' | base64 -d)"
export AIMS_CLIENT_SECRET="$(kubectl -n production get secret aims-runtime -o jsonpath='{.data.KEYCLOAK_CLIENT_SECRET}' | base64 -d)"
bash ../scripts/bootstrap-keycloak-realm.sh
unset KEYCLOAK_ADMIN_PASSWORD AIMS_CLIENT_SECRET
```

#### Bước 07. Profile AppArmor của AIMS {#bước-07-profile-apparmor-của-aims}

Chart AIMS bật `appArmorEnabled`, nên pod frontend chạy với profile AppArmor `aims-restricted`; thiếu profile này trên node thì pod không khởi động được.

**Trên từng worker, lần lượt worker1 → worker3** (script của AIMS khởi động lại containerd và kubelet, nên không làm song song):

``` bash
git clone https://github.com/tndat-dev/An-Internet-Media-Store ~/An-Internet-Media-Store
cd ~/An-Internet-Media-Store/Programming/k8s
cp node-profiles/aims-restricted.apparmor /tmp/aims-restricted.apparmor
nano /tmp/aims-restricted.apparmor
```

Thêm hai dòng sau dòng `  /proc/** r,`, để kubelet dừng được container chạy với profile này (Ubuntu 26.04 chạy `runc` dưới profile AppArmor `runc`):

``` text
  signal (receive) peer=runc,
  signal (receive) peer=unconfined,
```

Cài profile:

``` bash
sudo bash scripts/install-node-security-profiles.sh node-profiles/aims-runtime.json /tmp/aims-restricted.apparmor
```

**Trên master**, sau mỗi worker (ví dụ `worker1`): đợi node Ready, rồi tạo lại pod `istio-cni` của node để pod trên node trở lại ambient mesh sau khi containerd khởi động lại:

``` bash
kubectl wait --for=condition=Ready node/worker1 --timeout=5m
kubectl -n kube-system delete pod -l k8s-app=istio-cni-node --field-selector spec.nodeName=worker1
kubectl -n kube-system rollout status ds/istio-cni-node
```

Kiểm tra: 4 node `Ready`.

``` bash
kubectl get nodes
```

#### Bước 08. RBAC và policy {#bước-08-rbac-và-policy}

Trên master, trong thư mục `platform` của AIMS. Policy của Tetragon 1.8 cần `returnArg` khi có `return: true`; sửa trên một bản sao:

``` bash
cp 20-policy-security.yaml ~/restore-1206/20-policy-security.yaml
nano ~/restore-1206/20-policy-security.yaml
```

Dưới mỗi dòng `      return: true` thêm:

``` text
      returnArg:
        index: 0
        type: int
```

Áp theo thứ tự (RBAC, policy bảo mật gồm NetworkPolicy của Cilium và TracingPolicy của Tetragon, ràng buộc Gatekeeper, chế độ bắt buộc của production):

``` bash
kubectl apply --server-side --force-conflicts -f 05-rbac.yaml
kubectl apply --server-side --force-conflicts -f ~/restore-1206/20-policy-security.yaml
kubectl wait --for=jsonpath='{.status.created}'=true constrainttemplate/k8srequiredruntimehardening --timeout=2m
kubectl apply --server-side --force-conflicts -f 21-gatekeeper-constraint.yaml
```

Tạo lại waypoint để policy gắn seccomp `RuntimeDefault` cho nó (production chạy Pod Security `restricted`), rồi áp phần còn lại:

``` bash
kubectl -n production rollout restart deployment/aims-waypoint
kubectl -n production rollout status deployment/aims-waypoint --timeout=5m
kubectl apply --server-side --force-conflicts -f 40-production-enforcement.yaml
```

Kiểm tra: ClusterPolicy Kyverno của AIMS `Ready`, ràng buộc Gatekeeper có mặt.

``` bash
kubectl get clusterpolicy
kubectl get constraints
```

#### Bước 09. Nhãn mesh và MinIO {#bước-09-nhãn-mesh-và-minio}

**Đưa các namespace operator và giám sát vào ambient mesh**, như cụm cũ. Production dùng mTLS bắt buộc, nên các thành phần gọi vào production phải ở trong mesh:

``` bash
kubectl label ns cnpg-system minio-operator observability opensearch rabbitmq-system redis-operator strimzi-system istio.io/dataplane-mode=ambient
kubectl label ns default istio-injection=enabled
kubectl label ns istio-system istio-injection=disabled
```

Service bootstrap của Kafka không đi qua waypoint, để Strimzi nói chuyện thẳng với broker (vẫn mTLS qua ztunnel):

``` bash
kubectl -n production patch kafka aims-kafka --type merge \
  -p '{"spec":{"kafka":{"template":{"bootstrapService":{"metadata":{"labels":{"istio.io/use-waypoint":"none"}}}}}}}'
```

**MinIO** (kho đối tượng S3 của AIMS). Operator nối với Prometheus theo values của AIMS:

``` bash
helm upgrade minio-operator minio-operator/operator --version 7.1.1 -n minio-operator --reuse-values -f minio-operator-values.yaml --wait
```

Tenant dùng image MinIO của Chainguard, ghim digest (MinIO RELEASE.2026-11-23):

``` bash
MINIO_IMAGE=cgr.dev/chainguard/minio@sha256:7cba7a29c46ea160cf4680fec4071732fb46837c2ef403bd322cd8ed8a7c2589
kubectl -n production patch tenant aims-minio --type merge -p "{\"spec\":{\"image\":\"$MINIO_IMAGE\"}}"
kubectl -n production set image sts/aims-minio-pool-0 minio=$MINIO_IMAGE
kubectl -n production delete pod -l v1.min.io/tenant=aims-minio
kubectl -n production rollout status sts/aims-minio-pool-0 --timeout=10m
```

Kiểm tra: Tenant ở `Initialized`.

``` bash
kubectl -n production get tenant aims-minio
```

#### Bước 10. GitOps cho AIMS {#bước-10-gitops-cho-aims}

Argo CD theo dõi nhánh `main` của repo AIMS và thay các Deployment của bước 9 (mục 11.1) bằng 10 Argo Rollout canary 20 % → 50 % → 100 %:

``` bash
kubectl apply --server-side --force-conflicts -f argocd-application.yaml
kubectl -n argocd get application aims-production
```

Đợi cột SYNC STATUS `Synced` và HEALTH STATUS `Healthy`. Khi mọi Rollout đã có pod Available, xoá các Deployment cũ cùng tên (chúng không thuộc Argo CD nên không tự bị xoá, và chiếm quota CPU của production):

``` bash
kubectl -n production get rollouts
kubectl -n production delete deploy api-gateway auth-service cart-service catalog-service inventory-service \
  notification-service order-service payment-service search-recommendation-service security-telemetry-service
```

Kiểm tra: 10 Rollout, mỗi cái 4/4.

``` bash
kubectl -n production get rollouts
```

### 11.3 Kiểm tra (06/12/2026, 07:45 UTC) {#113-kiểm-tra-06122026-0745-utc}

Chạy trên master; mọi lệnh chỉ đọc.

- **Node**: `kubectl get nodes -o wide` → 4/4 `Ready`, v1.37.3, Ubuntu 26.04.1.
- **Helm**: `helm list -A` → mọi release `deployed` (phiên bản ở mục 12.3).
- **Pod lỗi**: `kubectl get pods -A | grep -vE 'Running|Completed'` → không có; không pod `Running` nào chưa Ready.
- **Vault**: `kubectl -n vault exec vault-0 -c vault -- vault status` (cả `vault-1`, `vault-2`) → `Sealed false`, HA bật.
- **External Secrets**: `kubectl get clustersecretstore,externalsecret -A` → ClusterSecretStore `vault` Ready; mọi ExternalSecret của AIMS `True`.
- **Dữ liệu**: `kubectl -n production get cluster.postgresql.cnpg.io,kafka,rabbitmqcluster,statefulset` → CNPG `Cluster in healthy state` (3/3, primary `aims-postgres-cnpg-2`); Kafka `True`; RabbitMQ 3/3; Redis 3/3 và Sentinel 3/3; MinIO 2/2, Tenant `Initialized`.
- **Chính sách**: `kubectl get clusterpolicy`, `kubectl get constraints`, `kubectl -n production get tracingpolicynamespaced` → các ClusterPolicy Kyverno của AIMS `Ready`; Gatekeeper `production-runtime-hardening` ở chế độ `deny`; TracingPolicy `aims-sensitive-exec` và 4 TracingPolicy của Pulse (mục 13.1); `kubectl get ns production --show-labels` có `pod-security.kubernetes.io/enforce=restricted`.
- **GitOps**: `kubectl -n argocd get application` và `kubectl -n production get rollouts` → `aims-production` `Synced` / `Healthy`; 10 Rollout đều 4/4.
- **HTTP qua Gateway** (NodePort 30573): `curl -s -o /dev/null -w "%{http_code}\n" http://10.1.16.234:30573/api/health/` → `/`, `/api/health/`, `/api/products/` đều 200.

## 12. Cụm hiện tại và công nghệ chạy AIMS {#12-cụm-hiện-tại-và-công-nghệ-chạy-aims}

### 12.1 Hạ tầng {#121-hạ-tầng}

Một host ESXi 256 GB RAM, quản lý bằng vCenter; vào lab qua VPN. Cụm dựng lại ngày 05--06/12/2026 bằng kubeadm: một control-plane và ba worker.

  Node                           IP            Vai trò                                       Hệ điều hành / kernel               Tài nguyên cấp phát được
  ------------------------------ ------------- --------------------------------------------- ----------------------------------- --------------------------
  `master`                       10.1.16.234   control-plane, etcd; nơi chạy lệnh quản trị   Ubuntu 26.04.1 / 7.0.0-44-generic   16 CPU, 31,7 GB RAM
  `worker1`                      10.1.16.235   worker                                        Ubuntu 26.04.1 / 7.0.0-44-generic   16 CPU, 31,7 GB RAM
  `worker2`                      10.1.16.236   worker                                        Ubuntu 26.04.1 / 7.0.0-44-generic   16 CPU, 31,7 GB RAM
  `worker3`                      10.1.16.237   worker                                        Ubuntu 26.04.1 / 7.0.0-44-generic   16 CPU, 31,7 GB RAM
  `k8s-nfs` (hostname `tndat`)   10.1.16.233   NFS server, export `/srv/nfs` (685 GB)                                            

- Kubernetes v1.37.3, containerd 2.2.2.

- **Lưu trữ:** mọi PVC nằm trên NFS `.233`, qua NFS CSI driver và StorageClass mặc định `nfs-aims`:

  - thư mục con `aims/<namespace>/<pvc>`;
  - `mountPermissions 0777`, reclaim `Retain`.

  Đây là một NFS server đơn, không phải lưu trữ HA. Cụm cũ dùng Longhorn.

- **Dữ liệu cũ của Pulse** vẫn nằm ở `/srv/nfs/sentinel-pulse` trên cùng NFS. Không xoá và không dời thư mục đó.

### 12.2 Ứng dụng AIMS {#122-ứng-dụng-aims}

AIMS (An Internet Media Store) là cửa hàng bán sách, CD, DVD và báo tự xây dựng.

- Nguồn: <https://github.com/tndat-dev/An-Internet-Media-Store>.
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
  - PostgreSQL (CloudNativePG, 3 instance), 46 bảng;
  - Redis (3 replica, 3 Sentinel);
  - Kafka KRaft (3 broker/controller, qua Strimzi);
  - RabbitMQ (3 node);
  - OpenSearch (3 node);
  - MinIO (2 server, image Chainguard).
- Ingress: Gateway `aims-ingress`, NodePort HTTP 30573 và HTTPS 32161 trên mọi node.

### 12.3 Các công nghệ trên cụm và phiên bản {#123-các-công-nghệ-trên-cụm-và-phiên-bản}

  Nhóm                 Công nghệ (phiên bản)                                                                                                                                     Namespace                                   Vai trò
  -------------------- --------------------------------------------------------------------------------------------------------------------------------------------------------- ------------------------------------------- -----------------------------------------------------------------------------------------------------------------------------------------
  Nền                  kubeadm / Kubernetes 1.37.3, containerd 2.2.2                                                                                                                                                         Control-plane, kubelet, container runtime
  Mạng                 Cilium 1.20.5 (chart 1.20.5), Hubble relay                                                                                                                `kube-system`                               CNI, NetworkPolicy L3/L4, quan sát luồng mạng
  Lưu trữ              NFS CSI 4.13.6, StorageClass `nfs-aims`                                                                                                                   `kube-system`                               PVC trên NFS `.233`
  Service mesh         Istio ambient 1.32.0 (base, istiod, istio-cni, ztunnel), Gateway API 1.6.1                                                                                `istio-system`, `kube-system`               mTLS STRICT qua ztunnel (HBONE 15008), waypoint L7, Gateway `aims-ingress`
  Chứng chỉ            cert-manager 1.21.3                                                                                                                                       `cert-manager`                              Chứng chỉ TLS nội bộ
  Operator dữ liệu     CloudNativePG 1.30.2 (chart 0.29.2), Strimzi 0.51.0, RabbitMQ cluster operator 2.23.3, Redis operator 0.27.0, MinIO operator 7.1.1                        các ns `*-system`                           Quản lý PostgreSQL, Kafka, RabbitMQ, Redis, MinIO
  Dữ liệu              PostgreSQL 17 (3 instance), Kafka 4.2.0 KRaft (3), RabbitMQ 4.3.4 (3), Redis 8.2.1 (3 + 3 Sentinel), OpenSearch 3.7.0 (3), MinIO RELEASE.2026-11-23 (2)   `production`, `opensearch`                  Dữ liệu của AIMS
  Ứng dụng             AIMS chart `aims-0.3.0`, 10 Argo Rollout × 4 replica                                                                                                      `production`                                Frontend và 10 microservice
  GitOps, triển khai   Argo CD 3.6.4 (chart 10.20.4), Argo Rollouts 1.10.2 (chart 2.43.12)                                                                                       `argocd`, `argo-rollouts`                   Đồng bộ chart AIMS từ GitHub `main`; canary có phân tích
  Danh tính            Keycloak 26.8.1 (keycloakx 7.4.0)                                                                                                                         `keycloak`                                  OIDC cho `auth-service`, realm AIMS
  Bí mật               Vault 2.2.2 (chart 0.35.0, HA raft 3 pod), External Secrets 2.15.0                                                                                        `vault`, `external-secrets`                 Vault giữ bí mật ở kv-v2 `aims`; ESO đồng bộ 6 ExternalSecret về Kubernetes Secret
  Chính sách           Kyverno 1.19.2 (chart 3.9.2), Gatekeeper 3.23.1, Pod Security Admission `restricted`                                                                      `kyverno`, `gatekeeper-system`              Policy baseline và hardening cho production, seccomp cho waypoint; ràng buộc Gatekeeper `deny`
  Runtime security     Tetragon 1.8.0, AppArmor `aims-restricted`                                                                                                                `kube-system`                               Sự kiện runtime cho RCA của Pulse, theo dõi exec nhạy cảm (TracingPolicy `aims-sensitive-exec`); profile AppArmor cho frontend của AIMS
  Giám sát             kube-prometheus-stack 94.5.0 (Prometheus operator 0.95.2, Grafana 13.3.2), Metrics Server 0.8.1                                                           `monitoring`, `kube-system`                 Metric, dashboard, HPA
  Log, trace           Loki 3.6.8 (chart 7.1.0), Tempo 2.9.0 (chart 1.24.4), OpenTelemetry operator 0.164.0 (chart 0.130.0)                                                      `observability`, `opentelemetry-operator`   Log, trace và collector OTel của AIMS

Cụm còn chạy một số công cụ của AIMS không liên quan đến đồ án: Falco, Trivy operator, kube-bench, gVisor, audit log của kube-apiserver, Velero. Tài liệu không ghi cách cài chúng; chúng vẫn được giữ trên cụm.

## 13. Chạy Pulse và lấy kết quả {#13-chạy-pulse-và-lấy-kết-quả}

Thứ tự: chuẩn bị node (13.1), build probe (13.2), snapshot code (13.3), thu normal (13.4), huấn luyện (13.5), đăng ký protocol (13.6), lượt live (13.7), phân tích (13.8), dataset công khai (13.9), đo chi phí (13.10), kiểm số (13.11). Trạng thái trên cụm mới ở 13.12; dữ liệu và bản sao lưu ở 13.13; ảnh chụp cho demo ở 13.14.

Lệnh `kubectl` và các script của Pulse chạy trên master, trong checkout `~/eBPF-project`, trừ khi ghi khác. Repo `eBPF-project` đã clone ở `~/eBPF-project` trên cả 4 node.

### 13.1 Chuẩn bị Pulse trên cụm {#131-chuẩn-bị-pulse-trên-cụm}

**NFS cho dữ liệu Pulse** (trên master và mỗi worker). Mọi dữ liệu của lượt chạy nằm trên `10.1.16.233:/sentinel-pulse`, mount tự động ở `/mnt/sentinel-pulse-archive`:

``` bash
sudo apt install -y nfs-common python3-venv
sudo mkdir -p /mnt/sentinel-pulse-archive
sudo nano /etc/fstab
```

Thêm vào cuối file:

``` text
10.1.16.233:/sentinel-pulse /mnt/sentinel-pulse-archive nfs4 noauto,x-systemd.automount,x-systemd.idle-timeout=0,_netdev,hard,timeo=600 0 0
```

Nạp lại cấu hình và bật automount:

``` bash
sudo systemctl daemon-reload
sudo systemctl restart "$(systemd-escape --path --suffix=automount /mnt/sentinel-pulse-archive)"
```

Kiểm tra: nguồn là `10.1.16.233:/sentinel-pulse`, kiểu `nfs4`.

``` bash
ls /mnt/sentinel-pulse-archive
findmnt -T /mnt/sentinel-pulse-archive
```

**Mã nguồn và môi trường Python** (trên mỗi worker). `/opt/sentinel-pulse` giữ bản sao mã nguồn, `venv` cho resolver và `runtime-venv` (có numpy) cho worker:

``` bash
git -C ~/eBPF-project pull --ff-only
sudo mkdir -p /opt/sentinel-pulse /etc/sentinel-pulse
sudo rm -rf /opt/sentinel-pulse/sentinel_pulse
sudo cp -r ~/eBPF-project/sentinel_pulse /opt/sentinel-pulse/
git -C ~/eBPF-project rev-parse HEAD | sudo tee /opt/sentinel-pulse/SOURCE_COMMIT
sudo python3 -m venv /opt/sentinel-pulse/venv
sudo python3 -m venv /opt/sentinel-pulse/runtime-venv
sudo /opt/sentinel-pulse/runtime-venv/bin/pip install numpy==2.5.2
```

**Resolver** (trên mỗi worker): dịch cgroup của container sang pod và workload, ghi danh sách cgroup production mà probe được theo dõi:

``` bash
sudo cp /opt/sentinel-pulse/sentinel_pulse/systemd/sentinel-pulse-resolver.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sentinel-pulse-resolver.service
```

Kiểm tra: số dòng là số container production trên node.

``` bash
wc -l /run/sentinel-pulse/allowed-cgroups
```

**Công cụ trên master**: `gcc` (dựng lượt chạy cần biên dịch file thử), `sshpass`, hai venv Python cho các script chạy lượt và phân tích, và khoá SSH của 3 worker trong `known_hosts`:

``` bash
sudo apt install -y gcc libc6-dev sshpass
python3 -m venv ~/ml-venv
~/ml-venv/bin/pip install -r ~/eBPF-project/sentinel_pulse/requirements-lock.txt
python3 -m venv ~/.venvs/sentinel-pulse
~/.venvs/sentinel-pulse/bin/pip install -r ~/eBPF-project/sentinel_pulse/requirements-lock.txt
ssh-keyscan -t ed25519 10.1.16.235 >> ~/.ssh/known_hosts
ssh-keyscan -t ed25519 10.1.16.236 >> ~/.ssh/known_hosts
ssh-keyscan -t ed25519 10.1.16.237 >> ~/.ssh/known_hosts
```

**TracingPolicy của Tetragon cho RCA** (runtime, fork, luồng mạng, dòng dõi exec) và CPU request của Tetragon:

``` bash
cd ~/eBPF-project
kubectl apply -f sentinel_pulse/k8s/tetragon-rca-runtime-policy.yaml
kubectl apply -f sentinel_pulse/k8s/tetragon-rca-flow-policy.yaml
kubectl apply -f testbed/k8s/tetragon-sentinel-pulse-exec-provenance.yaml
kubectl -n kube-system patch ds tetragon --type strategic --patch-file testbed/k8s/tetragon-cpu-request.yaml
```

Lệnh `helm upgrade tetragon` về sau sẽ bỏ patch CPU này; khi đó chạy lại dòng cuối.

**Bộ phát tải, luật cảnh báo và dashboard:**

``` bash
kubectl apply -f testbed/k8s/aims-sentinel-loadgen.yaml
kubectl apply -f testbed/k8s/production-loadgens.yaml
kubectl apply -f testbed/k8s/monitoring/sentinel-pulse-alerting.yaml
kubectl apply -f testbed/k8s/monitoring/sentinel-pulse-infinity-datasource.yaml
python3 scripts/ops/build_pulse_dashboard.py --bridge http://10.1.16.234:9478 > testbed/k8s/monitoring/sentinel-pulse-dashboard.json
```

Đặt tay một chế độ tải (lượt chạy tự đổi chế độ theo lịch):

``` bash
bash testbed/traffic/set_aims_traffic_regime.sh steady
```

Kiểm tra: các TracingPolicy nằm trong namespace `production` (loại namespaced); 4 policy của Pulse có `STATE` là `enabled`.

``` bash
kubectl -n production get tracingpolicynamespaced
kubectl -n kube-system exec ds/tetragon -c tetragon -- tetra tracingpolicy list
```

### 13.2 Build và proof probe (mỗi worker) {#132-build-và-proof-probe-mỗi-worker}

Cần `clang`, `bpftool`, `libbpf-dev` và BTF của kernel (`/sys/kernel/btf/vmlinux`). Build probe vào thư mục mang tên commit, ví dụ `efdf8c9` trên cụm mới:

``` bash
cd ~/eBPF-project/sentinel_pulse/ebpf
make tokens TOKENS_BUILD_DIR=/home/dat/pulse-tokens-prog-efdf8c9/build
```

Proof token: probe ghi đúng một token cho mỗi syscall, đường seccomp đúng, token mẫu đúng:

``` bash
cd ~/eBPF-project
sudo python3 scripts/token_probe_proof.py \
  --build /home/dat/pulse-tokens-prog-efdf8c9/build \
  --proof /home/dat/pulse-tokens-prog-efdf8c9/proof \
  --source-commit <commit đầy đủ>
```

Proof dòng dõi: kiểm thẻ dòng dõi exec trên một container thử (pod busybox, lấy ID container bằng `crictl ps`):

``` bash
sudo python3 scripts/lineage_probe_proof.py \
  --build /home/dat/pulse-tokens-prog-efdf8c9/build \
  --container-id <ID container thử> \
  --out <thư mục kết quả>
```

Kết quả trên cụm mới (kernel 7.0, ngày 06/12): build `pulse-tokens-prog-efdf8c9` đạt proof token và 12/12 kiểm tra dòng dõi trên cả 3 worker (mục 13.12). Trên cụm cũ, build `pulse-tokens-prog-bee57bf` đạt trên cả 3 worker ngày 24/11; `CONFIG.json` của lượt cuối trỏ tới `/home/dat/pulse-tokens-prog-bee57bf/build/pulse_counter_tokens_loader`, `.../build/pulse_counter_tokens.bpf.o` và `.../proof`.

### 13.3 Snapshot code của lượt {#133-snapshot-code-của-lượt}

Mỗi lượt chạy từ một bản clone cố định của commit trên NFS, `/mnt/sentinel-pulse-archive/runtime-<commit>-<ngày>/source` (lượt cuối: `runtime-da78519-20261128`), để code không đổi giữa lượt. Sau khi push lên `main`, đồng bộ checkout trên các VM:

``` bash
LAB_SSH_PASSWORD=<mật khẩu lab> bash scripts/sync_cluster_checkouts.sh
```

### 13.4 Thu dữ liệu normal {#134-thu-dữ-liệu-normal}

Trên master, user `dat`, từ thư mục snapshot. Không đặt `TOKEN_MODELS` thì lượt chỉ thu dữ liệu, không chấm. Lệnh của lượt thu trên cụm mới (24 giờ, profile tải diurnal, ghi event Kubernetes):

``` bash
cd /mnt/sentinel-pulse-archive/runtime-e89ad5a-20261206/source
export LAB_SSH_PASSWORD=<mật khẩu lab>
export RUN=pulse-token-capture-diurnal-newcluster-1206
export SNAP=$PWD
export TOKEN_BUILD=/home/dat/pulse-tokens-prog-efdf8c9
export SECONDS_TOTAL=86400
export TRAFFIC_PROFILE=diurnal
export K8S_EVENTS=1
bash scripts/launch_run.sh plan        # dựng CONFIG.json của lượt
bash scripts/launch_run.sh workers     # cài unit thu trên 3 worker
bash scripts/launch_run.sh traffic     # chạy bộ sinh tải theo lịch
```

Lệnh vận hành định kỳ (`kubectl` như người quản trị) chạy song song, trong một unit giới hạn 300 MB bộ nhớ:

``` bash
sudo systemd-run --unit=pulse-routine-$RUN --uid=dat --gid=dat \
  -p Environment=HOME=/home/dat -p Environment=KUBECONFIG=/home/dat/.kube/config \
  -p MemoryMax=300M -p OOMPolicy=continue --collect \
  /usr/bin/python3 -u $SNAP/scripts/routine_operations.py \
  --output /mnt/sentinel-pulse-archive/$RUN/ROUTINE.jsonl --seconds 86400 --seed 20261206
```

Lượt này chạy từ 06/12 14:57:53 tới 07/12 14:57:53 (+07), diurnal seed 43873. Trên cụm cũ, capture 1124 chạy 48 giờ (`SECONDS_TOTAL=172800`); capture ngày sale dùng `TRAFFIC_PROFILE=sale`.

Khi lượt xong, nén file thô để tiết kiệm NFS (không mất dữ liệu, giữ SHA-256 gốc để kiểm):

``` bash
python3 scripts/compress_raw_frames.py --run-root /mnt/sentinel-pulse-archive/<tên lượt>
```

### 13.5 Fit mô hình {#135-fit-mô-hình}

Trên master, quyền root. Mỗi bước chạy trong một unit `systemd-run` có giới hạn bộ nhớ, tổng khoảng 9 giờ. Xem trước các lệnh sẽ chạy (`DRY=1`), rồi chạy thật:

``` bash
DRY=1 OUT=/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128 bash scripts/fit_final_models.sh
OUT=/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128 bash scripts/fit_final_models.sh
```

Script làm lần lượt:

1.  fit workload model cho từng workload (top 3, bỏ 0,5 %, α′ = 0,0003, khối 60 s, cross-fit 5 fold theo đoạn 30 phút);
2.  fit exec-session model (α′ = 0,00015);
3.  tính α′ riêng cho noisy-workload threshold;
4.  ghi cấu hình split scoring cho worker.

Dữ liệu huấn luyện của fit cuối trên cụm cũ: capture 1124 (huấn luyện và kiểm), capture 1121, đuôi normal của lượt 1119, capture ngày sale 1127. Trên cụm mới chỉ có capture `pulse-token-capture-diurnal-newcluster-1206` (mục 13.12).

### 13.6 Đăng ký protocol {#136-đăng-ký-protocol}

Viết protocol JSON (kỳ vọng, định nghĩa chỉ số, code phân tích), commit và push **trước** khi lượt bắt đầu. Lượt cuối: `pulse-live-diurnal-final-v1`, đăng ký 28/11 17:14, lượt bắt đầu 17:23. Lượt thu trên cụm mới: `new-cluster-normal-capture-v1`, đăng ký 06/12 14:51, lượt bắt đầu 14:57.

### 13.7 Lượt live cuối {#137-lượt-live-cuối}

Trên master, từ thư mục snapshot. Các biến lấy từ `CONFIG.json` của lượt: 945 cặp tấn công, 7 tốc độ, PAD, bật--tắt, 10 lệnh quản trị, LOTL, event-generator, tải diurnal.

``` bash
cd /mnt/sentinel-pulse-archive/runtime-da78519-20261128/source
export LAB_SSH_PASSWORD=<mật khẩu lab>
export RUN=pulse-live-diurnal-final-1128
export SNAP=$PWD
export TOKEN_BUILD=/home/dat/pulse-tokens-prog-bee57bf
export TOKEN_MODELS=/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128/token/MODELS.json
export TOKEN_SESSION=/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128/SESSION-S1a-A6.json
export SECONDS_TOTAL=180000
export ATTACK_RATES=0.1,0.5,1,3,6,12,24
export ADMIN_COMMANDS=v6
export RANDOM_ORDER=1
export LOTL_ATTACK=1
export DILUTION_PADS=300
export ON_OFF=10
export EVENTGEN=/mnt/sentinel-pulse-archive/tools/event-generator-0.13.0-static
export TRAFFIC_PROFILE=diurnal
export K8S_EVENTS=1
bash scripts/launch_run.sh all
```

Bước `all` làm lần lượt:

- `plan`: dựng `CONFIG.json`, biên dịch file thử;
- `workers`: cài unit worker trên 3 node;
- `rca`: chờ worker chạy, cài unit `rca-<run>`;
- `bridge`: dựng alert bridge;
- `master`: unit sinh tải và chiến dịch tấn công.

Lượt thu normal chỉ chạy `plan`, `workers` và `traffic` (không mô hình, không tấn công).

Theo dõi:

- `STATUS.json` của từng worker trong `/mnt/sentinel-pulse-archive/<run>/workers/<node>/`;
- dashboard Grafana `sentinel-pulse-alerts`;
- trang case ở cổng 9478.

Không chạy job nặng cho tới khi lượt xong.

### 13.8 Phân tích và biên nhận {#138-phân-tích-và-biên-nhận}

Trên master, quyền root:

``` bash
export RUN=pulse-live-diurnal-final-1128
export FIT=/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128
export PROTOCOL=sentinel_pulse/protocol/pulse-live-diurnal-final-v1.json
export PROG=/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128/session-prog
bash scripts/analyze_live_run.sh
```

Script:

1.  chờ 3 worker kết thúc;
2.  để bridge và RCA xả 10 phút;
3.  dừng các unit của lượt;
4.  chạy song song các phân tích: giả thuyết H0--H10 trên cảnh báo live, gánh cảnh báo theo chế độ tải và nhãn, độ trễ tới Alertmanager, chấm lại offline cùng cửa sổ, độ phủ và thứ hạng của RCA.

Kết quả chép vào thư mục biên nhận của lượt trong `validation-evidence/`.

### 13.9 Dataset công khai {#139-dataset-công-khai}

Tải LID-DS 2021 (liệt kê archive, rồi tải archive cần dùng):

``` bash
python scripts/lidds_fetch.py <URL chia sẻ> list
python scripts/lidds_fetch.py <URL chia sẻ> get <tên archive>
```

Nghiên cứu thiết kế trên phần development (mục 9.2), trong unit giới hạn 30 GB bộ nhớ:

``` bash
systemd-run --unit=token-study --uid=dat -p MemoryMax=30G -p OOMPolicy=continue -p Nice=10 \
  env SRC=/var/tmp/lid-ds-2021/source-<sha> bash /var/tmp/lid-ds-2021/source-<sha>/scripts/lidds_token_study_run.sh
```

Ma trận cross-fit theo kịch bản:

``` bash
SRC=/var/tmp/lid-ds-2021/source-<sha> bash scripts/lidds_token_crossfit_run.sh
```

Chấm phần official một lần, theo protocol, với cấu hình đã chọn trên development:

``` bash
PART=official OUT=<thư mục kết quả official> STEPS="cache official" SPEC_FROM=<q1.json của nghiên cứu thiết kế> \
  bash scripts/lidds_token_study_run.sh
```

LID-DS 2019: development, rồi chấm một lần trên 70 % còn lại:

``` bash
bash scripts/lidds2019_dev_run.sh
bash scripts/lidds2019_amendment1_run.sh
systemd-run --unit lidds2019-v2 -p MemoryMax=24G -p OOMPolicy=continue --uid=dat --gid=dat \
  env SRC=/home/dat/eBPF-project bash /home/dat/eBPF-project/scripts/lidds2019_token_run.sh
```

Bản chấm trên dataset cho cùng xác suất với bản trên cụm (mục 5).

### 13.10 Đo chi phí {#1310-đo-chi-phí}

Chi phí của probe trên một worker (microbenchmark syscall, chỉ khi không có lượt chạy), rồi tổng hợp:

``` bash
sudo BENCH=<syscall_bench> LOADER=<build>/pulse_counter_tokens_loader OBJECT=<build>/pulse_counter_tokens.bpf.o \
  OUT=/var/tmp/overhead-ab/<node>.jsonl ROUNDS=5 bash scripts/overhead_ab.sh
python3 scripts/analysis/overhead_ab.py /var/tmp/overhead-ab/*.jsonl --output <file kết quả>
```

Sức chứa map của probe (tải từ chương trình thử `testbed/bench/gram_stress.c`):

``` bash
sudo python3 scripts/map_capacity_test.py --build <thư mục build> --out <thư mục kết quả> --levels 50000,100000,200000,300000,400000
```

Chi phí trên mỗi request của ứng dụng:

``` bash
python3 scripts/app_overhead_ab.py --credential <file chứa mật khẩu lab, quyền 600> --output <thư mục kết quả>
```

Chi phí toàn bộ worker theo mức tải (protocol `load-cost-v1`; các pha config → install → levels → cleanup):

``` bash
LAB_SSH_PASSWORD=<mật khẩu lab> bash scripts/load_cost_run.sh all
```

### 13.11 Kiểm số, test và tài liệu {#1311-kiểm-số-test-và-tài-liệu}

Kiểm lại các con số chính từ biên nhận, chạy test, build đồ án và bài báo:

``` bash
python3 scripts/audit/headline_numbers.py --markdown docs/AUDIT.md
uv run --with pytest --with numpy --with scikit-learn --with scipy python -m pytest -q tests
cd thesis
tectonic main.tex
cd ../paper/latex
tectonic paper.tex
```

### 13.12 Pulse trên cụm mới {#1312-pulse-trên-cụm-mới}

Nền tảng đã khôi phục ở mục 11.2, gồm Tetragon và MinIO. Có bốn nhóm việc, theo thứ tự; nhóm 1--3 đã xong; ở nhóm 4, lượt thu đã xong và đạt cả bốn điều kiện kiểm, fit đang chạy.

1.  **Sửa IP và hostname worker trong code: xong ngày 06/12/2026** (chủ đồ án đồng ý). Worker mới là `worker1/2/3` = `.235/.236/.237`; master vẫn là `.234`. Bridge cảnh báo vẫn ở `10.1.16.234:9478`, vì master không đổi. Protocol đã đăng ký giữ nguyên IP cũ: đó là bản ghi của các lượt trên cụm cũ.

2.  **Build và proof probe trên kernel 7.0: xong ngày 06/12/2026.**

    - Probe chọn chữ ký hook `fexit` của `__seccomp_filter` theo BTF của kernel đang chạy (code `efdf8c9`), nên cùng một mã nguồn build được trên 6.8 và 7.0.
    - Build `/home/dat/pulse-tokens-prog-efdf8c9` trên mỗi worker (clang 21.1.8, libbpf 1.6.3).
    - Proof token đạt trên cả 3 worker: một token cho mỗi syscall (441.852, 456.188, 455.164 sự kiện, khớp từng cái), đường seccomp đúng, 5 token mẫu đúng.
    - Proof dòng dõi đạt 12/12 kiểm tra trên cả 3 worker (pod thử busybox, `crictl exec`).

3.  **Chuẩn bị node: xong ngày 06/12/2026** (mục 13.1):

    - NFS `10.1.16.233:/sentinel-pulse` automount ở `/mnt/sentinel-pulse-archive` trên master và 3 worker;
    - `/opt/sentinel-pulse` (mã nguồn, `venv`, `runtime-venv` với numpy 2.5.2) và resolver chạy trên 3 worker; cả 3 worker thấy đủ 21/21 workload của hệ thống cuối;
    - đã áp các TracingPolicy RCA (`sentinel-rca-runtime-v1`, `sentinel-rca-fork-v1`, `sentinel-rca-flow-v1`, `sentinel-pulse-exec-provenance`), đều `enabled`, và `requests.cpu` của Tetragon;
    - đã áp bộ phát tải và luật cảnh báo (datasource Infinity); dashboard được tạo khi chạy lượt live;
    - master có `gcc`, `sshpass`, hai venv phân tích (numpy, scipy) và known_hosts của `dat` có 3 worker.

4.  **Huấn luyện lại mô hình.** Kernel, phiên bản nền tảng và ứng dụng đều đã khác, nên mô hình 1128 không dùng lại được. Protocol `new-cluster-normal-capture-v1` (đăng ký 06/12 14:51 +07, chủ đồ án duyệt) gồm:

    - **thu normal** `pulse-token-capture-diurnal-newcluster-1206`: 24 giờ, profile diurnal, ghi event Kubernetes, lệnh vận hành định kỳ; không chạy việc nặng nào khác trong lúc thu;
    - **fit** workload model, exec-session model và noisy-workload threshold, tham số đã đăng ký, chỉ trên capture này (80 % đầu để huấn luyện, 20 % cuối để kiểm). Master có 30 GB nên các bước fit chạy lần lượt;
    - **kiểm capture:** đủ 21 workload trong ít nhất 95 % block 60 s; worker chạy hết lượt; số giờ mỗi chế độ tải; số lệnh vận hành.

    **Lượt thu** chạy từ 06/12 14:57:53 tới 07/12 14:57:53 (+07), code `e89ad5a` (snapshot `runtime-e89ad5a-20261206`), diurnal seed 43873. Kết quả kiểm:

    - **độ phủ:** cả 21 workload có dữ liệu trong 100 % khối 60 s;
    - **worker:** 3 worker chạy đủ 24 giờ, 48 segment mỗi worker, không restart, không lỗi;
    - **chế độ tải (giờ):** night 6,23, steady 6,42, peak 5,46, toolmix 2,65, recovery 2,67, burst 0,56;
    - **lệnh vận hành:** 142 lần thử, 127 thành công; 15 lần lỗi đều ở container không có công cụ đó trong image.

    **Fit** `pulse-fit-newcluster-1207` bắt đầu 07/12 15:23 (+07): 80 % đầu của lượt thu để huấn luyện, 20 % cuối để kiểm, các bước chạy lần lượt. Workload model huấn luyện xong lúc 18:01 (+07); lúc 19:11 bước exec-session model đang chạy.

    Kết quả trên cụm mới là một môi trường thứ hai, không thay số đo trên cụm cũ. Lượt live trên cụm mới cần protocol riêng và phải đề xuất trước.

### 13.13 Dữ liệu và bản sao lưu {#1313-dữ-liệu-và-bản-sao-lưu}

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
- Mọi số của đồ án vẫn kiểm được từ biên nhận trong repo; tính lại từ dữ liệu thô hay huấn luyện lại mô hình thì cần `.233`.

### 13.14 Ảnh chụp cho demo {#1314-ảnh-chụp-cho-demo}

Mục này liệt kê các ảnh cần chụp cho buổi demo: chụp gì, bằng lệnh hay địa chỉ nào, lúc nào, và trên ảnh phải thấy gì. Đặt tên file theo mã ảnh, ví dụ `A1-nodes.png`.

**Ba thời điểm chụp:**

- **Chụp ngay:**
  - nhóm A, B và C1--C2: cụm, probe và lượt thu normal trên cụm mới;
  - nhóm F: bằng chứng của hệ thống cuối (fit `pulse-live-burst-fit-1128`, lượt cuối `pulse-live-diurnal-final-1128`), đọc từ biên nhận trong repo và dữ liệu của lượt trên NFS.
- **Sau khi fit xong:** C3 (fit `pulse-fit-newcluster-1207`).
- **Trong lượt demo:** nhóm D và E. Cảnh báo, dashboard và case RCA chỉ có khi Pulse chạy với mô hình. Lượt demo là một lượt rehearsal ngắn: 2 phút chọn, mỗi loại trial một lần (xem \"Lượt demo\" ở cuối mục).

**Lượt cuối không chụp lại được trên Grafana, Alertmanager hay trang case RCA.** Prometheus chỉ giữ 24 giờ, còn file case RCA nằm trên master của cụm cũ, đã xoá. Nhóm F thay bằng ảnh terminal của chính các bản ghi đó. Exploit thật (mục 9.7) cũng chạy trên cụm cũ; kết quả nằm ở mục 9.7.

**Không để lộ mật khẩu trên ảnh.** Đặt mật khẩu lab bằng `read -s` trước khi chụp terminal; không chụp lệnh lấy mật khẩu Grafana:

``` bash
read -s LAB_SSH_PASSWORD
export LAB_SSH_PASSWORD
```

**Mở giao diện từ máy cá nhân** (qua VPN). Grafana, Alertmanager và Prometheus chỉ có địa chỉ trong cụm, nên chuyển cổng qua master:

``` bash
ssh -L 3000:127.0.0.1:3000 -L 9093:127.0.0.1:9093 -L 9090:127.0.0.1:9090 dat@10.1.16.234
```

Trong phiên SSH đó:

``` bash
kubectl -n monitoring port-forward svc/monitoring-grafana 3000:80 &
kubectl -n monitoring port-forward svc/monitoring-kube-prometheus-alertmanager 9093:9093 &
kubectl -n monitoring port-forward svc/monitoring-kube-prometheus-prometheus 9090:9090 &
kubectl -n monitoring get secret monitoring-grafana -o jsonpath='{.data.admin-password}' | base64 -d; echo
```

Trên máy cá nhân mở:

- Grafana: `http://localhost:3000` (user `admin`);
- Alertmanager: `http://localhost:9093`;
- Prometheus: `http://localhost:9090`;
- trang case RCA của bridge: `http://10.1.16.234:9478/cases` (mở thẳng qua VPN).

**Danh sách ảnh:**

  Mã    Ảnh                                                              Khi nào
  ----- ---------------------------------------------------------------- ---------------------------------
  A1    Bốn node, kernel 7.0                                             Ngay
  A2    Pod của AIMS trên ba worker                                      Ngay
  A3    Trang web AIMS                                                   Ngay
  A4    Tetragon và các TracingPolicy cho RCA                            Ngay
  B1    Proof token của probe trên kernel 7.0                            Ngay
  B2    Proof dòng dõi exec                                              Ngay
  B3    Resolver: container production được theo dõi                     Ngay
  C1    Kiểm lượt thu normal Q1--Q4                                      Ngay
  C2    Fit đang chạy                                                    Ngay, tới khi fit xong
  C3    Kết quả fit: các bước xong, hệ số của noisy-workload threshold   Sau fit
  D1    Khởi động lượt demo                                              Lượt demo
  D2    Worker chạy trên ba node                                         Lượt demo
  D3    Chương trình eBPF đã nạp trong kernel                            Lượt demo
  D4    Decision báo trên worker                                         Lượt demo, khi có trial
  E1    Dashboard Grafana, phần đầu                                      Lượt demo, sau trial đầu
  E2    Độ trễ đường đẩy và đường kéo                                    Lượt demo, cuối lượt
  E3    Bảng case RCA trên Grafana                                       Lượt demo, sau trial đầu
  E4    Cảnh báo trong Alertmanager                                      Lượt demo, trong lúc trial chạy
  E5    Trang case RCA                                                   Lượt demo, sau trial đầu
  E6    Cây bằng chứng RCA cỡ lớn                                        Lượt demo, sau trial đầu
  E7    Sự kiện Tetragon của trial                                       Lượt demo, trong lúc trial chạy
  E8    Cảnh báo đường kéo trong Prometheus                              Lượt demo
  F1    Cấu hình đã khoá của lượt cuối                                   Ngay
  F2    21 workload model và ngưỡng của chúng                            Ngay
  F3    Một trial: từ sự kiện kernel tới cảnh báo                        Ngay
  F4    Kết quả theo kỳ vọng đăng ký                                     Ngay
  F5    Recall theo tốc độ tấn công                                      Ngay
  F6    Độ trễ tới Alertmanager theo đường                               Ngay
  F7    Gánh cảnh báo trên đuôi normal                                   Ngay
  F8    RCA: thứ hạng binary tấn công                                    Ngay
  F9    Mọi con số khớp biên nhận                                        Ngay
  F10   Test của code                                                    Ngay

#### Nhóm A. Cụm và ứng dụng được bảo vệ (mục 12) {#nhóm-a-cụm-và-ứng-dụng-được-bảo-vệ-mục-12}

**A1. Bốn node, kernel 7.0** (trên master):

``` bash
kubectl get nodes -o wide
```

Trên ảnh: 4 node `Ready`; cột `KERNEL-VERSION` là `7.0.0-44-generic`; runtime `containerd://2.2.2`.

**A2. Pod của AIMS trên ba worker:**

``` bash
kubectl -n production get pods -o wide
```

Trên ảnh: mọi pod `Running`; cột `NODE` có cả `worker1`, `worker2`, `worker3`. Đây là các workload mà Pulse giám sát.

**A3. Trang web AIMS:** mở `http://10.1.16.234:30573/` trên trình duyệt và chụp trang chủ có danh sách sản phẩm.

**A4. Tetragon và các TracingPolicy cho RCA:**

``` bash
kubectl -n kube-system get ds tetragon
kubectl -n kube-system exec ds/tetragon -c tetragon -- tetra tracingpolicy list
```

Trên ảnh: DaemonSet `tetragon` đủ 4/4; các policy `sentinel-rca-runtime-v1`, `sentinel-rca-fork-v1`, `sentinel-rca-flow-v1`, `sentinel-pulse-exec-provenance` có `STATE` là `enabled`, `MODE` là `monitor_only`.

#### Nhóm B. Probe eBPF trên worker (mục 4, 13.2) {#nhóm-b-probe-ebpf-trên-worker-mục-4-132}

**B1. Proof token của probe trên kernel 7.0** (trên `worker1`):

``` bash
uname -r
jq '{valid, token_events_total, checks}' /home/dat/pulse-tokens-prog-efdf8c9/proof/RESULTS.json
```

Trên ảnh: kernel `7.0.0-44-generic`; `valid: true`; mọi kiểm tra `true`, gồm một token cho mỗi syscall (`one_token_per_syscall`), đường seccomp và 5 token mẫu.

**B2. Proof dòng dõi exec** (trên `worker1`):

``` bash
jq '{valid, checks}' /home/dat/pulse-tokens-prog-efdf8c9/lineage-proof/RESULTS.json
```

Trên ảnh: `valid: true` và các kiểm tra dòng dõi đều đạt. Đây là phần tách luồng session (process vào qua `kubectl exec`) khỏi luồng native.

**B3. Resolver: container production được theo dõi** (trên `worker1`):

``` bash
systemctl status sentinel-pulse-resolver --no-pager
sudo wc -l /run/sentinel-pulse/allowed-cgroups
```

Trên ảnh: unit `active (running)`; số dòng là số container production trên node mà probe được phép theo dõi.

#### Nhóm C. Thu normal và huấn luyện (mục 13.4, 13.5, 13.12) {#nhóm-c-thu-normal-và-huấn-luyện-mục-134-135-1312}

**C1. Kiểm lượt thu normal Q1--Q4** (trên host, trong repo):

``` bash
jq '{Q1: .Q1_coverage.all_pass, Q3: .Q3_regimes.hours, Q4: {attempted: .Q4_routine.attempted, succeeded: .Q4_routine.succeeded}}' \
  validation-evidence/results-20261207/newcluster-capture-1206/capture-checks.json
```

Trên ảnh: Q1 `true` (21/21 workload có dữ liệu trong mọi khối 60 s); số giờ của 6 chế độ tải; 142 lệnh vận hành, 127 thành công.

**C2. Fit đang chạy** (trên master):

``` bash
systemctl status pulse-fit-newcluster-1207 --no-pager
tail -n 8 /var/tmp/pulse-fit-newcluster-1207.log
```

Trên ảnh: unit `active (running)`; log có các bước `start` và `end ... rc=0`.

**C3. Kết quả fit** (trên master, sau khi fit xong):

``` bash
tail -n 12 /var/tmp/pulse-fit-newcluster-1207.log
ls /mnt/sentinel-pulse-archive/pulse-fit-newcluster-1207/
jq . /mnt/sentinel-pulse-archive/pulse-fit-newcluster-1207/a6-scale.json
```

Trên ảnh: mọi bước `rc=0`; thư mục có `token`, `session-pooled`, `session-prog` và `SESSION-S1a-A6.json`; hệ số noisy-workload threshold của các workload ồn.

#### Nhóm D. Pulse chạy trên worker (lượt demo) {#nhóm-d-pulse-chạy-trên-worker-lượt-demo}

**D1. Khởi động lượt demo:** chụp terminal sau lệnh `bash scripts/launch_run.sh all` (xem \"Lượt demo\"). Trên ảnh: các bước `plan`, `workers`, `rca`, `bridge`, `master` chạy xong, không lỗi.

**D2. Worker chạy trên ba node** (trên mỗi worker, hoặc một worker làm đại diện):

``` bash
sudo systemctl status pulse-matched-worker-$RUN --no-pager
jq . /mnt/sentinel-pulse-archive/$RUN/workers/worker1/STATUS.json
```

Trên ảnh: unit `active (running)`; `STATUS.json` có số giây đã chạy và số frame tăng dần.

**D3. Chương trình eBPF đã nạp trong kernel** (trên một worker):

``` bash
sudo bpftool prog show | grep -A3 pulse_
```

Trên ảnh: hai chương trình của Pulse, `pulse_sys_enter` (raw tracepoint `sys_enter`) và `pulse_seccomp_s…` (fexit `__seccomp_filter`).

**D4. Decision báo trên worker** (trên worker có trial):

``` bash
sudo tail -n 400 /var/lib/sentinel-pulse-live/$RUN/segments/*/decisions.jsonl | \
  jq -c 'select(.candidate_alert_preview == true) | {workload_key, window_end, branch}' | tail -n 5
```

Trên ảnh: các cửa sổ 0,5 s vượt ngưỡng của workload đang có trial.

#### Nhóm E. Cảnh báo và RCA (lượt demo) {#nhóm-e-cảnh-báo-và-rca-lượt-demo}

Dashboard **Sentinel Pulse -- operational alerts and RCA** (uid `sentinel-pulse-alerts`) xuất hiện trong Grafana khi bước `bridge` của lượt chạy. Đặt khoảng thời gian `Last 1 hour`.

**E1. Dashboard, phần đầu:** chụp hàng ô số liệu trên cùng: `Alerting now`, `Episodes`, `Immediate`, `p95 push`, `Streams up`, `RCA cases`. Trên ảnh: `Streams up` là 3 (đủ ba worker); `p95 push` dưới 2 s; có đợt cảnh báo và case RCA.

**E2. Độ trễ đường đẩy và đường kéo:** panel `Preview → webhook latency by path`. Trên ảnh: đường đẩy (`push`) thấp hơn nhiều so với hai đường kéo (`pull-fast`, `pull-default`). Đây là lý do Pulse đẩy thẳng vào Alertmanager (mục 6.2).

**E3. Bảng case RCA:** panel `Recent RCA cases`. Trên ảnh: mỗi case có thời điểm, workload, node, binary nghi ngờ hàng đầu, lý do, số đích mạng, cột `Evidence` là `complete`.

**E4. Cảnh báo trong Alertmanager:** mở `http://localhost:9093`, chụp các cảnh báo `SentinelPulseAnomaly` (đường đẩy) và `SentinelPulseTriage` (sau khi RCA xếp loại) khi trial đang chạy. Trên ảnh: nhãn `workload`, `node`, `container`, `episode`, `severity` (`info` hoặc `critical`) và `rca_class`.

**E5. Trang case RCA (mục 6.1):** bấm `open case` ở bảng E3, hoặc mở `http://10.1.16.234:9478/cases` rồi chọn một case. Trên ảnh: cây process 30 s trước tới 5 s sau cảnh báo, danh sách nghi ngờ theo thứ hạng, kết nối mạng.

**E6. Cây bằng chứng cỡ lớn:** bấm `open tree` ở bảng E3. Chụp cây của một trial tấn công. Trên ảnh: binary của trial đứng hạng 1.

**E7. Sự kiện Tetragon của trial** (trên master, trong lúc trial chạy):

``` bash
kubectl -n kube-system exec ds/tetragon -c tetragon -- tetra getevents -o compact --namespace production | head -n 30
```

Trên ảnh: các sự kiện `process`, `exit` và kprobe của pod đang có trial. Đây là nguồn sự kiện của RCA, không phải của mô hình.

**E8. Cảnh báo đường kéo trong Prometheus:** mở `http://localhost:9090/alerts`, chụp `SentinelPulseAnomalyPull`. Trên ảnh: cùng một cảnh báo đi theo đường kéo, để so với E2.

#### Nhóm F. Bằng chứng của hệ thống cuối (chụp ngay) {#nhóm-f-bằng-chứng-của-hệ-thống-cuối-chụp-ngay}

Chạy trên master, trong `~/eBPF-project`. Đặt trước ba biến:

``` bash
cd ~/eBPF-project
R=validation-evidence/results-20261201/pulse-live-diurnal-final-1128
FIT=/mnt/sentinel-pulse-archive/pulse-live-burst-fit-1128
T=/mnt/sentinel-pulse-archive/pulse-live-diurnal-final-1128/pulse-development-matrix/trials/0001
```

**F1. Cấu hình đã khoá của lượt cuối:**

``` bash
jq '{run_id, seconds, source_commit, model_hash, traffic: .traffic_profile.name}' $R/CONFIG.json
```

Trên ảnh: lượt `pulse-live-diurnal-final-1128`, 180.000 s (50 giờ), commit `da78519…`, mã băm của mô hình, tải `diurnal`.

**F2. 21 workload model và ngưỡng** (mục 5.3):

``` bash
jq -r 'to_entries[] | "\(.key)  threshold \(.value.threshold * 100 | round / 100)  top \(.value.top)"' $FIT/token/MODELS.json
jq -r 'to_entries[] | select(.value < 1) | "\(.key)  \(.value * 100 | round / 100)"' $FIT/a6-scale.json
```

Trên ảnh: 21 workload, mỗi cái một ngưỡng (14,27--23,13) và top 3; 9 workload ồn có hệ số noisy-workload threshold 0,71--0,96.

**F3. Một trial: từ sự kiện kernel tới cảnh báo.** Trial 0001: binary tấn công trong pod `catalog-service`, 24 thao tác mỗi giây. Ba lệnh, chụp chung một ảnh:

``` bash
jq '{kernel_event_rfc3339, kernel_event_at, node_name, pod_name, binary}' $T/KERNEL_EVENT.json
zcat /mnt/sentinel-pulse-archive/pulse-live-diurnal-final-1128/workers/k8s-worker1.local/segments/s00004/decisions.jsonl.gz | \
  grep -F 24b7eeee-b536 | \
  jq -c 'select(.candidate_alert_preview and .window_end > 1795867192 and .window_end < 1795867195) | {workload_key, window_end, token_score, token_threshold, candidate_alert_preview}'
zcat $R/alert-delivery.json.gz | jq '.trials[] | select(.trial_id == "1:attack") | {trial_id, scenario, rate_per_second, push_kernel_to_recipient_seconds, "pull-fast_kernel_to_recipient_seconds", "pull-default_kernel_to_recipient_seconds"}'
```

Trên ảnh:

- sự kiện kernel lúc `1795867192.771`;
- cửa sổ báo đầu tiên đóng lúc `1795867193.118`, tức 0,35 s sau; điểm 41,9 so với ngưỡng 17,09 của `catalog-service`;
- Alertmanager nhận cảnh báo 0,53 s sau sự kiện kernel theo đường đẩy, so với 5,9 s và 64,8 s theo hai đường kéo.

**F4. Kết quả theo kỳ vọng đăng ký** (H0, tốc độ 6, 12, 24 mỗi giây; mục 9.3):

``` bash
jq '.arms.system | {attack: "\(.primary.attack.hits)/\(.primary.attack.n)", control: "\(.primary.control.hits)/\(.primary.control.n)", precision: "\(.primary.precision.hits)/\(.primary.precision.n)", latency_p50: .primary.latency_p50, latency_p95: .primary.latency_p95, expectations}' $R/pulse-live-final.json
```

Trên ảnh: tấn công 311/311, control 0/311, precision 311/311, p50/p95 từ kernel tới cuối cửa sổ báo 0,24/0,48 s; mọi kỳ vọng `true`.

**F5. Recall theo tốc độ tấn công:**

``` bash
jq '.arms.system.recall_by_rate | with_entries(.value |= "\(.hits)/\(.n)")' $R/pulse-live-final.json
```

Trên ảnh: mọi tốc độ từ 0,1 tới 24 thao tác mỗi giây đều bắt đủ.

**F6. Độ trễ tới Alertmanager theo đường** (mục 6.2, 9.6):

``` bash
zcat $R/alert-delivery.json.gz | jq '.summary | {push: .push | {trials_alerted, p50, p95}, "pull-fast": ."pull-fast" | {trials_alerted, p50, p95}, "pull-default": ."pull-default" | {trials_alerted, p50, p95}}'
```

Trên ảnh: đường đẩy p50/p95 0,49/0,75 s; đường kéo nhanh 5,6/7,9 s; đường kéo mặc định 59,5/67,9 s. Đây là ảnh thay cho panel độ trễ của Grafana.

**F7. Gánh cảnh báo trên đuôi normal** (mục 9.3):

``` bash
jq '.arms.system.burden | {episodes_per_replica_hour: .value, episodes, replica_hours}' $R/pulse-live-final.json
```

Trên ảnh: 297 đợt trong 850,2 replica-giờ, tức 0,35 đợt mỗi replica-giờ.

**F8. RCA: thứ hạng binary tấn công** (mục 6.1):

``` bash
zcat validation-evidence/results-20261201/rca-rank/rca-rank-pulse-live-diurnal-final-1128.json.gz | \
  jq '{cases, top1: .top1.top1, share: .top1.share, first_case: .rows[0]}'
```

Trên ảnh: 846 case tấn công, binary tấn công đứng hạng 1 ở 550 case (65 %); case của trial 0001 có binary tấn công hạng 1, lý do `novel_binary` và `started_in_window`, 11 nghi ngờ.

**F9. Mọi con số khớp biên nhận:**

``` bash
python3 scripts/audit/headline_numbers.py --markdown /tmp/audit.md
```

Trên ảnh: dòng `227/227 claims match their receipts`. Mỗi con số trong đồ án được tính lại từ biên nhận.

**F10. Test của code** (trên máy có `uv`, khoảng 4 phút):

``` bash
uv run --with pytest --with numpy --with scikit-learn --with scipy python -m pytest -q tests
```

Trên ảnh: `375 passed, 7 skipped`.

#### Lượt demo

Lượt demo dùng mô hình fit trên cụm mới và chạy rehearsal:

- 2 phút chọn;
- tối đa 6 trial, mỗi loại một lần (các tốc độ, PAD, bật--tắt), trên frontend, Redis, waypoint, PostgreSQL, RabbitMQ, `api-gateway`.

Lượt demo không phải lượt đo: không đăng ký protocol, không đưa số của nó vào kết quả. Chạy sau khi fit `pulse-fit-newcluster-1207` xong. Trong lúc chạy không làm việc nặng nào khác.

Trên master, user `dat`, từ snapshot của lượt thu normal:

``` bash
cd /mnt/sentinel-pulse-archive/runtime-e89ad5a-20261206/source
read -s LAB_SSH_PASSWORD
export LAB_SSH_PASSWORD
export RUN=pulse-demo-newcluster-<ngày>
export SNAP=$PWD
export TOKEN_BUILD=/home/dat/pulse-tokens-prog-efdf8c9
export TOKEN_MODELS=/mnt/sentinel-pulse-archive/pulse-fit-newcluster-1207/token/MODELS.json
export TOKEN_SESSION=/mnt/sentinel-pulse-archive/pulse-fit-newcluster-1207/SESSION-S1a-A6.json
export REHEARSAL=1
export SECONDS_TOTAL=3600
export ATTACK_RATES=0.1,0.5,1,3,6,12,24
export ADMIN_COMMANDS=v6
export LOTL_ATTACK=1
export DILUTION_PADS=300
export ON_OFF=10
export TRAFFIC_PROFILE=diurnal
bash scripts/launch_run.sh all
```

Trial đầu tiên bắt đầu khoảng 4 phút sau khi lượt chạy (2 phút chọn và 2 phút chờ). Sau khi chụp xong, dừng các unit của lượt trên master:

``` bash
systemctl list-units --all --plain --no-legend "*$RUN*"
sudo systemctl stop $(systemctl list-units --all --plain --no-legend "*$RUN*" | awk '{print $1}')
```

Worker trên ba node tự dừng sau `SECONDS_TOTAL`.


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

- **Mục tiêu:** ML huấn luyện trên normal phát hiện tấn công blind, với recall ≥ 95 %, precision ≥ 95 % và p95 ≤ 3 s. Binary vô hại và gánh cảnh báo càng thấp càng tốt.

- **Luật** (tripwire, novelty, bỏ phiếu) chỉ để so sánh \"có và không có luật\", không thay mô hình.

- **Quy trình chọn:**

  1.  chọn trên LID-DS 2021 development và CB-DS;
  2.  xác nhận trên LID-DS 2021 official;
  3.  chạy live blind trên cụm;
  4.  LID-DS 2019 làm cuối cùng.

  Mọi kỳ vọng được đăng ký trước bằng protocol JSON.

## 16. Việc đã xong sau lượt cuối {#16-việc-đã-xong-sau-lượt-cuối}

- **RCA theo luồng** (02--03/12): lượt `pulse-live-rca-stream-1203` đạt:

  - 0/32 case ở peak và burst thiếu binary tấn công;
  - sự kiện exec, fork của Tetragon tới RCA trễ p95 0,12 s;
  - đường cảnh báo vẫn bắt 44/44 tấn công fixture.

  Hai mức cảnh báo đã áp và diễn tập đạt.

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

- **Cụm cũ** (.234--.239, kernel 6.8) đã xoá ngày 04/12. Mọi kết quả của đồ án đo trên cụm này. Dữ liệu ở lại trên NFS `.233`; bản sao lưu nằm trên host (Phần II mục 13.13).
- **Cụm mới** (master .234, worker .235--.237, kernel 7.0) dựng ngày 05--06/12. Nền tảng đã khôi phục ngày 06/12 (Phần II mục 11.2--11.3). MinIO chạy bằng image Chainguard (chủ đồ án chọn).
- **Pulse trên cụm mới** (06/12): code đã trỏ sang worker mới; probe chạy trên kernel 7.0 và đạt proof ở cả 3 worker; resolver thấy đủ 21 workload. Lượt thu normal 24 giờ diurnal chạy từ 06/12 14:57 tới 07/12 14:57 (+07); sau đó fit mô hình cho cụm mới (Phần II mục 13.12).
