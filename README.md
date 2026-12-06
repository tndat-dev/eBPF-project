# Sentinel Pulse — phát hiện hành vi bất thường của container bằng eBPF

Đồ án xây dựng hệ thống theo dõi container trên Kubernetes ở mức kernel:
- một chương trình eBPF biến mỗi lời gọi hệ thống (syscall) của container thành một token (tên, mã lỗi, cỡ đọc ghi, thư mục đầu);
- cứ 0,5 giây gom các chuỗi 4 token theo thread của từng container;
- một mô hình ngôn ngữ đếm (t3), học trên dữ liệu bình thường, chấm điểm xem cửa sổ đó có "lạ" hay không;
- khi có tín hiệu, một dịch vụ riêng (RCA) ghép các sự kiện chi tiết (process, file, kết nối mạng) thành cây bằng chứng cho người điều tra.

Mục tiêu đăng ký trước: precision và recall ≥ 95%, control dương ≤ 5%, p95 độ trễ từ kernel đến cảnh báo < 2 giây (ưu tiên) hoặc ≤ 3 giây (chấp nhận). Hệ thống chạy ở chế độ **shadow**: chỉ ghi "cảnh báo thử" (preview), không tự cách ly pod. Đường cảnh báo vận hành qua Prometheus/Alertmanager/Grafana đang được thử song song (RCA mục 5.14, 5.20).

## Đọc theo thứ tự nào

1. **[notes/STATE.md](notes/STATE.md):** trạng thái hiện tại, quyết định đang áp dụng, kết quả mới nhất, dữ liệu nằm đâu; nhật ký từng bước ở [notes/WORKLOG.md](notes/WORKLOG.md).
2. **Bốn file trạng thái cũ** (`SENTINEL_PULSE_STATUS.md`, `SYSCALL_FEATURE_EXPERIMENT_STATUS.md`, `RCA_RUNTIME_STATUS.md`, `RULE_INTEGRATION_STATUS.md`) (xoá ngày 07/11; toàn văn trong git: `git show 8b1bc44:<tên file>`). Các số mục `Pulse 5.x`, `syscall 5.x`, `RCA 5.x`, `R1`–`R7` trong tài liệu khác trỏ tới chúng.

3. [references/](references/README.md): danh mục bài báo đã dùng; [references/KNOWLEDGE_SYNTHESIS.md](references/KNOWLEDGE_SYNTHESIS.md): tri thức tổng hợp từ tài liệu theo chủ đề luận văn.
4. [thesis/](thesis/README.md): bản LaTeX của đồ án, số liệu lấy từ biên nhận. [docs/](docs/): báo cáo và slide của từng buổi họp (bản chụp, không cập nhật). [DOCS_INDEX.md](DOCS_INDEX.md) liệt kê mọi tài liệu.

## Từ một con số trong báo cáo đến bằng chứng

Mỗi kết quả đi qua cùng một chuỗi:

1. **Báo cáo:** bản LaTeX và `notes/` ghi số, dòng biên nhận (tên file) và luật chọn.
2. **Biên nhận trong repo:** `validation-evidence/results-<ngày>/…`. README của từng thư mục ghi file nào là kết quả của mục nào, script nào sinh ra, bản gốc nằm đâu trên cụm (ví dụ [results-20261201/rca-rank/README.md](validation-evidence/results-20261201/rca-rank/README.md)).
3. **Lệnh đã chạy:** `scripts/*.sh`. Mỗi job trên cụm là một script, dòng đầu ghi giao thức, đầu vào, máy chạy và cách gọi. Script gọi module trong `sentinel_pulse/` hoặc `scripts/analysis/*.py`. Code chạy là một snapshot git đóng băng, commit nằm trong tên thư mục (`runtime-<commit>-<ngày>/source`) hoặc trong biên nhận. Script của các lượt và thí nghiệm đã xong không nằm ở HEAD: chúng ở tag `archive/pre-audit-20261110`, và ở commit ghi trong biên nhận. Từ 10/11, mọi biên nhận mới ghi commit đã chạy (`git rev-parse --short HEAD` của snapshot) trong README hoặc file kết quả.
4. **Kiểm toán:** `scripts/audit/headline_numbers.py` tính lại mọi số chủ chốt của phần tóm tắt và của luận văn từ biên nhận và chạy trong bộ test; kết quả và giới hạn ở [docs/AUDIT.md](docs/AUDIT.md).
5. **Luật đăng ký trước:** `sentinel_pulse/protocol/*.json`. Luật được băm SHA-256 và đăng ký **trước khi có số**; báo cáo ghi giờ đăng ký và mọi bản bổ sung. Không đổi lựa chọn sau khi xem kết quả.
6. **Dữ liệu thô:** trên NFS của cụm `/mnt/sentinel-pulse-archive`, không có trong git (mục dưới).

## Cấu trúc repo

```
sentinel_pulse/        mã nguồn: collector, detector (mô hình token), pipeline, attack (campaign), lidds (dataset),
                       rca (cây bằng chứng), ops (đường cảnh báo vận hành), protocol (luật đăng ký trước)
scripts/               *.sh: job chạy trên cụm của hệ thống hiện tại và việc còn treo (job cũ: tag archive/pre-audit-20261110); analysis/: phân tích trên biên nhận;
                       ssh_lab.py, sync_cluster_checkouts.sh: tiện ích cụm
validation-evidence/   biên nhận, checksum, bảng kết quả, mẫu nhỏ (không sửa file đã niêm phong)
testbed/               tải, binary tấn công, microbenchmark, manifest K8s (Tetragon, monitoring)
tests/                 pytest
docs/                  kiến trúc (draw.io), AUDIT.md
references/            danh mục bài báo (PDF chỉ giữ ngoài git, xem references/README.md)
thesis/                luận văn LaTeX (tectonic main.tex)
```

Bản đồ mã nguồn chi tiết: [sentinel_pulse/README.md](sentinel_pulse/README.md). Tài sản cụm thử nghiệm: [testbed/README.md](testbed/README.md).

## Những gì không nằm trong git và lý do

- **Dữ liệu thô** (`features.jsonl`, `decisions.jsonl`, score dump, bảng cửa sổ): một lượt 24 giờ chiếm vài chục GB, vượt giới hạn của GitHub. Dữ liệu nằm trên NFS, đường dẫn ghi trong biên nhận và báo cáo; `.gitignore` liệt kê các mẫu bị loại.
- **PDF bài báo:** repo công khai, nên không phát tán lại PDF có bản quyền. `references/` giữ danh mục, link, DOI và SHA-256 của bản đã tải; bản PDF nằm ở máy chủ đồ án và NFS.
- **Mật khẩu và khóa:** không bao giờ đưa vào repo. Script đọc chúng từ biến môi trường hoặc file chỉ người chạy đọc được.

## Chạy test và phân tích lại

```bash
python3 -m venv ~/.venvs/sentinel-pulse
~/.venvs/sentinel-pulse/bin/pip install -r sentinel_pulse/requirements-lock.txt pytest
~/.venvs/sentinel-pulse/bin/python -m pytest -q -p no:cacheprovider tests
```

Một số phân tích chạy lại được ngay trên biên nhận trong repo, ví dụ kiểm toán mọi số chủ chốt của đồ án:

```bash
python3 scripts/audit/headline_numbers.py
```

Các job cần dữ liệu thô (fit model, replay, lượt live) chỉ chạy được trên cụm.

## Cụm thử nghiệm

Cụm dưới đây đã xoá ngày 04/12/2026; mọi kết quả của đồ án đo trên nó. Ngày 06/12 dựng cụm mới (1 master `.234`, worker `.235`–`.237`, kernel 7.0, cùng NFS `.233`), Pulse chưa chạy trên đó. Cấu hình cả hai cụm, việc cần làm trước khi chạy Pulse trên cụm mới và bản sao lưu: [docs/PROJECT_OVERVIEW.md](docs/PROJECT_OVERVIEW.md); báo cáo dựng lại: [CLUSTER_REBUILD_REPORT.md](CLUSTER_REBUILD_REPORT.md); lệnh đã chạy: [docs/CLUSTER_REBUILD_COMMANDS.md](docs/CLUSTER_REBUILD_COMMANDS.md). Khôi phục nền tảng (06/12): [testbed/cluster-restore/](testbed/cluster-restore/); tài liệu Word: [docs/PROJECT_DETAIL.docx](docs/PROJECT_DETAIL.docx).

6 node Ubuntu x86-64, Kubernetes, CNI Cilium, mesh Istio:
- master `10.1.16.234` (k8s-master), `.235`, `.236`;
- worker `.237` (worker1), `.238` (worker4), `.239` (worker3).

NFS `10.1.16.233:/sentinel-pulse` mount tại `/mnt/sentinel-pulse-archive`. Monitoring là kube-prometheus-stack (Prometheus NodePort 32090, Grafana NodePort 32300); dashboard Pulse có uid `sentinel-pulse-alerts`. `scripts/ssh_lab.py` là helper SSH, đọc mật khẩu từ biến môi trường `LAB_SSH_PASSWORD`. `scripts/sync_cluster_checkouts.sh` đưa checkout trên các VM về đúng `origin/main` sau mỗi lần push.

