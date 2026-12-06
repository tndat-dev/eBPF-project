# Kiến trúc Sentinel Pulse (draw.io)

`sentinel-pulse-architecture.drawio`: 5 trang, hệ thống của lượt live cuối `pulse-live-diurnal-final-1128` (workload model,
split scoring với exec-session model, noisy-workload threshold; fit `pulse-live-burst-fit-1128`, probe `pulse-tokens-prog-bee57bf`),
cộng hai mức cảnh báo info và critical áp ngày 03/12. Từ 07/12 hình chỉ dùng tên dễ đọc, không ghi mô hình cũ và không ghi
đường dẫn file code; ánh xạ hộp → file, hàm ở `KIEN_TRUC.md`. PNG và SVG đã xuất lại ngày 07/12; PDF nhiều trang mà đồ án chèn
giữ bản 03/12 cho tới khi chủ đồ án mở lại đồ án (phạm vi khoá).

`sentinel-pulse-overview-en.drawio`: một trang tiếng Anh, Figure 1 của paper (`export/overview-en.pdf`, `overview-en.png`).

**Mọi tài liệu chỉ dùng các hình draw.io này** (chủ đồ án, 19/11): đồ án chèn từng trang của
`export/sentinel-pulse-architecture.pdf` (Hình 4.1 = trang 1, 4.2 = trang 3, 5.1 = trang 2, 6.1 = trang 4);
báo cáo và slide dùng `export/1-tong-quan.png`, `export/2-probe-ebpf.png`; paper dùng `export/overview-en.pdf`. Không còn
hình TikZ. Sửa hình thì sửa thẳng file `.drawio`, xuất lại, rồi dựng lại tài liệu.

1. Tổng quan hệ thống: cụm, node, NFS, đường dữ liệu từ kernel tới decision, bridge, Alertmanager và RCA, thành phần chỉ dùng khi đánh giá.
2. Probe eBPF: các hook (`sys_enter`, `sys_exit`, `fexit/__seccomp_filter`, `sched_process_fork`), map, bố cục token 32 bit,
   loader, đầu ra JSON.
3. Worker và mô hình token: cửa sổ token, mô hình ngôn ngữ theo workload, điểm, ngưỡng, decision, khoá SHA, học mô hình.
4. Học và đánh giá: LID-DS, CB-DS, lượt thu và lượt live, protocol, biên nhận.
5. Tổng quan tới phần ML: bản sao của trang 1, dừng ở decision của worker, không có bridge, Alertmanager, RCA và Tetragon
   (`export/5-tong-quan-phan-ml.png`, `.svg`). Đồ án chưa dùng trang này. Sửa trang 1 thì sửa cả trang 5.

Đường cảnh báo (bridge, Alertmanager, Grafana) và RCA vẽ ở trang 1 từ 03/12. Mỗi trang có chú giải kiểu mũi tên.

Chủ đồ án sửa tay file `.drawio`: **không chạy lại `make_architecture_drawio.py`**, script chỉ sinh bản đầu và sẽ ghi đè
sửa tay. 03/12: trang 1 thay bằng bản của chủ đồ án (ô probe rút gọn, bốn hook xem trang 2). Xuất bằng draw.io desktop
(`snap install drawio`):

```bash
drawio -x -f png -p 1 -s 2 -b 20 -o export/1-tong-quan.png sentinel-pulse-architecture.drawio   # từng trang
drawio -x -f svg --embed-svg-fonts false -p 1 -b 20 -o export/1-tong-quan.svg sentinel-pulse-architecture.drawio
drawio -x -f pdf -a --crop -b 20 -o export/sentinel-pulse-architecture.pdf sentinel-pulse-architecture.drawio
drawio -x -f pdf --crop -b 10 -o export/overview-en.pdf sentinel-pulse-overview-en.drawio
drawio -x -f png -s 2 -b 10 -o export/overview-en.png sentinel-pulse-overview-en.drawio
```

Nội dung lấy từ `thesis/chapters/design.tex`, `implementation.tex`, `sentinel_pulse/ebpf/`, `pipeline/live_worker.py`,
`ops/alert_bridge.py`, `ops/levels.py`, `rca/service.py`, protocol `lidds-ml-v5`, `lidds2019-development-v1`, `session-stream-v1`, `improvement-round-2`, `pulse-live-diurnal-final-v1`; số liệu chỉ từ biên nhận đã ghi trong `notes/STATE.md`.

Mô tả từng thành phần trong hình và code tương ứng (file, hàm): `KIEN_TRUC.md` trong thư mục này.
