// Báo cáo họp 04/12/2026: kiến trúc, toàn bộ kết quả cuối, việc tiếp theo.
// Chạy: NODE_PATH=$(npm root -g) node docs/meetings/2026-12-04/build_report.js
// Số liệu lấy từ thesis/ (đã khớp biên nhận qua scripts/audit/headline_numbers.py); không ghi CI.
const fs = require('fs');
const path = require('path');
const {
  Document, Packer, Paragraph, TextRun, Table, TableRow, TableCell, ImageRun,
  AlignmentType, HeadingLevel, WidthType, BorderStyle, ShadingType, LevelFormat,
  PageNumber, Footer, TableOfContents, PageBreak,
} = require('docx');

const ROOT = path.resolve(__dirname, '../../..');
const FIG = (f) => path.join(ROOT, 'docs/architecture/export', f);
const OUT = path.join(ROOT, 'docs/Bao_cao_tien_do_04_12.docx');
const FONT = 'Times New Roman';
const CONTENT_W = 9638; // A4, lề 2 cm

// "**đậm**" và "`code`" trong một dòng.
function runs(text, base = {}) {
  const out = [];
  const re = /(\*\*[^*]+\*\*|`[^`]+`)/g;
  let last = 0; let m;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(new TextRun({ text: text.slice(last, m.index), ...base }));
    const t = m[0];
    if (t.startsWith('**')) out.push(new TextRun({ text: t.slice(2, -2), bold: true, ...base }));
    else out.push(new TextRun({ text: t.slice(1, -1), font: 'Consolas', size: (base.size || 24) - 3, ...base, bold: base.bold }));
    last = m.index + t.length;
  }
  if (last < text.length) out.push(new TextRun({ text: text.slice(last), ...base }));
  return out;
}
const P = (text, opt = {}) => new Paragraph({ children: runs(text), spacing: { after: 120 }, alignment: AlignmentType.JUSTIFIED, ...opt });
const H1 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_1, children: [new TextRun(t)] });
const H2 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_2, children: [new TextRun(t)] });
const B = (text, level = 0) => new Paragraph({ numbering: { reference: 'bul', level }, children: runs(text), spacing: { after: 60 } });
const CODE = (text) => new Paragraph({ children: [new TextRun({ text: 'Code: ', bold: true, italics: true, size: 22 }), ...runs(text, { size: 22, italics: true })], spacing: { after: 160 } });

const border = { style: BorderStyle.SINGLE, size: 4, color: '8C8C8C' };
const borders = { top: border, bottom: border, left: border, right: border };
function table(headers, rows, ratios) {
  const widths = ratios.map((r) => Math.round(CONTENT_W * r));
  widths[widths.length - 1] = CONTENT_W - widths.slice(0, -1).reduce((a, b) => a + b, 0);
  const cell = (t, i, head) => new TableCell({
    borders, width: { size: widths[i], type: WidthType.DXA },
    shading: head ? { fill: 'D9E2F3', type: ShadingType.CLEAR, color: 'auto' } : undefined,
    margins: { top: 50, bottom: 50, left: 90, right: 90 },
    children: [new Paragraph({ children: runs(String(t), { size: 21, bold: head }) })],
  });
  return new Table({
    width: { size: CONTENT_W, type: WidthType.DXA }, columnWidths: widths,
    rows: [new TableRow({ tableHeader: true, children: headers.map((h, i) => cell(h, i, true)) }),
      ...rows.map((r) => new TableRow({ children: r.map((c, i) => cell(c, i, false)) }))],
  });
}
let tabNo = 0; let figNo = 0;
const caption = (kind, text) => new Paragraph({
  alignment: AlignmentType.CENTER, spacing: { before: 80, after: 200 },
  children: [new TextRun({ text: `${kind} ${kind === 'Bảng' ? ++tabNo : ++figNo}. `, bold: true, size: 22 }), new TextRun({ text, italics: true, size: 22 })],
});
const T = (title, headers, rows, ratios) => [caption('Bảng', title), table(headers, rows, ratios), new Paragraph({ spacing: { after: 120 }, children: [] })];
function figure(file, title, widthPx = 640) {
  const buf = fs.readFileSync(FIG(file));
  const w = buf.readUInt32BE(16); const h = buf.readUInt32BE(20);
  return [new Paragraph({ alignment: AlignmentType.CENTER, children: [new ImageRun({ type: 'png', data: buf, transformation: { width: widthPx, height: Math.round(widthPx * h / w) }, altText: { title, description: title, name: file } })] }), caption('Hình', title)];
}

const body = [];
const add = (...xs) => xs.flat().forEach((x) => body.push(x));

// ---------- Trang bìa ----------
add(
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 2400, after: 240 }, children: [new TextRun({ text: 'BÁO CÁO ĐỒ ÁN', bold: true, size: 36 })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 240 }, children: [new TextRun({ text: 'Sentinel Pulse: phát hiện hành vi bất thường của container Kubernetes bằng mô hình ngôn ngữ trên token syscall do eBPF dựng trong kernel', bold: true, size: 30 })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 120 }, children: [new TextRun({ text: 'Kiến trúc hệ thống, kết quả cuối cùng và việc tiếp theo', size: 26 })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 120 }, children: [new TextRun({ text: 'Buổi họp ngày 04/12/2026', italics: true, size: 24 })] }),
  new Paragraph({ children: [new PageBreak()] }),
  new TableOfContents('Mục lục', { hyperlink: true, headingStyleRange: '1-2' }),
  new Paragraph({ children: [new PageBreak()] }),
);

// ---------- 1. Tóm tắt ----------
add(H1('1. Tóm tắt'),
  P('Sentinel Pulse phát hiện hành vi bất thường của container Kubernetes bằng một mô hình ngôn ngữ trên token syscall. Probe eBPF dựng token và đếm chuỗi 4 token ngay trong kernel; mỗi workload có một mô hình học **chỉ từ normal**; một cửa sổ 0,5 s vượt ngưỡng là báo. Hệ thống cuối là cấu hình **t3** với đường báo **S1a + A6**, mô hình học trên cụm `pulse-live-burst-fit-1128`, đánh giá bằng lượt live cuối `pulse-live-diurnal-final-1128` (50 giờ, tải theo giờ trong ngày). Từ 03/12 cảnh báo có hai mức (info, critical).'),
  T('Kết quả chính của hệ thống cuối.', ['Phép đo', 'Kỳ vọng', 'Kết quả'], [
    ['LID-DS 2021 official (15 kịch bản lỗ hổng thật): recall', '≥ 95%', '97,25% (1.236/1.271)'],
    ['LID-DS 2021 official: bản ghi normal bị báo nhầm; precision', 'precision ≥ 95%', '0,19% (15/7.938); 98,8%'],
    ['LID-DS 2021 official: độ trễ p95', '≤ 3 s', '1,54 s'],
    ['CB-DS (9 kịch bản thoát container)', '891/891, ≤ 3 báo nhầm', '891/891; 3/1.410'],
    ['LID-DS 2019, 70% bản ghi ngoài phần development (dung sai nhãn 1 s)', 'recall ≥ 95%, p95 ≤ 3 s', '97,15% (817/841); p95 10,95 s (không đạt)'],
    ['Lượt live cuối, tập chính 6/12/24 lần/s: recall; control idle', '≥ 95%; ≤ 5%', '311/311; 0/311'],
    ['Lượt live cuối: p95 kernel → cuối cửa sổ báo; → Alertmanager', '≤ 3 s, ưu tiên < 2 s', '0,48 s; 0,75 s'],
    ['Lượt live cuối, mọi tốc độ 0,1–24 lần/s', 'báo kèm', '728/728, control 0/728'],
    ['Gánh cảnh báo trên đuôi normal', 'càng thấp càng tốt (ngân sách 0,1)', '0,35 đợt/replica-giờ'],
    ['Binary vô hại; lệnh vận hành bị gắn cờ', 'càng thấp càng tốt', '728/728; 490/662'],
    ['Chi phí mỗi syscall đơn giản của container được theo dõi', 'đo và báo', 'khoảng 0,4–0,5 µs'],
  ], [0.5, 0.22, 0.28]),
  P('**Điểm mạnh:** phát hiện exploit thật trên dataset công khai ở báo nhầm thấp, chạy liên tục trên cụm thật với độ trễ dưới 1 giây tới Alertmanager. **Điểm yếu còn mở:** mô hình phát hiện **sự mới lạ** chứ không phải ác ý, nên gần như mọi process vô hại mới cũng bị gắn cờ; gánh cảnh báo còn khoảng 3,5 lần ngân sách 0,1 đợt/replica-giờ.'),
);

// ---------- 2. Kiến trúc ----------
add(H1('2. Kiến trúc hệ thống'),
  P('Hình 1 là kiến trúc tổng thể; Hình 2–4 đi sâu vào probe, worker và mô hình, cách học và đánh giá. Các hình lấy từ `docs/architecture/sentinel-pulse-architecture.drawio`; mô tả từng hộp và code tương ứng nằm trong `docs/architecture/KIEN_TRUC.md`.'),
  H2('2.1 Tổng quan và đường dữ liệu'),
  ...figure('1-tong-quan.png', 'Kiến trúc tổng thể của Sentinel Pulse trên cụm Kubernetes của lab.'),
  P('**Cụm:** 6 VM trên ESXi (3 master, 3 worker 24 core), Ubuntu 24.04, kernel 6.8, Kubernetes v1.34, Cilium, Istio ambient. Ứng dụng AIMS chạy trong namespace `production`: 21 workload, khoảng 80 pod (frontend, API gateway, các service Python, PostgreSQL, Kafka, RabbitMQ, Redis, MinIO).'),
  P('**Đường dữ liệu chính:**'),
  B('syscall của container → probe eBPF dựng token 32 bit và đếm 4-gram theo thread, theo cgroup, theo cửa sổ 0,5 s;'),
  B('loader C đọc map mỗi 0,5 s → worker Python chấm bằng mô hình token của workload → decision ghi ra đĩa local và NFS;'),
  B('alert bridge đọc bám luồng decision, gom đợt, đẩy thẳng vào Alertmanager (mức info hoặc critical);'),
  B('RCA dựng case (cây bằng chứng process từ sự kiện Tetragon) cho mỗi cảnh báo Alertmanager đã nhận.'),
  T('Thành phần chạy trên cụm và file code.', ['Thành phần', 'Chạy ở đâu', 'Code'], [
    ['Probe eBPF', 'kernel mỗi worker', '`sentinel_pulse/ebpf/pulse_counter.bpf.c`, `pulse_tokens.bpf.h`, `pulse_token_ids.h`'],
    ['Loader', 'mỗi worker (systemd)', '`sentinel_pulse/ebpf/pulse_counter_loader.c`'],
    ['Resolver (pod → cgroup → workload)', 'mỗi worker (systemd)', '`sentinel_pulse/collector/cgroup_resolver.py`, `sentinel_pulse/systemd/sentinel-pulse-resolver.service`'],
    ['Đọc cửa sổ token', 'mỗi worker', '`sentinel_pulse/collector/token_capture.py`'],
    ['Worker chấm điểm', 'mỗi worker', '`sentinel_pulse/pipeline/live_worker.py`, `sentinel_pulse/pipeline/async_sink.py`'],
    ['Mô hình token, ngưỡng', 'trong worker', '`sentinel_pulse/detector/token_model.py`, `sentinel_pulse/detector/load_threshold.py`'],
    ['Alert bridge, hai mức cảnh báo', 'k8s-master (.234)', '`sentinel_pulse/ops/alert_bridge.py`, `sentinel_pulse/ops/levels.py`, `sentinel_pulse/ops/rca_view.py`'],
    ['RCA', 'k8s-master (.234)', '`sentinel_pulse/rca/service.py`, `ranking.py`, `focus.py`, `event_reader.py`, `tree.py`'],
    ['Kiểm toàn vẹn (SHA-256)', 'worker, campaign', '`sentinel_pulse/integrity.py`'],
  ], [0.28, 0.2, 0.52]),

  H2('2.2 Probe eBPF trong kernel'),
  ...figure('2-probe-ebpf.png', 'Probe eBPF: đường đi của một syscall qua các chương trình BPF và bốn map.'),
  B('**Ba điểm móc:** `raw_tp/sys_enter` (ghi tên syscall và tham số), `fexit/__seccomp_filter` (syscall bị seccomp chặn), `raw_tp/sys_exit` (dựng token lúc trả về); thêm `raw_tp/sched_process_fork` để gắn thẻ dòng dõi native hay session (process vào qua `kubectl exec`).'),
  B('**Token 32 bit:** tên syscall, cộng mã lỗi, hoặc chế độ mở và thư mục đầu của file (đi ngược cây dentry), hoặc cỡ đọc ghi lúc trả về (log2). Mỗi syscall đúng một token, đã kiểm bằng proof gắn với phiên bản kernel.'),
  B('**4-gram theo thread:** kernel đếm chuỗi 4 token liên tiếp của cùng một thread trong map 4-gram (262.144 mục), theo cgroup và cửa sổ 0,5 s. Chỉ cgroup trong allow-list (map `pulse_cgroups`) được theo dõi.'),
  B('**Loader** kiểm SHA-256 của object, nạp allow-list do resolver ghi, đọc và xoá map mỗi 0,5 s, in mỗi cửa sổ thành một dòng `token_grams` cho worker.'),
  CODE('`sentinel_pulse/ebpf/pulse_counter.bpf.c`, `sentinel_pulse/ebpf/pulse_tokens.bpf.h`, `sentinel_pulse/ebpf/pulse_token_ids.h`, `sentinel_pulse/ebpf/pulse_counter_loader.c`, `sentinel_pulse/ebpf/Makefile` (`make tokens`).'),

  H2('2.3 Worker và mô hình token'),
  ...figure('3-worker-mo-hinh-token.png', 'Worker chấm điểm và mô hình token của một workload.'),
  P('Mô hình đi qua sáu bước, giống hệt nhau trên dataset và trên cụm:'),
  B('**Token → chuỗi:** 4-gram theo từng thread.'),
  B('**Chuỗi → xác suất:** mô hình ngôn ngữ 4-gram của workload, làm mượt Witten–Bell; độ bất ngờ của một sự kiện là −log p.'),
  B('**Xác suất → điểm cửa sổ:** trung bình **3** độ bất ngờ lớn nhất trong cửa sổ 0,5 s (t3).'),
  B('**Điểm → ngưỡng:** phân bố Gumbel khớp theo moment trên cực đại của điểm giữ ra (cross-fit 5 fold), bỏ 0,5% cực đại, α′ = 0,0003. Chỉ dùng normal.'),
  B('**Quyết định:** một cửa sổ vượt ngưỡng là báo.'),
  B('**S1a + A6 (chỉ trên cụm):** phần native của cửa sổ chấm bằng mô hình của workload, phần session (process vào qua exec và con của nó) chấm bằng một mô hình session gộp; một trong hai vượt là báo. A6 hạ α′ của workload ồn theo tỉ lệ mức gộp/mức của workload. Trên dataset không có phần session nên S1a trùng t3.'),
  CODE('`sentinel_pulse/detector/token_model.py` (CountTokenLM, TokenBranch, ngưỡng Gumbel), `sentinel_pulse/collector/token_capture.py` (`token_window`), `sentinel_pulse/pipeline/live_worker.py`; học trên cụm: `scripts/analysis/token_branch_fit.py`.'),

  H2('2.4 Đường cảnh báo, hai mức và RCA'),
  B('**Bridge** đọc bám luồng decision trên đĩa local của từng worker, gom cửa sổ báo của cùng container thành một đợt (đóng khi container im 3 s), đẩy thẳng vào Alertmanager qua API v2; đợt đẩy lỗi giữ trên đĩa và thử lại tới 1 giờ. Không dùng đường Prometheus kéo theo chu kỳ vì chậm thêm một chu kỳ.'),
  B('**Hai mức (áp 03/12):** không bỏ cảnh báo nào. Mức **info** cho mọi cảnh báo; mức **critical** khi cảnh báo không thuộc phiên exec, hoặc container có cảnh báo phiên khác trong 5 s trước đó. Critical nghĩa là hoạt động còn tiếp diễn, không có nghĩa là có hại.'),
  B('**RCA:** mỗi cảnh báo thành một case; cây bằng chứng gồm process, file, mạng của container trong 30 s trước cảnh báo; nghi phạm xếp theo chương trình có sự kiện bất ngờ nhất (probe ghi tên chương trình của phiên exec), kèm cây rút gọn quanh nghi phạm đầu.'),
  B('**Không có phản ứng tự động:** vì binary vô hại và lệnh vận hành vẫn bị gắn cờ nhiều, hệ thống không tự cordon node hay xoá pod; người trực quyết định.'),
  CODE('`sentinel_pulse/ops/alert_bridge.py`, `sentinel_pulse/ops/levels.py`, `sentinel_pulse/ops/rca_view.py`, `sentinel_pulse/rca/service.py`, `sentinel_pulse/rca/ranking.py`, `sentinel_pulse/rca/focus.py`, `sentinel_pulse/rca/event_reader.py`; policy Tetragon: `sentinel_pulse/k8s/tetragon-rca-runtime-policy.yaml`.'),

  H2('2.5 Học và đánh giá'),
  ...figure('4-hoc-va-danh-gia.png', 'Quy trình học và đánh giá: offline trên dataset công khai, rồi live trên cụm.'),
  B('**Thứ tự đánh giá:** chọn trên LID-DS 2021 development và CB-DS → chấm LID-DS 2021 official → các lượt live trên cụm → LID-DS 2019. Mọi kỳ vọng và luật chọn được đăng ký trong protocol trước khi đọc số (`sentinel_pulse/protocol/`).'),
  B('**Một lượt live:** planner sinh lịch trial (CONFIG.json bất biến, băm mô hình, probe, fixture), launcher dựng probe, worker và bridge; tải normal theo hồ sơ giờ trong ngày; campaign chạy trial; phân tích theo protocol trên .234.'),
  B('**Một trial:** tấn công, control idle 15 s, một binary vô hại, một lệnh quản trị thật, tấn công bằng tool của image, một hành động của event-generator của Falco; thứ tự ngẫu nhiên.'),
  CODE('`sentinel_pulse/pipeline/plan_run.py`, `scripts/launch_run.sh`, `sentinel_pulse/pipeline/traffic.py`, `sentinel_pulse/pipeline/traffic_profile.py`, `sentinel_pulse/attack/campaign.py`, `sentinel_pulse/lidds/`, `scripts/analyze_live_run.sh`, `scripts/analysis/live_results.py`.'),
);

// ---------- 3. Kết quả ----------
add(H1('3. Kết quả cuối'),
  P('Mọi con số dưới đây lấy từ biên nhận trong `validation-evidence/` và khớp bản LaTeX của đồ án (`thesis/`), kiểm bằng `scripts/audit/headline_numbers.py`.'),
  H2('3.1 LID-DS 2021 và CB-DS'),
  ...T('Mô hình token trên LID-DS 2021 official (1.271 bản ghi tấn công, 7.938 bản ghi normal).', ['Chỉ số', 'Kỳ vọng', 'v5', 't3 (hệ thống cuối)'], [
    ['Recall', '≥ 95%', '97,40% (1.238/1.271)', '97,25% (1.236/1.271)'],
    ['Bản ghi normal bị báo nhầm', 'báo kèm', '0,33% (26/7.938)', '0,19% (15/7.938)'],
    ['Precision theo tỉ lệ của dataset', '≥ 95%', '97,9%', '98,8%'],
    ['Độ trễ p50 / p95', 'p95 ≤ 3 s', '0,39 s / 1,47 s', '0,40 s / 1,54 s'],
    ['Phát hiện trong 3 s', 'báo kèm', '1.234 (97,1%)', '1.233 (97,0%)'],
  ], [0.34, 0.16, 0.25, 0.25]),
  B('**13/15 kịch bản đạt 100%** với t3; ZipSlip 81/83; Juice-Shop 52/85 là chỗ yếu duy nhất. 28 trong 33 bản ghi Juice-Shop bị lọt không để lại dấu vết ở mọi tín hiệu đã thử (đường dẫn mới, mã lỗi mới, cỡ đọc ghi, chuỗi chưa thấy), nên trần của các tín hiệu đó là 1.243/1.271.'),
  B('**CB-DS:** 891/891, 3/1.410 bản ghi normal bị báo nhầm, ở cả v5 và t3.'),
  B('**Development:** t3 529/544, 5 báo nhầm, p95 1,57 s (v5: 530/544, 6, 1,52 s).'),
  B('**Đặt cạnh số đã công bố:** STIDE, kết quả duy nhất trên đủ 15 kịch bản của tác giả dataset, có tỉ lệ phát hiện trung bình theo kịch bản 0,59; tính cùng cách, mô hình token đạt 0,97.'),
  B('**Tỉ lệ nền:** với cùng recall và tỉ lệ báo nhầm, precision còn 83,9% khi tấn công chiếm 1% bản ghi và 34,0% khi chiếm 0,1%.'),
  CODE('`sentinel_pulse/lidds/recordings.py`, `sentinel_pulse/lidds/cbds.py`, `scripts/analysis/lidds_token_lm.py`, `scripts/analysis/lidds_token_crossfit.py`, `scripts/analysis/lidds_scoring.py`, `scripts/analysis/lidds_token_cache.py`.'),

  H2('3.2 LID-DS 2019'),
  P('LID-DS 2019 có 10 kịch bản, bản ghi, hệ điều hành và công cụ ghi khác LID-DS 2021. Cấu hình trước (v5) không đạt mức đăng ký trên bộ này; t3 được chọn trên 30% bản ghi development của LID-DS 2019 và đo trên 70% còn lại. Mọi mốc exploit của bộ này là số nguyên giây, nên kết quả tính với dung sai nhãn 1 s (quy tắc đặt sau lượt chấm đầu; trên LID-DS 2021, nơi nhãn chính xác, quy tắc này không thêm phát hiện nào).'),
  B('**t3:** 817/841 (97,15%), 25/5.395 bản ghi normal bị báo nhầm (0,46%), **p95 10,95 s, không đạt mức 3 s**. Không dung sai: 582/841.'),
  B('**Độ trễ** cao đến từ bốn kịch bản (Bruteforce 14,44 s, CVE-2014-0160 11,78 s, PHP 5,64 s, SQL injection 4,84 s). Cửa sổ đầu tiên có gram hay token chưa thấy sau mốc exploit đến ở p95 9,39 s, nên không bộ phát hiện nào dựa trên chuỗi chưa thấy đạt 3 s trên dữ liệu này.'),
  CODE('`sentinel_pulse/lidds/lidds2019.py`, `scripts/analysis/lidds2019_token.py`, `scripts/analysis/lidds2019_dev.py`.'),

  H2('3.3 Lựa chọn thiết kế nào mang kết quả'),
  B('**Cỡ đọc ghi lúc trả về mang nhiều thông tin nhất.** Chỉ 5 trong 39 syscall có hook là cần; trên official, tập 5 syscall cho cùng 1.238 phát hiện với 17 thay vì 26 báo nhầm. Thêm syscall khác không tăng phát hiện.'),
  B('**Quanh bộ tham số đang dùng kết quả phẳng.** Gumbel không đúng như một phân bố nhưng là quy tắc ngưỡng tốt nhất đã thử.'),
  B('**Nhánh tần suất không đáng thêm:** 530→530 trên development, 891→891 trên CB-DS, chỉ thêm báo nhầm.'),
  ...T('Mô hình so với luật đếm 4-gram chưa thấy, cùng quy trình và cùng ngân sách báo nhầm, development (544 bản ghi tấn công).', ['Ngân sách báo nhầm (bản ghi)', 'Mô hình', 'Luật đếm 4-gram'], [
    ['≤ 3', '472', 'không có điểm nào'], ['≤ 6', '530', '444'], ['≤ 12', '530', '488'], ['≤ 20', '530', '497'], ['≤ 34', '531', '526'],
  ], [0.4, 0.3, 0.3]),
  P('Ở báo nhầm thấp mô hình hơn rõ (86 bản ghi ở ngân sách 6), vì 53,4% bản ghi normal có ít nhất một 4-gram chưa thấy nên luật đếm phải đặt ngưỡng cao; mô hình chấm được **mức độ** lạ. Khi tấn công chỉ dùng chuỗi đã thấy (mô phỏng bỏ mọi sự kiện mới), cả hai đều 0/544.'),
  CODE('`scripts/analysis/lidds_token_alphabets.py`, `scripts/analysis/lidds_token_study.py`, `scripts/analysis/lidds_token_rate.py`.'),

  H2('3.4 Lượt live cuối theo giờ trong ngày'),
  P('`pulse-live-diurnal-final-1128` (28–30/11, 50 giờ, protocol `pulse-live-diurnal-final-v1` đăng ký trước): hệ thống cuối S1a + A6, fit ba ngày cộng capture “ngày sale” 8 giờ, tải theo sáu chế độ giờ trong ngày suốt lượt, campaign 945 trial.'),
  ...T('Lượt live cuối: các giả thuyết đã đăng ký.', ['Giả thuyết', 'Kỳ vọng', 'Kết quả'], [
    ['H0: tập chính (6, 12, 24 lần/s)', 'recall, precision ≥ 95%; control ≤ 5%; p95 ≤ 3 s', '311/311; precision 100%; control 0/311; p95 0,48 s'],
    ['H3: pha loãng 300 cặp syscall quen', '≥ 95%', '104/104'],
    ['H7: tốc độ 0,1 và 0,5 lần/s', '≥ 95% mỗi mức', '105/105 và 103/103'],
    ['H8: bật–tắt mỗi 10 s', '≥ 95%', '103/103'],
    ['H9: recall theo chế độ tải', '≥ 95% mỗi chế độ', '100% ở cả năm chế độ: night 100/100, peak 67/67, steady 60/60, recovery 43/43, toolmix 35/35'],
    ['H10: gánh theo chế độ', 'không chế độ nào > 3 lần mức gộp', 'gộp 0,350; cao nhất burst 0,72 (2,07 lần), peak 0,54'],
  ], [0.3, 0.3, 0.4]),
  B('**Cả sáu giả thuyết đạt.** Mọi tốc độ: 728/728 tấn công, control 0/728; event-generator 546/550; tấn công bằng tool của image 695/728 (95,5%).'),
  B('**Gánh cảnh báo** trên 12,8 giờ đuôi normal: 297 đợt trên 850,2 replica-giờ, **0,349 đợt/replica-giờ**. Chấm lại cùng cửa sổ: t3 cả cửa sổ cho 0,472 (sẽ trượt H10); thêm nhánh session còn 0,362; thêm A6 còn 0,350.'),
  B('**Đường tới người nhận:** bridge giao 5.615/5.615 đợt; p95 kernel → Alertmanager **0,75 s**.'),
  B('**Sức khoẻ lượt:** ba worker chạy đủ 180.000 s, không lỗi ghi map; 23,7 triệu cửa sổ được chấm; chấm lại offline 155.845 cửa sổ trial cho đúng điểm live.'),
  B('**Lặp lại qua năm lượt live** (24, 24, 26, 45, 50 giờ): mọi lượt đạt bốn kỳ vọng chính; lượt thứ tư (t3, 45 giờ) 296/296, p95 0,46 s, gánh 0,36.'),
  CODE('`scripts/analyze_live_run.sh`, `scripts/analysis/live_results.py`, `sentinel_pulse/pipeline/traffic_profile.py`; biên nhận `validation-evidence/results-20261201/pulse-live-diurnal-final-1128/`.'),

  H2('3.5 Process vô hại mới và các luật đã thử'),
  P('Mô hình trả lời câu hỏi “container có làm điều chưa từng thấy không”, nên một process mới vô hại vào qua `kubectl exec` gần như luôn bị gắn cờ: lượt cuối binary vô hại 728/728, lệnh vận hành 490/662 (lệnh định kỳ đã học giảm rõ: sleep 11/69, find 38/60; lệnh chưa học như head, printenv, whoami vẫn 100%). Cờ đến từ burst khởi chạy (dựng process, nạp thư viện) và từ chính vòng lặp của chương trình mới.'),
  ...T('Các cách tách tấn công khỏi process vô hại đã thử (không cách nào được đưa vào đường cảnh báo).', ['Cách', 'Kết quả', 'Quyết định'], [
    ['Gate theo mô hình gộp, hoặc bỏ qua 1–2 s sau execve', 'LID-DS 2021 development còn 315–509/544', 'loại'],
    ['Luật hạ cảnh báo khi chỉ có exec của tool thuộc image', 'lệnh quản trị 0, nhưng tấn công bằng tool của image cũng 0 (314/315 → 0/315)', 'loại'],
    ['Luật song song theo danh mục ý đồ', 'thêm 6/556 hành động; control 461/694, gánh 6,44', 'loại'],
    ['Luật audit `pods/exec` (offline)', 'thêm 9 trial; lệnh vận hành cho phép 77/141 → 1/141; binary vô hại không đổi', 'đạt tiêu chí, chưa đưa vào'],
    ['Chỉ chấm phần native (thẻ dòng dõi)', 'lệnh quản trị 0/662, binary vô hại 0/728, nhưng tấn công cũng 0/728', 'không dùng một mình'],
    ['Mô hình theo chương trình (B2, offline)', 'lệnh định kỳ 226 → 73/423, gánh 0,350 → 0,787', 'loại'],
  ], [0.32, 0.48, 0.2]),
  P('**Luật tên chương trình trong phiên exec, không cần mô hình** (`exec-rule-baseline-v1`, trên đúng trial của lượt cuối):'),
  ...T('Đường cảnh báo và ba luật exec, tập chính của lượt cuối.', ['Khoảng', 'Đường cảnh báo', 'E1 (theo workload)', 'E2 (chung cụm)', 'E0 (mọi phiên exec)'], [
    ['Tấn công', '311/311', '306/311', '306/311', '311/311'],
    ['Control idle', '0/311', '0/311', '0/311', '191/311'],
    ['Binary vô hại bị gắn cờ', '311/311', '310/311', '310/311', '311/311'],
    ['Lệnh quản trị bị gắn cờ', '209/282', '156/282', '117/282', '282/282'],
    ['Tấn công bằng tool của image', '298/311', '296/311', '296/311', '311/311'],
    ['Gánh (đợt/replica-giờ)', '0,349', '0', '0', '1,44'],
  ], [0.28, 0.18, 0.18, 0.18, 0.18]),
  P('Luật rất sát nhưng không đạt điều kiện đăng ký (recall kém 1,6 điểm, quá mức 1 điểm). Với tấn công vào qua exec, một tên chương trình lạ đã đủ ở hầu hết trial, nên recall trên cụm là bằng chứng yếu cho việc **cần** mô hình; bằng chứng chính cho mô hình là LID-DS, nơi exploit đi qua process của dịch vụ.'),
  CODE('`scripts/analysis/exec_rule_baseline.py`, `scripts/analysis/rule_e_benefit.py`, `scripts/analysis/rule_intent.py`, `scripts/analysis/b3_audit.py`, `scripts/analysis/native_stream.py`, `scripts/analysis/session_stream.py`.'),

  H2('3.6 Chi phí'),
  ...T('Chi phí của probe theo thao tác (khoảng giữa ba worker).', ['Thao tác', 'Không probe (ns)', 'Container được theo dõi: thêm (ns)', 'Container khác: thêm (ns)'], [
    ['getpid', '1.070–1.121', '407–447', '212–273'],
    ['read 4 KB', '1.534–1.564', '453–514', '214–312'],
    ['futex', '1.155–1.181', '470–535', '194–259'],
    ['open + close', '8.541–8.861', '1.774–2.077', '727–1.044'],
    ['mmap + munmap', '7.873–7.974', '1.217–1.548', '528–737'],
  ], [0.22, 0.24, 0.3, 0.24]),
  B('**Request của ứng dụng thật** (8 request/s, 12 vòng bật/tắt probe xen kẽ): p50 94,6 → 105,1 ms (+10,5 ms), p95 279,8 → 295,5 ms (+15,9 ms, +5,7%).'),
  B('**Worker:** 0,30–0,31 core mỗi node; chấm mỗi cửa sổ p50 0,17 s, p95 0,23 s (lượt thứ tư).'),
  B('**Map 4-gram:** không mất gram tới 300.000 syscall/s trên một cgroup; tải thật nặng nhất còn cách giới hạn khoảng 20 lần.'),
  CODE('`testbed/bench/syscall_bench.c`, `scripts/overhead_ab.sh`, `scripts/analysis/overhead_ab.py`, `scripts/app_overhead_ab.py`, `testbed/bench/gram_stress.c`, `scripts/map_capacity_test.py`.'),
  P('**Chi phí theo mức tải** (protocol `load-cost-v1`, 04/12): bật/tắt cả worker Pulse (probe, loader, worker chấm điểm, mô hình của lượt cuối) xen kẽ, 8 vòng 300 s mỗi trạng thái ở mỗi mức tải.'),
  ...T('Chi phí của cả worker Pulse theo mức tải (trung vị theo vòng; p95 thêm so với lúc tắt Pulse).', ['Mức tải', 'p95 /', 'p95 /api/products/', 'Worker (core mỗi node)', 'Chấm mỗi cửa sổ p95'], [
    ['8 request/s', '+0,8 ms (+8,1%)', '+50 ms (+13,5%)', '0,29–0,37', '0,25 s'],
    ['16 request/s', '+0,3 ms (+2,6%)', '+19 ms (+4,3%)', '0,30–0,37', '0,26 s'],
    ['24 request/s (bão hoà)', '+0,2 ms (+1,3%)', '+36 ms (+7,9%)', '0,32–0,39', '0,28 s'],
  ], [0.22, 0.18, 0.2, 0.2, 0.2]),
  B('**Không mức nào thêm dưới 5%** ở cả bốn endpoint. Ở 16 request/s mức tăng nhỏ và không tách được khỏi dao động giữa các vòng.'),
  B('**24 request/s bão hoà:** 2,4% request lỗi ngay cả khi tắt Pulse, do ứng dụng giới hạn tốc độ của `/api/products/`. Theo protocol mức này bị loại khỏi kết luận xu hướng, nên **chưa kết luận được chi phí có tăng theo tải**.'),
  B('**Thời gian chấm theo số sự kiện** (lượt cuối, 1.081.510 frame): p95 0,22 s ở 1/10 frame ít sự kiện nhất, 0,52 s ở 1/10 nhiều nhất, khoảng 100 ms mỗi 10.000 sự kiện; vẫn xa mức 3 s.'),
  CODE('`scripts/load_cost_run.sh`, `scripts/app_overhead_ab.py` (`--worker-unit`), `scripts/analysis/load_cost.py`; biên nhận `validation-evidence/results-20261204/load-cost/`.'),

  H2('3.7 Đường cảnh báo và RCA'),
  ...T('Đường tới người nhận và RCA qua các lượt.', ['Phép đo', 'Lượt thứ tư', 'Lượt cuối', 'Lượt kiểm `rca-stream-1203`'], [
    ['Đợt cảnh báo tới Alertmanager', '5.313/5.313', '5.615/5.615', '299/299'],
    ['p95 kernel → Alertmanager', '3,04 s (lỗi chỉ mục case, đã sửa)', '0,75 s', '–'],
    ['Tấn công có case riêng', '766/809', '846/935', '44/44'],
    ['Binary tấn công hạng 1 (xếp cũ)', '68,8%', '65,0%', '–'],
    ['Binary tấn công hạng 1, xếp theo chương trình, trong case có nó', '–', '780/780 (chọn trên lượt này)', '43/43'],
    ['Case peak và burst thiếu binary tấn công', '–', '54/145', '0/32'],
  ], [0.4, 0.2, 0.2, 0.2]),
  B('**Xếp theo chương trình của cảnh báo** (`rca-attribution-v1`): xác nhận trên lượt B3 269/270 so với 195/270 của cách xếp cũ; cây rút gọn còn trung vị 3 process thay vì 18, vẫn giữ process tấn công ở 269/272 case.'),
  B('**Lúc tải cao RCA mất bằng chứng:** vòng đệm sự kiện đầy và bộ đọc không theo kịp Tetragon (khoảng 5.900 sự kiện/s lúc burst). Bản sửa (pipe 1 MB, một process phân tích mỗi luồng, vòng đệm trong bộ nhớ) đưa số case thiếu binary tấn công từ 53/69 xuống 0/32, trễ luồng exec p95 0,12 s.'),
  B('**Hai mức cảnh báo** (xác nhận trên lượt B3): lệnh vận hành ở mức critical 46/279 (mọi cảnh báo 208/279), gánh critical 0,33 đợt/replica-giờ; tấn công fixture 313/313. Một điều kiện không đạt: với tấn công bằng tool của image, critical chậm hơn 1,02 s so với mức cho phép 1 s; chủ đồ án vẫn nhận.'),
  CODE('`sentinel_pulse/ops/alert_bridge.py`, `sentinel_pulse/ops/levels.py`, `sentinel_pulse/rca/ranking.py`, `sentinel_pulse/rca/focus.py`, `sentinel_pulse/rca/event_reader.py`, `sentinel_pulse/rca/service.py`; phân tích `scripts/analysis/bridge_delivery.py`, `rca_coverage.py`, `rca_attribution.py`, `rca_tree_quality.py`.'),

  H2('3.8 Tấn công chậm trong một process đang chạy (offline)'),
  P('Mọi trial trên cụm bắt đầu bằng một lần exec, nên tấn công trải chậm trong process có sẵn chỉ được mô phỏng trên LID-DS 2021 development, giữ nguyên t3 và ngưỡng (`slow-attack-v1`).'),
  ...T('t3 trước tấn công trải chậm, development (544 bản ghi tấn công).', ['Cách tấn công', 'Tấn công bị bắt', 'Đối chứng bị báo'], [
    ['Bản ghi gốc', '529 (97,2%)', '5 bản ghi'],
    ['1 gram của tấn công mỗi cửa sổ 0,5 s', '5,5%', '0,00%'],
    ['2 gram mỗi cửa sổ', '34,9%', '0,02%'],
    ['3 gram mỗi cửa sổ', '47,9%', '0,04%'],
    ['Chèn từng thao tác vào chỗ ngẫu nhiên của thread bình thường', '19,8%', '0,60%'],
    ['Như trên, kẻ tấn công biết mô hình', '0,0%', '0,00%'],
  ], [0.56, 0.22, 0.22]),
  P('**Thống kê cộng dồn 30 s** (offline, chưa có trong hệ thống): một thao tác mỗi 2 s bị bắt 84,4% (t3: 2,5%), nhưng kẻ tấn công biết mô hình và đợi 10 s giữa hai thao tác vẫn gần như không bị thấy (0,9%). Cái giá: báo nhầm development 5 → 10 bản ghi, thêm 0,055 đợt/replica-giờ trên đuôi normal của lượt cuối. Hai biến thể đếm theo cửa sổ (đo xong 04/12): window-K5 thêm riêng 65 đợt trên cùng đuôi normal, nhiều hơn 47 của cách đếm hiện tại, nên không thay nó; window-K10 thêm riêng 41 đợt nhưng bắt tấn công chậm kém hơn (mỗi 2 s: 76,3%).'),
  CODE('`scripts/analysis/lidds_slow_attack.py`, `scripts/analysis/lidds_slow_defence.py`, `scripts/analysis/lidds_slow_units.py`, `scripts/analysis/slow_units_burden.py`; biên nhận `validation-evidence/results-20261203/slow-attack/`.'),
);

// ---------- 4. Giới hạn ----------
add(H1('4. Giới hạn'),
  B('**Mới lạ không phải ác ý:** binary vô hại và lệnh chưa học gần như luôn bị gắn cờ; chưa có cách tách nào giữ được kết quả dataset.'),
  B('**Gánh cảnh báo** 0,35 đợt/replica-giờ, khoảng 3,5 lần ngân sách 0,1; khoảng 23 đợt mỗi giờ trên khoảng 66 replica. Vì vậy không thể để ML tự cordon node hay xoá pod.'),
  B('**Tấn công chỉ dùng chuỗi quen** hoặc trải chậm trong process có sẵn: mô hình gần như mù; phòng thủ cộng dồn mới ở mức offline.'),
  B('**LID-DS 2019:** đạt recall nhưng không đạt độ trễ; phần 70% không phải dữ liệu chưa từng được chấm (cấu hình trước đã chấm nó).'),
  B('**Phạm vi campaign trên cụm:** mọi tấn công vào qua `kubectl exec`; không có exploit thật vào process của dịch vụ trên cụm (không triển khai image có lỗ hổng); một ứng dụng (AIMS).'),
  B('**Map 4-gram đầy** khi một cgroup vượt khoảng 400.000 syscall/s: gram bị bỏ mà worker không biết, là một đường né.'),
);

// ---------- 5. Việc tiếp theo ----------
add(H1('5. Việc tiếp theo'),
  ...T('Việc tiếp theo và trạng thái.', ['Việc', 'Trạng thái'], [
    ['Đo gánh trên cụm của hai biến thể thống kê cộng dồn (window-K5, window-K10) trên đuôi normal của lượt cuối', 'xong 04/12: window-K5 thêm riêng 65 đợt > 47, không thay cách đếm hiện tại; thống kê cộng dồn vẫn chỉ offline'],
    ['Chi phí theo mức tải (đường cong chi phí của Pulse)', 'xong 04/12: không mức nào thêm dưới 5%; 24 request/s bão hoà nên chưa kết luận xu hướng; worker khoảng 1/3 core mỗi node'],
    ['Một ứng dụng thứ hai trên cụm (độ tổng quát)', 'đã duyệt, làm sau'],
    ['Baseline STIDE, mô hình học sâu (LSTM, autoencoder) trên LID-DS, cùng cách chia và cách chấm', 'tạm dừng, chờ chủ đồ án mở lại'],
    ['So sánh với Falco trên cùng trial', 'tạm dừng, chờ chủ đồ án mở lại'],
    ['Đọc lại toàn bộ đồ án, chủ đồ án điền thông tin cá nhân, khoá code', 'chờ chủ đồ án'],
    ['Cập nhật paper USENIX Security ’27 (LID-DS 2019 chỉ t3) và artifact ẩn danh; mốc: đăng ký 19/01/2027, nộp bài 26/01/2027, artifact 29/01/2027', 'chờ chủ đồ án nhắc'],
  ], [0.6, 0.4]),
  P('**Hướng phát triển sau đồ án:** đếm hành vi theo đời process trong kernel để tách pha khởi động; uprobe eBPF ở tầng ứng dụng cho tấn công không đổi hành vi hệ thống (như SQL injection của Juice-Shop); học lại định kỳ chỉ từ normal đã xác nhận; tách lệnh của exec probe khỏi phiên người vận hành; probe gọn hơn chỉ giữ chi tiết cho 5 syscall; đánh giá chất lượng case RCA với người điều tra.'),
);

const doc = new Document({
  creator: 'tndat', title: 'Báo cáo đồ án 04/12/2026',
  styles: {
    default: { document: { run: { font: FONT, size: 24 } } },
    paragraphStyles: [
      { id: 'Heading1', name: 'Heading 1', basedOn: 'Normal', next: 'Normal', quickFormat: true, run: { size: 30, bold: true, font: FONT, color: '1F3864' }, paragraph: { spacing: { before: 360, after: 180 }, outlineLevel: 0 } },
      { id: 'Heading2', name: 'Heading 2', basedOn: 'Normal', next: 'Normal', quickFormat: true, run: { size: 26, bold: true, font: FONT, color: '2F5496' }, paragraph: { spacing: { before: 240, after: 120 }, outlineLevel: 1 } },
    ],
  },
  numbering: { config: [{ reference: 'bul', levels: [
    { level: 0, format: LevelFormat.BULLET, text: '•', alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 540, hanging: 270 } } } },
    { level: 1, format: LevelFormat.BULLET, text: '–', alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 1080, hanging: 270 } } } },
  ] }] },
  features: { updateFields: true },
  sections: [{
    properties: { page: { size: { width: 11906, height: 16838 }, margin: { top: 1134, bottom: 1134, left: 1134, right: 1134 } } },
    footers: { default: new Footer({ children: [new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ children: [PageNumber.CURRENT], size: 20 })] })] }) },
    children: body,
  }],
});
Packer.toBuffer(doc).then((b) => { fs.writeFileSync(OUT, b); console.log('wrote', OUT, b.length); });
