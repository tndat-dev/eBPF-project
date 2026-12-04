// Slide họp 04/12/2026: kiến trúc, kết quả cuối, việc tiếp theo.
// Chạy: NODE_PATH=$(npm root -g) node docs/meetings/2026-12-04/build_slides.js
// Số liệu lấy từ thesis/ (khớp biên nhận); không CI, không biểu đồ số liệu.
const fs = require('fs');
const path = require('path');
const pptxgen = require('pptxgenjs');

const ROOT = path.resolve(__dirname, '../../..');
const FIG = (f) => path.join(ROOT, 'docs/architecture/export', f);
const OUT = path.join(ROOT, 'docs/Slide-runtime_security(04_12).pptx');
const APPLY_THEME = '/home/tndat/.claude/skills/synced/bf567607-db74-4560-b1c7-75af4017cd0f_66ff72cf-4a8b-40b0-95ec-165f21e60ecf/pptx/scripts/apply_theme.js';

const THEME = {
  name: 'Sentinel Pulse', headFontFace: 'Calibri', bodyFontFace: 'Calibri',
  colors: { dk1: '000000', lt1: 'FFFFFF', dk2: '000000', lt2: 'FFFFFF', accent1: '000000', accent2: '000000', accent3: '000000', accent4: '000000', accent5: '000000', accent6: '000000', hlink: '000000', folHlink: '000000' },  // đen trắng (chủ đồ án 04/12)
};
const HEX = THEME.colors;

const pres = new pptxgen();
pres.layout = 'LAYOUT_WIDE'; // 13.33 x 7.5
pres.title = 'Sentinel Pulse — họp 04/12/2026';
pres.theme = { headFontFace: THEME.headFontFace, bodyFontFace: THEME.bodyFontFace };
const C = pres.SchemeColor;

pres.defineSlideMaster({
  title: 'TITLE', background: { color: HEX.lt1 },
  objects: [
    { placeholder: { options: { name: 'title', type: 'title', x: 0.8, y: 2.0, w: 11.7, h: 1.9, fontSize: 36, bold: true, color: C.text1, valign: 'bottom' }, text: '' } },
    { placeholder: { options: { name: 'body', type: 'body', x: 0.8, y: 4.1, w: 11.7, h: 1.6, fontSize: 18, color: C.text1, valign: 'top' }, text: '' } },
  ],
});
pres.defineSlideMaster({
  title: 'SECTION', background: { color: HEX.lt1 },
  objects: [
    { placeholder: { options: { name: 'title', type: 'title', x: 0.8, y: 2.6, w: 11.7, h: 1.2, fontSize: 40, bold: true, color: C.text1 }, text: '' } },
    { placeholder: { options: { name: 'body', type: 'body', x: 0.8, y: 3.9, w: 11.7, h: 1.2, fontSize: 18, color: C.text1 }, text: '' } },
  ],
});
pres.defineSlideMaster({
  title: 'CONTENT', background: { color: HEX.lt1 },
  objects: [
    { placeholder: { options: { name: 'title', type: 'title', x: 0.5, y: 0.12, w: 12.3, h: 0.72, fontSize: 26, bold: true, color: C.text2, valign: 'middle' }, text: '' } },
    { text: { text: 'Sentinel Pulse · họp 04/12/2026', options: { x: 0.5, y: 7.1, w: 6, h: 0.3, fontSize: 10, color: HEX.accent5 } } },
  ],
  slideNumber: { x: 12.3, y: 7.1, w: 0.6, h: 0.3, fontSize: 10, color: HEX.accent5 },
});

let section = '';
function slide(master, title) {
  const s = pres.addSlide({ masterName: master, sectionTitle: section });
  s.addText(title, { placeholder: 'title' });
  return s;
}
function sec(title, sub) {
  section = title; pres.addSection({ title });
  const s = slide('SECTION', title);
  if (sub) s.addText(sub, { placeholder: 'body' });
}
// Dòng code ở cuối slide (mỗi phần phải chỉ ra file code).
function code(s, text, y = 6.55) {
  s.addText([{ text: 'Code: ', options: { bold: true } }, { text }], { x: 0.5, y, w: 12.3, h: 0.5, fontSize: 11, fontFace: 'Consolas', color: HEX.accent5, isTextBox: true, valign: 'top', objectName: 'code-line' });
}
// Bullet: chuỗi, hoặc [chuỗi đậm, phần còn lại].
function bullets(s, items, opt = {}) {
  const arr = [];
  items.forEach((it, i) => {
    const last = i === items.length - 1;
    const lvl = typeof it === 'object' && it.sub ? 1 : 0;
    const v = typeof it === 'object' && it.sub ? it.sub : it;
    const base = { bullet: lvl ? { indent: 18 } : true, indentLevel: lvl, paraSpaceAfter: 6, fontSize: opt.fontSize || (lvl ? 15 : 17) };
    if (Array.isArray(v)) {
      arr.push({ text: v[0], options: { ...base, bold: true, color: HEX.dk2 } });
      arr.push({ text: v[1], options: { breakLine: !last } });
    } else arr.push({ text: v, options: { ...base, breakLine: !last } });
  });
  s.addText(arr, { x: opt.x ?? 0.5, y: opt.y ?? 1.15, w: opt.w ?? 12.3, h: opt.h ?? 5.3, valign: 'top', color: HEX.dk1, isTextBox: true, objectName: 'bullets' });
}
function table(s, head, rows, opt = {}) {
  const fs_ = opt.fontSize || 13;
  const H = head.map((t) => ({ text: t, options: { bold: true, color: HEX.dk1, fontSize: fs_ } }));
  const R = rows.map((r) => r.map((t, j) => ({ text: String(t), options: { fontSize: fs_, color: HEX.dk1, bold: opt.boldFirst && j === 0 } })));
  s.addTable([H, ...R], { x: opt.x ?? 0.5, y: opt.y ?? 1.15, w: opt.w ?? 12.3, colW: opt.colW, border: { type: 'solid', pt: 0.75, color: HEX.dk1 }, valign: 'middle', margin: 0.05, objectName: 'table' });
}
function image(s, file, box) {
  const buf = fs.readFileSync(FIG(file));
  const w = buf.readUInt32BE(16); const h = buf.readUInt32BE(20);
  let W = box.w; let Hh = W * h / w;
  if (Hh > box.h) { Hh = box.h; W = Hh * w / h; }
  s.addImage({ path: FIG(file), x: box.x + (box.w - W) / 2, y: box.y, w: W, h: Hh, altText: box.alt, objectName: file });
}
function stat(s, x, y, big, label, color) {
  s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y, w: 2.85, h: 1.7, rectRadius: 0.12, fill: { color: HEX.lt1 }, line: { color: color, width: 1 }, objectName: 'stat-card' });
  s.addText(big, { x, y: y + 0.12, w: 2.85, h: 0.85, fontSize: 32, bold: true, color, align: 'center', isTextBox: true });
  s.addText(label, { x: x + 0.1, y: y + 0.95, w: 2.65, h: 0.7, fontSize: 12, color: HEX.dk1, align: 'center', valign: 'top', isTextBox: true });
}

// ---------- Mở đầu ----------
section = 'Mở đầu'; pres.addSection({ title: section });
{
  const s = slide('TITLE', 'Sentinel Pulse: phát hiện bất thường runtime trên Kubernetes bằng mô hình ngôn ngữ trên token syscall');
  s.addText('Kiến trúc hệ thống · kết quả cuối cùng · việc tiếp theo\nBáo cáo đồ án, buổi họp 04/12/2026', { placeholder: 'body' });
}
{
  const s = slide('CONTENT', 'Kết quả chính của hệ thống cuối (t3, S1a + A6)');
  stat(s, 0.5, 1.2, '97,25%', 'LID-DS 2021 official: recall, 0,19% bản ghi normal báo nhầm', HEX.accent1);
  stat(s, 3.65, 1.2, '311/311', 'lượt live cuối 50 giờ, tập chính; control idle 0/311', HEX.accent2);
  stat(s, 6.8, 1.2, '0,48 s', 'p95 kernel → cuối cửa sổ báo; 0,75 s tới Alertmanager', HEX.accent3);
  stat(s, 9.95, 1.2, '0,35', 'đợt cảnh báo/replica-giờ trên normal (ngân sách 0,1)', HEX.accent4);
  bullets(s, [
    ['Mạnh: ', 'exploit thật trên dataset công khai ở báo nhầm thấp; chạy liên tục trên cụm thật, dưới 1 giây tới người nhận.'],
    ['Cũng đạt: ', 'CB-DS 891/891; mọi tốc độ 0,1–24 lần/s 728/728; pha loãng, bật–tắt, năm chế độ tải đều 100%.'],
    ['Yếu còn mở: ', 'mô hình phát hiện sự mới lạ, không phải ác ý: binary vô hại 728/728, lệnh vận hành 490/662; gánh còn khoảng 3,5 lần ngân sách.'],
    ['LID-DS 2019: ', '97,15% trên 70% ngoài development (dung sai nhãn 1 s) nhưng p95 10,95 s, không đạt 3 s.'],
  ], { y: 3.15, h: 3.3 });
}

// ---------- Kiến trúc ----------
sec('Kiến trúc hệ thống', 'probe eBPF → loader → worker và mô hình token → bridge → Alertmanager → RCA');
{
  const s = slide('CONTENT', 'Kiến trúc tổng thể');
  image(s, '1-tong-quan.png', { x: 0.4, y: 1.05, w: 12.5, h: 5.95, alt: 'Kiến trúc tổng thể của Sentinel Pulse' });
}
{
  const s = slide('CONTENT', 'Đường dữ liệu và nơi chạy');
  table(s, ['Thành phần', 'Làm gì', 'Chạy ở đâu', 'Code'], [
    ['Probe eBPF', 'dựng token 32 bit, đếm 4-gram theo thread, cgroup, cửa sổ 0,5 s', 'kernel mỗi worker', 'sentinel_pulse/ebpf/pulse_counter.bpf.c, pulse_tokens.bpf.h'],
    ['Loader', 'kiểm SHA-256, nạp allow-list cgroup, đọc map mỗi 0,5 s', 'mỗi worker', 'sentinel_pulse/ebpf/pulse_counter_loader.c'],
    ['Resolver', 'pod → container → cgroup → workload', 'mỗi worker', 'sentinel_pulse/collector/cgroup_resolver.py'],
    ['Worker', 'chấm mỗi cửa sổ, ghi decision (đĩa local, NFS)', 'mỗi worker', 'sentinel_pulse/pipeline/live_worker.py, collector/token_capture.py'],
    ['Mô hình token', '4-gram Witten–Bell, điểm t3, ngưỡng Gumbel', 'trong worker', 'sentinel_pulse/detector/token_model.py'],
    ['Alert bridge', 'gom đợt, hai mức info/critical, đẩy Alertmanager', 'k8s-master .234', 'sentinel_pulse/ops/alert_bridge.py, ops/levels.py'],
    ['RCA', 'cây bằng chứng từ Tetragon, xếp nghi phạm', 'k8s-master .234', 'sentinel_pulse/rca/service.py, ranking.py, focus.py'],
  ], { colW: [1.6, 4.4, 1.7, 4.6], fontSize: 13, boldFirst: true });
  s.addText('Cụm: 6 VM trên ESXi (3 master, 3 worker 24 core), Ubuntu 24.04, kernel 6.8, Kubernetes v1.34, Cilium, Istio ambient; ứng dụng AIMS 21 workload, khoảng 80 pod.', { x: 0.5, y: 6.0, w: 12.3, h: 0.6, fontSize: 14, color: HEX.dk1, isTextBox: true });
}
{
  const s = slide('CONTENT', 'Probe eBPF trong kernel');
  image(s, '2-probe-ebpf.png', { x: 0.4, y: 1.05, w: 8.1, h: 5.4, alt: 'Probe eBPF' });
  bullets(s, [
    ['Ba điểm móc: ', 'sys_enter, fexit seccomp, sys_exit; fork gắn thẻ native/session.'],
    ['Token 32 bit: ', 'tên syscall + mã lỗi, hoặc chế độ mở + thư mục đầu, hoặc cỡ đọc ghi (log2).'],
    ['4-gram theo thread ', 'trong map 262.144 mục, theo cgroup, cửa sổ 0,5 s.'],
    ['Chỉ cgroup trong allow-list ', 'được theo dõi; một token mỗi syscall, kiểm bằng proof theo kernel.'],
  ], { x: 8.6, y: 1.15, w: 4.3, h: 5.3, fontSize: 15 });
  code(s, 'sentinel_pulse/ebpf/pulse_counter.bpf.c, pulse_tokens.bpf.h, pulse_token_ids.h, pulse_counter_loader.c, Makefile (make tokens)');
}
{
  const s = slide('CONTENT', 'Mô hình token: sáu bước, giống hệt trên dataset và trên cụm');
  image(s, '3-worker-mo-hinh-token.png', { x: 0.4, y: 1.05, w: 7.2, h: 5.4, alt: 'Worker và mô hình token' });
  bullets(s, [
    ['Token → chuỗi: ', '4-gram theo thread.'],
    ['Chuỗi → xác suất: ', 'mô hình 4-gram của workload, làm mượt Witten–Bell; bất ngờ = −log p.'],
    ['Điểm cửa sổ (t3): ', 'trung bình 3 độ bất ngờ lớn nhất trong 0,5 s.'],
    ['Ngưỡng: ', 'Gumbel trên cực đại của điểm giữ ra (cross-fit 5 fold), bỏ 0,5%, α′ 0,0003; chỉ normal.'],
    ['Quyết định: ', 'một cửa sổ vượt ngưỡng là báo.'],
    ['S1a + A6 (trên cụm): ', 'phần native chấm bằng mô hình workload, phần session bằng mô hình session gộp; A6 hạ α′ của workload ồn.'],
  ], { x: 7.7, y: 1.15, w: 5.2, h: 5.3, fontSize: 14 });
  code(s, 'sentinel_pulse/detector/token_model.py, collector/token_capture.py, pipeline/live_worker.py; học: scripts/analysis/token_branch_fit.py');
}
{
  const s = slide('CONTENT', 'Đường cảnh báo, hai mức và RCA');
  bullets(s, [
    ['Bridge: ', 'đọc bám luồng decision local của từng worker, gom cửa sổ báo cùng container thành một đợt (đóng khi im 3 s), đẩy thẳng Alertmanager API v2; đợt lỗi giữ trên đĩa, thử lại tới 1 giờ.'],
    ['Hai mức (áp 03/12), không bỏ cảnh báo nào: ', 'info cho mọi cảnh báo; critical khi cảnh báo không thuộc phiên exec, hoặc container có cảnh báo phiên khác trong 5 s trước. Critical = hoạt động còn tiếp diễn, không có nghĩa là có hại.'],
    ['RCA: ', 'mỗi cảnh báo một case; cây bằng chứng process, file, mạng trong 30 s trước cảnh báo từ Tetragon; nghi phạm xếp theo chương trình có sự kiện bất ngờ nhất; cây rút gọn quanh nghi phạm đầu.'],
    ['Không phản ứng tự động: ', 'binary vô hại và lệnh vận hành vẫn bị gắn cờ nhiều, nên ML không tự cordon node hay xoá pod; người trực quyết định.'],
  ]);
  code(s, 'sentinel_pulse/ops/alert_bridge.py, ops/levels.py, ops/rca_view.py, rca/service.py, rca/ranking.py, rca/focus.py, rca/event_reader.py');
}
{
  const s = slide('CONTENT', 'Học và đánh giá');
  image(s, '4-hoc-va-danh-gia.png', { x: 0.4, y: 1.05, w: 7.6, h: 5.4, alt: 'Học và đánh giá' });
  bullets(s, [
    ['Thứ tự: ', 'chọn trên LID-DS 2021 development + CB-DS → official → live trên cụm → LID-DS 2019.'],
    ['Đăng ký trước: ', 'mọi kỳ vọng và luật chọn nằm trong protocol trước khi đọc số.'],
    ['Một trial: ', 'tấn công, control idle, binary vô hại, lệnh quản trị thật, tool của image, event-generator; thứ tự ngẫu nhiên.'],
    ['Tải normal ', 'theo sáu chế độ giờ trong ngày (night, steady, toolmix, peak, burst, recovery).'],
  ], { x: 8.1, y: 1.15, w: 4.8, h: 5.3, fontSize: 15 });
  code(s, 'sentinel_pulse/pipeline/plan_run.py, traffic_profile.py, attack/campaign.py, sentinel_pulse/lidds/, scripts/launch_run.sh, scripts/analyze_live_run.sh');
}

// ---------- Kết quả ----------
sec('Kết quả cuối', 'dataset công khai · lượt live cuối · process vô hại · chi phí · cảnh báo và RCA · tấn công chậm');
{
  const s = slide('CONTENT', 'LID-DS 2021 official và CB-DS');
  table(s, ['Chỉ số', 'Kỳ vọng', 'v5', 't3 (hệ thống cuối)'], [
    ['Recall', '≥ 95%', '97,40% (1.238/1.271)', '97,25% (1.236/1.271)'],
    ['Bản ghi normal bị báo nhầm', 'báo kèm', '0,33% (26/7.938)', '0,19% (15/7.938)'],
    ['Precision theo tỉ lệ dataset', '≥ 95%', '97,9%', '98,8%'],
    ['Độ trễ p50 / p95', 'p95 ≤ 3 s', '0,39 / 1,47 s', '0,40 / 1,54 s'],
    ['CB-DS (9 kịch bản thoát container)', '891/891', '891/891, 3/1.410', '891/891, 3/1.410'],
  ], { colW: [3.6, 2.0, 3.35, 3.35], fontSize: 15, boldFirst: true });
  bullets(s, [
    ['13/15 kịch bản 100%; ', 'ZipSlip 81/83; Juice-Shop 52/85 là chỗ yếu duy nhất (28/33 bản ghi lọt không để lại dấu vết ở mọi tín hiệu đã thử).'],
    ['So với số đã công bố: ', 'STIDE trên đủ 15 kịch bản đạt tỉ lệ phát hiện trung bình 0,59; mô hình token 0,97.'],
    ['Tỉ lệ nền: ', 'cùng recall và báo nhầm, precision còn 83,9% khi tấn công chiếm 1% và 34,0% khi chiếm 0,1%.'],
  ], { y: 4.15, h: 2.3, fontSize: 15 });
  code(s, 'sentinel_pulse/lidds/recordings.py, lidds/cbds.py, scripts/analysis/lidds_token_lm.py, lidds_token_crossfit.py, lidds_scoring.py');
}
{
  const s = slide('CONTENT', 'LID-DS 2019: bộ dữ liệu thứ hai');
  bullets(s, [
    ['Bối cảnh: ', '10 kịch bản, bản ghi, hệ điều hành và công cụ ghi khác LID-DS 2021. Cấu hình v5 không đạt mức đăng ký; t3 được chọn trên 30% bản ghi development của bộ này.'],
    ['Kết quả t3 trên 70% còn lại (dung sai nhãn 1 s): ', '817/841 (97,15%), báo nhầm 25/5.395 (0,46%), p95 10,95 s, không đạt mức 3 s. Không dung sai: 582/841.'],
    ['Vì sao chậm: ', 'Bruteforce 14,44 s, CVE-2014-0160 11,78 s, PHP 5,64 s, SQL injection 4,84 s. Cửa sổ đầu tiên có chuỗi chưa thấy đến ở p95 9,39 s, nên không bộ phát hiện dựa trên chuỗi chưa thấy nào đạt 3 s trên dữ liệu này.'],
    ['Giới hạn: ', 'phần 70% không phải dữ liệu chưa từng được chấm (cấu hình trước đã chấm nó).'],
  ]);
  code(s, 'sentinel_pulse/lidds/lidds2019.py, scripts/analysis/lidds2019_token.py, scripts/analysis/lidds2019_dev.py');
}
{
  const s = slide('CONTENT', 'Lựa chọn thiết kế nào mang kết quả');
  table(s, ['Ngân sách báo nhầm', 'Mô hình', 'Luật đếm 4-gram chưa thấy'], [
    ['≤ 3 bản ghi', '472', 'không có điểm nào'], ['≤ 6', '530', '444'], ['≤ 12', '530', '488'], ['≤ 20', '530', '497'], ['≤ 34', '531', '526'],
  ], { x: 0.5, w: 5.6, colW: [1.9, 1.4, 2.3], fontSize: 14 });
  s.addText('Development, 544 bản ghi tấn công, cùng quy trình', { x: 0.5, y: 4.0, w: 5.6, h: 0.4, fontSize: 12, italic: true, color: HEX.accent5, isTextBox: true });
  bullets(s, [
    ['Cỡ đọc ghi lúc trả về ', 'mang nhiều nhất; chỉ 5/39 syscall là cần: official cùng 1.238 phát hiện với 17 thay vì 26 báo nhầm.'],
    ['Mô hình hơn luật ', 'ở báo nhầm thấp (86 bản ghi ở ngân sách 6): nó chấm được mức độ lạ.'],
    ['Cả hai đều mù ', 'với tấn công chỉ dùng chuỗi đã thấy (0/544).'],
    ['Nhánh tần suất: ', '530→530, 891→891, chỉ thêm báo nhầm → không nhận.'],
    ['Quanh bộ tham số: ', 'kết quả phẳng; Gumbel là quy tắc ngưỡng tốt nhất đã thử.'],
  ], { x: 6.4, y: 1.15, w: 6.5, h: 5.3, fontSize: 15 });
  code(s, 'scripts/analysis/lidds_token_alphabets.py, lidds_token_study.py, lidds_token_rate.py');
}
{
  const s = slide('CONTENT', 'Lượt live cuối: pulse-live-diurnal-final-1128 (50 giờ)');
  table(s, ['Giả thuyết', 'Kỳ vọng', 'Kết quả'], [
    ['H0: tập chính 6/12/24 lần/s', 'recall, precision ≥ 95%; control ≤ 5%; p95 ≤ 3 s', '311/311; 100%; 0/311; 0,48 s'],
    ['H3: pha loãng 300 cặp syscall quen', '≥ 95%', '104/104'],
    ['H7: tốc độ 0,1 và 0,5 lần/s', '≥ 95% mỗi mức', '105/105 và 103/103'],
    ['H8: bật–tắt mỗi 10 s', '≥ 95%', '103/103'],
    ['H9: recall theo chế độ tải', '≥ 95% mỗi chế độ', '100% ở cả năm chế độ (night, peak, steady, recovery, toolmix)'],
    ['H10: gánh theo chế độ', '≤ 3 lần mức gộp', 'gộp 0,350; burst 0,72 (2,07 lần), peak 0,54'],
  ], { colW: [3.6, 3.7, 5.0], fontSize: 14, boldFirst: true });
  bullets(s, [
    ['Cả sáu giả thuyết đạt. ', 'Mọi tốc độ 728/728, control 0/728; event-generator 546/550; tool của image 695/728.'],
    ['Gánh 0,349 đợt/replica-giờ ', '(297 đợt / 850,2 replica-giờ đuôi normal); t3 cả cửa sổ sẽ là 0,472, session gộp hạ còn 0,362, A6 còn 0,350.'],
  ], { y: 4.75, h: 1.7, fontSize: 15 });
  code(s, 'scripts/analyze_live_run.sh, scripts/analysis/live_results.py; biên nhận validation-evidence/results-20261201/pulse-live-diurnal-final-1128/');
}
{
  const s = slide('CONTENT', 'Năm lượt live: kết quả lặp lại');
  table(s, ['Lượt', 'Giờ', 'Hệ thống', 'Tập chính', 'p95 tới cuối cửa sổ báo', 'Gánh (đợt/replica-giờ)'], [
    ['Thứ tư (1119)', '45', 't3', '296/296', '0,46 s', '0,36'],
    ['Cuối (1128, tải theo giờ)', '50', 't3 + S1a + A6', '311/311', '0,48 s', '0,35'],
  ], { colW: [2.8, 0.9, 2.3, 1.8, 2.4, 2.1], fontSize: 15, boldFirst: true });
  bullets(s, [
    ['Ba lượt trước (24, 24, 26 giờ, cấu hình v5 và trước đó): ', 'mọi lượt đạt bốn kỳ vọng chính (recall, precision, control, p95); lượt thứ hai 314/314, lượt thứ ba (học lại sau khi đổi cụm) 315/315.'],
    ['Sức khoẻ lượt cuối: ', 'ba worker đủ 180.000 s, không lỗi ghi map, 23,7 triệu cửa sổ được chấm; chấm lại offline 155.845 cửa sổ trial cho đúng điểm live.'],
    ['Đường tới người nhận: ', 'bridge giao 5.615/5.615 đợt; p95 kernel → Alertmanager 0,75 s.'],
  ], { y: 2.6, h: 3.8 });
  code(s, 'scripts/analysis/live_results.py, scripts/analysis/bridge_delivery.py, scripts/analysis/alert_delivery_latency.py');
}
{
  const s = slide('CONTENT', 'Process vô hại mới: điểm yếu còn mở');
  table(s, ['Cách đã thử', 'Kết quả', 'Quyết định'], [
    ['Gate mô hình gộp / bỏ qua 1–2 s sau execve', 'LID-DS development còn 315–509/544', 'loại'],
    ['Hạ cảnh báo khi chỉ có exec tool của image', 'lệnh quản trị 0, nhưng tấn công bằng tool của image 314/315 → 0/315', 'loại'],
    ['Luật song song theo danh mục ý đồ', 'control 461/694, gánh 6,44', 'loại'],
    ['Luật audit pods/exec (offline)', 'lệnh vận hành 77/141 → 1/141; binary vô hại không đổi', 'đạt, chưa đưa vào'],
    ['Chỉ chấm phần native', 'lệnh 0/662, binary 0/728, nhưng tấn công 0/728', 'không dùng một mình'],
    ['Mô hình theo chương trình (offline)', 'lệnh định kỳ 226 → 73/423, gánh 0,350 → 0,787', 'loại'],
  ], { colW: [4.3, 5.6, 2.4], fontSize: 13 });
  bullets(s, [
    ['Lượt cuối: ', 'binary vô hại 728/728, lệnh vận hành 490/662; lệnh định kỳ đã học giảm rõ (sleep 11/69, find 38/60), lệnh chưa học vẫn 100%.'],
    ['Nguyên nhân: ', 'burst khởi chạy (dựng process, nạp thư viện) và vòng lặp của chương trình mới; mô hình hỏi "có điều chưa từng thấy không".'],
  ], { y: 4.6, h: 1.9, fontSize: 15 });
  code(s, 'scripts/analysis/rule_e_benefit.py, rule_intent.py, b3_audit.py, session_stream.py, native_stream.py');
}
{
  const s = slide('CONTENT', 'Luật tên chương trình trong phiên exec, không cần mô hình');
  table(s, ['Lượt cuối, tập chính', 'Đường cảnh báo', 'E1 theo workload', 'E2 chung cụm', 'E0 mọi phiên exec'], [
    ['Tấn công', '311/311', '306/311', '306/311', '311/311'],
    ['Control idle', '0/311', '0/311', '0/311', '191/311'],
    ['Binary vô hại bị gắn cờ', '311/311', '310/311', '310/311', '311/311'],
    ['Lệnh quản trị bị gắn cờ', '209/282', '156/282', '117/282', '282/282'],
    ['Tấn công bằng tool của image', '298/311', '296/311', '296/311', '311/311'],
    ['Gánh (đợt/replica-giờ)', '0,349', '0', '0', '1,44'],
  ], { colW: [3.5, 2.2, 2.2, 2.2, 2.2], fontSize: 14, boldFirst: true });
  bullets(s, [
    ['Rất sát nhưng không ngang: ', 'recall kém 1,6 điểm, quá mức 1 điểm đã đăng ký.'],
    ['Ý nghĩa: ', 'với tấn công vào qua exec, tên chương trình lạ đã đủ ở hầu hết trial; bằng chứng chính cho mô hình là LID-DS, nơi exploit đi qua process của dịch vụ.'],
  ], { y: 4.45, h: 2.0, fontSize: 15 });
  code(s, 'scripts/analysis/exec_rule_baseline.py; biên nhận validation-evidence/results-20261203/exec-rule-baseline/');
}
{
  const s = slide('CONTENT', 'Chi phí');
  table(s, ['Thao tác', 'Không probe (ns)', 'Container theo dõi: thêm (ns)', 'Container khác: thêm (ns)'], [
    ['getpid', '1.070–1.121', '407–447', '212–273'],
    ['read 4 KB', '1.534–1.564', '453–514', '214–312'],
    ['futex', '1.155–1.181', '470–535', '194–259'],
    ['open + close', '8.541–8.861', '1.774–2.077', '727–1.044'],
    ['mmap + munmap', '7.873–7.974', '1.217–1.548', '528–737'],
  ], { colW: [2.5, 3.0, 3.6, 3.2], fontSize: 14, boldFirst: true });
  bullets(s, [
    ['Request thật (8 req/s, bật/tắt xen kẽ): ', 'p50 +10,5 ms (94,6 → 105,1 ms), p95 +15,9 ms (+5,7%).'],
    ['Worker: ', '0,30–0,31 core mỗi node; chấm mỗi cửa sổ p50 0,17 s, p95 0,23 s.'],
    ['Map 4-gram: ', 'không mất gram tới 300.000 syscall/s trên một cgroup; tải thật nặng nhất cách giới hạn khoảng 20 lần.'],
  ], { y: 4.1, h: 2.4, fontSize: 15 });
  code(s, 'testbed/bench/syscall_bench.c, scripts/overhead_ab.sh, scripts/analysis/overhead_ab.py, scripts/app_overhead_ab.py, testbed/bench/gram_stress.c');
}
{
  const s = slide('CONTENT', 'Chi phí theo mức tải (04/12)');
  table(s, ['Mức tải', 'p95 /', 'p95 /api/products/', 'Worker (core/node)', 'Chấm mỗi cửa sổ p95'], [
    ['8 req/s', '+0,8 ms (+8,1%)', '+50 ms (+13,5%)', '0,29–0,37', '0,25 s'],
    ['16 req/s', '+0,3 ms (+2,6%)', '+19 ms (+4,3%)', '0,30–0,37', '0,26 s'],
    ['24 req/s (bão hoà)', '+0,2 ms (+1,3%)', '+36 ms (+7,9%)', '0,32–0,39', '0,28 s'],
  ], { colW: [2.6, 2.3, 2.6, 2.3, 2.5], fontSize: 14, boldFirst: true });
  bullets(s, [
    ['Cách đo: ', 'bật/tắt cả worker Pulse (probe, loader, chấm điểm, mô hình lượt cuối) xen kẽ, 8 vòng 300 s mỗi mức.'],
    ['Không mức nào thêm dưới 5% ', 'ở cả bốn endpoint; ở 16 req/s mức tăng không tách được khỏi dao động giữa các vòng.'],
    ['24 req/s bão hoà: ', '2,4% request lỗi cả khi tắt Pulse (ứng dụng giới hạn tốc độ products) → chưa kết luận chi phí tăng theo tải.'],
    ['Chấm theo số sự kiện (lượt cuối): ', 'p95 0,22 s → 0,52 s từ 1/10 frame ít nhất tới nhiều nhất, khoảng 100 ms mỗi 10.000 sự kiện.'],
  ], { y: 3.0, h: 3.4, fontSize: 15 });
  code(s, 'scripts/load_cost_run.sh, scripts/app_overhead_ab.py --worker-unit, scripts/analysis/load_cost.py');
}
{
  const s = slide('CONTENT', 'Đường cảnh báo và RCA');
  table(s, ['Phép đo', 'Lượt thứ tư', 'Lượt cuối', 'Kiểm rca-stream-1203'], [
    ['Đợt tới Alertmanager', '5.313/5.313', '5.615/5.615', '299/299'],
    ['p95 kernel → Alertmanager', '3,04 s (lỗi chỉ mục, đã sửa)', '0,75 s', '–'],
    ['Tấn công có case riêng', '766/809', '846/935', '44/44'],
    ['Hạng 1, cách xếp cũ', '68,8%', '65,0%', '–'],
    ['Hạng 1, xếp theo chương trình (case có binary tấn công)', '–', '780/780', '43/43'],
    ['Case peak + burst thiếu binary tấn công', '–', '54/145', '0/32'],
  ], { colW: [4.6, 2.9, 2.1, 2.7], fontSize: 14, boldFirst: true });
  bullets(s, [
    ['Xếp theo chương trình: ', 'xác nhận trên lượt B3 269/270 (cũ 195/270); cây rút gọn còn 3 process thay vì 18.'],
    ['Tải cao làm mất bằng chứng: ', 'pipe 1 MB, một process phân tích mỗi luồng, vòng đệm trong bộ nhớ: 53/69 → 0/32.'],
    ['Hai mức: ', 'lệnh vận hành critical 46/279, gánh critical 0,33; tấn công 313/313.'],
  ], { y: 4.6, h: 1.9, fontSize: 14 });
  code(s, 'sentinel_pulse/ops/levels.py, rca/ranking.py, rca/focus.py, rca/event_reader.py; scripts/analysis/rca_attribution.py, rca_tree_quality.py');
}
{
  const s = slide('CONTENT', 'Tấn công chậm trong process đang chạy (mô phỏng offline)');
  table(s, ['Cách tấn công (LID-DS development)', 't3', 't3 + cộng dồn 30 s'], [
    ['Bản ghi gốc: phát hiện; báo nhầm', '529; 5', '529; 10'],
    ['1 gram tấn công mỗi cửa sổ 0,5 s', '5,5%', '–'],
    ['Một thao tác mỗi 2 s', '2,5%', '84,4%'],
    ['Một thao tác mỗi 10 s', '2,5%', '43,9%'],
    ['Biết mô hình, mỗi 2 s', '0,1%', '52,9%'],
    ['Biết mô hình, mỗi 10 s', '0,1%', '0,9%'],
  ], { colW: [6.1, 2.6, 3.6], fontSize: 14, boldFirst: true });
  bullets(s, [
    ['Mô hình cần nhiều thao tác lạ trong cùng một cửa sổ; ', 'thao tác lạ đứng riêng phần lớn không đủ.'],
    ['Cộng dồn 30 s nâng giá tấn công chậm, không đóng lỗ hổng; ', 'thêm 0,055 đợt/replica-giờ trên đuôi normal. Chưa đưa vào hệ thống. Biến thể window-K5 thêm 65 đợt riêng (> 47), không thay.'],
  ], { y: 4.45, h: 2.0, fontSize: 15 });
  code(s, 'scripts/analysis/lidds_slow_attack.py, lidds_slow_defence.py, lidds_slow_units.py, slow_units_burden.py');
}
{
  const s = slide('CONTENT', 'Giới hạn');
  bullets(s, [
    ['Mới lạ không phải ác ý: ', 'binary vô hại và lệnh chưa học gần như luôn bị gắn cờ; chưa cách tách nào giữ được kết quả dataset.'],
    ['Gánh cảnh báo: ', '0,35 đợt/replica-giờ, khoảng 3,5 lần ngân sách (khoảng 23 đợt mỗi giờ trên khoảng 66 replica) → không phản ứng tự động.'],
    ['Tấn công chỉ dùng chuỗi quen hoặc trải chậm: ', 'mô hình gần như mù; phòng thủ cộng dồn mới ở mức offline.'],
    ['LID-DS 2019: ', 'đạt recall, không đạt độ trễ.'],
    ['Campaign trên cụm: ', 'mọi tấn công vào qua kubectl exec; không exploit thật vào process của dịch vụ trên cụm; một ứng dụng.'],
    ['Map 4-gram đầy ', 'khi một cgroup vượt khoảng 400.000 syscall/s: gram bị bỏ mà worker không biết.'],
  ]);
}

// ---------- Việc tiếp theo ----------
section = 'Việc tiếp theo'; pres.addSection({ title: section });
{
  const s = slide('CONTENT', 'Việc tiếp theo');
  table(s, ['Việc', 'Trạng thái'], [
    ['Đo gánh trên cụm của hai biến thể cộng dồn (window-K5, window-K10)', 'xong 04/12: K5 thêm riêng 65 đợt > 47, không thay; cộng dồn vẫn chỉ offline'],
    ['Chi phí theo mức tải', 'xong 04/12: không mức nào dưới 5%; 24 req/s bão hoà; worker ~1/3 core/node'],
    ['Ứng dụng thứ hai trên cụm', 'đã duyệt, làm sau'],
    ['Baseline STIDE, LSTM, autoencoder trên LID-DS', 'tạm dừng, chờ mở lại'],
    ['So sánh với Falco trên cùng trial', 'tạm dừng, chờ mở lại'],
    ['Đọc lại đồ án, điền thông tin cá nhân, khoá code', 'chờ chủ đồ án'],
    ['Paper USENIX Security ’27 và artifact ẩn danh (đăng ký 19/01, nộp 26/01, artifact 29/01/2027)', 'chờ chủ đồ án nhắc'],
  ], { colW: [7.2, 5.1], fontSize: 14 });
  s.addText('Hướng phát triển: đếm hành vi theo đời process trong kernel; uprobe tầng ứng dụng; học lại định kỳ từ normal đã xác nhận; tách lệnh exec probe khỏi phiên vận hành; probe gọn chỉ 5 syscall; đánh giá case RCA với người điều tra.', { x: 0.5, y: 5.5, w: 12.3, h: 0.9, fontSize: 14, color: HEX.dk1, isTextBox: true });
}

pres.writeFile({ fileName: OUT }).then(async () => {
  const { applyTheme } = require(APPLY_THEME);
  await applyTheme(OUT, THEME);
  console.log('wrote', OUT);
});
