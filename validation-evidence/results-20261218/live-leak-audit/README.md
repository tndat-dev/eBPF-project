# Kiểm tra rò rỉ dữ liệu của các lượt live Pulse (18/12/2026)

Câu hỏi của chủ đồ án (18/12): các lượt live và campaign cũ có bị rò rỉ dữ liệu, làm kết quả không trung thực không?
Kiểm trên repo (protocol, biên nhận FIT, mã fit) và trên NFS `.233` (`/srv/nfs/sentinel-pulse/`, tức
`/mnt/sentinel-pulse-archive` trên các node). Các lượt 1109, 1110, 1117, 1119 đã bị xoá khỏi NFS khi dọn tài nguyên;
những lượt này chỉ còn biên nhận trong `validation-evidence/`.

## 1. Lượt cuối 1128 không học từ chính nó (đã kiểm, đạt)

| Mốc (unix, +07) | Giá trị | Nguồn |
|---|---|---|
| Dữ liệu học kết thúc (hết capture sale 1127) | 1795812258 (28/11 03:44) | `results-20261128/burst-round/token-FIT.json` |
| File mô hình cuối cùng được ghi | 1795844548 (28/11 12:42) | mtime `SESSION-S1a-A6.json` trên NFS |
| Lượt 1128 tạo cấu hình | 1795861427 (28/11 17:23) | `CONFIG.json` của lượt trên NFS |
| Trial tấn công đầu tiên | 1795867130 (28/11 18:58) | `INTERVALS.jsonl` |

- Hash mô hình trong `CONFIG.json` của lượt khớp hash đã đăng ký trong `pulse-live-diurnal-final-v1`:
  `MODELS.json` d6d1aef4…, `SESSION-S1a-A6.json` bed55930….
- Các nguồn học: capture 1124, 1121, sale 1127 (không có campaign) và đuôi normal của lượt 1119
  [1795184498.57; 1795218639.15]. Đuôi này bắt đầu đúng ở cuối khoảng campaign đã loại của lượt 1119
  (`results-20261121/pulse-live-final-1119/pulse-live-final.json`, `excluded_spans`).
- Ngưỡng là Gumbel trên cực đại giữ ra của cross-fit, chỉ dùng dữ liệu học. α′ cố định từ LID-DS. Gánh H10 đo trên
  đuôi normal của chính lượt 1128, phần này không có trong dữ liệu học.

## 2. Dữ liệu học lấy từ lượt live trước

| Fit | Dùng cho lượt | Phần lấy từ lượt live trước | Có phủ campaign không |
|---|---|---|---|
| v5 (`results-20261111/pulse-live-v5-fit/token-FIT.json`) | 1110 | cả `normal_span` của 1109 [1794212989; 1794293989] | Có: campaign 1794213053–1794247790 |
| v7 (`pulse-live-v7-fit-1118/token/FIT.json` trên NFS) | 1117 và 1119 | cả `normal_span` của 1110 [1794339632; 1794420632] | Có: campaign 1794339696–1794385028 |
| burst 1128 | 1128 | chỉ đuôi normal của 1119 | Không |

Khi một lượt có campaign, `token_branch_fit.py` bỏ các cửa sổ nằm trong [bắt đầu − 5 s, bắt đầu + 25 s] của mọi
khoảng trial, tính theo đúng container. Trên lượt 1128, mọi bước của trial (control, binary vô hại, tấn công, tool của
image, event-generator, lệnh quản trị) đều dài 15 s (`duration_seconds` của 935/935 BENIGN.json và các bước tấn công),
và các bước cách nhau 20–28 s. Vậy chính các bước tấn công đã nằm ngoài dữ liệu học. Còn hai phần có thể vào dữ liệu học:

- Việc chép binary của fixture vào `/tmp` của container nếu nó xảy ra trước mốc − 5 s.
- Hoạt động ở container khác do trial gây ra.

Cả hai đều kéo kết quả về phía bất lợi: recall có thể thấp đi, còn báo nhầm của control, binary vô hại và lệnh quản trị
có thể ít đi. Ở lượt thứ tư (1119), binary vô hại bị gắn cờ 288/288 và lệnh quản trị 254/260, nên phần này không làm đẹp
số báo nhầm một cách đáng kể. Không đo được chính xác, vì dữ liệu thô của 1109 và 1110 đã bị xoá.

## 3. Lượt live không mù với bộ tấn công (vấn đề chính về cách gọi)

- Hệ thống của lượt 1128 được nhận bằng các điều kiện chấm trên các khoảng tấn công của lượt 1119, mà 1128 lặp lại
  đúng campaign đó:
  - `improvement-round-2` có must `cluster_attacks` (A6);
  - `burst-round-v1` có must `cluster_attacks` (fit ba ngày cộng capture sale);
  - S1a được chốt khi đã biết kết quả của nó trên 1119 (`session-stream-v1-amendment-2`, `known_when_decided`).

  Protocol của 1128 ghi rõ `seen_before_registration: all results of pulse-live-final-1119`.
- Trình chạy cũng tự ghi lượt 1128 là không mù: `fresh_blind: false`, `evidence_class: development_candidate_preview`
  trong `CONFIG.json` và `START.json`. Các lượt b3-audit 1201, rehearsal 1127 và capture sale cũng mang cờ này.
- Đồ án định nghĩa blind là "trên dữ liệu chưa dùng để chỉnh gì (LID-DS official, lượt live)" (`evaluation.tex`,
  dòng 16) và viết "năm lượt live blind" (`abstract.tex`, `evaluation.tex` dòng 406). Theo nghĩa dữ liệu thì đúng: trace
  của mỗi lượt là mới. Nhưng loại tấn công thì đã được dùng để chọn hệ thống. Người phản biện sẽ gọi lượt 1128 là lượt
  xác nhận trên một bộ tấn công đã thấy.
- Đề xuất cách viết (chủ đồ án đồng ý 18/12 18:37, đã sửa trong `thesis/chapters/abstract.tex`, `evaluation.tex`,
  `discussion.tex` và `docs/PROJECT_DETAIL.docx`): gọi các lượt live là "lượt live xác nhận: dữ liệu mới, bộ
  tấn công đã dùng khi chọn hệ thống". Chỉ giữ chữ "blind" cho LID-DS 2021 official. Nói rõ khả năng bắt tấn công
  chưa thấy chỉ được chứng minh trên dataset.

## 4. Các điểm đã kiểm và không thấy vấn đề

- Ghép cảnh báo với trial theo đúng container và khoảng 15 s. Control idle dương 0/694 ở 1119, nên cảnh báo nền không
  bị đếm nhầm thành phát hiện.
- Lệnh vận hành: bộ lệnh định kỳ (find, grep, sleep, stat, wc) được học có chủ ý, được báo riêng với bộ lệnh giữ ra
  (head, hostname, printenv, whoami, ls_tmp) như đã đăng ký trong `exec-identity-v1`. B1 (học phiên lệnh vận hành của
  1117 và 1119) không được nhận.
- Các trial không chạy được (event-generator không chép được vào `/tmp`) bị bỏ vì không có tấn công nào xảy ra. Đây
  không phải rò rỉ, nhưng tài liệu không nêu việc bỏ này (theo quyết định của chủ đồ án ngày 21/11). Số liệu vẫn có trong
  biên nhận.
