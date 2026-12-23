# Gói tái lập U-SCAD (và kết quả DeSFAM)

Gói này chứa code, protocol và kết quả của việc tái lập U-SCAD và DeSFAM cho đồ án Sentinel Pulse, ở trạng thái ngày 18/12/2026. Code đủ để chạy lại U-SCAD trên CB-DS. Từ 18/12 gói tạm không chứa code DeSFAM (code vẫn ở `baselines/desfam/` và `scripts/analysis/desfam_*.py` trong repo); kết quả DeSFAM vẫn giữ trong `results/`. Gói không chứa code của Pulse.

Ngưỡng của U-SCAD trong gói chỉ là SPOT (ngưỡng động, đúng như bài ghi). Ngưỡng POT cố định (hiệu chỉnh trên validation rồi giữ nguyên) đã bỏ khỏi code và khỏi báo cáo ngày 18/12.

Mô tả quá trình và kết luận: [Tai_lap.docx](Tai_lap.docx); cách chạy lại có tóm tắt ở phụ lục C của file đó.

## Kết luận

| Phương pháp | Code | Kiểm tra trên | Số của bài | Kết quả | Kết luận |
|---|---|---|---|---|---|
| U-SCAD (Future Internet 2025) | Tự cài | CB-DS, 9 kịch bản | F1 0,991 | Bài ghi ngưỡng POT "động", trích bài SPOT [33] (Siffer và c.s., KDD 2017), không cho level và q. SPOT với tham số mặc định trong code của tác giả SPOT (level 0,98, đúng mục 4.3.3 bài SPOT; q 10⁻⁴): F1 cửa sổ 0,024, bản ghi 433/891 bắt, 0 báo nhầm. Tham số chọn bằng nhãn (kiểm định chéo 4 phần trên tập test, đồ án thêm): theo cửa sổ 0,881 (level 0,99; q 10⁻²); theo bản ghi 0,967 (level 0,98; q 10⁻³; 837/891 bắt, 0 báo nhầm) | Chưa đạt. Thầy hướng dẫn chấp nhận (18/12) cách đọc theo bản ghi, level 0,98, q 10⁻³ làm baseline U-SCAD; đây là cách đọc đồ án thêm, không phải tái lập |
| DeSFAM (IEEE Access 2025) | Tự cài, tự dựng phần bài không mô tả | DongTing | F1 0,92, AUC 0,94 | F1 0,904, nhưng chỉ 0,584 khi quy về tỉ lệ tấn công của bài (khoảng 26,5 %); báo nhầm 51 % chuỗi benign | Chưa đạt (F1 qua mốc đã đăng ký, nhưng mốc này không đủ phân biệt) |
| CHIDS (CCSW 2022), để đối chiếu | Code tác giả (`github.com/Asbatel/ContainerHIDS`, commit 84f5b86), không có trong gói | CB-DS, 9 kịch bản | F1 0,9943–0,9981 | F1 0,9996 | Đạt |

## Cấu trúc

| Thư mục | Nội dung |
|---|---|
| `code/baselines/uscad/` | U-SCAD: `detector.py` (Syscall2vec, Transformer, luật lọc, SPOT), `templates.py` (Drain3 + fastText), `CHOICES.md` (mọi chỗ bài không nêu và lựa chọn) |
| `code/baselines/events.py`, `pot.py` | Đọc bản ghi CB-DS; ngưỡng SPOT |
| `code/data/cbds.py` | Đổi bản phát hành CB-DS (scap) thành archive `CB-DS.zip` theo bố cục LID-DS 2021: giải mã bằng `sysdig -r` trong container ghim theo sha256, chia training 210 / validation 60 / test theo seed cố định; `--proc` giữ các trường tiến trình mà U-SCAD cần |
| `code/data/cbds_attack_events.py` | Nhãn sự kiện của tiến trình tấn công (amendment 6), cho cách đọc theo cửa sổ |
| `code/scripts/analysis/compare_detectors.py` | Bộ chấm chung: `run` (học và chấm một phương pháp), `pool` (gộp: bản ghi bắt được, báo nhầm, AUC, F1 cửa sổ, SPOT, kiểm định chéo level và q của SPOT). Bản rút gọn của file cùng tên trong repo: bỏ phần Pulse, FedMon, DeSFAM và các cách đọc POT cố định; các cách đọc còn lại chấm như repo |
| `code/scripts/analysis/common.py` | Các hàm chấm dùng chung (đọc archive, ngưỡng Gumbel, chỉ số theo bản ghi), chép nguyên từ code đánh giá của repo; docstring ghi nguồn từng hàm |
| `code/tests/` | 25 test trên dữ liệu tổng hợp nhỏ |
| `code/validation-evidence/.../lidds-evaluation-v2-cbds-alarms.json.gz` | Cách chia và nhãn của CB-DS mà mọi lượt chạy đã dùng |
| `run/host/` | Script U-SCAD đã chạy trên laptop (GPU) cho CB-DS |
| `protocol/` | Protocol `baseline-comparison-v1` và 30 amendment, đúng như đã đăng ký. Amendment 21 (18/12) chọn cấu hình DeSFAM a15_full D1 (lúc đó ghi là cấu hình duy nhất qua mốc F1 trên DongTing; không đúng, xem TAI_LAP 4.15) làm baseline và chạy tiếp 9 kịch bản LID-DS 2021 còn lại trên cụm. Amendment 20 (17/12) đính chính phép kiểm McNemar của bộ chấm: tách bản ghi bắt được và báo nhầm, số bắt được, báo nhầm và AUC không đổi |
| `results/` | Kết quả tổng hợp từng bước (xem bảng dưới), gồm cả DeSFAM, các lượt LID-DS 2021 và CHIDS. Các file ghi trước 18/12 còn khoá của POT cố định (`own`, `pot/...`); giữ nguyên như đã ghi, không dùng trong báo cáo |
| `env/host-compare-gpu.txt` | Phiên bản thư viện trên laptop |

Kiểm tra bản rút gọn của bộ chấm (17/12): gộp cùng các shard của CB-DS (8 nhánh) và DeSFAM trên LID-DS (6 kịch bản) bằng `compare_detectors.py` của repo và của gói, cùng `--reference-arm t3`, cho ra cùng một kết quả. Không đặt `--reference-arm` thì gói bỏ qua McNemar. Kiểm lại sau khi bỏ POT cố định (18/12): gộp lại hai shard U-SCAD bản 3 fastText 100 trên CB-DS (bước 128 và 32, có `--cv`) bằng bộ chấm của gói. Mọi giá trị chung với `all-summary.json` gốc trùng khớp (523 giá trị mỗi nhánh: SPOT, kiểm định chéo của SPOT, Gumbel, max, AUC, ngân sách báo nhầm). Phần mất đi chỉ là các khoá của POT cố định (`own`, `cv/pot/...`); phần thêm là `spot.level` và `spot.q`.

## Kết quả

| File | Nội dung |
|---|---|
| `results/uscad/cbds-v2-a6.json` | U-SCAD bản 2 (CPU) trên CB-DS |
| `results/uscad/cbds-a10-recording-reading.json` | Cách đọc theo bản ghi (amendment 10) |
| `results/cbds-pool-1212-uscad-desfam.json` | U-SCAD bản 3 fastText 50 và DeSFAM (3 nhánh) trên CB-DS |
| `results/uscad/cbds-v3-ft50-screening-a13.json`, `cbds-v3-ft100-screening-a13.json` | Lượt chạy ngắn 2 kịch bản |
| `results/uscad/cbds-v3-ft100-full-a12.json` | U-SCAD bản 3 fastText 100, chạy đủ, kiểm định chéo (khoá `cv`) |
| `results/uscad/lidds2021-v3-screening-a16.json` | LID-DS 2021, 2 kịch bản, cùng Pulse và U-SCAD bản 2 |
| `results/desfam/dongting-a8.json` … `dongting-a15.json` | Các bước trên DongTing |
| `results/desfam/dongting-a23.json` | DongTing, hai cách đọc sát chữ của bài (amendment 23): một ngưỡng chung cho 5/10/15 (F1 0,914, báo nhầm 306/678) và bỏ qua chấm theo mẫu PrefixSpan (F1 0,852, 537/678). Chưa nhánh nào tái lập bài |
| `results/desfam/dongting-a24.json`, `dongting-a25.json` | DongTing, cấu hình có EMA trên thang min–max (amendment 24–25): chọn theo luật F1 0,926, báo nhầm 140/678; trùng cả bốn điểm cách dựng của bài F1 0,909, 283/678. Chưa tái lập |
| `results/desfam/lidds2021-screening-a17-r1.json`, `-r2.json` | LID-DS 2021, 2 kịch bản (R1: luật tỉ lệ cửa sổ bị cờ; R2: ngưỡng chung, cùng Pulse) |
| `results/desfam/lidds2021-6scenarios-a17-r1.json`, `-r2.json` | LID-DS 2021, 6 kịch bản sau khi dừng sớm (221 tấn công / 1.370 normal), cùng hai cách đọc và Pulse |
| `results/desfam/lidds2021-9scenarios-a21-r1.json`, `lidds2021-7scenarios-a21-r2.json` | LID-DS 2021, thêm 3 kịch bản của amendment 21: R1 trên 9 kịch bản (326/329, 1.369/2.038 báo nhầm), R2 trên 7 (gumbel 96/256, 14/1.598, AUC 0,723; CVE-2017-7529 và CVE-2018-3760 có T0 = 0 nên điểm R2 không xác định) và Pulse |
| `results/desfam/lidds2021-15scenarios-a22-r1.json`, `lidds2021-9scenarios-a22-r2.json` | LID-DS 2021, đủ 15 kịch bản (amendment 22): R1 448/544, 1.914/3.403 báo nhầm; R2 trên 9 kịch bản có T0 > 0 (gumbel 96/327, 33/2.053, AUC 0,668) và Pulse. CVE-2019-5418: VAE phân kỳ, DeSFAM không báo gì |
| `results/uscad/lidds2021-v2-14scenarios-a18-teacher.json`, `results/uscad/lidds2021-v2-14scenarios-a18-free.json` | LID-DS 2021, U-SCAD bản 2 (CPU) trên 14 kịch bản (509 tấn công / 3.176 normal), hai cách giải mã, cùng Pulse (`t3`) |
| `results/desfam/dongting-a19-diagnostic.json`, `results/uscad/cbds-a19-diagnostic-stride128.json`, `results/uscad/cbds-a19-diagnostic-stride32.json` | Chẩn đoán vì sao khác bài (amendment 19): DeSFAM quy về tỉ lệ tấn công của bài, mức trần theo ngưỡng, đối chứng trigram. Script chạy nằm trong repo (`scripts/analysis/reproduction_check_a19.py`), không có trong gói |
| `results/chids/cbds-screening-a14.json`, `cbds-full-a14.json` | CHIDS trên CB-DS |

## Chạy lại

Môi trường: Python 3.12, các gói trong `env/host-compare-gpu.txt`. U-SCAD cần GPU CUDA (đồ án dùng RTX 3060 Laptop 6 GB). Chuẩn bị CB-DS cần Docker (ảnh `sysdig/sysdig` ghim theo sha256 trong `data/cbds.py`).

```bash
cd code
python -m pytest -q tests/                      # 25 test
export PYTHONPATH=$PWD
ALARMS=validation-evidence/results-20261101/lidds-v4/lidds-evaluation-v2-cbds-alarms.json.gz

# 1. CB-DS: bản phát hành -> archive theo bố cục LID-DS (có trường tiến trình), rồi nhãn sự kiện tấn công
python data/cbds.py <CB-DS.zip của bài CHIDS> --output <cbds>/CB-DS.zip --proc
python data/cbds_attack_events.py --archive <cbds>/CB-DS.zip --out <cbds>/cbds-attack-events.npz

# 2. U-SCAD bản 3 trên CB-DS (GPU): một lần học, chấm bước cửa sổ 128 và 32
python scripts/analysis/compare_detectors.py run --archives <cbds> --scenario CB-DS --alarms $ALARMS \
  --part all --arm uscad --set device=cuda --set train_all=1 --set fasttext_dim=100 --set batch_score=256 \
  --variant decode=teacher,stride=128 --variant decode=teacher,stride=32 \
  --threads 8 --out <out-uscad> --labels <cbds>/cbds-attack-events.npz
python scripts/analysis/compare_detectors.py pool --part all --out <out-uscad> --cv --threads 14 \
  --labels <cbds>/cbds-attack-events.npz             # -> <out-uscad>/all-summary.json
```

Thời gian trên laptop của đồ án: dựng archive CB-DS khoảng 10 phút; U-SCAD học 48 phút, chấm 27 phút (bước 128) và 51 phút (bước 32) trên GPU, gộp có kiểm định chéo khoảng 10 giờ CPU (14 tiến trình).

Kết quả nên khớp với `results/uscad/cbds-v3-ft100-full-a12.json` (trừ các khoá POT cố định, gói không còn tính). Học trên GPU có thể lệch nhẹ giữa các máy. Lệnh đúng như đã chạy (đường dẫn trên máy của đồ án) nằm trong `run/host/`.

Dữ liệu không nằm trong gói: CB-DS (bài CHIDS), DongTing (Zenodo 6627050), LID-DS 2021. Bài báo gốc của U-SCAD và DeSFAM ở `baselines/source/` trong repo.
