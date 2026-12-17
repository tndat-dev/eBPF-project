# Gói tái lập U-SCAD và DeSFAM

Gói này chứa code, protocol và kết quả của việc tái lập U-SCAD và DeSFAM cho đồ án Sentinel Pulse, ở trạng thái ngày 17/12/2026. Code đủ để chạy lại hai phương pháp trên CB-DS, và DeSFAM trên DongTing. Gói không chứa code của Pulse.

Mô tả quá trình và kết luận: [Tai_lap.docx](Tai_lap.docx); cách chạy lại có tóm tắt ở phụ lục C của file đó.

## Kết luận

| Phương pháp | Code | Kiểm tra trên | Số của bài | Kết quả | Kết luận |
|---|---|---|---|---|---|
| U-SCAD (Future Internet 2025) | Tự cài | CB-DS, 9 kịch bản | F1 0,991 | Luật ngưỡng của bài bắt 0/891; theo bản ghi, SPOT chọn bằng kiểm định chéo: 0,967; theo cửa sổ: 0,89 | Chưa đạt |
| DeSFAM (IEEE Access 2025) | Tự cài, tự dựng phần bài không mô tả | DongTing | F1 0,92, AUC 0,94 | F1 0,904, nhưng chỉ 0,584 khi quy về tỉ lệ tấn công của bài (khoảng 26,5 %); báo nhầm 51 % chuỗi benign | Chưa đạt (F1 qua mốc đã đăng ký, nhưng mốc này không đủ phân biệt) |
| CHIDS (CCSW 2022), để đối chiếu | Code tác giả (`github.com/Asbatel/ContainerHIDS`, commit 84f5b86), không có trong gói | CB-DS, 9 kịch bản | F1 0,9943–0,9981 | F1 0,9996 | Đạt |

## Cấu trúc

| Thư mục | Nội dung |
|---|---|
| `code/baselines/uscad/` | U-SCAD: `detector.py` (Syscall2vec, Transformer, luật lọc, POT), `templates.py` (Drain3 + fastText), `CHOICES.md` (mọi chỗ bài không nêu và lựa chọn) |
| `code/baselines/desfam/` | DeSFAM: `detector.py` (SyscallAD: đặc trưng cửa sổ, PrefixSpan, VAE + Isolation Forest, EMA), `groups.py` (10 nhóm chức năng, độ nghiêm trọng) |
| `code/baselines/events.py`, `pot.py` | Đọc bản ghi CB-DS; ngưỡng POT và SPOT |
| `code/data/cbds.py` | Đổi bản phát hành CB-DS (scap) thành archive `CB-DS.zip` theo bố cục LID-DS 2021: giải mã bằng `sysdig -r` trong container ghim theo sha256, chia training 210 / validation 60 / test theo seed cố định; `--proc` giữ các trường tiến trình mà U-SCAD cần |
| `code/data/cbds_attack_events.py` | Nhãn sự kiện của tiến trình tấn công (amendment 6), cho cách đọc theo cửa sổ |
| `code/scripts/analysis/compare_detectors.py` | Bộ chấm chung: `run` (học và chấm một phương pháp), `pool` (gộp: bản ghi bắt được, báo nhầm, AUC, F1 cửa sổ, SPOT, kiểm định chéo POT/SPOT). Bản rút gọn của file cùng tên trong repo: bỏ phần Pulse và FedMon, phần chấm không đổi |
| `code/scripts/analysis/common.py` | Các hàm chấm dùng chung (đọc archive, ngưỡng Gumbel, chỉ số theo bản ghi), chép nguyên từ code đánh giá của repo; docstring ghi nguồn từng hàm |
| `code/scripts/analysis/desfam_dongting.py`, `desfam_dongting_a15.py` | DeSFAM trên DongTing (amendment 8, 9, 12; amendment 15: vòng phản hồi và cửa sổ 5/10/15) |
| `code/tests/` | 33 test trên dữ liệu tổng hợp nhỏ |
| `code/validation-evidence/.../lidds-evaluation-v2-cbds-alarms.json.gz` | Cách chia và nhãn của CB-DS mà mọi lượt chạy đã dùng |
| `run/host/` | Script đã chạy trên laptop (GPU) cho CB-DS và DongTing |
| `protocol/` | Protocol `baseline-comparison-v1` và 20 amendment, đúng như đã đăng ký. Amendment 20 (17/12) đính chính phép kiểm McNemar của bộ chấm: tách bản ghi bắt được và báo nhầm, số bắt được, báo nhầm và AUC không đổi |
| `results/` | Kết quả tổng hợp từng bước (xem bảng dưới), gồm cả các lượt LID-DS 2021 và CHIDS |
| `env/host-compare-gpu.txt` | Phiên bản thư viện trên laptop |

Kiểm tra bản rút gọn của bộ chấm (17/12): gộp cùng các shard của CB-DS (8 nhánh) và DeSFAM trên LID-DS (6 kịch bản) bằng `compare_detectors.py` của repo và của gói, cùng `--reference-arm t3`, cho ra cùng một kết quả. Không đặt `--reference-arm` thì gói bỏ qua McNemar.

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
| `results/desfam/lidds2021-screening-a17-r1.json`, `-r2.json` | LID-DS 2021, 2 kịch bản (R1: luật tỉ lệ cửa sổ bị cờ; R2: ngưỡng chung, cùng Pulse) |
| `results/desfam/lidds2021-6scenarios-a17-r1.json`, `-r2.json` | LID-DS 2021, 6 kịch bản sau khi dừng sớm (221 tấn công / 1.370 normal), cùng hai cách đọc và Pulse |
| `results/uscad/lidds2021-v2-14scenarios-a18-teacher.json`, `results/uscad/lidds2021-v2-14scenarios-a18-free.json` | LID-DS 2021, U-SCAD bản 2 (CPU) trên 14 kịch bản (509 tấn công / 3.176 normal), hai cách giải mã, cùng Pulse (`t3`) |
| `results/desfam/dongting-a19-diagnostic.json`, `results/uscad/cbds-a19-diagnostic-stride128.json`, `results/uscad/cbds-a19-diagnostic-stride32.json` | Chẩn đoán vì sao khác bài (amendment 19): DeSFAM quy về tỉ lệ tấn công của bài, mức trần theo ngưỡng, đối chứng trigram. Script chạy nằm trong repo (`scripts/analysis/reproduction_check_a19.py`), không có trong gói |
| `results/chids/cbds-screening-a14.json`, `cbds-full-a14.json` | CHIDS trên CB-DS |

## Chạy lại

Môi trường: Python 3.12, các gói trong `env/host-compare-gpu.txt`. U-SCAD cần GPU CUDA (đồ án dùng RTX 3060 Laptop 6 GB); DeSFAM chạy trên CPU. Chuẩn bị CB-DS cần Docker (ảnh `sysdig/sysdig` ghim theo sha256 trong `data/cbds.py`).

```bash
cd code
python -m pytest -q tests/                      # 33 test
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

# 3. DeSFAM trên CB-DS (CPU): ba nhánh
for arm in desfam desfam-risk desfam-profile; do
  python scripts/analysis/compare_detectors.py run --archives <cbds> --scenario CB-DS --alarms $ALARMS \
    --part all --arm $arm --threads 4 --out <out-desfam> --labels <cbds>/cbds-attack-events.npz
done
python scripts/analysis/compare_detectors.py pool --part all --out <out-desfam> --labels <cbds>/cbds-attack-events.npz

# 4. DeSFAM trên DongTing (CPU); <dongting> chứa Normal_data.zip, Abnormal_data.zip, split/kernel_convert_baseline.csv
python -I scripts/analysis/desfam_dongting.py --data <dongting> --out <out-dongting> --threads 4           # amendment 8, 9, 12
python -I scripts/analysis/desfam_dongting_a15.py --data <dongting> --out <out-dongting-a15> --threads 4   # amendment 15
```

Thời gian trên laptop của đồ án: dựng archive CB-DS khoảng 10 phút; U-SCAD học 48 phút, chấm 27 phút (bước 128) và 51 phút (bước 32) trên GPU, gộp có kiểm định chéo khoảng 10 giờ CPU (14 tiến trình); DeSFAM trên CB-DS khoảng 2,7 giờ; mỗi script DongTing 15–35 phút.

Kết quả nên khớp với `results/uscad/cbds-v3-ft100-full-a12.json`, `results/cbds-pool-1212-uscad-desfam.json` (các nhánh `desfam*`) và `results/desfam/dongting-a12.json`, `dongting-a15.json`. Học trên GPU có thể lệch nhẹ giữa các máy. Lệnh đúng như đã chạy (đường dẫn trên máy của đồ án) nằm trong `run/host/`.

Dữ liệu không nằm trong gói: CB-DS (bài CHIDS), DongTing (Zenodo 6627050), LID-DS 2021. Bài báo gốc của U-SCAD và DeSFAM ở `baselines/source/` trong repo.
