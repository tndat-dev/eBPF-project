# Gói tái lập U-SCAD, DeSFAM và CHIDS

Gói này chứa toàn bộ code, cấu hình, protocol và kết quả của việc tái lập ba phương pháp đối chứng cho đồ án Sentinel Pulse, ở trạng thái ngày 14/12/2026.

Mô tả quá trình và kết luận: [QUA_TRINH_TAI_LAP.docx](QUA_TRINH_TAI_LAP.docx). Nhật ký chi tiết từng bước: [TAI_LAP.md](TAI_LAP.md). Các liên kết tương đối trong `TAI_LAP.md` trỏ tới vị trí của file trong repo, không phải trong gói này.

## Kết luận

| Phương pháp | Code | Kiểm tra trên | Số của bài | Kết quả | Kết luận |
|---|---|---|---|---|---|
| CHIDS (CCSW 2022) | Code tác giả, không sửa | CB-DS, 9 kịch bản | F1 0,9943–0,9981 | F1 0,9996 | Đạt |
| U-SCAD (Future Internet 2025) | Tự cài | CB-DS, 9 kịch bản | F1 0,991 | Luật ngưỡng của bài bắt 0/891; theo bản ghi, SPOT chọn bằng kiểm định chéo: 0,967; theo cửa sổ: 0,89 | Chưa đạt |
| DeSFAM (IEEE Access 2025) | Tự cài, tự dựng phần bài không mô tả | DongTing | F1 0,92, AUC 0,94 | F1 0,904, AUC 0,75, báo nhầm 51 % chuỗi benign | Đạt mốc F1, các chỉ số khác xa bài |

## Cấu trúc

| Thư mục | Nội dung |
|---|---|
| `code/baselines/uscad/` | U-SCAD: `detector.py` (Syscall2vec, Transformer, luật lọc, POT), `templates.py` (Drain3 + fastText), `CHOICES.md` (mọi chỗ bài không nêu và lựa chọn) |
| `code/baselines/desfam/` | DeSFAM: `detector.py` (SyscallAD: đặc trưng cửa sổ, PrefixSpan, VAE + Isolation Forest, EMA), `groups.py` (10 nhóm chức năng, độ nghiêm trọng) |
| `code/baselines/fedmon/` | FedMon, đã bỏ khỏi phép so sánh (amendment 7); giữ để test và bộ chấm chạy đủ |
| `code/baselines/events.py`, `pot.py` | Đọc bản ghi LID-DS / CB-DS; ngưỡng POT và SPOT |
| `code/scripts/analysis/compare_detectors.py` | Bộ chấm chung: `run` (học và chấm một phương pháp trên một kịch bản), `t3` (Pulse), `pool` (gộp: bản ghi bắt được, báo nhầm, AUC, F1 cửa sổ, kiểm định chéo SPOT/POT, McNemar) |
| `code/scripts/analysis/desfam_dongting.py`, `desfam_dongting_a15.py` | Kiểm tra tái lập DeSFAM trên DongTing (amendment 8–12; amendment 15: vòng phản hồi + cửa sổ 5/10/15) |
| `code/scripts/analysis/desfam_lidds_a17.py` | DeSFAM trên LID-DS 2021 (amendment 17) |
| `code/scripts/analysis/chids_cbds.py` | Driver gọi code CHIDS của tác giả trên CB-DS (amendment 14) |
| `code/scripts/analysis/lidds_*.py`, `code/sentinel_pulse/` | Phần của Pulse mà bộ chấm dùng: đọc bản ghi, luật chấm, ngưỡng Gumbel |
| `code/scripts/compare_*.sh` | Chạy hàng đợi job trên máy lab |
| `code/tests/` | 37 test trên dữ liệu tổng hợp nhỏ |
| `code/validation-evidence/.../*-alarms.json.gz` | Cách chia và thời điểm exploit của LID-DS 2021 và CB-DS |
| `run/host/`, `run/lab/` | Script đã chạy trên laptop (GPU) và trên cụm lab |
| `protocol/` | Protocol `baseline-comparison-v1` và 17 amendment, đúng như đã đăng ký |
| `results/` | Kết quả tổng hợp từng bước (xem bảng dưới) |
| `env/` | Phiên bản thư viện: laptop, cụm lab, môi trường CHIDS (commit code tác giả) |
| `PAPERS.md` | Tóm tắt ba bài báo |

## Kết quả

| File | Nội dung |
|---|---|
| `results/uscad/cbds-v2-a6.json` | U-SCAD bản 2 (CPU) trên CB-DS |
| `results/uscad/cbds-a10-recording-reading.json` | Cách đọc theo bản ghi (amendment 10) |
| `results/cbds-pool-1212-uscad-desfam.json` | Bản 3 fastText 50 và DeSFAM (3 nhánh) trên CB-DS |
| `results/uscad/cbds-v3-ft50-screening-a13.json`, `cbds-v3-ft100-screening-a13.json` | Lượt chạy ngắn 2 kịch bản |
| `results/uscad/cbds-v3-ft100-full-a12.json` | Bản 3 fastText 100, chạy đủ, kiểm định chéo (khoá `cv`) |
| `results/uscad/lidds2021-v3-screening-a16.json` | LID-DS 2021, 2 kịch bản, cùng Pulse và U-SCAD bản 2 |
| `results/desfam/dongting-a8.json` … `dongting-a15.json` | Các bước trên DongTing |
| `results/desfam/lidds2021-screening-a17-r1.json`, `-r2.json` | LID-DS 2021, 2 kịch bản (R1: luật tỉ lệ cửa sổ bị cờ; R2: ngưỡng chung, cùng Pulse) |
| `results/chids/cbds-screening-a14.json`, `cbds-full-a14.json` | CHIDS trên CB-DS |

## Chạy lại

Môi trường: Python 3.12, các gói trong `env/host-compare-gpu.txt` (GPU) hoặc `env/lab-compare.txt` (CPU).

```bash
cd code
python -m pytest -q tests/                      # 37 test

export PYTHONPATH=$PWD
# U-SCAD trên CB-DS (GPU), một lần học, hai bước cửa sổ
python scripts/analysis/compare_detectors.py run --archives <thư mục CB-DS> --scenario CB-DS \
  --alarms validation-evidence/results-20261101/lidds-v4/lidds-evaluation-v2-cbds-alarms.json.gz \
  --part all --arm uscad --set device=cuda --set train_all=1 --set fasttext_dim=100 --set batch_score=256 \
  --variant decode=teacher,stride=128 --variant decode=teacher,stride=32 --out <out> --labels <cbds-attack-events.npz>
python scripts/analysis/compare_detectors.py pool --part all --out <out> --cv --threads 14 --labels <cbds-attack-events.npz>

# DeSFAM trên DongTing (CPU)
python -I scripts/analysis/desfam_dongting_a15.py --data <thư mục DongTing> --out <out> --threads 4

# DeSFAM trên một kịch bản LID-DS 2021
python scripts/analysis/desfam_lidds_a17.py run --archives <thư mục zip LID-DS 2021> --scenario CVE-2012-2122 \
  --alarms validation-evidence/results-20261101/lidds-v4/lidds-evaluation-v2-alarms.json.gz --out <out>
python scripts/analysis/desfam_lidds_a17.py pool --out <out>
```

Lệnh đầy đủ của từng lượt đã chạy nằm trong `run/`. CHIDS cần code của tác giả (`github.com/Asbatel/ContainerHIDS`, commit trong `env/chids-worker2.txt`), môi trường Python 3.9 theo `requirements.txt` của repo đó, và output `sysdig -r` của từng scap (`run/lab/chids-prep-rest-worker2.sh`, `run/lab/chids-sysdig-shim.sh`).

Dữ liệu không nằm trong gói: CB-DS (bài CHIDS), DongTing (Zenodo 6627050), LID-DS 2021. Bài báo gốc của U-SCAD và DeSFAM ở `baselines/source/` trong repo.
