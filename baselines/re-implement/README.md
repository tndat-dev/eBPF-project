# Gói tái lập U-SCAD và DeSFAM

Gói chứa code của U-SCAD và DeSFAM, mỗi phương pháp đúng một cấu hình: cấu hình đã chọn làm baseline để so với Pulse. Hai bài không công bố code, nên cả hai là bản tự cài; mọi chỗ bài không nêu được ghi trong [uscad/CHOICES.md](code/baselines/uscad/CHOICES.md) và [desfam/CHOICES.md](code/baselines/desfam/CHOICES.md). Kết quả tái lập và cách đọc kết quả: [Tai_lap.docx](Tai_lap.docx). Gói không có code của Pulse. CHIDS dùng nguyên code tác giả (`github.com/Asbatel/ContainerHIDS`, commit 84f5b86) nên không chép vào đây.

## Kết quả

| Phương pháp | Dữ liệu | Số của bài | Kết quả | File |
|---|---|---|---|---|
| U-SCAD | CB-DS, 9 kịch bản | F1 0,991 | F1 0,967; bắt 837/891, báo nhầm 0/1.410; AUC 0,989 | `results/uscad-cbds.json` |
| DeSFAM | DongTing, tập test chính thức | F1 0,92; accuracy 0,96 | F1 0,926; accuracy 0,894; báo nhầm 140/678. Quy về 26,5 % tấn công như bài: F1 0,746; accuracy 0,831 | `results/desfam-dongting.json` |
| CHIDS | CB-DS, 9 kịch bản | F1 0,9943–0,9981 | F1 0,9996 | `results/chids-cbds.json` |

- **U-SCAD chưa tái lập theo cách của bài.** Chấm theo bản ghi và chọn level, q của SPOT bằng nhãn tấn công là hai phần đồ án thêm; thầy hướng dẫn chấp nhận cách đọc này làm baseline.
- **DeSFAM được dựng lại theo bài nhưng không tái lập được số công bố.** 675/1.529 chuỗi bắt được và 84/140 chuỗi báo nhầm chỉ có vì ngưỡng xuất phát ở T0 = 0,009, thấp hơn mức sàn 0,5; xuất phát từ sàn thì F1 còn 0,672.

## Cấu hình

| | U-SCAD | DeSFAM |
|---|---|---|
| Đầu vào | cửa sổ 256 sự kiện, bước 128; fastText 100 chiều | cửa sổ 5, 10 và 15 syscall, bước 3; hai điểm thành phần trên thang min–max |
| Mô hình | Transformer encoder–decoder; Adam 10⁻⁴, batch 16, che 15 %, tối đa 20 epoch, dừng sớm sau 3 epoch | VAE 32–8–32 và Isolation Forest; A = 0,25·VAE + 0,75·iForest; vòng phản hồi tối đa 3 lượt |
| Dữ liệu học | CB-DS: mọi cửa sổ; LID-DS: tối đa 21.000 cửa sổ mỗi kịch bản | mọi chuỗi bình thường của phần huấn luyện |
| Ngưỡng | SPOT, level 0,98, q 10⁻³, khởi động lại ở mỗi bản ghi | T0 = phân vị 99,5 của điểm VAE; EMA sau mỗi cửa sổ được chấm, sàn 0,5 |
| Kết luận cho một bản ghi | có một cảnh báo | ít nhất 2 % cửa sổ bị cờ |

## Cấu trúc

| Đường dẫn | Nội dung |
|---|---|
| `code/run_uscad.py` | U-SCAD: `run` (học, chấm), `evaluate` (kết quả tại ngưỡng đã chọn), `choose` (chọn level và q bằng nhãn) |
| `code/run_desfam.py` | DeSFAM: `dongting`, `lidds`, `pool` (gộp các kịch bản LID-DS); luôn ghi kèm kết quả khi ngưỡng xuất phát từ sàn |
| `code/baselines/` | `uscad/`, `desfam/`, `pot.py` (SPOT), `events.py` (đọc sự kiện) |
| `code/data/` | `cbds.py` (đổi bản phát hành CB-DS thành archive theo bố cục LID-DS 2021), `dongting.py`, `recordings.py`, `test-recordings.json.gz` (các bản ghi test được chấm và thời điểm khai thác) |
| `code/tests/` | Test trên dữ liệu tổng hợp nhỏ |
| `protocol/` | Protocol so sánh và mọi bản sửa đổi đã đăng ký |
| `env/host-compare-gpu.txt` | Phiên bản thư viện |

## Chạy lại

Cần Python 3.12 và các gói trong `env/host-compare-gpu.txt`. U-SCAD nên chạy trên GPU (`--device cuda`). Bước đổi CB-DS cần Docker. Dữ liệu không nằm trong gói: CB-DS (bài CHIDS), DongTing (Zenodo 6627050; lưu trang tính của `Baseline.xlsx` thành `split/kernel_convert_baseline.csv`), LID-DS 2021.

```bash
cd code
python -m pytest -q tests/

# U-SCAD trên CB-DS
python data/cbds.py <CB-DS.zip bản phát hành> --output <cbds>/CB-DS.zip --proc
python run_uscad.py run --archive <cbds>/CB-DS.zip --scenario CB-DS --out <out-uscad> --device cuda
python run_uscad.py evaluate --out <out-uscad>
python run_uscad.py choose --out <out-uscad>

# DeSFAM trên DongTing
python run_desfam.py dongting --data <dongting> --out <out-desfam>

# LID-DS 2021, từng kịch bản, mỗi phương pháp một thư mục ra riêng với CB-DS và DongTing
python run_uscad.py run --archive <lid-ds>/<kịch bản>.zip --scenario <kịch bản> --out <out-uscad-lidds> --device cuda
python run_uscad.py evaluate --out <out-uscad-lidds>
python run_desfam.py lidds --archive <lid-ds>/<kịch bản>.zip --scenario <kịch bản> --out <out-desfam-lidds>
python run_desfam.py pool --out <out-desfam-lidds>
```

Học lại từ đầu có thể lệch nhẹ giữa các máy và giữa GPU với CPU.
