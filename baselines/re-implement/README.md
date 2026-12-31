# Gói tái lập U-SCAD và DeSFAM

Gói chứa code của U-SCAD và DeSFAM, mỗi phương pháp đúng một cấu hình: cấu hình đã chọn làm baseline để so với Pulse. Hai bài không công bố code, nên cả hai là bản tự cài; mọi chỗ bài không nêu được ghi trong [uscad/CHOICES.md](code/baselines/uscad/CHOICES.md) và [desfam/CHOICES.md](code/baselines/desfam/CHOICES.md). **Cách cài, chuẩn bị dữ liệu, chạy và nạp lại mô hình: [HUONG_DAN.md](HUONG_DAN.md).** Thư mục này chạy được một mình, không cần phần còn lại của repo đồ án. Gói không có code của Pulse. CHIDS dùng nguyên code tác giả (`github.com/Asbatel/ContainerHIDS`, commit 84f5b86) nên không chép vào đây.

## Kết quả

| Phương pháp | Dữ liệu | Số của bài | Kết quả | File |
|---|---|---|---|---|
| U-SCAD | CB-DS, 9 kịch bản | F1 0,991 | F1 0,967; bắt 837/891, báo nhầm 0/1.410; AUC 0,989 | `results/uscad-cbds.json` |
| U-SCAD | LID-DS 2021 development, 15 kịch bản | không có | F1 0,290; bắt 352/544, báo nhầm 1.531/3.403; AUC trung bình các kịch bản 0,672 | `results/uscad-lidds2021.json` |
| DeSFAM | DongTing, tập test chính thức | F1 0,92; accuracy 0,96 | F1 0,926; accuracy 0,894; báo nhầm 140/678. Quy về 26,5 % tấn công như bài: F1 0,746; accuracy 0,831 | `results/desfam-dongting.json` |
| DeSFAM | LID-DS 2021 development, 15 kịch bản | không có | F1 0,431; bắt 157/544, báo nhầm 28/3.403; AUC 0,731. Ngưỡng xuất phát từ sàn: F1 0,431; 157/544; 27/3.403 | `results/desfam-lidds2021.json` |
| CHIDS | CB-DS, 9 kịch bản | F1 0,9943–0,9981 | F1 0,9996 | `results/chids-cbds.json` |
| CHIDS | LID-DS 2021 development, 15 kịch bản | không có | F1 0,668; bắt 485/544, báo nhầm 424/3.403; AUC trung bình các kịch bản 0,855 | `results/chids-lidds2021.json` |

- **U-SCAD chưa tái lập theo cách của bài.** Chấm theo bản ghi và chọn level, q của SPOT bằng nhãn tấn công là hai phần đồ án thêm; thầy hướng dẫn chấp nhận cách đọc này làm baseline.
- **U-SCAD học lâu hơn cho kết quả tệ hơn.** Khi tăng giới hạn từ 20 lên 200 epoch (dừng ở epoch 87), F1 còn 0,755 và báo nhầm 53/1.410; AUC không giảm (0,995). Số epoch được chọn sau khi xem kết quả CB-DS.
- **U-SCAD trên LID-DS báo nhầm nhiều.** q 10⁻³ là xác suất vượt ngưỡng của mỗi cửa sổ, chọn trên CB-DS có bản ghi ngắn; bản ghi LID-DS dài tới hàng nghìn cửa sổ nên thường có ít nhất một lần vượt. Ở 8 kịch bản, điểm số vẫn tách được tấn công (AUC từ 0,917); 7 kịch bản còn lại thì không (AUC tối đa 0,682).
- **U-SCAD còn hai chỗ nhúng tham số khác bài:** vector fastText chưa được chuẩn hoá độ dài, và mọi trường tham số được ghép vào một vector thay vì mỗi trường một vector. Trên LID-DS, 95–98 % lỗi tái tạo đến từ vector fastText. Hai chỗ này có thể làm kết quả LID-DS thấp hơn bản của bài; khi sửa cả hai và chạy thử bốn trường hợp, AUC tăng từ 0,111 lên 1,000 ở PHP_CWE-434 và từ 0,989 lên 1,000 trên CB-DS, còn CVE-2014-0160 và CVE-2017-7529 không đổi. Gói này vẫn chứa cấu hình đã được chấp nhận, chưa có hai sửa đổi đó.
- **CHIDS trên LID-DS báo nhầm tập trung ở hai kịch bản** (CVE-2020-13942 226/227, EPS_CWE-434 152/228). CHIDS nhớ nguyên đường dẫn file đã thấy khi học, còn hai ứng dụng này tạo tên file ngẫu nhiên.
- **DeSFAM được dựng lại theo bài nhưng chưa tái lập được số công bố.** Thầy hướng dẫn chưa chấp nhận bản DeSFAM nào; cấu hình trong gói là bản dùng tạm, việc tái lập đang tiếp tục. 675/1.529 chuỗi bắt được và 84/140 chuỗi báo nhầm chỉ có vì ngưỡng xuất phát ở T0 = 0,009, thấp hơn mức sàn 0,5; xuất phát từ sàn thì F1 còn 0,672. Trên LID-DS, xuất phát từ sàn chỉ bớt một báo nhầm.
- **DeSFAM trên LID-DS bắt được ít:** ở bốn kịch bản có AUC 0,975–0,980, luật 2 % chỉ bắt 27/143 bản ghi. Ở CVE-2019-5418, mô hình cửa sổ 5 và 10 phân kỳ nên chỉ cửa sổ 15 còn tác dụng.
- **DeSFAM thực chất gần như chỉ là Isolation Forest.** Trên thang min–max, lỗi VAE bị một giá trị ngoại lai khi học ép về gần 0; bỏ hẳn VAE thì F1 trên DongTing vẫn 0,924. Bài đặt trọng số VAE 0,7.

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
| `HUONG_DAN.md` | Hướng dẫn từng bước: môi trường, tải và nạp dữ liệu, chạy, nạp mô hình, đọc file kết quả |
| `code/run_uscad.py` | U-SCAD: `run` (học, chấm), `evaluate` (kết quả tại ngưỡng đã chọn), `choose` (chọn level và q bằng nhãn) |
| `code/run_desfam.py` | DeSFAM: `dongting`, `lidds`, `pool` (gộp các kịch bản LID-DS); luôn ghi kèm kết quả khi ngưỡng xuất phát từ sàn |
| `code/baselines/` | `uscad/`, `desfam/`, `pot.py` (SPOT), `events.py` (đọc sự kiện) |
| `code/data/` | `cbds.py` (đổi bản phát hành CB-DS thành archive theo bố cục LID-DS 2021), `dongting.py`, `recordings.py`, `test-recordings.json.gz` (các bản ghi test được chấm và thời điểm khai thác) |
| `code/tests/` | Test trên dữ liệu tổng hợp nhỏ |
| `models/desfam-dongting/` | Ba mô hình DeSFAM baseline đã học trên DongTing (cửa sổ 5, 10, 15) |
| `results/` | Kết quả trong bảng ở trên |
| `protocol/` | Protocol so sánh và mọi bản sửa đổi đã đăng ký |
| `env/host-compare-gpu.txt` | Phiên bản thư viện |
