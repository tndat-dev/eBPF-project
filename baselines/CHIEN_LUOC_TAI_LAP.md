# Chiến lược tái lập baseline và việc còn phải làm

Cập nhật: 02/01/2027, 01:25. File này nói **đang ở đâu, còn phải chạy cấu hình nào, có kết quả thì làm gì**. Quá trình và số liệu chi tiết nằm trong [TAI_LAP.md](TAI_LAP.md). Các bản đăng ký ("amendment") nằm trong [sentinel_pulse/protocol/](../sentinel_pulse/protocol/).

## 1. Tóm tắt

| Phương pháp | Tái lập được số của bài chưa | Còn phải làm |
|---|---|---|
| **U-SCAD** | **Coi như chưa chấp nhận (chủ đồ án, 01/01/2027).** Bản gần bài nhất hiện có đạt số của bài trên CB-DS khi chấm theo bản ghi (F1 0,961–0,985 ở bốn lần học, không dùng nhãn), nhưng còn khác bài ở năm chỗ và chưa đạt khi đếm từng cửa sổ | Học lại sáu biến thể sát chữ bài hơn (amendment 58), rồi trình thầy |
| **DeSFAM** | **Thầy chưa chấp nhận bản nào.** Bản gần nhất (VAE học có nhãn tấn công, một nửa tấn công của tập test bị thay một syscall) **đạt bảng 11 và hình 15 trên cả bốn cách chia chưa dùng, F1 0,898–0,921**. Hình 6 chưa khớp; học đúng chữ bài, không nhãn, F1 chỉ tới 0,39 | Trình thầy bản đã xác nhận. Bản có vòng phản hồi, không đổi tấn công của tập test, không được xác nhận (amendment 60). Còn mở: bản không nhãn và hình 6 |
| **CHIDS** | Đạt, chạy bằng code của tác giả | Không còn gì, trừ khi chấm phần official của LID-DS |

Ba baseline đã có đủ kết quả trên LID-DS 2021 development (15 kịch bản) để so với Pulse. Số của U-SCAD và DeSFAM trong đó là của các bản cũ, nay đều chưa được chấp nhận. Chốt được bản nào thì phải chạy lại LID-DS với bản đó.

## 2. Các cấu hình còn phải chạy

### 2.1 Đang chạy hoặc đã xếp hàng

| # | Cấu hình | Dữ liệu | Máy | Trạng thái | Ước xong |
|---|---|---|---|---|---|
| 1 | U-SCAD `nine`: chín trường của bảng 1 | CB-DS | .234 | Đang học | rạng sáng 3/1 |
| 2 | U-SCAD `miner`: thuật toán template dựng theo mục 3.3.2 | CB-DS | .234 | Đang học | rạng sáng 3/1 |
| 3 | U-SCAD `reduced`: fastText công khai rút còn 100 chiều | CB-DS | .235 | Đang học | rạng sáng 3/1 |
| 4 | **U-SCAD cả năm chỗ cùng lúc**, sát chữ bài nhất | CB-DS | .235 | Đang học | tối 3/1 (gồm cả hai cách giải mã) |
| 5 | U-SCAD `full`: decoder nhìn mọi đầu ra của encoder | CB-DS | .236 | Đang học | tối 3/1 (gồm cả hai cách giải mã) |
| 6 | U-SCAD `half`: 50 % bản ghi bình thường để học, 50 % để test | CB-DS | .236 | Đang học | rạng sáng 3/1 |
| 7 | U-SCAD đã sửa, fastText 50 (bảng 6 của bài) | CB-DS | .237 | **Xong 2/1: 891/891, 5/1.410, F1 0,975 theo bản ghi; 0,742 theo cửa sổ** | xong |
| 8 | U-SCAD đã sửa, ba mô hình đã có: chấm lại để lấy điểm **từng sự kiện** | CB-DS | .237 | Đang chấm | tối 2/1 |
| 9 | U-SCAD đã sửa, decoder nhận đầu ra của chính nó, bốn mô hình | CB-DS | .237 | Sau #8 | 4/1 |
| 10 | **DeSFAM** có nhãn, ba lượt phản hồi, tấn công nguyên bản, xác nhận trên cách chia 10–13 ([amendment 60](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-60.json)) | DongTing | .237 | **Xong 2/1: không đạt, 3/4 cách chia** | xong |
| 10b | **DeSFAM: mô hình thấy thứ tự syscall** trong cửa sổ (theo nhóm hoặc theo số syscall), không nhãn và có nhãn ([amendment 61](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-61.json)) | DongTing | .237 | **Xong 2/1: không đạt**, không nhãn F1 0,70, không hơn cách không dùng mô hình (0,76) | xong |
| 11 | DeSFAM, cách chia chính thức của DongTing, theo chuỗi | DongTing | .237 | Tạm dừng, xếp cuối hàng; chỉ để tham khảo | sau #9 |
| 12 | U-SCAD đã sửa trên LID-DS 2021 development, 12 kịch bản | LID-DS | .234–.236 | **Tạm dừng để nhường máy.** Xong 7, ZipSlip dừng sau vòng 7, CWE-89-SQL-injection sau vòng 4, ba kịch bản chưa bắt đầu | khi chốt được bản U-SCAD |

Các mốc là ước tính từ tốc độ đo được: hai tiến trình 7 luồng trên một máy, 2,9–3,6 giây mỗi bước học, 1.312 bước mỗi vòng, tối đa 20 vòng, tức 21–26 giờ học; chấm thêm khoảng 4 giờ, riêng cách giải mã bằng đầu ra của chính nó khoảng 13 giờ. Dừng sớm thì nhanh hơn.

### 2.2 Chỉ tính trên điểm đã lưu, không học lại

Đã đăng ký ở [amendment 45](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-45.json) và [46](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-46.json), làm ngay khi điểm có đủ.

| Cách đọc | Áp dụng cho | Để làm gì |
|---|---|---|
| Ngưỡng **động** SPOT, level 0,98, q 10⁻⁴, **không dùng nhãn**, trên lỗi của cửa sổ | mọi bản U-SCAD trên CB-DS | Ngưỡng của cổng tái lập |
| Cùng ngưỡng, trên lỗi của **từng sự kiện**; cửa sổ hay bản ghi bị báo khi có một sự kiện vượt | như trên | Đúng chữ mục 3.4.3 |
| Cùng ngưỡng, chạy **liền một mạch** qua mọi bản ghi theo thời gian | như trên | Giống hệ thống chạy thật |
| Năm cách đếm: bản ghi theo số đếm, bản ghi theo tỉ lệ, ba cách gán nhãn cửa sổ | như trên | Bài không nói đã đếm cách nào ([amendment 57](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-57.json)) |
| **Sau khi sửa bộ lọc:** luật template nhận theo điểm của chuỗi, giữ khối 128 và 128 sự kiện kế tiếp ([amendment 62](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-62.json), đang chạy trên .237) | bốn mô hình đã có; sau đó cả sáu biến thể | Bài chỉ đưa 13 % sự kiện vào mô hình, bản cài lại đưa 67–94 % |
| Cùng ngưỡng trên LID-DS; mức báo chỉnh theo từng kịch bản bằng dữ liệu bình thường | #12 | Khi chốt được bản U-SCAD |

### 2.3 Chỉ chạy khi có quyết định

| # | Cấu hình | Điều kiện | Ghi chú |
|---|---|---|---|
| 13 | Ba baseline trên LID-DS 2021 **official** (1.271 bản ghi tấn công, 7.938 bình thường) | Thầy chọn chấm baseline nào | Mô hình đã lưu, chỉ chấm, mỗi cấu hình một lần, phải đăng ký trước. Riêng U-SCAD khoảng 160 giờ máy, tức gần 2 ngày nếu dùng cả bốn máy (ước tính theo số bản ghi) |
| 14 | POT/SPOT làm quy tắc ngưỡng cho **Pulse** | Bạn đã duyệt 18/12, để sau | Chạy offline trên điểm đã có, đăng ký trước, không đổi hệ thống cuối |
| 15 | Chạy U-SCAD và DeSFAM song song với Pulse **trên cụm thật** | Cụm bật lại, worker đủ RAM | Có trong protocol gốc, chưa lên lịch. Lượt live cũ không đủ dữ liệu vì không lưu tham số và thứ tự syscall |

## 3. U-SCAD

**Coi như chưa chấp nhận từ 01/01/2027.** Bản thầy duyệt ngày 18/12 và bản đã sửa đều chỉ là ứng viên.

### 3.1 Hai bản đã có, và bài

| | Bài báo | Bản duyệt 18/12 | Bản đã sửa |
|---|---|---|---|
| Vector fastText | thư viện fastText, có chuẩn hoá độ dài từng từ | không chuẩn hoá | **có chuẩn hoá** |
| Trường tham số | chín trường, mỗi trường một cặp vector | ghép mọi trường thành một cặp | sáu trường, **mỗi trường một cặp** |
| Số chiều fastText | 100 (mục 3.4.2) hoặc 50 (bảng 6) | 100 | 100; có thêm một lần chạy 50 |
| Rút template | thuật toán riêng, không có code | Drain3 | Drain3 |
| Mô hình | Transformer 3 lớp, 8 đầu, 512 chiều, cửa sổ 256 | như bài | như bài |
| Bước cửa sổ | mỗi sự kiện một cửa sổ | 128 sự kiện | 128 sự kiện |
| Đầu vào của decoder khi chấm | đầu ra của chính nó | sự kiện thật liền trước | sự kiện thật liền trước; **chấm thêm cách của bài** |
| Huấn luyện | không nêu | Adam 10⁻⁴, batch 16, che 15 % loại syscall, tối đa 20 vòng, dừng sớm sau 3 vòng | như bản 18/12 |
| Dữ liệu học | 50 % dữ liệu, 50 % để test | CB-DS: mọi cửa sổ của 210/1.700 bản ghi bình thường; LID-DS: tối đa 21.000 cửa sổ mỗi kịch bản | như bản 18/12 |
| Ngưỡng | **động**, POT theo bài SPOT, không nêu tham số | động, SPOT 0,98 / 10⁻³, **chọn bằng nhãn** | động, SPOT mặc định 0,98 / 10⁻⁴, **không dùng nhãn** |
| Đơn vị chấm | cửa sổ (5.4; recall ở bảng 8 không thể ra từ 99 bản ghi) | bản ghi | bản ghi; báo thêm hai cách theo cửa sổ |

### 3.2 Kết quả hiện có trên CB-DS (bài: F1 0,991)

| | Bắt được | Báo nhầm | F1 theo bản ghi | AUC |
|---|---|---|---|---|
| Bản duyệt 18/12, tham số ngưỡng chọn bằng nhãn | 837/891 | 0/1.410 | 0,967 | 0,989 |
| Bản đã sửa, seed 0, ngưỡng mặc định, không dùng nhãn | 891/891 | 6/1.410 | 0,971 | 1,000 |
| Bản đã sửa, **seed 1**, cùng ngưỡng | 891/891 | 3/1.410 | **0,985** | 1,000 |
| Bản đã sửa, **seed 2**, cùng ngưỡng | 891/891 | 8/1.410 | **0,961** | 1,000 |

- **Ngưỡng ở mọi dòng đều là ngưỡng động**, cập nhật dọc từng bản ghi. Ở ngưỡng mặc định, không dùng nhãn, bản duyệt 18/12 chỉ đạt 0,605.
- **Tuỳ cách đếm** (amendment 57, xong 1/1): bản ghi theo tỉ lệ 0,997–0,999, đạt ở cả ba lần học; từng cửa sổ 0,75–0,85 tuỳ cách gán nhãn, không đạt; coi cả bản ghi tấn công là một đoạn thì 1,000. Bài không nói đã đếm cách nào.
- **CB-DS dễ:** chỉ cần danh sách syscall đã thấy cũng bắt đủ 891/891, không báo nhầm. Đạt trên CB-DS không có nghĩa là mạnh trên dữ liệu khác.

### 3.3 Chỗ còn khác bài, và biến thể để thử

Đọc lại toàn bài ngày 1/1. Mỗi biến thể chỉ đổi một chỗ so với bản đã sửa, biến thể cuối đổi cả năm.

| Chỗ khác | Bài | Biến thể |
|---|---|---|
| Trường tham số | bảng 1 có chín trường | `nine` |
| Decoder nhìn gì của encoder | hình 5: Transformer encoder–decoder | `full` |
| fastText | "a reduced 100-dimensional feature vector" | `reduced` |
| Rút template | BM25, LCS, Jaro, cây template | `miner` |
| Tỉ lệ học và test | 50 % và 50 % | `half` |
| **Cả năm** | | `nine+full+reduced+miner+half` |
| Ngưỡng áp lên từng sự kiện | mục 3.4.3: "if there are items in the sequence…" | cách đọc thêm, cho mọi bản |
| Decoder nhận đầu ra của chính nó | hình 5, mục 3.4.3 | chấm thêm, cho bản có `full` và bốn mô hình cũ |
| Số chiều fastText 50 | bảng 6 | #7 |
| Một cửa sổ mỗi 128 sự kiện, bài là mỗi sự kiện | | Không thử: tốn gấp 128 lần, nêu là hạn chế |
| **Tầng lọc theo template**, chỗ lệch thứ sáu, thấy khi đọc lại PDF ngày 2/1 | 3.3.2 điều kiện 4, 3.4.1, 5.3 | [amendment 62](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-62.json), không phải học lại |
| Bước lọc sơ bộ ở bộ thu | bài chỉ cho một ví dụ | Không thử được, nêu là hạn chế |
| KAS-DS, bảng 7 và 9 | | Không kiểm được, tác giả chưa công bố bản ghi |

### 3.4 Có kết quả thì làm gì

Tiêu chí: precision, recall và F1 đều trong ± 0,03 của 0,989; 0,994; 0,991 theo ít nhất một cách đếm, ngưỡng động, không dùng nhãn. Ghi trước khi chạy, ở [amendment 58](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-58.json).

| Tình huống | Việc làm |
|---|---|
| Bản gộp cả năm chỗ đạt | Học thêm seed 1 và 2. Cả ba đạt thì đây là bản trình thầy |
| Bản gộp trượt, biến thể đơn đạt | Học thêm hai seed cho biến thể đó; nêu chỗ nào làm bản gộp trượt |
| Chỉ bản đã sửa đạt | Trình bản đã sửa, kèm danh sách chỗ khác bài và kết quả của sáu biến thể |
| Không bản nào đạt khi đếm từng cửa sổ | Không loại bản nào: chủ đồ án chốt chấm theo bản ghi ngày 2/1 ([amendment 63](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-63.json)), mốc F1 0,961. Nói thẳng là bảng 8 của bài đếm theo cửa sổ và theo cách đó thì không đạt tới |
| Chốt được bản | Chạy lại LID-DS với bản đó (#12), rồi cập nhật gói [re-implement/](re-implement/README.md), bảng so với Pulse, slide và báo cáo |

Kết quả trên LID-DS không dùng để chọn bản.

## 4. DeSFAM

**Thầy chưa chấp nhận bản nào, đang làm tiếp (1/1).** Bản VAE học có nhãn đạt bảng 11 và hình 15 trên bốn cách chia chưa dùng (bước 8); học đúng chữ bài, không nhãn, thì chưa đạt. Luật dừng của amendment 31 và 43 đã rút.

Các lượt trước đều chia theo chuỗi, và gần như mọi cách đọc đều kết luận theo chuỗi. Mức cao nhất là độ chính xác cân bằng 0,843, dù ngưỡng chọn bằng nhãn test (bài 0,94).

**Phát hiện mới: bài chấm theo cửa sổ, không theo chuỗi.** Hình 15 là hình vector, nên đọc được đúng toạ độ: FPR 2,09 %, recall 89,4 %, 26,48 % tấn công. Tập test nhỏ nhất khớp cả bốn số cần 12.313 mẫu bình thường (9.678 nếu cho sai số gấp đôi), trong khi DongTing chỉ có 6.850 chuỗi bình thường. FPR 2,09 % cũng gần đúng bằng tỉ lệ 2 % đặt cho Isolation Forest.

Thứ tự thử:

| Bước | Thử gì | Đi tiếp khi |
|---|---|---|
| 1 | Cắt cửa sổ trước rồi chia ngẫu nhiên, mỗi cửa sổ là một mẫu. **Trượt: bắt 0,415** | Recall ở FPR 2,09 % đạt từ 0,8635 (bài 0,8935), ngưỡng lấy từ dữ liệu bình thường |
| 2 | Như trên, tấn công trong tập test có chèn syscall rủi ro cao, vì bài có nói biến đổi chuỗi tấn công. **Trượt: bắt 0,623** | Như trên, và phải ghi rõ là tấn công đã biến đổi |
| 2b | Gán nhãn cửa sổ theo `clone`/`setuid`, năm cách. **Trượt; gần bài nhất: F1 0,833, bắt 0,849, báo nhầm 0,068** | Như trên |
| 2c | Kho mẫu bình thường lấy từ toàn bộ phần bình thường. **Trượt: mô hình quyết định thì F1 0,796; F1 0,951 chỉ do tra kho mẫu đã chứa dữ liệu test** | F1, độ chính xác cân bằng, độ chính xác trong ± 0,03 |
| 3 | Học VAE đúng chữ của bài, chỉ tối thiểu lỗi tái tạo; bản cũ cộng thêm thành phần KL. Kèm học lâu hơn, tốc độ học nhỏ hơn, rừng lớn hơn. **Trượt: bắt 0,456; bỏ KL thì tái tạo tốt hơn nhưng phát hiện không tốt hơn** (amendment 50) | Như bước 1 |
| 4 | Cho cửa sổ tấn công tham gia lúc học, vì bài viết "tập huấn luyện cân bằng" và "18,966 labeled sequences to train and calibrate". Bảy cách ghép. **Hai cách sát chữ nhất, không dùng nhãn, trượt. VAE học có nhãn thì đạt: F1 0,890, bắt 0,853, báo nhầm 0,023.** Mốc bắt 0,8635 thì còn thiếu một chút (amendment 51) | Như trên, và phải ghi rõ mô hình đã thấy tấn công lúc học |
| 5 | Cấu hình đạt: khoá lại, chạy trên bốn cách chia mới, và trên cách chia theo chuỗi để biết bao nhiêu phần do cửa sổ gần giống nhau ở hai phía. **Trượt (amendment 52, 1/1): F1 0,828–0,887 ở bốn cách chia mới, 0,79–0,80 khi chia theo chuỗi** | F1, độ chính xác cân bằng và độ chính xác đều trong ± 0,03 của bài, ở cả bốn cách chia |
| 6 | Học đúng chữ bài, không dùng nhãn; quét số syscall `clone`/`setuid` chèn vào tấn công của tập test, vì bài có nói chèn nhưng không nói bao nhiêu. **Trượt (amendment 53, 1/1): không mức chèn nào khớp hình 6; muốn đạt hình 15 phải thay khoảng một nửa số syscall của mỗi cửa sổ tấn công** | Cùng một mức chèn khớp cả bảng 11 lẫn sáu số F1 của hình 6 |
| 7 | Hai chỗ bài bỏ ngỏ: rừng cô lập học trên biểu diễn ẩn của VAE, và VAE học lâu hơn. Cả bản không nhãn lẫn bản có nhãn, chấm trung bình trên năm cách chia đã dùng ([amendment 54](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-54.json)). **Đi tiếp, chỉ khớp bảng 11 (1/1): VAE có nhãn học tối đa 200 vòng, một nửa tấn công của tập test bị thay một syscall, F1 0,918, cả năm cách chia đạt. Rừng trên biểu diễn ẩn không giúp; không nhãn thì F1 tối đa 0,39** | Khớp cả bảng 11 lẫn hình 6; hoặc F1 trung bình từ 0,90 và ít nhất bốn trong năm cách chia đạt |
| 8 | Cấu hình đạt ở bước 7: khoá lại, chạy trên bốn cách chia chưa dùng lần nào ([amendment 56](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-56.json)). **ĐẠT (1/1): F1 0,898; 0,901; 0,921; 0,911, cả bốn trong ± 0,03. Chia theo chuỗi 0,899; giữ cả chuỗi giống hệt ở một phía 0,856** | Đạt ở cả bốn |
| 9 | Hình 6: riêng rừng cô lập của bài có F1 0,87, của đồ án chỉ 0,40. Bốn đầu vào khác cho rừng ([amendment 55](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-55.json)). **Không đạt (1/1): rừng trên lỗi tái tạo từng đặc trưng cho F1 0,887 khi đứng riêng, khớp hai đầu của hình 6, nhưng cộng với VAE không tạo được đỉnh 0,93** | Khớp cả bảng 11 lẫn sáu số F1 của hình 6 |
| 10 | Bốn chỗ bài mô tả mà chưa dựng ở mức cửa sổ: cửa sổ 5/10/15 gộp, học trên toàn bộ cửa sổ bình thường, vòng phản hồi ba lượt, T0 từ dữ liệu học; cả bản không nhãn lẫn có nhãn ([amendment 59](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-59.json)). **Không cấu hình nào đi tiếp (2/1): không nhãn F1 tối đa 0,41 với tấn công nguyên bản; không cách nào khớp hình 6** | Bản không nhãn đạt bảng 11 với tối đa một syscall bị thay ở một nửa tấn công; hoặc bản có nhãn đạt cả bảng 11 lẫn hình 6. Rồi xác nhận trên cách chia 10–13 |
| 11 | Nhận xét từ bước 10: có nhãn và ba lượt phản hồi thì tấn công nguyên bản cũng khớp bảng 11 (F1 0,899, 3/3 cách chia đã dùng). Chạy trên cách chia 10–13 ([amendment 60](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-60.json)). **Không đạt (2/1): 3/4 cách chia, cách chia 11 F1 0,852** | Đạt ở cả bốn; khi đó bỏ được phần "thay một syscall" |
| 12 | Cho mô hình thấy thứ tự syscall: bài viết VAE "reconstruct benign syscall windows" và "models nonlinear sequence structures", các bước trước chỉ đưa vào tần suất nhóm. Kèm cách chấm bỏ cửa sổ tấn công giống hệt cửa sổ bình thường đã học ([amendment 61](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-61.json)). **Không đạt (2/1): không nhãn F1 0,70, thấp hơn cách gắn cờ mọi cửa sổ chưa gặp (0,76); có nhãn thì tần suất vẫn tốt nhất** | Không nhãn: đạt bảng 11. Có nhãn: tấn công nguyên bản đạt ở cả ba cách chia, F1 trung bình từ 0,91. Rồi xác nhận trên cách chia 14–17 |

Ở bước 5 có một số phụ đáng ghi: khi mỗi cửa sổ tấn công của tập test bị thay một syscall, cấu hình của bước 4 nằm trong ± 0,03 ở cả bốn cách chia mới (F1 trung bình 0,924). Bước 7 chấm lại cách đọc này.

Khi viết về bản ở bước 7 và 8, phải nói rõ thầy chưa chấp nhận, và: (1) tỉ lệ tấn công bị biến đổi là số tự do, mức bắt đi từ 0,854 (không đổi) tới 0,951 (đổi hết), nên khớp 0,90 là bằng chứng yếu; (2) dùng nhãn tấn công để học VAE là giả định của đồ án, bài viết VAE chỉ học cửa sổ bình thường; (3) cửa sổ cạnh nhau trùng 12/15 syscall, nên chia ngẫu nhiên theo cửa sổ đưa bản gần giống vào cả hai phía; (4) hình 6 của bài không khớp, rừng cô lập hầu như không đóng góp. Kết quả như vậy cho biết bài có thể đã đo thế nào, không cho biết phương pháp phát hiện tấn công chưa biết tốt đến đâu.

**Với LID-DS:** phần học của LID-DS không có bản ghi tấn công, nên bản này không học được ở đó nếu không mượn tấn công từ DongTing. Phải quyết định trước khi dùng nó để so với Pulse.

Cấu hình đang dùng tạm, chưa được thầy chấp nhận:

| | Bài | Cấu hình dùng tạm |
|---|---|---|
| Cửa sổ | 15 syscall, bước 3; thuật toán 2 nêu 5, 10, 15 | 5, 10, 15 syscall, bước 3, chung một ngưỡng |
| Mô hình | VAE 32–8–32 và Isolation Forest 2 % | như bài; Adam 10⁻³, batch 256, tối đa 50 vòng, 100 cây |
| Trọng số VAE (α) | 0,7 | **0,25** |
| Thang hai điểm | không nêu | min–max |
| Ngưỡng đầu T0 | phân vị 99,5 | phân vị 99,5 của điểm VAE |
| Cập nhật ngưỡng | EMA, β 0,9, sàn 0,5 | như bài, theo phương trình 3 |
| Kết luận cho một chuỗi | không nêu | ít nhất 2 % cửa sổ bị cờ, chọn bằng nhãn |
| Vòng phản hồi | có nêu, không mô tả | tối đa 3 lượt |

| Dữ liệu | Kết quả |
|---|---|
| DongTing | F1 0,926 (bài 0,92); độ chính xác cân bằng 0,865 (bài 0,94) |
| LID-DS 2021 development | 157/544, 28/3.403 báo nhầm, F1 0,431 |

- Mục #11 ở bảng 2.1 vẫn chia theo chuỗi nên chỉ để tham khảo.

## 5. CHIDS

Dùng nguyên code tác giả ([Asbatel/ContainerHIDS](https://github.com/Asbatel/ContainerHIDS), commit 84f5b86), không sửa.

| Dữ liệu | Kết quả |
|---|---|
| CB-DS | F1 0,9996 ở cả 9 kịch bản (bài 0,9943–0,9981): **đạt** |
| LID-DS 2021 development | 485/544, 424/3.403 báo nhầm, F1 0,668 |

Đây là baseline đáng tin nhất vì chạy bằng code gốc, nên cần có mặt nếu chấm phần official.

## 6. So với Pulse hiện nay

LID-DS 2021 development, 15 kịch bản. U-SCAD là bản duyệt 18/12, DeSFAM là bản dùng tạm; cả hai nay chưa được chấp nhận:

| | Bắt được | Báo nhầm | F1 | AUC trung bình |
|---|---|---|---|---|
| Pulse | 529/544 | 5/3.403 | 0,981 | 0,996 |
| CHIDS | 485/544 | 424/3.403 | 0,668 | 0,855 |
| DeSFAM (bản dùng tạm) | 157/544 | 28/3.403 | 0,431 | 0,764 |
| U-SCAD (bản duyệt 18/12) | 352/544 | 1.531/3.403 | 0,290 | 0,672 |

Cấu hình Pulse được chọn trên chính phần development này, nên phép so nghiêng về Pulse. Phần official (#13) cho thêm một phép so trên dữ liệu chưa dùng để chỉnh baseline nào.

## 7. Việc chờ quyết định

| Ai | Việc | Khi nào |
|---|---|---|
| Thầy | Chấp nhận bản U-SCAD nào | Khi có #1–#9, khoảng 3–4/1 |
| Thầy | Chấm baseline nào trên LID-DS official. Đề xuất: CHIDS, U-SCAD bản được chọn, và DeSFAM khi có bản được chấp nhận | Cùng lúc |
| Thầy | Chấp nhận bản DeSFAM nào | Đã có bản được xác nhận (bước 8); trình cùng kết quả bước 10 |
| Chủ đồ án, thầy | DeSFAM trên LID-DS: giữ bản dùng tạm, hay học kèm tấn công của DongTing | Ngay khi thầy chọn bản có nhãn |
| Chủ đồ án | Khi nào chạy POT/SPOT cho Pulse (#14) và bật lại cụm (#15) | Sau khi chốt baseline |

## 8. Không làm nữa

| Việc | Lý do |
|---|---|
| DeSFAM kết luận theo chuỗi | Đã thử mọi thang điểm, α, cửa sổ và cách gộp; trần cao nhất 0,843, và Hình 15 cho thấy bài không đếm theo chuỗi |
| U-SCAD học lâu hơn | Học 87 vòng: báo nhầm 53/1.410, F1 0,755, trong khi bản 20 vòng được 0,967. AUC không giảm |
| Dùng POT cố định cho U-SCAD | Bài dùng ngưỡng động. POT cố định là đồ án đọc nhầm đường ngang ở hình 9, 10; đường đó chỉ là giữa trục |
| FedMon | Đã bỏ khỏi phép so ngày 11/12 |
| STIDE, mô hình học sâu khác, Falco | Tạm dừng từ 3/12, chờ chủ đồ án mở lại |
| Liên hệ lại tác giả | Không trả lời, mail trường không còn dùng được |

## 9. Câu phải đi kèm khi trích số

- **U-SCAD, bản duyệt 18/12:** "Chọn ngưỡng bằng nhãn và chấm theo bản ghi là hai phần đồ án thêm. Từ 01/01/2027 coi như chưa chấp nhận."
- **U-SCAD, bản đã sửa:** "Đạt F1 công bố trên CB-DS khi chấm theo bản ghi, không dùng nhãn, ở ba lần học. Bài đếm theo cửa sổ, và đếm như vậy thì chưa đạt."
- **DeSFAM, bản xác nhận 1/1:** "Đạt bảng 11 và hình 15 trên bốn cách chia chưa dùng, khi VAE học có nhãn tấn công và một nửa tấn công của tập test bị thay một syscall. Hai phần đó do đồ án thêm. Học đúng chữ bài thì không đạt. Thầy chưa chấp nhận."
- **DeSFAM (bản dùng tạm):** "Dựng lại theo bài, chưa tái lập được số công bố." Kèm hai điều: 675/1.529 chuỗi bắt được và 84/140 báo nhầm chỉ có vì ngưỡng xuất phát 0,009 thấp hơn sàn 0,5 (xuất phát từ sàn thì F1 còn 0,672); và phương pháp thực chất gần như chỉ là Isolation Forest.
- **Mọi so sánh trên LID-DS development:** "Cấu hình Pulse được chọn trên phần này."

## 10. Vận hành

| Việc | Lệnh hoặc nơi xem |
|---|---|
| Tiến độ sáu biến thể U-SCAD | `ssh 10.1.16.234 'tail -n 2 /mnt/sentinel-pulse-archive/compare-1210/a58/logs/*.log'` |
| Tiến độ DeSFAM (#10) | `ssh 10.1.16.237 'tail -n 3 /mnt/sentinel-pulse-archive/compare-1210/a60/run.log'` |
| fastText 50 và hàng đợi trên .237 | `ssh 10.1.16.237 'tail -n 1 /mnt/sentinel-pulse-archive/compare-1210/a44/logs/ft50.log; systemctl status compare-a44 compare-a43 compare-a44-own'` |
| Chạy tiếp LID-DS (#12) | xoá thư mục claim của kịch bản cần chạy trong NFS `/mnt/sentinel-pulse-archive/compare-1210/a41/claims/`, rồi khởi động lại unit `uscad-a41` |
| Kết quả cổng | NFS `/mnt/sentinel-pulse-archive/compare-1210/a44/gate-true-events.json` (cách giải mã đang dùng), `gate-own-outputs.json` cùng thư mục (đúng chữ của bài) |
| Mô hình | CB-DS: `/var/tmp/compare/a44-models` trên .237; LID-DS: NFS `/mnt/sentinel-pulse-archive/compare-1210/a41/models` |
| Script | Học: [compare_a44_lab.sh](../scripts/compare_a44_lab.sh), [compare_a41_lab.sh](../scripts/compare_a41_lab.sh). Chấm: [compare_a44_own_outputs.sh](../scripts/compare_a44_own_outputs.sh), [uscad_a44_gate.py](../scripts/analysis/uscad_a44_gate.py), [uscad_cbds_a33.py](../scripts/analysis/uscad_cbds_a33.py), [compare_with_pulse.py](../scripts/analysis/compare_with_pulse.py), [calibrated_reading.py](../scripts/analysis/calibrated_reading.py) |

**Rủi ro chính là RAM của máy ảo.** Lúc 03:16 ngày 31/12, job trên .236 bị dừng vì cả máy hết RAM, dù job chỉ dùng 10,9 trên 31 GB; nhiều khả năng ESXi đã thu lại phần còn lại. Mô hình đã học không mất, chỉ phải chấm lại từ đầu. Cả bốn máy nay đều có swap tạm. Học bị cắt thì đi tiếp từ vòng cuối; mỗi kịch bản LID-DS được thử hai lần, trượt cả hai thì nêu tên kịch bản đó.

**Dọn khi xong:** swap tạm (`/swap-a41` trên .234, `/swap-compare` trên .235, .236 và .237), `/etc/needrestart/conf.d/50-compare-jobs.conf` trên cả bốn máy, NFS `a44/data` và `a41/diag`, `/var/tmp/compare/cbds-proc` trên .237.
