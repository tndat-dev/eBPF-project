# Chiến lược tái lập baseline và việc còn phải làm

Cập nhật: 01/01/2027, 22:05. File này nói **đang ở đâu, còn phải chạy cấu hình nào, có kết quả thì làm gì**. Quá trình và số liệu chi tiết nằm trong [TAI_LAP.md](TAI_LAP.md). Các bản đăng ký ("amendment") nằm trong [sentinel_pulse/protocol/](../sentinel_pulse/protocol/).

## 1. Tóm tắt

| Phương pháp | Tái lập được số của bài chưa | Còn phải làm |
|---|---|---|
| **U-SCAD** | Bản được thầy chấp nhận: chưa. Bản đã sửa cho sát bài hơn: **đạt cổng tái lập trên CB-DS ngày 1/1** khi chấm theo bản ghi, cả hai lần học mới (F1 0,985 và 0,961; lần sau sát mép) | Chạy nốt LID-DS và hai lượt phụ trên CB-DS, rồi trình thầy |
| **DeSFAM** | Chưa. **Thầy chưa chấp nhận bản nào.** Bản gần nhất (VAE học có nhãn tấn công, tối đa 200 vòng): trung bình năm cách chia đã dùng **khớp mọi số của bảng 11 và hình 15 trong ± 0,01** (F1 0,918), nhưng chưa khớp hình 6 và chưa xác nhận trên cách chia mới | Xác nhận trên bốn cách chia chưa dùng (đang xếp hàng); tìm tiếp lời giải cho hình 6 |
| **CHIDS** | Đạt, chạy bằng code của tác giả | Không còn gì, trừ khi chấm phần official của LID-DS |

Ba baseline đã có đủ kết quả trên LID-DS 2021 development (15 kịch bản) để so với Pulse. Số của DeSFAM trong đó là của bản đang dùng tạm, chưa được thầy chấp nhận. Việc còn lại: tái lập tiếp DeSFAM, và quyết định có thay U-SCAD bằng bản đã sửa không.

## 2. Các cấu hình còn phải chạy

### 2.1 Đang chạy hoặc đã xếp hàng

| # | Cấu hình | Dữ liệu | Máy | Trạng thái lúc 22:05 ngày 1/1 | Ước xong |
|---|---|---|---|---|---|
| 1 | U-SCAD đã sửa, fastText 100, **seed 1** | CB-DS | .237 | **Xong 31/12, đạt:** 891/891, 3/1.410 báo nhầm, F1 0,985 | xong |
| 2 | U-SCAD đã sửa, fastText 100, **seed 2** | CB-DS | .237 | **Xong 1/1, đạt, sát mép:** 891/891, 8/1.410 báo nhầm, F1 0,961 | xong |
| 3 | U-SCAD đã sửa, **fastText 50**, seed 0 | CB-DS | .237 | Đang học từ 13:32 ngày 1/1, xong 9/20 vòng | sáng 2/1 |
| 4 | DeSFAM, cách chia chính thức của DongTing, ba bảng nhóm × hai thang đặc trưng | DongTing | .237 | Tạm dừng, tự chạy tiếp sau #3; chỉ để tham khảo | tối 2/1 |
| 5 | U-SCAD đã sửa, **giải mã đúng chữ của bài**, cho mô hình cũ và ba mô hình #1–#3 | CB-DS, đủ 2.301 bản ghi test | .237 | Chờ #4; không học lại, chỉ chấm | sáng 3/1 |
| 6 | U-SCAD đã sửa, fastText 100, seed 0 | LID-DS 2021 development, 12 kịch bản | .234, .235, .236 | Xong 6, đang chạy 3, còn chờ 3 | sáng 4/1 |
| 6b | **DeSFAM, đơn vị là cửa sổ**, chia ngẫu nhiên theo cửa sổ, ba bảng nhóm × hai thang đặc trưng; kèm nhánh tấn công có chèn syscall rủi ro ([amendment 47](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-47.json) đến [51](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-51.json)) | DongTing | .237 | Amendment 47–50 và 53 không đạt; 51 có cấu hình đạt trên một cách chia, 52 chạy lại trên cách chia mới thì không đạt; 54 có cấu hình khớp bảng 11 trên trung bình năm cách chia, chờ xác nhận; [55](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-55.json) đang chạy | tối 1/1 |

Chi tiết #6:
- **Xong:** EPS_CWE-434, CVE-2020-13942, CVE-2019-5418, CVE-2017-12635_6, Juice-Shop, CVE-2020-9484. Ba kịch bản khác đã có từ lượt ngắn: CVE-2014-0160, CVE-2017-7529, PHP_CWE-434.
- **Đang chạy:** ZipSlip (.234), CVE-2018-3760 (.235, học xong, đang chấm), CWE-89-SQL-injection (.236).
- **Chờ, theo thứ tự:** CVE-2020-23839, CVE-2012-2122, Bruteforce_CWE-307.

Các mốc là ước tính từ thời gian đo được: trên CB-DS mỗi lần học và chấm khoảng 19–21 giờ; trên LID-DS bốn kịch bản đã xong mất 19–41 giờ mỗi kịch bản; giải mã đúng chữ khoảng 3 giờ mỗi mô hình.

### 2.2 Chỉ tính trên điểm đã lưu, không học lại

Đã đăng ký ở [amendment 45](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-45.json) và [46](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-46.json), làm ngay khi điểm có đủ.

| # | Cách đọc | Áp dụng cho | Để làm gì |
|---|---|---|---|
| 7 | Ngưỡng **động** SPOT mặc định, level 0,98, q 10⁻⁴, **không dùng nhãn** | #1, #2, #3, #5 | **Đây là ngưỡng của cổng tái lập**, đúng cách bài mô tả |
| 8 | Cùng ngưỡng đó trên LID-DS | #6 | Một cấu hình không nhãn dùng chung cho cả hai bộ dữ liệu |
| 9 | Mức báo chỉnh theo từng kịch bản bằng dữ liệu bình thường | #6 | Các baseline khác đều đã có cách đọc phụ này |

### 2.3 Chỉ chạy khi có quyết định

| # | Cấu hình | Điều kiện | Ghi chú |
|---|---|---|---|
| 10 | Ba baseline trên LID-DS 2021 **official** (1.271 bản ghi tấn công, 7.938 bình thường) | Thầy chọn chấm baseline nào | Mô hình đã lưu, chỉ chấm, mỗi cấu hình một lần, phải đăng ký trước. Riêng U-SCAD khoảng 160 giờ máy, tức gần 2 ngày nếu dùng cả bốn máy (ước tính theo số bản ghi) |
| 11 | POT/SPOT làm quy tắc ngưỡng cho **Pulse** | Bạn đã duyệt 18/12, để sau | Chạy offline trên điểm đã có, đăng ký trước, không đổi hệ thống cuối |
| 12 | Chạy U-SCAD và DeSFAM song song với Pulse **trên cụm thật** | Cụm bật lại, worker đủ RAM | Có trong protocol gốc, chưa lên lịch. Lượt live cũ không đủ dữ liệu vì không lưu tham số và thứ tự syscall |

## 3. U-SCAD

### 3.1 Ba cấu hình cần phân biệt

| | Bài báo | Bản được chấp nhận (baseline hiện tại) | Bản đã sửa (đang kiểm) |
|---|---|---|---|
| Vector fastText | thư viện fastText, có chuẩn hoá độ dài từng từ | không chuẩn hoá | **có chuẩn hoá** |
| Trường tham số | mỗi trường một cặp vector | ghép mọi trường thành một cặp | **mỗi trường một cặp** |
| Số chiều fastText | 100 (mục 3.4.2) hoặc 50 (bảng 6) | 100 | 100; có thêm một lần chạy 50 |
| Rút template | thuật toán riêng, không có code | Drain3 | Drain3 |
| Mô hình | Transformer 3 lớp, 8 đầu, 512 chiều, cửa sổ 256 | như bài | như bài |
| Bước cửa sổ | mỗi sự kiện một cửa sổ | 128 sự kiện | 128 sự kiện |
| Đầu vào của decoder khi chấm | đầu ra của chính nó | sự kiện thật liền trước | sự kiện thật liền trước; **chấm thêm cách của bài** |
| Huấn luyện | không nêu | Adam 10⁻⁴, batch 16, che 15 % loại syscall, tối đa 20 vòng, dừng sớm sau 3 vòng | như bản được chấp nhận |
| Dữ liệu học | không nêu | CB-DS: mọi cửa sổ; LID-DS: tối đa 21.000 cửa sổ mỗi kịch bản | như bản được chấp nhận |
| Ngưỡng | **động**, POT theo bài SPOT, không nêu tham số | động, SPOT 0,98 / 10⁻³, **chọn bằng nhãn** | động, SPOT mặc định 0,98 / 10⁻⁴, **không dùng nhãn** |
| Đơn vị chấm | không nêu | bản ghi | bản ghi; báo thêm hai cách theo cửa sổ |

### 3.2 Kết quả hiện có trên CB-DS (bài: F1 0,991)

| | Bắt được | Báo nhầm | F1 theo bản ghi | AUC |
|---|---|---|---|---|
| Bản được chấp nhận, tham số ngưỡng chọn bằng nhãn | 837/891 | 0/1.410 | 0,967 | 0,989 |
| Bản đã sửa, seed 0, ngưỡng mặc định, không dùng nhãn | 891/891 | 6/1.410 | 0,971 | 1,000 |
| Bản đã sửa, **seed 1**, cùng ngưỡng | 891/891 | 3/1.410 | **0,985** | 1,000 |
| Bản đã sửa, **seed 2**, cùng ngưỡng | 891/891 | 8/1.410 | **0,961** | 1,000 |

- **Ngưỡng ở mọi dòng đều là ngưỡng động**, cập nhật dọc từng bản ghi. Ở ngưỡng mặc định, không dùng nhãn, bản được chấp nhận chỉ đạt 0,605.
- **Theo cửa sổ thì tuỳ cách đếm:** 1,000 nếu tính cả bản ghi tấn công là một đoạn, khoảng 0,75 nếu đếm thẳng từng cửa sổ, ở cả ba lần học. Bài không nói đã đếm cách nào.
- **CB-DS dễ:** chỉ cần danh sách syscall đã thấy cũng bắt đủ 891/891, không báo nhầm. Đạt trên CB-DS không có nghĩa là mạnh trên dữ liệu khác.

### 3.3 Các bước

| Bước | Nội dung | Trạng thái |
|---|---|---|
| 1 | Cố định bản đã sửa, không chỉnh thêm gì theo kết quả | Xong |
| 2 | Thử giải mã đúng chữ của bài trên mẫu 180 bản ghi | Xong: AUC 1,000, nhưng điểm tấn công thấp nhất chỉ hơn điểm bình thường cao nhất 3 % |
| 3 | **Cổng tái lập:** học lại từ đầu với hai seed mới | **Đạt 1/1:** seed 1 F1 0,985; seed 2 F1 0,961, sát mép |
| 4 | Xem kết quả phụ thuộc bao nhiêu vào số chiều fastText | Chờ (#3) |
| 5 | Chấm đủ CB-DS theo cách giải mã đúng chữ của bài | Chờ (#5) |
| 6 | Chạy đủ 15 kịch bản LID-DS với bản đã sửa | Đang chạy (#6) |
| 7 | Tính các cách đọc #7–#9 | Khi có điểm |
| 8 | Trình thầy | Sau bước 7 |

**Tiêu chí của cổng (bước 3):** F1 theo bản ghi từ **0,961** trở lên ở **cả hai** seed mới, ngưỡng động mặc định, không dùng nhãn. Khi bắt đủ mọi bản ghi tấn công, mức này cho phép tối đa 8/1.410 báo nhầm. Seed 1 có 3, seed 2 có đúng 8, nên cổng đạt nhưng biên hẹp. Trung bình ba lần học là 0,972 (bài 0,991).

### 3.4 Có kết quả thì làm gì

| Tình huống | Việc làm |
|---|---|
| **Cả hai seed đạt (đã xảy ra)** | Đề xuất thầy thay baseline bằng bản đã sửa. Lý do là sát bài hơn, không phải vì số đẹp hơn. Nêu rõ bản này được sửa sau khi đã thấy kết quả CB-DS |
| **Một hoặc cả hai seed trượt** | Báo là một lần chạy không lặp lại được. Giữ baseline hiện tại. Không chỉnh cấu hình để chạy lại cho đạt |
| Seed đạt nhưng fastText 50 kém hẳn | Vẫn tính là đạt, nhưng phải nêu kết quả phụ thuộc vào số chiều mà bài ghi hai giá trị khác nhau |
| Giải mã đúng chữ kém hơn | Tiêu chí của cổng không đổi; ghi là chỗ lệch còn lại so với bài |
| Giải mã đúng chữ cũng đạt | Nêu là cách sát bài nhất, đặt cạnh số chính |
| LID-DS bản đã sửa tốt hơn hoặc kém hơn | Báo cả hai bản. Không dùng kết quả LID-DS để quyết định thay baseline |

Nếu thầy đồng ý thay, phải cập nhật: gói [re-implement/](re-implement/README.md) (code, kết quả, `HUONG_DAN.md`), bảng so với Pulse trong [TAI_LAP.md](TAI_LAP.md), rồi slide và báo cáo kỳ sau.

### 3.5 Chỗ còn khác bài sau khi sửa

| Chỗ khác | Xử lý |
|---|---|
| Drain3 thay thuật toán template của tác giả | Giữ. Đã thử tái tạo số của bài mô tả thuật toán đó, 48 cách đều không khớp, nên không có mốc để kiểm một bản tự dựng |
| Tham số không khớp template nào nhận vector 0, bài lấy template gần nhất | Đã thử trên ba kịch bản LID-DS, không đáng kể; giữ nguyên |
| Một cửa sổ mỗi 128 sự kiện, bài là mỗi sự kiện | Nêu là hạn chế; làm như bài tốn gấp 128 lần |
| Không có bước lọc sơ bộ ở bộ thu | Nêu là hạn chế; bài chỉ cho một ví dụ |
| LID-DS chỉ học tối đa 21.000 cửa sổ mỗi kịch bản | Nêu là hạn chế về tính toán |
| KAS-DS, bảng 7 và 9 của bài | Không kiểm được vì tác giả chưa công bố bản ghi |

## 4. DeSFAM

**Chưa tái lập được, thầy chưa chấp nhận bản nào, đang làm tiếp (31/12).** Luật dừng của amendment 31 và 43 đã rút.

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
| 8 | Cấu hình đạt ở bước 7: khoá lại, chạy trên bốn cách chia chưa dùng lần nào ([amendment 56](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-56.json)). **Chủ đồ án đã đồng ý, xếp hàng sau bước 9** | Đạt ở cả bốn |
| 9 | Hình 6: riêng rừng cô lập của bài có F1 0,87, của đồ án chỉ 0,40. Thử bốn đầu vào khác cho rừng: lỗi tái tạo từng đặc trưng, lớp ẩn của VAE, biểu diễn ẩn kèm lỗi, và hai rừng cho hai lớp ([amendment 55](../sentinel_pulse/protocol/baseline-comparison-v1-amendment-55.json)). **Đang chạy** | Khớp cả bảng 11 lẫn sáu số F1 của hình 6; khi đó thay cấu hình của bước 8 |

Ở bước 5 có một số phụ đáng ghi: khi mỗi cửa sổ tấn công của tập test bị thay một syscall, cấu hình của bước 4 nằm trong ± 0,03 ở cả bốn cách chia mới (F1 trung bình 0,924). Bước 7 chấm lại cách đọc này.

Khi viết về bản ở bước 7, phải nói rõ nó chưa được xác nhận, và: (1) tỉ lệ tấn công bị biến đổi là số tự do, mức bắt đi từ 0,854 (không đổi) tới 0,951 (đổi hết), nên khớp 0,90 là bằng chứng yếu; (2) dùng nhãn tấn công để học VAE là giả định của đồ án, bài viết VAE chỉ học cửa sổ bình thường; (3) cửa sổ cạnh nhau trùng 12/15 syscall, nên chia ngẫu nhiên theo cửa sổ đưa bản gần giống vào cả hai phía; (4) hình 6 của bài không khớp, rừng cô lập hầu như không đóng góp. Kết quả như vậy cho biết bài có thể đã đo thế nào, không cho biết phương pháp phát hiện tấn công chưa biết tốt đến đâu.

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

- Mục #4 ở bảng 2.1 vẫn chia theo chuỗi nên chỉ để tham khảo.

## 5. CHIDS

Dùng nguyên code tác giả ([Asbatel/ContainerHIDS](https://github.com/Asbatel/ContainerHIDS), commit 84f5b86), không sửa.

| Dữ liệu | Kết quả |
|---|---|
| CB-DS | F1 0,9996 ở cả 9 kịch bản (bài 0,9943–0,9981): **đạt** |
| LID-DS 2021 development | 485/544, 424/3.403 báo nhầm, F1 0,668 |

Đây là baseline đáng tin nhất vì chạy bằng code gốc, nên cần có mặt nếu chấm phần official.

## 6. So với Pulse hiện nay

LID-DS 2021 development, 15 kịch bản. U-SCAD là bản thầy chấp nhận; DeSFAM là bản dùng tạm, thầy chưa chấp nhận:

| | Bắt được | Báo nhầm | F1 | AUC trung bình |
|---|---|---|---|---|
| Pulse | 529/544 | 5/3.403 | 0,981 | 0,996 |
| CHIDS | 485/544 | 424/3.403 | 0,668 | 0,855 |
| DeSFAM (bản dùng tạm) | 157/544 | 28/3.403 | 0,431 | 0,764 |
| U-SCAD (bản được chấp nhận) | 352/544 | 1.531/3.403 | 0,290 | 0,672 |

Cấu hình Pulse được chọn trên chính phần development này, nên phép so nghiêng về Pulse. Phần official (#10) cho thêm một phép so trên dữ liệu chưa dùng để chỉnh baseline nào.

## 7. Việc chờ quyết định

| Ai | Việc | Khi nào |
|---|---|---|
| Thầy | Thay U-SCAD bằng bản đã sửa hay không | Sau khi có #1, #2 và #6, khoảng 4/1 |
| Thầy | Chấm baseline nào trên LID-DS official. Đề xuất: CHIDS, U-SCAD bản được chọn, và DeSFAM khi có bản được chấp nhận | Cùng lúc |
| Thầy | Chấp nhận bản DeSFAM nào | Khi có bản đạt các bước ở mục 4 |
| Chủ đồ án, thầy | DeSFAM trên LID-DS: giữ bản dùng tạm, hay học kèm tấn công của DongTing | Khi có bản DeSFAM đạt mà cần nhãn tấn công |
| Chủ đồ án | Khi nào chạy POT/SPOT cho Pulse (#11) và bật lại cụm (#12) | Sau khi chốt baseline |

## 8. Không làm nữa

| Việc | Lý do |
|---|---|
| DeSFAM kết luận theo chuỗi | Đã thử mọi thang điểm, α, cửa sổ và cách gộp; trần cao nhất 0,843, và Hình 15 cho thấy bài không đếm theo chuỗi |
| U-SCAD học lâu hơn | Học 87 vòng: báo nhầm 53/1.410, F1 0,755, trong khi bản 20 vòng được 0,967. AUC không giảm |
| Tự dựng thuật toán template của tác giả U-SCAD | Không có mốc để kiểm |
| Dùng POT cố định cho U-SCAD | Bài dùng ngưỡng động. POT cố định là đồ án đọc nhầm đường ngang ở hình 9, 10; đường đó chỉ là giữa trục |
| FedMon | Đã bỏ khỏi phép so ngày 11/12 |
| STIDE, mô hình học sâu khác, Falco | Tạm dừng từ 3/12, chờ chủ đồ án mở lại |
| Liên hệ lại tác giả | Không trả lời, mail trường không còn dùng được |

## 9. Câu phải đi kèm khi trích số

- **U-SCAD, bản được chấp nhận:** "Chọn ngưỡng bằng nhãn và chấm theo bản ghi là hai phần đồ án thêm."
- **U-SCAD, bản đã sửa (đạt cổng 1/1):** "Đạt F1 công bố trên CB-DS khi chấm theo bản ghi, không dùng nhãn, ở các lần học mới. Bài không nêu cách đếm, và đếm từng cửa sổ thì không đạt."
- **DeSFAM (bản dùng tạm):** "Dựng lại theo bài, chưa tái lập được số công bố." Kèm hai điều: 675/1.529 chuỗi bắt được và 84/140 báo nhầm chỉ có vì ngưỡng xuất phát 0,009 thấp hơn sàn 0,5 (xuất phát từ sàn thì F1 còn 0,672); và phương pháp thực chất gần như chỉ là Isolation Forest.
- **Mọi so sánh trên LID-DS development:** "Cấu hình Pulse được chọn trên phần này."

## 10. Vận hành

| Việc | Lệnh hoặc nơi xem |
|---|---|
| Tiến độ học lại (#1–#3) | `ssh 10.1.16.237 'tail -2 /mnt/sentinel-pulse-archive/compare-1210/a44/logs/*.log'` |
| Hàng đợi trên .237 | `ssh 10.1.16.237 'systemctl status compare-a44 compare-a43 compare-a44-own'` |
| Tiến độ LID-DS (#6) | `ssh 10.1.16.234 'cd /mnt/sentinel-pulse-archive/compare-1210/a41/logs && tail -n 1 *.log'` |
| Kết quả cổng | NFS `/mnt/sentinel-pulse-archive/compare-1210/a44/gate-true-events.json` (cách giải mã đang dùng), `gate-own-outputs.json` cùng thư mục (đúng chữ của bài) |
| Mô hình | CB-DS: `/var/tmp/compare/a44-models` trên .237; LID-DS: NFS `/mnt/sentinel-pulse-archive/compare-1210/a41/models` |
| Script | Học: [compare_a44_lab.sh](../scripts/compare_a44_lab.sh), [compare_a41_lab.sh](../scripts/compare_a41_lab.sh). Chấm: [compare_a44_own_outputs.sh](../scripts/compare_a44_own_outputs.sh), [uscad_a44_gate.py](../scripts/analysis/uscad_a44_gate.py), [uscad_cbds_a33.py](../scripts/analysis/uscad_cbds_a33.py), [compare_with_pulse.py](../scripts/analysis/compare_with_pulse.py), [calibrated_reading.py](../scripts/analysis/calibrated_reading.py) |

**Rủi ro chính là RAM của máy ảo.** Lúc 03:16 ngày 31/12, job trên .236 bị dừng vì cả máy hết RAM, dù job chỉ dùng 10,9 trên 31 GB; nhiều khả năng ESXi đã thu lại phần còn lại. Mô hình đã học không mất, chỉ phải chấm lại từ đầu. Cả bốn máy nay đều có swap tạm. Học bị cắt thì đi tiếp từ vòng cuối; mỗi kịch bản LID-DS được thử hai lần, trượt cả hai thì nêu tên kịch bản đó.

**Dọn khi xong:** swap tạm (`/swap-a41` trên .234, `/swap-compare` trên .235, .236 và .237), `/etc/needrestart/conf.d/50-compare-jobs.conf` trên cả bốn máy, NFS `a44/data` và `a41/diag`, `/var/tmp/compare/cbds-proc` trên .237.
