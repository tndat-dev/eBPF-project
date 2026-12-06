# Phần III. Bài báo USENIX Security '27

Bài báo trình bày cùng hệ thống với đồ án, bằng tiếng Anh, theo khuôn USENIX Security. Nó được viết theo phương pháp PaperOrchestra (mỗi tác tử là một phiên Claude). Nguồn LaTeX ở `paper/latex/` (`paper.tex`, `sections/*.tex`, `references.bib`), bản dựng là `paper/latex/paper.pdf`. Tiêu đề chưa chốt.

Phần này chỉ ghi những gì bài báo có mà đồ án (Phần II) không có, và những chỗ bài báo còn cũ. Mọi phần khác của bài báo đã nằm trong đồ án.

## P.1 Trạng thái: số liệu chưa theo hệ thống cuối

- **Hệ thống mà bài báo mô tả là bản cũ:** lượt "final run" là t3 chạy một mình, 45 giờ. Trên tập chính, bài báo ghi:
  - 296/296 tấn công được phát hiện;
  - p95 0,46 s;
  - gánh 0,36 đợt/replica-giờ.
- **Hệ thống cuối của đồ án** là t3 + S1a + A6, lượt `pulse-live-diurnal-final-1128` (Phần I mục 9.3 và Phần II chương 6):
  - 311/311 tấn công được phát hiện, control 0/311;
  - p95 0,48 s;
  - gánh gộp 0,350 đợt/replica-giờ.
- **Bài báo chưa cập nhật** vì phạm vi đang khoá: không sửa đồ án và bài báo tới khi chủ đồ án mở lại. Khi cập nhật, số mới nhất lấy theo đồ án.
- **Số dataset giống đồ án:**
  - LID-DS 2021 official: 97,25 % bản ghi tấn công, 0,19 % bản ghi normal bị báo nhầm, p95 1,54 s;
  - CB-DS: 891/891;
  - LID-DS 2019: 97,15 % và 0,46 %.
- **Các mục đã thêm vào bài báo ngày 03/12:** đoạn "A rule without a model" với bảng `tab:exec-rule`, cùng nội dung với bảng luật exec trong chương 6 của đồ án.
- **Còn chờ** (Phụ lục B):
  - mục LID-DS 2019 chỉ báo t3, kèm cách chọn;
  - sửa câu "no 2019 recording entered any design choice";
  - baseline STIDE, mô hình học sâu và Falco: tạm dừng tới khi chủ đồ án mở lại.

## P.2 Đóng góp, theo cách bài báo nêu

1. **Token mang giá trị trả về, dựng trong kernel.** Mỗi syscall thành một token 32 bit chứa mã lỗi, cỡ trả về hoặc thư mục mở. 4-gram theo thread được đếm trong map eBPF, và một bài proof kiểm rằng mỗi syscall cho đúng một token. Chi phí là 0,4–0,5 µs cho mỗi syscall đơn của container được theo dõi.
2. **Mô hình không dùng nhãn, đứng được cả trên dataset lẫn khi chạy live.** Trên LID-DS 2021 official và CB-DS cho kết quả như ở trên; trên cụm, các lượt live blind bắt mọi tấn công của tập chính.
3. **Lựa chọn nào mang kết quả:**
   - cỡ đọc và ghi mang phần lớn tín hiệu;
   - trên LID-DS chỉ cần 5 trong 39 syscall có hook;
   - luật Gumbel theo moment không phải phân bố đúng, nhưng là luật ngưỡng chỉ dùng normal tốt nhất trong các luật đã thử;
   - mô hình hơn luật đếm trên cùng token khi ngân sách báo nhầm thấp.
4. **Giới hạn và một hướng đi:**
   - mô hình gắn cờ process vô hại mới;
   - nó mù trước tấn công chỉ dùng chuỗi đã thấy (0/544);
   - nó cũ đi sau khi cụm đổi (số lần vượt ngưỡng gấp 2,3).

   Bài báo cũng cho thấy việc học hoạt động của người vận hành, hay đặt cổng trước mô hình, không chữa được giới hạn thứ nhất. Từ đó nó đề xuất thẻ dòng dõi trong kernel, tách cây process của workload khỏi phiên của người vận hành.

## P.3 Đối chiếu các mục của bài báo với đồ án

| Mục của bài báo | Nội dung trong đồ án (Phần II) |
|---|---|
| Background and Threat Model | Chương 2; mục 4.1 (mô hình đe dọa, ngoài phạm vi, độ phủ ATT&CK for Containers) |
| Design | Mục 4.2–4.4 |
| Implementation (gồm "A rejected design": `fexit` cho từng syscall) | Chương 5, mục 5.2 |
| Evaluation (RQ1–RQ5, model aging, final run, LID-DS 2019) | Chương 6 |
| Discussion and Limitations | Chương 7 |
| Related Work | Chương 3 |
| Conclusion | Chương 8 |

## P.4 Cân nhắc đạo đức (chỉ có trong bài báo)

- **Người liên quan và tác hại của nghiên cứu:**
  - Mọi thí nghiệm live chạy trên cụm do tác giả vận hành, với lưu lượng tổng hợp và không có dữ liệu người dùng.
  - Fixture tấn công được viết riêng cho nghiên cứu. Mỗi fixture chỉ tác động lên chính process của nó, hoặc thất bại trước khi đổi trạng thái của host.
  - Không exploit nào của phần mềm có lỗ hổng thật, và không image có lỗ hổng nào, được triển khai lên cụm.
  - Dataset công khai (LID-DS 2021, LID-DS 2019, CB-DS) chỉ dùng offline, theo điều khoản đã công bố. Chúng chứa syscall ghi trên testbed của tác giả dataset, không có dữ liệu cá nhân.
  - Không có người tham gia thí nghiệm.
- **Tác hại khi công bố:**
  - Bài báo nêu các điểm mù của phát hiện bất thường từ syscall:
    - tấn công chỉ dùng chuỗi đã thấy;
    - tấn công chỉ đổi dữ liệu bên trong process;
    - map gram có thể bị lấp đầy;
    - một luật hạ mức cảnh báo cho lệnh của công cụ có sẵn trong image.
  - Các giới hạn này suy ra được từ kết quả mimicry đã biết. Người phòng thủ cần biết chúng để triển khai detector với đúng phần bổ trợ: giám sát tầng ứng dụng, hàng đợi cảnh báo bền, quy trình học lại sạch.
  - Không công bố công cụ tấn công nào ngoài các fixture tự chứa đã dùng trong đánh giá.

## P.5 Công bố artifact (chỉ có trong bài báo)

Khi nộp bài, các artifact sau được công bố qua một đường dẫn ẩn danh (chưa tạo):

- mã nguồn probe eBPF và loader, script proof kiểm một token cho mỗi syscall, và proof của thẻ dòng dõi;
- mô hình token, code cross-fit và ngưỡng, các bộ chấm cho LID-DS 2021, LID-DS 2019 và CB-DS;
- pipeline trên cụm (worker, bridge, RCA, bộ điều khiển campaign) và năm fixture tấn công;
- mọi protocol đăng ký trước cùng amendment, các script phân tích, biên nhận sau mỗi con số, và script kiểm toán tính lại số từ biên nhận.

Dataset công khai lấy từ tác giả của chúng. Capture live thô không chia sẻ toàn bộ được, vì vào khoảng 140 GB mỗi ngày log token và decision, và có định danh riêng của cụm. Thay vào đó, bài báo chia sẻ bằng chứng từng trial, mô hình đã fit và biên nhận tổng hợp. Credential và hostname của cụm đã gỡ.

## P.6 Tài liệu chỉ bài báo trích

Ngoài các tài liệu của đồ án, bài báo còn trích:

- automaton hành vi chương trình [@sekar2001];
- tham số syscall giúp tách tấn công [@mutz2006; @maggi2010];
- dataset ADFA-LD [@creech2013] và LID-DS 2019 [@grimmer2019];
- MITRE ATT&CK for Containers [@attack_containers];
- ba công cụ luật runtime: Falco [@falco], Tetragon [@tetragon] và Tracee [@tracee].
