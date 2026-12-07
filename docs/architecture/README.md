# Kiến trúc Sentinel Pulse (draw.io)

`sentinel-pulse-architecture.drawio`: **một trang**, "Kiến trúc tổng thể" (chủ đồ án sửa ngày 07/12/2026, bỏ các trang 2–5).
Hệ thống của lượt live cuối `pulse-live-diurnal-final-1128` cộng hai mức cảnh báo info và critical: Probe eBPF (gồm allow-list),
Loader, Resolver, nhóm ML (Tính mức độ bất thường, Huấn luyện mô hình, Dùng mô hình sẵn có), luồng decision, master (Planner +
launcher, Job phân tích), Cảnh báo và RCA, NFS, dữ liệu công khai, tải và tấn công khi đánh giá. Hình chỉ dùng tên dễ đọc, không
ghi mô hình cũ và không ghi đường dẫn file code. Xuất: `export/1-tong-quan.png`, `.svg`; PROJECT_DETAIL.docx dùng hình này.

`export/sentinel-pulse-architecture.pdf` (5 trang, bản 03/12) là hình đồ án đang chèn (Hình 4.1 = trang 1, 4.2 = trang 3,
5.1 = trang 2, 6.1 = trang 4). Phạm vi đang khoá nên chưa đổi; khi chủ đồ án mở lại đồ án thì quyết định chèn hình nào.

`sentinel-pulse-overview-en.drawio`: một trang tiếng Anh, Figure 1 của paper (`export/overview-en.pdf`, `overview-en.png`).

Chủ đồ án sửa tay file `.drawio`: **không chạy lại `make_architecture_drawio.py`**, script chỉ sinh bản đầu và sẽ ghi đè
sửa tay. Xuất bằng draw.io desktop (`snap install drawio`):

```bash
drawio -x -f png -p 1 -s 2 -b 20 -o export/1-tong-quan.png sentinel-pulse-architecture.drawio
drawio -x -f svg --embed-svg-fonts false -p 1 -b 20 -o export/1-tong-quan.svg sentinel-pulse-architecture.drawio
drawio -x -f pdf --crop -b 10 -o export/overview-en.pdf sentinel-pulse-overview-en.drawio
drawio -x -f png -s 2 -b 10 -o export/overview-en.png sentinel-pulse-overview-en.drawio
```

Mô tả thành phần và code tương ứng (file, hàm): `KIEN_TRUC.md` trong thư mục này (viết cho bản 5 trang 03/12; mục trang 1 vẫn dùng được).
