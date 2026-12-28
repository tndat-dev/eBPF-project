# Hướng dẫn chạy lại U-SCAD và DeSFAM

Chỉ cần thư mục `re-implement/` này và dữ liệu tải ở [mục 2](#2-chuẩn-bị-dữ-liệu); không cần phần còn lại của repo đồ án. File này đi từng bước: cài môi trường, chuẩn bị ba bộ dữ liệu, chạy, nạp lại mô hình đã học, đọc file kết quả. Cấu hình và kết quả tóm tắt nằm ở [README.md](README.md). Lý do của từng lựa chọn khi bài không nêu rõ nằm ở [uscad/CHOICES.md](code/baselines/uscad/CHOICES.md) và [desfam/CHOICES.md](code/baselines/desfam/CHOICES.md).

- [1. Cài môi trường](#1-cài-môi-trường)
- [2. Chuẩn bị dữ liệu](#2-chuẩn-bị-dữ-liệu)
- [3. Nạp dữ liệu trong Python](#3-nạp-dữ-liệu-trong-python)
- [4. Chạy U-SCAD](#4-chạy-u-scad)
- [5. Nạp mô hình hoạt động thế nào](#5-nạp-mô-hình-hoạt-động-thế-nào)
- [6. Nạp lại mô hình U-SCAD](#6-nạp-lại-mô-hình-u-scad)
- [7. Chạy DeSFAM](#7-chạy-desfam)
- [8. Nạp lại mô hình DeSFAM](#8-nạp-lại-mô-hình-desfam)
- [9. File kết quả](#9-file-kết-quả)
- [10. Lỗi thường gặp](#10-lỗi-thường-gặp)
- [11. CHIDS](#11-chids)

**Mọi lệnh và mọi đoạn Python chạy trong thư mục `code/`**, vì các module được import từ đó. Các đoạn dùng bốn biến đường dẫn; đặt một lần trước khi chạy:

```bash
export CBDS=~/data/cbds            # bản phát hành và bản đã đổi của CB-DS
export DONGTING=~/data/dongting    # ba file của DongTing
export LIDDS=~/data/lid-ds-2021    # 15 file zip của LID-DS 2021
export OUT=~/out                   # nơi ghi mô hình, điểm, kết quả
```

Hai cách thử nhanh trước khi chạy đủ:

- **Không cần học:** gói kèm sẵn mô hình DeSFAM đã học trên DongTing. Tải DongTing rồi làm [mục 7.2](#72-dongting-dùng-mô-hình-kèm-sẵn).
- **Có học:** tải riêng `CVE-2017-7529.zip` của LID-DS (kịch bản có ít sự kiện) rồi chạy lệnh DeSFAM ở [mục 7.3](#73-lid-ds-2021).

U-SCAD không có mô hình kèm sẵn, vì mỗi mô hình khoảng 1 GB. Phải học trước rồi mới nạp lại được.

## 1. Cài môi trường

Cần Linux và **Python 3.12** (code dùng `itertools.batched`, không có ở bản cũ hơn).

```bash
cd baselines/re-implement
python3.12 -m venv .venv && source .venv/bin/activate
pip install -r env/host-compare-gpu.txt
cd code
python -m pytest -q tests/          # 23 test trên dữ liệu tổng hợp, không cần tải gì
```

| | Cần gì |
|---|---|
| U-SCAD trên CB-DS | GPU CUDA. Đã chạy được với GPU 6 GB và 14 GB RAM |
| U-SCAD trên LID-DS | GPU hoặc CPU. Riêng mảng cửa sổ học chiếm khoảng 5 GB RAM; mỗi mô hình khoảng 1 GB trên đĩa |
| DeSFAM | Chỉ CPU. Kịch bản LID-DS nhỏ cần dưới 4 GB RAM; kịch bản lớn nhất (EPS_CWE-434) dùng tới khoảng 25 GB |
| Đổi CB-DS | Docker, để chạy `sysdig` đọc file `.scap` |

Kiểm tra GPU: `python -c "import torch; print(torch.cuda.is_available())"`. Nếu in `False` thì dùng `--device cpu`.

## 2. Chuẩn bị dữ liệu

| Bộ dữ liệu | Dùng cho | Nguồn |
|---|---|---|
| CB-DS | U-SCAD, kiểm tra với số của bài | Google Drive, liên kết trong [datasets/README.md](https://github.com/Asbatel/ContainerHIDS/blob/84f5b86/datasets/README.md) của tác giả CHIDS |
| DongTing | DeSFAM, kiểm tra với số của bài | [Zenodo 6627050](https://zenodo.org/records/6627050) |
| LID-DS 2021 | Cả hai, để so với Pulse | Proton Drive, liên kết trong [README](https://github.com/LID-DS/LID-DS) của LID-DS |

### 2.1 CB-DS

Tải `CB-DS.zip` về `$CBDS/release/` và kiểm tra:

```bash
sha256sum $CBDS/release/CB-DS.zip
# f47a792e61416cba820d77f2947f365492352e5cc71e465fe00e3bf8f52b40da
```

Bản phát hành chỉ có file `.scap`: 1.700 bản ghi bình thường (`CB-DS/NORMAL/<n>.scap`) và 9 kịch bản × 99 bản ghi tấn công (`CB-DS/<kịch bản>/<n>.scap`). Đổi nó thành một archive có bố cục giống LID-DS 2021:

```bash
python data/cbds.py $CBDS/release/CB-DS.zip --output $CBDS/CB-DS.zip --proc
```

- Lệnh này chạy `sysdig/sysdig:0.41.4` trong Docker, không có mạng, chỉ đọc file đầu vào.
- **Phải có `--proc`.** Nó giữ thêm các trường tiến trình mà U-SCAD dùng (`proc.sname`, `proc.pname`, `proc.exe`, `evt.buflen`, dòng lệnh). Thiếu nó thì code vẫn chạy nhưng kết quả sẽ khác.
- File `CB-DS.zip.SUMMARY.json` đi kèm ghi số bản ghi mỗi phần. Kết quả đúng: 210 bản ghi học, 60 validation, 1.430 bình thường để test, 891 tấn công.

Bản ghi bình thường được chia bằng hoán vị ngẫu nhiên có seed cố định (20261031), nên lần nào cũng ra cùng một cách chia. Khi chấm chỉ dùng 1.410 trong 1.430 bản ghi bình thường; danh sách nằm trong [test-recordings.json.gz](code/data/test-recordings.json.gz).

### 2.2 DongTing

Tải ba file về `$DONGTING/`:

| File | Kích thước | md5 trên Zenodo |
|---|---|---|
| `Normal_data.zip` | 7,7 MB | `9cbc827df4e14e7c663ffce5494ce740` |
| `Abnormal_data.zip` | 2,8 GB | `633f97d1b9f67f60b0d00e117ff63df7` |
| `Baseline.xlsx` | 1,3 MB | `eb39b0f0c2650ec7e276b38ce4ffa172` |

Không cần giải nén hay đổi định dạng. `Baseline.xlsx` ghi nhãn và phần chia (học, validation, test) của từng chuỗi; code đọc thẳng file này.

### 2.3 LID-DS 2021

Tải 15 file zip về `$LIDDS/`, **giữ nguyên tên và không giải nén**. Tên file (bỏ `.zip`) chính là giá trị của `--scenario`:

```text
Bruteforce_CWE-307   CVE-2012-2122    CVE-2014-0160   CVE-2017-12635_6   CVE-2017-7529
CVE-2018-3760        CVE-2019-5418    CVE-2020-13942  CVE-2020-23839     CVE-2020-9484
CWE-89-SQL-injection EPS_CWE-434      Juice-Shop      PHP_CWE-434        ZipSlip
```

Tổng cộng khoảng 93 GB. Bố cục bên trong mỗi file, cũng là bố cục của CB-DS sau khi đổi:

```text
<kịch bản>/training/<bản ghi>.zip                   bình thường, để học
<kịch bản>/validation/<bản ghi>.zip                 bình thường, để đặt ngưỡng
<kịch bản>/test/normal/<bản ghi>.zip                bình thường, để chấm
<kịch bản>/test/normal_and_attack/<bản ghi>.zip     có tấn công, để chấm
```

Mỗi `<bản ghi>.zip` chứa `<bản ghi>.sc` (mỗi dòng một sự kiện syscall) và `<bản ghi>.json`. Một dòng `.sc`:

```text
1631619708906037414 999 24215 mysqld 24242 select < res=0
└ thời điểm (ns)    │   │     │      │     │      │ └ tham số
                    │   │     │      │     │      └ chiều: > vào, < ra
                    │   │     │      │     └ tên syscall
                    │   │     │      └ thread id
                    │   │     └ tên tiến trình
                    │   └ process id
                    └ user id
```

## 3. Nạp dữ liệu trong Python

### 3.1 LID-DS 2021 và CB-DS

Hai bộ dùng chung một hàm đọc, vì đã cùng bố cục. `read` trả về lần lượt từng bản ghi, đọc thẳng từ zip.

```python
import os
from data import recordings

archive, scenario = os.path.expandvars('$LIDDS/CVE-2017-7529.zip'), 'CVE-2017-7529'
# CB-DS:            os.path.expandvars('$CBDS/CB-DS.zip'), 'CB-DS'

r = next(recordings.read(archive, ('training',)))         # 'training', 'validation', 'test-normal', 'test-normal_and_attack'
print(r.name, len(r), 'sự kiện')
print(r.syscall[0], r.direction[0], r.ts[0], r.text[0])

tests = recordings.test_recordings(scenario)              # {bản ghi: thời điểm khai thác (giây), None nếu bình thường}
print(sum(t is not None for t in tests.values()), 'tấn công,', sum(t is None for t in tests.values()), 'bình thường')
```

Mỗi bản ghi là một đối tượng `Recording` ([events.py](code/baselines/events.py)), mọi trường dài bằng số sự kiện:

| Trường | Nội dung |
|---|---|
| `ts`, `tid` | thời điểm (ns), thread id |
| `syscall` | tên syscall |
| `direction` | 1 là vào, 0 là ra |
| `fd_type`, `mode` | loại file descriptor, mode; chuỗi rỗng nếu không có |
| `numeric` | 5 cột: khoảng cách tới sự kiện trước (ns), số fd, giá trị trả về, size, buflen; `nan` nếu không có |
| `text` | chuỗi tham số: tên tiến trình, syscall, đường dẫn hoặc địa chỉ |

**Bản ghi nào được chấm:** chỉ những bản ghi có trong `test_recordings(scenario)`. Với LID-DS đó là phần development: 544 bản ghi tấn công và 3.403 bình thường trên 15 kịch bản. Với CB-DS là 891 và 1.410. Phải dùng `recordings.read_tests(archive, tests)` để đọc đúng danh sách này; đọc cả thư mục `test/` sẽ ra số khác.

### 3.2 DongTing

```python
import os
from pathlib import Path
from data.dongting import load

parts = load(Path(os.path.expandvars('$DONGTING')))
for name, seqs in parts.items():
    print(name, sum(attack for _, attack, _ in seqs), 'tấn công,', sum(not attack for _, attack, _ in seqs), 'bình thường')
seq_id, is_attack, names = parts['DTDS-test'][0]          # names: danh sách tên syscall
```

| Phần | Tấn công | Bình thường | DeSFAM dùng làm gì |
|---|---|---|---|
| `DTDS-train` | 9.356 | 5.487 | học trên chuỗi bình thường |
| `DTDS-validation` | 1.127 | 685 | chuỗi bình thường: một nửa cho vòng phản hồi, một nửa để dừng sớm và đặt T0 |
| `DTDS-test` | 1.633 | 678 | chấm |

Nếu số chuỗi khác bảng này, hoặc `load` in ra dòng `… logs without a row`, thì file tải về bị thiếu. DongTing chỉ có tên syscall, không có thời điểm hay tham số. Mỗi chuỗi được cắt còn 4.495 syscall đầu.

## 4. Chạy U-SCAD

### 4.1 CB-DS

```bash
python run_uscad.py run --archive $CBDS/CB-DS.zip --scenario CB-DS --out $OUT/uscad-cbds --device cuda --threads 8
python run_uscad.py evaluate --out $OUT/uscad-cbds
```

`run` làm ba việc:

1. **Học** trên bản ghi `training`. Một phần mười bản ghi, chọn theo mã băm của tên, được giữ riêng để dừng sớm.
2. **Lưu mô hình** vào `CB-DS.model.pkl`.
3. **Chấm** mọi bản ghi validation và test, ghi điểm từng cửa sổ vào `CB-DS.scores.npz`.

`evaluate` chỉ đọc file điểm: khớp ngưỡng SPOT (level 0,98, q 10⁻³) trên điểm validation, rồi chạy lại từ đầu trên từng bản ghi test. Kết quả in ra phải gần với [results/uscad-cbds.json](results/uscad-cbds.json):

| | Giá trị |
|---|---|
| `detected` / `attack_recordings` | 837 / 891 |
| `false_alarms` / `normal_recordings` | 0 / 1.410 |
| `f1_scenario_mean` | 0,967 |
| `auc` | 0,989 |

Bước chọn level và q bằng nhãn tấn công (đã làm sẵn, chạy lại để kiểm chứng):

```bash
python run_uscad.py choose --out $OUT/uscad-cbds       # ra level 0.98, q 0.001 ở cả 4 phần
```

### 4.2 LID-DS 2021

Mỗi kịch bản học một mô hình riêng, trên tối đa 21.000 cửa sổ. Level và q giữ nguyên như CB-DS, không chọn lại.

```bash
for z in $LIDDS/*.zip; do
  s=$(basename $z .zip)
  python run_uscad.py run --archive $z --scenario $s --out $OUT/uscad-lidds --device cuda --threads 8
done
python run_uscad.py evaluate --out $OUT/uscad-lidds      # từng kịch bản và dòng "LID-DS total"
```

Dùng thư mục ra khác với CB-DS, vì `evaluate` đọc mọi kịch bản trong thư mục. Khi chưa chạy xong hết, `evaluate` vẫn chạy được trên các kịch bản đã có.

### 4.3 Chạy tiếp sau khi dừng

- Dừng **sau** khi học xong: chạy lại đúng lệnh cũ. `run` thấy `<kịch bản>.model.pkl` thì nạp mô hình đó và chỉ chấm.
- Dừng **trong lúc** học: phải học lại kịch bản đó từ đầu.
- Muốn học lại từ đầu: xoá `<kịch bản>.model.pkl`.

## 5. Nạp mô hình hoạt động thế nào

Học xong, mô hình là một bộ số và bảng tra nằm trong RAM. **Lưu** là ghi bộ đó ra file; **nạp** là dựng lại đúng đối tượng ấy để chấm mà không học lại. Muốn điểm sau khi nạp trùng với trước, phải khôi phục đủ hai phần:

1. **Trọng số**: các con số mạng đã học.
2. **Phần tiền xử lý đã học**: cách biến một syscall thành vector. Thiếu phần này thì trọng số vô dụng. Ví dụ lúc học `read` ở cột 3, lúc chấm lại nằm ở cột 5 thì mạng hiểu sai hoàn toàn.

Vì vậy gói lưu cả đối tượng, không chỉ trọng số:

| | U-SCAD | DeSFAM |
|---|---|---|
| Số file | 1 mỗi kịch bản | 3 (cửa sổ 5, 10, 15) |
| Trọng số | Transformer | VAE, các cây của Isolation Forest |
| Tiền xử lý | từ điển syscall, giá trị lớn nhất của từng trường số, template Drain3, fastText | mã syscall, mẫu PrefixSpan, trung bình và độ lệch chuẩn, thang min–max |
| Phần bỏ qua khi chấm | chuỗi 16 syscall và template quen | cửa sổ gặp từ 5 lần trở lên khi học |

Các bước khi nạp và chấm:

1. **Đọc file pickle.** File ghi tên lớp (ví dụ `baselines.uscad.detector.USCAD`) và giá trị mọi thuộc tính. Python import lớp đó rồi gán lại thuộc tính, không chạy bước khởi tạo hay học. Do đó phải có đúng code của gói này.
2. **Dựng lại mạng.** Lớp mạng được định nghĩa bên trong một hàm nên `pickle` thường không lưu được. Gói dùng `cloudpickle`, thư viện lưu kèm cả định nghĩa lớp.
3. **Đưa lên thiết bị.** Trọng số U-SCAD luôn được lưu ở CPU, nạp xong mới chuyển sang CPU hoặc GPU. Nhờ vậy mô hình học trên GPU mở được ở máy không có GPU. DeSFAM chỉ chạy trên CPU.
4. **Chấm.** Mạng ở chế độ `eval` (tắt dropout), nên cùng đầu vào trên cùng máy cho cùng điểm:

```text
syscall → vector → mạng tái tạo → sai số = điểm → so với ngưỡng
```

Riêng DeSFAM gộp thêm điểm của Isolation Forest: A = 0,25·VAE + 0,75·iForest.

Bốn điểm dễ nhầm:

- **Ngưỡng không nằm trong mô hình.** U-SCAD khớp lại SPOT từ điểm validation trong `<kịch bản>.scores.npz`; DeSFAM đọc T0 từ file JSON kết quả. Chỉ có file mô hình thì tính được điểm, chưa kết luận được có tấn công hay không.
- **Không dùng mô hình U-SCAD của kịch bản này cho kịch bản khác.** Mỗi kịch bản có từ điển riêng nên số chiều đầu vào khác nhau, ví dụ CVE-2017-7529 là 234 còn CVE-2017-12635_6 là 246. Mô hình DeSFAM luôn có 14 đặc trưng nên vẫn chạy khi dùng nhầm kịch bản, nhưng điểm không còn ý nghĩa.
- **Không học tiếp được.** File không lưu trạng thái của bộ tối ưu Adam, nên chỉ dùng để chấm.
- **Mở một file pickle là chạy code bên trong nó.** Chỉ mở file do bạn tạo hoặc kèm trong gói này.

## 6. Nạp lại mô hình U-SCAD

Mô hình nằm trong một file `<kịch bản>.model.pkl`. Đoạn này nạp mô hình, chấm một bản ghi test và kết luận có tấn công hay không:

```python
import os
import numpy as np
from baselines.pot import SPOT
from data import recordings
from run_uscad import load_model

scenario = 'CVE-2017-7529'
archive, out = os.path.expandvars(f'$LIDDS/{scenario}.zip'), os.path.expandvars('$OUT/uscad-lidds')

det = load_model(f'{out}/{scenario}.model.pkl', device='cpu', threads=8)       # hoặc device='cuda'
print(det.stats, len(det.history), 'epoch')

# Ngưỡng: khớp trên điểm của các bản ghi validation
with np.load(f'{out}/{scenario}.scores.npz') as z:
    val = np.concatenate([z[k][:, 1] for k in sorted(z.files) if k.startswith('validation/')])
spot = SPOT(val, q=1e-3, level=0.98)

# Chấm một bản ghi
tests = recordings.test_recordings(scenario)
rec = next(recordings.read_tests(archive, tests))
rows, counts = det.score(rec)                 # mỗi dòng: [thời điểm cuối cửa sổ (s), điểm, thời điểm đầu cửa sổ (s)]
flags, thresholds = spot.stream(rows[:, 1])   # True ở cửa sổ vượt ngưỡng
exploit = tests[rec.name]
alarm = flags.any() if exploit is None else (flags & (rows[:, 0] > exploit)).any()
print(rec.name, counts, 'tấn công' if exploit else 'bình thường', '-> báo' if alarm else '-> không báo')
```

Để chấm bản ghi của mình, tạo `Recording` bằng `baselines.events.parse(tên, các_dòng)` với các dòng theo định dạng ở mục 2.3, rồi gọi `det.score`.

## 7. Chạy DeSFAM

DeSFAM học ba mô hình, mỗi độ dài cửa sổ (5, 10, 15) một mô hình. `--parallel` là số mô hình học cùng lúc, `--threads` là số luồng của mỗi mô hình; tổng số luồng là tích của hai số này.

### 7.1 DongTing

```bash
python run_desfam.py dongting --data $DONGTING --out $OUT/desfam-dongting --threads 4 --parallel 3
```

Kết quả in ra và ghi vào `dongting.json`, phải gần với [results/desfam-dongting.json](results/desfam-dongting.json):

| Khoá | Bắt được | Báo nhầm | F1 | Ý nghĩa |
|---|---|---|---|---|
| `start_t0` | 1.529/1.633 | 140/678 | 0,926 | baseline: ngưỡng xuất phát từ T0 = 0,009 |
| `start_floor` | 854/1.633 | 56/678 | 0,672 | cùng mô hình, ngưỡng xuất phát từ sàn 0,5 |

**Luôn báo cả hai dòng.** Phần lớn F1 0,926 đến từ chỗ xuất phát thấp của ngưỡng, nên số này không có nghĩa là đã tái lập được bài. `at_paper_share` là F1 và accuracy quy về 26,5 % tấn công như tập test của bài.

### 7.2 DongTing, dùng mô hình kèm sẵn

[models/desfam-dongting/](models/desfam-dongting) chứa ba mô hình baseline đã học. Chép sang thư mục ra rồi chạy đúng lệnh ở trên: code thấy đủ ba file thì bỏ qua bước học, chỉ đặt T0 và chấm.

```bash
mkdir -p $OUT/desfam-dongting
cp ../models/desfam-dongting/*.pkl $OUT/desfam-dongting/
python run_desfam.py dongting --data $DONGTING --out $OUT/desfam-dongting --threads 4 --parallel 3
```

Kết quả phải trùng bảng ở mục 7.1. Kiểm file trước khi mở:

```text
7e147c3a34befa4981023116d840074cbabffecbbbb9c09662fea7a0cc232cb0  length-10.pkl
d56235196354099623d2c627cc3c3824cfcf6f38306c89d9cb20359046fd0818  length-15.pkl
ae6421c6fbbffaf45163f46a429df0bef7cda333dbb664b18892460216aec876  length-5.pkl
```

### 7.3 LID-DS 2021

```bash
python run_desfam.py lidds --archive $LIDDS/CVE-2017-7529.zip --scenario CVE-2017-7529 --out $OUT/desfam-lidds --threads 4 --parallel 3
python run_desfam.py pool --out $OUT/desfam-lidds         # từng kịch bản và dòng "total"
```

Kịch bản này phải ra 35/36 bản ghi tấn công và 0/219 báo nhầm, ở cả `start_t0` và `start_floor`. Chạy đủ 15 kịch bản:

```bash
for z in $LIDDS/*.zip; do
  s=$(basename $z .zip)
  python run_desfam.py lidds --archive $z --scenario $s --out $OUT/desfam-lidds --threads 4 --parallel 3
done
```

Thiếu RAM ở kịch bản lớn thì dùng `--parallel 1` (học lần lượt từng độ dài). Dừng giữa chừng thì chạy lại đúng lệnh cũ: độ dài nào đã có file `length-<n>.pkl` thì được dùng lại.

## 8. Nạp lại mô hình DeSFAM

Mô hình nằm ở `$OUT/desfam-dongting/length-{5,10,15}.pkl` với DongTing và `$OUT/desfam-lidds/<kịch bản>/length-{5,10,15}.pkl` với LID-DS. Mỗi file chứa hai thứ: mô hình và nhật ký vòng phản hồi; `[0]` lấy mô hình. Phải nạp đủ cả ba, vì cửa sổ của ba độ dài được xét chung dưới một ngưỡng.

```python
import json, os
from pathlib import Path
import cloudpickle
from baselines.desfam import detector as d
from data import recordings

scenario = 'CVE-2017-7529'
archive, out = os.path.expandvars(f'$LIDDS/{scenario}.zip'), Path(os.path.expandvars('$OUT/desfam-lidds'))

dets = {n: cloudpickle.loads((out / scenario / f'length-{n}.pkl').read_bytes())[0] for n in d.LENGTHS}   # chỉ mở file do mình tạo hoặc kèm trong gói
t0 = json.loads((out / f'{scenario}.json').read_text())['t0']                                           # DongTing: dongting.json

tests = recordings.test_recordings(scenario)
rec = next(recordings.read_tests(archive, tests))
names, ts = d.DeSFAM.sequence(rec)                       # tên syscall và thời điểm; DongTing: (names, None)
A, A_vae, ends, starts = d.streams(dets, [(names, ts)])[0]
flags = d.judge(A, t0)                                   # thêm floor_start=True để xuất phát từ sàn 0,5
alarm = len(flags) > 0 and flags.mean() >= d.K           # ít nhất 2 % cửa sổ bị báo
exploit = tests[rec.name]
if exploit is not None:                                  # LID-DS: cần thêm một cửa sổ bị báo kết thúc sau lúc khai thác
    alarm = alarm and (flags & (ts[ends - 1] / 1e9 > exploit)).any()
print(rec.name, len(A), 'cửa sổ,', 'tấn công' if exploit else 'bình thường', '-> báo' if alarm else '-> không báo')
```

Với DongTing, dùng ngay mô hình kèm trong gói:

```python
import json, os
from pathlib import Path
import cloudpickle
from baselines.desfam import detector as d
from data.dongting import load

dets = {n: cloudpickle.loads(Path(f'../models/desfam-dongting/length-{n}.pkl').read_bytes())[0] for n in d.LENGTHS}
t0 = json.loads(Path('../results/desfam-dongting.json').read_text())['t0']
for seq_id, is_attack, names in load(Path(os.path.expandvars('$DONGTING')))['DTDS-test'][:5]:
    flags = d.judge(d.streams(dets, [(names, None)])[0][0], t0)
    print(seq_id, 'tấn công' if is_attack else 'bình thường', '-> báo' if len(flags) and flags.mean() >= d.K else '-> không báo')
```

`A` là `nan` ở cửa sổ quen thuộc (đã gặp từ 5 lần trở lên khi học): các cửa sổ này không bị báo và không làm đổi ngưỡng.

## 9. File kết quả

| File | Nội dung |
|---|---|
| `<uscad>/<kịch bản>.model.pkl` | mô hình U-SCAD |
| `<uscad>/<kịch bản>.scores.npz` | mỗi bản ghi một mảng, khoá `validation/<số>` hoặc `test/<bản ghi>`; cột: thời điểm cuối cửa sổ (s), điểm, thời điểm đầu cửa sổ (s) |
| `<uscad>/<kịch bản>.json` | cấu hình, thống kê, lỗi sau mỗi epoch (`history`), thời điểm khai thác của từng bản ghi test |
| `<desfam>/<kịch bản>/length-<n>.pkl` | mô hình DeSFAM của một độ dài (LID-DS) |
| `<desfam>/<kịch bản>.json` | T0, và với mỗi bản ghi test: có báo hay không, ở `start_t0` và `start_floor` |
| `<desfam>/length-<n>.pkl`, `<desfam>/dongting.json` | mô hình và kết quả trên DongTing |

**Cách tính một bản ghi:**

- **Bản ghi tấn công** được tính là bắt được khi có cảnh báo *sau* thời điểm khai thác. Báo trước đó không tính.
- **Bản ghi bình thường** có bất kỳ cảnh báo nào thì tính là một báo nhầm.
- CB-DS không có thời điểm khai thác, nên thời điểm này được đặt bằng sự kiện đầu tiên của bản ghi: báo ở đâu gần như cũng tính.
- F1 của U-SCAD trên CB-DS là trung bình 9 kịch bản; mỗi kịch bản tính trên 99 bản ghi tấn công của nó cùng toàn bộ 1.410 bản ghi bình thường.

Học lại từ đầu có thể lệch nhẹ giữa các máy và giữa GPU với CPU.

## 10. Lỗi thường gặp

| Hiện tượng | Nguyên nhân và cách sửa |
|---|---|
| `ModuleNotFoundError: baselines` hoặc `data` | Chưa đứng trong `code/`. Chạy `cd code` trước |
| `ImportError: cannot import name 'batched'` | Python cũ hơn 3.12 |
| `KeyError` ở `test_recordings` | `--scenario` không trùng tên trong mục 2.3 (phân biệt hoa thường) |
| `CUDA out of memory` khi chấm U-SCAD | Giảm `batch_score` trong `Settings` ([detector.py](code/baselines/uscad/detector.py)), ví dụ 32. Kết quả chỉ có thể lệch ở mức làm tròn |
| `a window length failed` | Một tiến trình học của DeSFAM bị dừng, thường do hết RAM. Chạy lại với `--parallel 1`; phần đã xong được giữ |
| Sửa cấu hình mà kết quả không đổi | `run` đang dùng lại mô hình cũ. Xoá file `.pkl` hoặc đổi `--out` |
| `docker: permission denied` khi đổi CB-DS | Người dùng chưa có quyền Docker |

## 11. CHIDS

Gói không chứa code CHIDS, vì dùng nguyên code của tác giả: [github.com/Asbatel/ContainerHIDS](https://github.com/Asbatel/ContainerHIDS), commit `84f5b86`. CHIDS cần môi trường riêng: Python 3.9 và đúng các phiên bản trong `requirements.txt` của repo đó (TensorFlow 2.9.1), cùng `sysdig` trên PATH. Nó đọc thẳng file `.scap` của bản phát hành CB-DS, không dùng bản đã đổi ở mục 2.1. Lệnh học và chấm có trong README của repo.

Cách đánh giá theo bài: kiểm định chéo 4 phần trên 1.700 bản ghi bình thường, mỗi lượt học trên một phần (25 %), rồi chấm ba phần còn lại cùng 99 bản ghi tấn công của mỗi kịch bản; γ = 1,4. Kết quả: [results/chids-cbds.json](results/chids-cbds.json).

Trên LID-DS 2021, code của tác giả không chạy thẳng được, vì nó giữ mọi bản ghi học trong RAM. Kết quả ở đây dùng chính các hàm của tác giả cho từng bản ghi, rồi gộp tập syscall và đối số đã thấy và lấy kích thước chuỗi lớn nhất. Mỗi kịch bản học một mô hình trên toàn bộ bản ghi học; γ = 1,4. Driver này không nằm trong gói. Kết quả: [results/chids-lidds2021.json](results/chids-lidds2021.json).
