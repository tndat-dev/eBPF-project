"""chids_lidds.py: a .sc line read as the repository reads the matching 'sysdig -r' line."""
from pathlib import Path
import sys

import pytest

pytest.importorskip('pandas')
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/analysis'))
import chids_lidds as cl  # noqa: E402

SC = ['1631115445613186147 65534 1991073 nginx 1991073 stat < res=0 path=/etc/nginx/html/index.html ',
      '1631115445613189669 65534 1991073 nginx 1991073 open > ',
      '1631115445613154364 65534 1991073 nginx 1991073 recvfrom > fd=3 size=1024 ',
      '1631115445613154364 65534 1991073 nginx 1991073 open < fd=9 name=/a/package.json ']


def test_sysdig_line():
    p = cl.sysdig_line(SC[0]).split()                     # the repository takes fields 1, 6 and 7 onwards
    assert p[1] == '15:37:25.613186147' and p[6] == 'stat' and p[7:] == ['res=0', 'path=/etc/nginx/html/index.html']


def test_frame_filters_noise_and_keeps_monitored_arguments():
    df = cl.frame('\n'.join(SC).encode())
    assert df.syscall.tolist() == ['stat', 'open', 'recvfrom']          # the line with 'json' is dropped, as in the repository
    assert df['args'].tolist() == [['res=0', 'path=/etc/nginx/html/index.html'], [], '']
    assert df.timestamp.astype('int64').tolist()[0] == 1631115445613186000
