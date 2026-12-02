from sentinel_pulse.lidds import signals as s


def test_open_paths_mode_and_prefix_from_sysdig_exit_lines():
    ok = 'fd=5(<f>/service/upload/a.zip) name=a.zip(/service/upload/a.zip) flags=4358(O_TRUNC|O_CREAT|O_WRONLY|O_CLOEXEC) mode=066'
    assert s.open_path(ok) == ('w', '/service/upload/a.zip')
    failed = 'fd=-2(ENOENT) name=/usr/lib/jvm/java/bin/../lib/jli/tls/libjli.so flags=4097(O_RDONLY|O_CLOEXEC) mode=0 dev=0'
    assert s.open_path(failed) == ('r', '/usr/lib/jvm/java/lib/jli/tls/libjli.so')      # lexical '..' resolution
    assert s.error_of(failed) == 'ENOENT' and s.error_of('res=-22(EINVAL)') == 'EINVAL' and s.error_of('res=12') is None
    assert s.bucket(65535) == 15 and s.bucket(16384) == 14 and s.bucket(1) == 0
