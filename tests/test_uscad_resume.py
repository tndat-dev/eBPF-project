"""A U-SCAD fit cut after an epoch and resumed gives the same losses and weights as an uncut one (amendment 30)."""
import numpy as np
import pytest

torch = pytest.importorskip('torch')
from baselines.uscad.detector import Settings, USCAD as Detector  # noqa: E402


def train(epochs):
    d = Detector(Settings(window=8, d_model=16, heads=2, ff=16, layers=1, batch=4, epochs=epochs, patience=9, threads=1))
    d.types = type('T', (), dict(size=3))()
    torch.manual_seed(0)
    rng = np.random.default_rng(0)
    store = [rng.random((60, 6)).astype(np.float16) for _ in range(3)]
    d.train_model(np.zeros((1, 8, 6), np.float32), [store[0][:8].astype(np.float32)], torch, store, rng)
    return d


def test_resume_is_identical(tmp_path, monkeypatch):
    whole = train(5)
    monkeypatch.setenv('USCAD_RESUME', str(tmp_path / 'state.pt'))
    train(2)
    again = train(5)
    assert again.history == whole.history and len(whole.history) == 5
    for a, b in zip(whole.net.state_dict().values(), again.net.state_dict().values()):
        assert torch.equal(a, b)
