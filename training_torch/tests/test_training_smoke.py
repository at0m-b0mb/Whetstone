
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import torch

from training.config import TrainConfig, get_config
from training_torch import pretrain


class FakeDataset:
    seq_len = 8
    lo = 0
    hi = 80

    def __init__(self):
        self.draw = 0

    def _read(self, start, length):
        return np.arange(
            start, start + length, dtype=np.int64
        ) % 64


class FakeTorchDataset:
    def __init__(
        self,
        data_root,
        seq_len,
        split="train",
        seed=1337,
        **kwargs,
    ):
        self.dataset = FakeDataset()
        self.index = SimpleNamespace(vocab_size=64)
        self.split = split

    @property
    def draw(self):
        return self.dataset.draw

    def seek(self, draw):
        self.dataset.draw = draw

    def batch(self, batch_size, device="cpu"):
        self.dataset.draw += 1

        inputs = torch.randint(
            0, 64, (batch_size, 8), dtype=torch.long
        )
        targets = torch.randint(
            0, 64, (batch_size, 8), dtype=torch.long
        )

        return inputs.to(device), targets.to(device)


def test_cpu_training_smoke_ignores_stale_best_checkpoint(
    monkeypatch, tmp_path
):
    cfg = replace(
        get_config("tiny"),
        vocab_size=64,
        d_model=32,
        n_layers=1,
        n_heads=4,
        n_kv_heads=2,
        max_seq_len=8,
    )

    train_cfg = replace(
        TrainConfig(),
        batch_tokens=8,
        micro_batch=1,
        eval_every=1,
        checkpoint_every=100,
        log_every=1,
        val_windows=2,
    )

    monkeypatch.setattr(
        pretrain, "get_config", lambda name: cfg
    )
    monkeypatch.setattr(
        pretrain, "TrainConfig", lambda: train_cfg
    )
    monkeypatch.setattr(
        pretrain, "TorchDataset", FakeTorchDataset
    )

    # Simulate an old best checkpoint in a reused output directory.
    stale_best_dir = tmp_path / "tiny" / "best"
    stale_best_dir.mkdir(parents=True)

    torch.save(
        {"val_loss": -1.0},
        stale_best_dir / "checkpoint.pt",
    )

    output = pretrain.train(
        model_name="tiny",
        data_root="synthetic-test-data",
        out_root=tmp_path,
        max_steps=2,
        device="cpu",
    )

    latest = Path(output) / "latest" / "checkpoint.pt"
    best = Path(output) / "best" / "checkpoint.pt"

    assert latest.is_file()
    assert best.is_file()

    # The fresh run must replace the stale best checkpoint.
    best_state = torch.load(
        best,
        map_location="cpu",
        weights_only=False,
    )

    assert best_state["step"] == 1
    assert best_state["val_loss"] > -1.0
