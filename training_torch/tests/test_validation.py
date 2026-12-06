import numpy as np
import torch

from training_torch.config import get_config
from training_torch.model import Whetstone
from training_torch.pretrain import evaluate, val_window_starts


class FakeDataset:
    seq_len = 4
    lo = 0
    hi = 100
    draw = 0

    def _read(self, start, length):
        return np.arange(start, start + length, dtype=np.int64)


class FakeWrapper:
    def __init__(self):
        self.dataset = FakeDataset()


def test_validation_windows_are_deterministic():
    data = FakeDataset()

    first = val_window_starts(data, 5)
    second = val_window_starts(data, 5)

    assert first == second
    assert len(first) == 5


def test_validation_does_not_advance_sampler():
    cfg = get_config("tiny")
    model = Whetstone(cfg).float()
    dataset = FakeWrapper()

    initial_draw = dataset.dataset.draw

    first = evaluate(model, dataset, batch_size=2, batches=4)
    second = evaluate(model, dataset, batch_size=2, batches=4)

    assert dataset.dataset.draw == initial_draw
    assert first == second
    assert torch.isfinite(torch.tensor(first))