"""PyTorch adapter for Whetstone's existing verified dataset."""

import torch
from training.data import Dataset


class TorchDataset:
    def __init__(
        self,
        data_root,
        seq_len,
        split="train",
        seed=1337,
        accept_leaking_shards=None,
    ):
        self.dataset = Dataset(
            data_root,
            seq_len,
            split=split,
            seed=seed,
            accept_leaking_shards=accept_leaking_shards,
        )

    @property
    def index(self):
        return self.dataset.index

    @property
    def draw(self):
        return self.dataset.draw

    def seek(self, draw):
        self.dataset.seek(draw)

    def batch(self, batch_size, device="cpu"):
        inputs, targets = self.dataset.batch(batch_size)
        inputs = torch.from_numpy(inputs).to(device=device, dtype=torch.long)
        targets = torch.from_numpy(targets).to(device=device, dtype=torch.long)
        return inputs, targets

    def __len__(self):
        return len(self.dataset)