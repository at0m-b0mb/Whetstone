
import torch
import pytest

from training_torch.config import TrainConfig, get_config
from training_torch.model import Whetstone
from training_torch.pretrain import (
    save_checkpoint,
    load_checkpoint,
    _checkpoint_val_loss,
)


class FakeDataset:
    def __init__(self):
        self.draw = 0
        self.seek_value = None

    def seek(self, draw):
        self.seek_value = draw
        self.draw = draw


def make_optimizer_step(model, optimizer, cfg):
    inputs = torch.randint(0, cfg.vocab_size, (1, 4))
    targets = torch.randint(0, cfg.vocab_size, (1, 4))

    optimizer.zero_grad(set_to_none=True)
    loss = model.loss(inputs, targets)
    loss.backward()
    optimizer.step()


def assert_nested_equal(left, right):
    if isinstance(left, torch.Tensor):
        assert isinstance(right, torch.Tensor)
        assert torch.equal(left, right)
    elif isinstance(left, dict):
        assert left.keys() == right.keys()
        for key in left:
            assert_nested_equal(left[key], right[key])
    elif isinstance(left, (list, tuple)):
        assert len(left) == len(right)
        for a, b in zip(left, right):
            assert_nested_equal(a, b)
    else:
        assert left == right


def test_checkpoint_save_and_load(tmp_path):
    cfg = get_config("tiny")
    tcfg = TrainConfig()

    model = Whetstone(cfg)
    optimizer = torch.optim.AdamW(model.parameters())

    make_optimizer_step(model, optimizer, cfg)

    path = tmp_path / "latest"

    torch.manual_seed(2026)
    save_checkpoint(
        path,
        model,
        optimizer,
        10,
        cfg,
        tcfg,
        draw=125,
        val_loss=2.5,
        total_steps=100,
    )

    expected_rng = torch.rand(5)

    dataset = FakeDataset()
    restored_model = Whetstone(cfg)
    restored_optimizer = torch.optim.AdamW(
        restored_model.parameters()
    )

    next_step = load_checkpoint(
        path,
        restored_model,
        restored_optimizer,
        dataset,
        "cpu",
        model_cfg=cfg,
        train_cfg=tcfg,
        total_steps=100,
    )

    assert next_step == 11
    assert dataset.seek_value == 125
    assert dataset.draw == 125

    for key, value in model.state_dict().items():
        assert torch.equal(
            value,
            restored_model.state_dict()[key],
        )

    assert_nested_equal(
        optimizer.state_dict(),
        restored_optimizer.state_dict(),
    )

    actual_rng = torch.rand(5)
    assert torch.equal(expected_rng, actual_rng)


def test_checkpoint_rejects_model_config_mismatch(tmp_path):
    cfg = get_config("tiny")
    tcfg = TrainConfig()

    model = Whetstone(cfg)
    optimizer = torch.optim.AdamW(model.parameters())

    path = tmp_path / "latest"
    save_checkpoint(
        path,
        model,
        optimizer,
        10,
        cfg,
        tcfg,
        draw=20,
        total_steps=100,
    )

    dataset = FakeDataset()
    restored_model = Whetstone(cfg)
    restored_optimizer = torch.optim.AdamW(
        restored_model.parameters()
    )

    wrong_cfg = get_config("small")

    with pytest.raises(ValueError, match="model configuration"):
        load_checkpoint(
            path,
            restored_model,
            restored_optimizer,
            dataset,
            "cpu",
            model_cfg=wrong_cfg,
            train_cfg=tcfg,
            total_steps=100,
        )


def test_checkpoint_rejects_schedule_mismatch(tmp_path):
    cfg = get_config("tiny")
    tcfg = TrainConfig()

    model = Whetstone(cfg)
    optimizer = torch.optim.AdamW(model.parameters())

    path = tmp_path / "latest"
    save_checkpoint(
        path,
        model,
        optimizer,
        10,
        cfg,
        tcfg,
        draw=20,
        total_steps=100,
    )

    dataset = FakeDataset()
    restored_model = Whetstone(cfg)
    restored_optimizer = torch.optim.AdamW(
        restored_model.parameters()
    )

    with pytest.raises(ValueError, match="total steps"):
        load_checkpoint(
            path,
            restored_model,
            restored_optimizer,
            dataset,
            "cpu",
            model_cfg=cfg,
            train_cfg=tcfg,
            total_steps=200,
        )

def test_best_checkpoint_rejects_model_config_mismatch(tmp_path):
    cfg = get_config("tiny")
    tcfg = TrainConfig()

    model = Whetstone(cfg)
    optimizer = torch.optim.AdamW(model.parameters())

    path = tmp_path / "best"

    save_checkpoint(
        path,
        model,
        optimizer,
        10,
        cfg,
        tcfg,
        draw=20,
        val_loss=2.5,
        total_steps=100,
    )

    state = torch.load(
        path / "checkpoint.pt",
        map_location="cpu",
        weights_only=False,
    )

    with pytest.raises(ValueError, match="model configuration"):
        from training_torch.pretrain import _validate_checkpoint_config

        _validate_checkpoint_config(
            state,
            model_cfg=get_config("small"),
            train_cfg=tcfg,
            total_steps=100,
        )