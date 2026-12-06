
"""PyTorch pretraining engine for Whetstone.

Uses the original verified Dataset implementation and deterministic
validation windows. This backend is separate from the original MLX trainer.
"""

import argparse
import math
import time
from dataclasses import asdict
from pathlib import Path

import numpy as np
import torch

from training_torch.config import TrainConfig, cosine_lr, get_config
from training_torch.data import TorchDataset
from training_torch.model import Whetstone


def val_window_starts(data, limit: int) -> list[int]:
    """Return evenly distributed, deterministic validation window offsets."""
    if limit < 1:
        raise ValueError("Validation limit must be positive.")

    stride = data.seq_len + 1
    available = max(1, (data.hi - data.lo) // stride)
    count = min(limit, available)

    return [
        data.lo + (i * available // count) * stride
        for i in range(count)
    ]


def evaluate(model, dataset, batch_size, batches=None, device="cpu"):
    """Evaluate the same fixed validation windows without advancing its sampler."""
    data = dataset.dataset
    starts = val_window_starts(
        data,
        batches if batches is not None else 512,
    )

    was_training = model.training
    model.eval()

    total_loss = 0.0
    counted = 0
    span = data.seq_len + 1

    try:
        with torch.no_grad():
            for i in range(0, len(starts), batch_size):
                chunk = starts[i:i + batch_size]
                windows = np.stack([
                    data._read(start, span) for start in chunk
                ])

                inputs = torch.as_tensor(
                    windows[:, :-1],
                    dtype=torch.long,
                    device=device,
                )
                targets = torch.as_tensor(
                    windows[:, 1:],
                    dtype=torch.long,
                    device=device,
                )

                loss = model.loss(inputs, targets)
                total_loss += loss.item() * len(chunk)
                counted += len(chunk)
    finally:
        model.train(was_training)

    if counted == 0:
        raise RuntimeError("Validation produced no windows.")

    return total_loss / counted


def _checkpoint_payload(
    model,
    optimizer,
    step,
    cfg,
    tcfg,
    draw,
    val_loss,
    total_steps,
):
    payload = {
        "format_version": 2,
        "model": model.state_dict(),
        "optimizer": optimizer.state_dict(),
        "step": int(step),
        "draw": int(draw),
        "model_config": asdict(cfg),
        "train_config": asdict(tcfg),
        "total_steps": int(total_steps),
        "val_loss": val_loss,
        "torch_rng_state": torch.get_rng_state(),
        "cuda_rng_states": (
            torch.cuda.get_rng_state_all()
            if torch.cuda.is_available()
            else None
        ),
    }
    return payload


def save_checkpoint(
    path,
    model,
    optimizer,
    step,
    cfg,
    tcfg,
    draw,
    val_loss=None,
    total_steps=None,
):
    """Write a complete checkpoint and atomically replace the prior file."""
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True)

    if total_steps is None:
        total_steps = tcfg.total_steps(cfg)

    payload = _checkpoint_payload(
        model,
        optimizer,
        step,
        cfg,
        tcfg,
        draw,
        val_loss,
        total_steps,
    )

    temporary = path / "checkpoint.tmp"
    destination = path / "checkpoint.pt"

    torch.save(payload, temporary)
    temporary.replace(destination)


def _read_checkpoint(path, device):
    checkpoint_path = Path(path) / "checkpoint.pt"

    if not checkpoint_path.is_file():
        raise FileNotFoundError(
            f"No checkpoint found at {checkpoint_path}"
        )

    # Only load checkpoints created by this trusted local training run.
    return torch.load(
        checkpoint_path,
        map_location=device,
        weights_only=False,
    )


def _validate_checkpoint_config(
    state,
    model_cfg=None,
    train_cfg=None,
    total_steps=None,
):
    if model_cfg is not None:
        expected = asdict(model_cfg)
        actual = state.get("model_config")

        if actual != expected:
            raise ValueError(
                "Checkpoint model configuration does not match "
                "the requested model configuration."
            )

    if train_cfg is not None:
        expected = asdict(train_cfg)
        actual = state.get("train_config")

        if actual != expected:
            raise ValueError(
                "Checkpoint training configuration does not match "
                "the requested training configuration."
            )

    if total_steps is not None:
        saved_steps = state.get("total_steps")

        if saved_steps != total_steps:
            raise ValueError(
                f"Checkpoint schedule has {saved_steps} total steps, "
                f"but this run requested {total_steps}. Resume with "
                "the original --max-steps setting."
            )


def load_checkpoint(
    path,
    model,
    optimizer,
    train_data,
    device,
    model_cfg=None,
    train_cfg=None,
    total_steps=None,
):
    """Restore model, optimizer, step, sampler position, and RNG state."""
    state = _read_checkpoint(path, device)

    if state.get("format_version") != 2:
        raise ValueError(
            "Unsupported checkpoint format. Expected format version 2."
        )

    _validate_checkpoint_config(
        state,
        model_cfg=model_cfg,
        train_cfg=train_cfg,
        total_steps=total_steps,
    )

    required = ("model", "optimizer", "step", "draw", "torch_rng_state")
    missing = [key for key in required if key not in state]

    if missing:
        raise ValueError(
            f"Checkpoint is incomplete; missing fields: {missing}"
        )

    model.load_state_dict(state["model"])
    optimizer.load_state_dict(state["optimizer"])
    train_data.seek(int(state["draw"]))

    torch.set_rng_state(state["torch_rng_state"].cpu())

    cuda_states = state.get("cuda_rng_states")
    if cuda_states is not None and torch.cuda.is_available():
        if len(cuda_states) != torch.cuda.device_count():
            raise ValueError(
                "Checkpoint CUDA RNG state does not match the "
                "available CUDA device count."
            )
        torch.cuda.set_rng_state_all(cuda_states)

    return int(state["step"]) + 1


def _checkpoint_val_loss(
    path,
    model_cfg,
    train_cfg,
    total_steps,
):
    try:
        state = _read_checkpoint(path, "cpu")
    except FileNotFoundError:
        return float("inf")

    if state.get("format_version") != 2:
        return float("inf")

    try:
        _validate_checkpoint_config(
            state,
            model_cfg=model_cfg,
            train_cfg=train_cfg,
            total_steps=total_steps,
        )
    except ValueError:
        print(
            "Ignoring incompatible best checkpoint; "
            "a new best checkpoint will be selected."
        )
        return float("inf")

    value = state.get("val_loss")
    return float(value) if value is not None else float("inf")

def train(
    model_name,
    data_root,
    out_root,
    max_steps=None,
    device=None,
    resume=False,
):
    cfg = get_config(model_name)
    tcfg = TrainConfig()

    device = device or ("cuda" if torch.cuda.is_available() else "cpu")

    if device == "cuda" and not torch.cuda.is_available():
        raise RuntimeError(
            "CUDA was requested, but PyTorch cannot access a CUDA device."
        )

    print(f"Training device: {device}")

    torch.manual_seed(tcfg.seed)
    if device == "cuda":
        torch.cuda.manual_seed_all(tcfg.seed)

    train_data = TorchDataset(
        data_root,
        cfg.max_seq_len,
        split="train",
        seed=tcfg.seed,
    )
    val_data = TorchDataset(
        data_root,
        cfg.max_seq_len,
        split="val",
        seed=tcfg.seed + 1,
    )

    if train_data.index.vocab_size != cfg.vocab_size:
        raise ValueError(
            f"Dataset vocabulary {train_data.index.vocab_size} does not "
            f"match model vocabulary {cfg.vocab_size}"
        )

    model = Whetstone(cfg).to(device)

    optimizer = torch.optim.AdamW(
        model.parameters(),
        lr=tcfg.learning_rate,
        betas=(tcfg.beta1, tcfg.beta2),
        weight_decay=tcfg.weight_decay,
    )

    total_steps = tcfg.total_steps(cfg)
    if max_steps is not None:
        if max_steps < 1:
            raise ValueError("--max-steps must be positive.")
        total_steps = min(total_steps, max_steps)

    micro = tcfg.micro_batch
    accum = tcfg.grad_accum_steps(cfg)
    out = Path(out_root) / model_name
    latest = out / "latest"
    best = out / "best"

    start_step = 0
    best_val = (
    _checkpoint_val_loss(best, cfg, tcfg, total_steps)
    if resume
    else float("inf")
)

    if resume:
        start_step = load_checkpoint(
            latest,
            model,
            optimizer,
            train_data,
            device,
            model_cfg=cfg,
            train_cfg=tcfg,
            total_steps=total_steps,
        )
        print(
            f"Resumed at step {start_step}; "
            f"training draw {train_data.draw}"
        )

    print(cfg.summary())
    print(
        f"Steps: {total_steps:,} | Micro-batch: {micro} "
        f"| Accumulation: {accum}"
    )

    start = time.perf_counter()
    model.train()

    for step in range(start_step, total_steps):
        lr = cosine_lr(step, total_steps, tcfg)

        for group in optimizer.param_groups:
            group["lr"] = lr

        optimizer.zero_grad(set_to_none=True)
        total_loss = 0.0

        for _ in range(accum):
            inputs, targets = train_data.batch(micro, device)
            loss = model.loss(inputs, targets)
            (loss / accum).backward()
            total_loss += loss.item()

        grad_norm = torch.nn.utils.clip_grad_norm_(
            model.parameters(),
            tcfg.grad_clip,
        )
        optimizer.step()

        if step % tcfg.log_every == 0:
            elapsed = time.perf_counter() - start
            print(
                f"step {step:,}/{total_steps:,} "
                f"loss {total_loss / accum:.4f} "
                f"lr {lr:.2e} "
                f"|g| {grad_norm.item():.2f} "
                f"time {elapsed:.1f}s",
                flush=True,
            )

        if step and step % tcfg.eval_every == 0:
            val_loss = evaluate(
                model,
                val_data,
                micro,
                tcfg.val_windows,
                device,
            )

            improved = val_loss < best_val
            if improved:
                best_val = val_loss
                save_checkpoint(
                    best,
                    model,
                    optimizer,
                    step,
                    cfg,
                    tcfg,
                    train_data.draw,
                    val_loss,
                    total_steps,
                )

            save_checkpoint(
                latest,
                model,
                optimizer,
                step,
                cfg,
                tcfg,
                train_data.draw,
                val_loss,
                total_steps,
            )

            flag = "  [best]" if improved else ""
            print(
                f"Validation loss: {val_loss:.4f}"
                f" (perplexity {math.exp(min(val_loss, 20)):.1f})"
                f"{flag}",
                flush=True,
            )

        elif step and step % tcfg.checkpoint_every == 0:
            save_checkpoint(
                latest,
                model,
                optimizer,
                step,
                cfg,
                tcfg,
                train_data.draw,
                total_steps=total_steps,
            )

    final_loss = evaluate(
        model,
        val_data,
        micro,
        tcfg.val_windows,
        device,
    )

    if final_loss < best_val:
        best_val = final_loss
        save_checkpoint(
            best,
            model,
            optimizer,
            total_steps,
            cfg,
            tcfg,
            train_data.draw,
            final_loss,
            total_steps,
        )

    save_checkpoint(
        latest,
        model,
        optimizer,
        total_steps,
        cfg,
        tcfg,
        train_data.draw,
        final_loss,
        total_steps,
    )

    print(f"Training finished. Final validation loss: {final_loss:.4f}")
    print(f"Latest checkpoint: {latest}")
    print(f"Best checkpoint:   {best}")

    return out


def main():
    parser = argparse.ArgumentParser(
        description="Whetstone PyTorch pretraining"
    )
    parser.add_argument(
        "--model",
        default="tiny",
        choices=["tiny", "small", "base"],
    )
    parser.add_argument("--data", required=True)
    parser.add_argument("--out", default="checkpoints_torch")
    parser.add_argument("--max-steps", type=int)
    parser.add_argument("--device", choices=["cpu", "cuda"])
    parser.add_argument("--resume", action="store_true")

    args = parser.parse_args()

    train(
        args.model,
        args.data,
        args.out,
        args.max_steps,
        args.device,
        args.resume,
    )


if __name__ == "__main__":
    main()
