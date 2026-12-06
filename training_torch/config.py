"""PyTorch training configuration, reusing Whetstone's original configs."""

import math

from training.config import ModelConfig, TrainConfig, get_config


def cosine_lr(step: int, total_steps: int, cfg: TrainConfig) -> float:
    warmup = max(1, int(total_steps * cfg.warmup_ratio))

    if step < warmup:
        return cfg.learning_rate * (step + 1) / warmup

    progress = min(1.0, (step - warmup) / max(1, total_steps - warmup))
    cosine = 0.5 * (1.0 + math.cos(math.pi * progress))

    return cfg.learning_rate * (
        cfg.min_lr_ratio + (1.0 - cfg.min_lr_ratio) * cosine
    )


__all__ = ["ModelConfig", "TrainConfig", "get_config", "cosine_lr"]