
from dataclasses import replace
from unittest.mock import patch

import torch
import torch.nn.functional as F

from training_torch.config import get_config
from training_torch.model import Whetstone


def test_forward_and_backward():
    cfg = get_config("tiny")
    model = Whetstone(cfg)

    x = torch.randint(0, cfg.vocab_size, (2, 16))
    y = torch.randint(0, cfg.vocab_size, (2, 16))

    logits, caches = model(x)

    assert logits.shape == (2, 16, cfg.vocab_size)
    assert len(caches) == cfg.n_layers

    loss = model.loss(x, y)
    loss.backward()

    assert torch.isfinite(loss)
    assert model.embed.weight.grad is not None


def test_embeddings_are_tied():
    model = Whetstone(get_config("tiny"))
    input_ids = torch.randint(0, model.cfg.vocab_size, (1, 4))

    with patch(
        "training_torch.model.F.linear",
        wraps=F.linear,
    ) as linear:
        model(input_ids)

    output_projection_calls = [
        call
        for call in linear.call_args_list
        if len(call.args) >= 2
        and call.args[1] is model.embed.weight
    ]

    assert len(output_projection_calls) == 1


def test_parameter_count():
    cfg = get_config("tiny")
    model = Whetstone(cfg)
    assert model.n_params() == cfg.n_params


def test_cached_generation():
    cfg = replace(get_config("tiny"), dtype="float32")
    model = Whetstone(cfg).eval()
    x = torch.randint(0, cfg.vocab_size, (1, 4))

    with torch.no_grad():
        full, _ = model(x)

        caches = None
        outputs = []
        for i in range(x.shape[1]):
            logits, caches = model(x[:, i:i + 1], caches)
            outputs.append(logits)

        incremental = torch.cat(outputs, dim=1)

    assert torch.allclose(full, incremental, atol=1e-5, rtol=1e-5)
