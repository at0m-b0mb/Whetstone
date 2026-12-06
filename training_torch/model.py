"""PyTorch implementation of the Whetstone decoder-only Transformer."""

import math

import torch
import torch.nn as nn
import torch.nn.functional as F


class RMSNorm(nn.Module):
    def __init__(self, dim: int, eps: float = 1e-5):
        super().__init__()
        self.weight = nn.Parameter(torch.ones(dim))
        self.eps = eps

    def forward(self, x):
        dtype = x.dtype
        x = x.float()
        x = x * torch.rsqrt(x.pow(2).mean(dim=-1, keepdim=True) + self.eps)
        return (x * self.weight.float()).to(dtype)


def apply_rope(x, offset: int, base: float):
    """Llama-style split-half rotary position embeddings."""
    _, _, seq_len, head_dim = x.shape
    half = head_dim // 2

    positions = torch.arange(
        offset, offset + seq_len, device=x.device, dtype=torch.float32
    )
    inv_freq = 1.0 / (
        base ** (torch.arange(half, device=x.device, dtype=torch.float32) / half)
    )
    angles = torch.outer(positions, inv_freq)
    cos = angles.cos()[None, None, :, :]
    sin = angles.sin()[None, None, :, :]

    first, second = x[..., :half], x[..., half:]
    rotated = torch.cat(
        (first * cos - second * sin, second * cos + first * sin), dim=-1
    )
    if head_dim % 2:
        rotated = torch.cat((rotated, x[..., -1:]), dim=-1)
    return rotated.to(x.dtype)


class Attention(nn.Module):
    def __init__(self, cfg):
        super().__init__()
        self.n_heads = cfg.n_heads
        self.n_kv_heads = cfg.n_kv_heads
        self.head_dim = cfg.head_dim
        self.rope_base = cfg.rope_base

        self.q_proj = nn.Linear(cfg.d_model, self.n_heads * self.head_dim, bias=False)
        self.k_proj = nn.Linear(cfg.d_model, self.n_kv_heads * self.head_dim, bias=False)
        self.v_proj = nn.Linear(cfg.d_model, self.n_kv_heads * self.head_dim, bias=False)
        self.o_proj = nn.Linear(self.n_heads * self.head_dim, cfg.d_model, bias=False)

    def forward(self, x, cache=None):
        batch, seq_len, _ = x.shape

        q = self.q_proj(x).view(batch, seq_len, self.n_heads, self.head_dim)
        k = self.k_proj(x).view(batch, seq_len, self.n_kv_heads, self.head_dim)
        v = self.v_proj(x).view(batch, seq_len, self.n_kv_heads, self.head_dim)

        q = q.transpose(1, 2)
        k = k.transpose(1, 2)
        v = v.transpose(1, 2)

        offset = cache[0].shape[2] if cache is not None else 0
        q = apply_rope(q, offset, self.rope_base)
        k = apply_rope(k, offset, self.rope_base)

        if cache is not None:
            k = torch.cat((cache[0], k), dim=2)
            v = torch.cat((cache[1], v), dim=2)

        new_cache = (k, v)

        if self.n_kv_heads != self.n_heads:
            repeat = self.n_heads // self.n_kv_heads
            k = k.repeat_interleave(repeat, dim=1)
            v = v.repeat_interleave(repeat, dim=1)

        if offset:
            query_positions = offset + torch.arange(seq_len, device=x.device)
            key_positions = torch.arange(k.shape[2], device=x.device)
            mask = key_positions[None, :] <= query_positions[:, None]
            mask = mask[None, None, :, :]
            attended = F.scaled_dot_product_attention(
                q, k, v, attn_mask=mask, is_causal=False
            )
        else:
            attended = F.scaled_dot_product_attention(
                q, k, v, is_causal=True
            )

        attended = attended.transpose(1, 2).contiguous()
        attended = attended.view(batch, seq_len, -1)
        return self.o_proj(attended), new_cache


class FeedForward(nn.Module):
    def __init__(self, cfg):
        super().__init__()
        self.gate_proj = nn.Linear(cfg.d_model, cfg.ffn_dim, bias=False)
        self.up_proj = nn.Linear(cfg.d_model, cfg.ffn_dim, bias=False)
        self.down_proj = nn.Linear(cfg.ffn_dim, cfg.d_model, bias=False)

    def forward(self, x):
        return self.down_proj(F.silu(self.gate_proj(x)) * self.up_proj(x))


class Block(nn.Module):
    def __init__(self, cfg):
        super().__init__()
        self.attn_norm = RMSNorm(cfg.d_model, cfg.norm_eps)
        self.attention = Attention(cfg)
        self.ffn_norm = RMSNorm(cfg.d_model, cfg.norm_eps)
        self.ffn = FeedForward(cfg)

    def forward(self, x, cache=None):
        attn_out, new_cache = self.attention(self.attn_norm(x), cache)
        x = x + attn_out
        x = x + self.ffn(self.ffn_norm(x))
        return x, new_cache


class Whetstone(nn.Module):
    def __init__(self, cfg):
        super().__init__()
        if not cfg.tie_embeddings:
            raise ValueError("Whetstone requires tied embeddings.")

        self.cfg = cfg
        self.embed = nn.Embedding(cfg.vocab_size, cfg.d_model)
        self.layers = nn.ModuleList([Block(cfg) for _ in range(cfg.n_layers)])
        self.final_norm = RMSNorm(cfg.d_model, cfg.norm_eps)

        self.apply(self._init_weights)

        residual_scale = 0.02 / math.sqrt(2 * cfg.n_layers)
        for layer in self.layers:
            nn.init.normal_(layer.attention.o_proj.weight, std=residual_scale)
            nn.init.normal_(layer.ffn.down_proj.weight, std=residual_scale)

        dtype = {
            "float32": torch.float32,
            "float16": torch.float16,
            "bfloat16": torch.bfloat16,
        }.get(cfg.dtype)

        if dtype is None:
            raise ValueError(f"Unsupported model dtype: {cfg.dtype}")

        self.to(dtype=dtype)

    @staticmethod
    def _init_weights(module):
        if isinstance(module, nn.Linear):
            nn.init.normal_(module.weight, mean=0.0, std=0.02)
        elif isinstance(module, nn.Embedding):
            nn.init.normal_(module.weight, mean=0.0, std=0.02)

    def forward(self, input_ids, caches=None):
        x = self.embed(input_ids)
        caches = caches or [None] * len(self.layers)
        new_caches = []

        for layer, cache in zip(self.layers, caches):
            x, new_cache = layer(x, cache)
            new_caches.append(new_cache)

        x = self.final_norm(x)
        logits = F.linear(x, self.embed.weight)
        return logits, new_caches

    def loss(self, input_ids, targets):
        logits, _ = self(input_ids)
        return F.cross_entropy(
            logits.float().reshape(-1, logits.shape[-1]),
            targets.reshape(-1),
        )

    def n_params(self):
        return sum(p.numel() for p in self.parameters())