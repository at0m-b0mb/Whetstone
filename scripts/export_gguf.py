#!/usr/bin/env python3
"""Export a Whetstone MLX checkpoint to GGUF for embedding in Momus.

The Whetstone transformer is architecturally LLaMA: RMSNorm, RoPE, GQA,
SwiGLU, tied embeddings. This script maps its MLX weight names to the
GGUF LLaMA tensor layout and writes a file that llama-cpp-python can load
in-process via Momus's EmbeddedTransport.

Usage:
    python3 scripts/export_gguf.py \\
        --checkpoint data/models/checkpoints-v11/small/best \\
        --tokenizer data/models/tokenizer-v11/tokenizer.json \\
        --out data/models/whetstone-small-v11.gguf \\
        [--quantize f16|q8_0|q4_k]

The tokenizer is embedded in the GGUF so the file is self-contained.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from training.config import STAIRCASE, ModelConfig


# -- weight name mapping: MLX -> GGUF LLaMA ----------------------------------

def _weight_map(cfg: ModelConfig) -> dict[str, str]:
    """Map every MLX parameter name to its GGUF tensor name."""
    m: dict[str, str] = {
        "embed.weight": "token_embd.weight",
        "norm.weight": "output_norm.weight",
    }
    for i in range(cfg.n_layers):
        p = f"layers.{i}"
        b = f"blk.{i}"
        m[f"{p}.attn_norm.weight"] = f"{b}.attn_norm.weight"
        m[f"{p}.attn.q_proj.weight"] = f"{b}.attn_q.weight"
        m[f"{p}.attn.k_proj.weight"] = f"{b}.attn_k.weight"
        m[f"{p}.attn.v_proj.weight"] = f"{b}.attn_v.weight"
        m[f"{p}.attn.o_proj.weight"] = f"{b}.attn_output.weight"
        m[f"{p}.ffn_norm.weight"] = f"{b}.ffn_norm.weight"
        m[f"{p}.ffn.gate_proj.weight"] = f"{b}.ffn_gate.weight"
        m[f"{p}.ffn.up_proj.weight"] = f"{b}.ffn_up.weight"
        m[f"{p}.ffn.down_proj.weight"] = f"{b}.ffn_down.weight"
    return m


def _detect_config(weights: dict[str, np.ndarray]) -> ModelConfig:
    """Infer which staircase rung produced these weights."""
    d_model = weights["embed.weight"].shape[1]
    n_layers = 0
    while f"layers.{n_layers}.attn_norm.weight" in weights:
        n_layers += 1
    for name, cfg in STAIRCASE.items():
        if cfg.d_model == d_model and cfg.n_layers == n_layers:
            return cfg
    raise SystemExit(
        f"d_model={d_model}, n_layers={n_layers} does not match any "
        f"staircase rung: {list(STAIRCASE)}"
    )


# -- tokenizer embedding ------------------------------------------------------

def _load_hf_tokenizer(path: Path) -> tuple[list[str], list[float], list[str]]:
    """Extract token list, scores and merges from a HuggingFace tokenizer.json.

    Returns (tokens, scores, merges) suitable for GGUF embedding.
    """
    data = json.loads(path.read_text(encoding="utf-8"))
    model = data.get("model", {})

    vocab_obj = model.get("vocab", {})
    sorted_vocab = sorted(vocab_obj.items(), key=lambda x: x[1])
    tokens = [tok for tok, _ in sorted_vocab]
    scores = [float(-i) for i in range(len(tokens))]

    merges_raw = model.get("merges", [])
    merges = [str(m) for m in merges_raw]

    added = data.get("added_tokens", [])
    for entry in added:
        idx = entry.get("id", -1)
        content = entry.get("content", "")
        if 0 <= idx < len(tokens):
            tokens[idx] = content

    return tokens, scores, merges


# -- GGUF writing --------------------------------------------------------------

def export(
    checkpoint_dir: Path,
    tokenizer_path: Path,
    out_path: Path,
    quantize: str = "f16",
) -> None:
    import gguf
    import mlx.core as mx

    print(f"Loading checkpoint from {checkpoint_dir}")
    weights_raw = {}
    for sf in sorted(checkpoint_dir.glob("*.safetensors")):
        loaded = mx.load(str(sf))
        for k, v in loaded.items():
            weights_raw[k] = np.array(v.astype(mx.float32))
    for npz in sorted(checkpoint_dir.glob("*.npz")):
        loaded = mx.load(str(npz))
        for k, v in loaded.items():
            weights_raw[k] = np.array(v.astype(mx.float32))

    if not weights_raw:
        raise SystemExit(f"No weights found in {checkpoint_dir}")

    cfg = _detect_config(weights_raw)
    print(f"Detected config: {cfg.name} ({cfg.n_params:,} params)")
    print(f"  d_model={cfg.d_model}, n_layers={cfg.n_layers}, "
          f"n_heads={cfg.n_heads}, n_kv_heads={cfg.n_kv_heads}")

    name_map = _weight_map(cfg)

    missing = set(name_map) - set(weights_raw)
    if missing:
        raise SystemExit(f"Missing weights: {sorted(missing)}")
    extra = set(weights_raw) - set(name_map)
    if extra:
        print(f"  Ignoring extra keys: {sorted(extra)}")

    print(f"Loading tokenizer from {tokenizer_path}")
    tokens, scores, merges = _load_hf_tokenizer(tokenizer_path)
    if len(tokens) != cfg.vocab_size:
        print(f"  WARNING: tokenizer has {len(tokens)} tokens, "
              f"model expects {cfg.vocab_size}")
        if len(tokens) < cfg.vocab_size:
            tokens.extend([f"<pad{i}>" for i in range(cfg.vocab_size - len(tokens))])
            scores.extend([0.0] * (cfg.vocab_size - len(scores)))
        else:
            tokens = tokens[:cfg.vocab_size]
            scores = scores[:cfg.vocab_size]

    print(f"Writing GGUF to {out_path} (format: {quantize})")
    out_path.parent.mkdir(parents=True, exist_ok=True)

    writer = gguf.GGUFWriter(str(out_path), arch="llama")

    writer.add_name(f"whetstone-{cfg.name}")
    writer.add_description(
        f"Whetstone {cfg.name} ({cfg.n_params/1e6:.1f}M) — "
        "purple-team language model for security operations"
    )
    writer.add_author("at0m-b0mb")
    writer.add_license("proprietary")

    writer.add_context_length(cfg.max_seq_len)
    writer.add_embedding_length(cfg.d_model)
    writer.add_block_count(cfg.n_layers)
    writer.add_head_count(cfg.n_heads)
    writer.add_head_count_kv(cfg.n_kv_heads)
    writer.add_feed_forward_length(cfg.ffn_dim)
    writer.add_layer_norm_rms_eps(cfg.norm_eps)
    writer.add_rope_freq_base(cfg.rope_base)
    writer.add_rope_dimension_count(cfg.head_dim)
    writer.add_vocab_size(cfg.vocab_size)

    writer.add_tokenizer_model("gpt2")
    token_bytes = [t.encode("utf-8", errors="replace") for t in tokens]
    writer.add_token_list(token_bytes)
    writer.add_token_scores(scores)
    token_types = [0] * len(tokens)  # normal tokens
    writer.add_token_types(token_types)
    if merges:
        writer.add_token_merges(merges)

    bos_id = None
    eos_id = None
    tok_data = json.loads(tokenizer_path.read_text(encoding="utf-8"))
    for added in tok_data.get("added_tokens", []):
        content = added.get("content", "")
        idx = added.get("id", -1)
        if content == "<|begin_of_text|>" or content == "<s>":
            bos_id = idx
        if content == "<|end_of_text|>" or content == "</s>":
            eos_id = idx
    if bos_id is not None:
        writer.add_bos_token_id(bos_id)
    if eos_id is not None:
        writer.add_eos_token_id(eos_id)

    _FTYPE_MAP = {
        "f32": gguf.LlamaFileType.ALL_F32,
        "f16": gguf.LlamaFileType.MOSTLY_F16,
        "q8_0": gguf.LlamaFileType.MOSTLY_Q8_0,
    }
    writer.add_file_type(_FTYPE_MAP.get(quantize, gguf.LlamaFileType.MOSTLY_F16))

    total_original = 0
    total_written = 0

    for mlx_name, gguf_name in sorted(name_map.items()):
        w = weights_raw[mlx_name]
        total_original += w.nbytes

        # 1D tensors (norms) must stay f32 — llama.cpp cannot do mixed
        # f32/f16 binary ops in RMSNorm. Only 2D matrices are quantized.
        if w.ndim < 2:
            writer.add_tensor(gguf_name, w)
            total_written += w.nbytes
        elif quantize == "q8_0":
            q = gguf.quantize(w, gguf.GGMLQuantizationType.Q8_0)
            writer.add_tensor(gguf_name, q, raw_dtype=gguf.GGMLQuantizationType.Q8_0)
            total_written += q.nbytes
        elif quantize == "f16":
            w16 = w.astype(np.float16)
            writer.add_tensor(gguf_name, w16)
            total_written += w16.nbytes
        else:
            writer.add_tensor(gguf_name, w)
            total_written += w.nbytes

    if cfg.tie_embeddings:
        output_w = weights_raw["embed.weight"]
        if quantize == "q8_0":
            q = gguf.quantize(output_w, gguf.GGMLQuantizationType.Q8_0)
            writer.add_tensor("output.weight", q, raw_dtype=gguf.GGMLQuantizationType.Q8_0)
            total_written += q.nbytes
        elif quantize == "f16":
            output_w = output_w.astype(np.float16)
            writer.add_tensor("output.weight", output_w)
            total_written += output_w.nbytes
        else:
            writer.add_tensor("output.weight", output_w)
            total_written += output_w.nbytes
        print("  Tied embeddings: output.weight = token_embd.weight")

    if total_original > 0:
        ratio = total_original / total_written
        print(f"  Tensor compression: {total_original/1e6:.1f}MB -> "
              f"{total_written/1e6:.1f}MB ({ratio:.1f}x)")

    writer.write_header_to_file()
    writer.write_kv_data_to_file()
    writer.write_tensors_to_file()
    writer.close()

    size_mb = out_path.stat().st_size / (1024 * 1024)
    print(f"\nDone: {out_path} ({size_mb:.1f} MB)")
    print(f"  Architecture: llama ({cfg.name})")
    print(f"  Parameters: {cfg.n_params:,}")
    print(f"  Quantization: {quantize}")
    print(f"  Context: {cfg.max_seq_len}")
    print(f"  Vocab: {cfg.vocab_size}")


def verify(gguf_path: Path) -> bool:
    """Quick load test with llama-cpp-python."""
    print(f"\nVerifying {gguf_path} with llama-cpp-python...")
    try:
        from llama_cpp import Llama
        llm = Llama(
            model_path=str(gguf_path),
            n_ctx=128,
            n_threads=2,
            verbose=False,
        )
        out = llm.create_chat_completion(
            messages=[{"role": "user", "content": "enumerate windows services"}],
            max_tokens=32,
            temperature=0.0,
        )
        content = out["choices"][0]["message"]["content"]
        print(f"  Test generation: {content[:80]!r}")
        print("  PASS: model loads and generates")
        return True
    except Exception as exc:
        print(f"  FAIL: {exc}")
        return False


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Export Whetstone MLX checkpoint to GGUF"
    )
    ap.add_argument("--checkpoint", required=True, type=Path,
                    help="Directory containing .safetensors or .npz weights")
    ap.add_argument("--tokenizer", required=True, type=Path,
                    help="Path to tokenizer.json")
    ap.add_argument("--out", required=True, type=Path,
                    help="Output .gguf path")
    ap.add_argument("--quantize", default="f16",
                    choices=["f16", "f32", "q8_0"],
                    help="Output precision (default: f16; q8_0 for ~3.8x compression)")
    ap.add_argument("--verify", action="store_true",
                    help="Test-load the output with llama-cpp-python")
    ap.add_argument("--no-verify", action="store_true",
                    help="Skip verification even if llama-cpp-python is available")
    args = ap.parse_args()

    export(args.checkpoint, args.tokenizer, args.out, args.quantize)

    if args.no_verify:
        return
    if args.verify or True:
        verify(args.out)


if __name__ == "__main__":
    main()
