#!/usr/bin/env bash
# Train on the expanded v11 corpus (83 sources including new shell adapters).
#
# Usage:
#   ./scripts/train_v11.sh              # full pipeline: gate → tokenize → tiny → small
#   ./scripts/train_v11.sh --tiny-only  # just the quick validation run
#   ./scripts/train_v11.sh --from-small # skip tiny, go straight to small
#
# The v11 corpus was built with:
#   --max-register-multiple 1.6 --max-source-share 0.20
# and includes 11 new SHELL-register sources (peassng, impacket, powersploit,
# nishang, sysinternals, empire, cheats, devhints, nushell, dockercli, ansiblemod).

set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
D="${WHETSTONE_DATA:-$REPO/data}"
VER=v11
RUN="$D/runs/train-$VER"
MARK="$RUN/markers"

cd "$REPO" || exit 1
export PYTHONPATH="$REPO"
export PYTHONUNBUFFERED=1
export TMPDIR="$D/tmp"
mkdir -p "$RUN" "$MARK" "$TMPDIR"

TINY_ONLY=false
FROM_SMALL=false
case "${1:-}" in
    --tiny-only)  TINY_ONLY=true ;;
    --from-small) FROM_SMALL=true ;;
esac

log() { printf '%s  %s\n' "$(date '+%H:%M:%S')" "$*" | tee -a "$RUN/supervisor.log"; }
done_marker() { [[ -f "$MARK/$1" ]]; }
mark() { touch "$MARK/$1"; }

if ! pgrep -qf "caffeinate -dimsu -w $$"; then
    caffeinate -dimsu -w $$ &
    log "caffeinate armed (pid $!)"
fi

# ── 1. verify the corpus is clean ───────────────────────────────────────────
if ! done_marker "1-gate"; then
    log "── stage 1: privacy gate ──"
    CORPUS="$D/corpus/clean-$VER"
    if [[ ! -d "$CORPUS" ]] || [[ -z "$(ls -A "$CORPUS"/*.jsonl 2>/dev/null)" ]]; then
        log "   FATAL: $CORPUS has no .jsonl files — build still running?"
        exit 1
    fi
    if python3 scripts/gate_corpus.py "$CORPUS" >>"$RUN/1-gate.log" 2>&1; then
        mark "1-gate"
        log "   gate: CLEAN"
    else
        log "   gate: FAILED — see $RUN/1-gate.log"
        tail -10 "$RUN/1-gate.log"
        exit 1
    fi
fi

# ── 2. train tokenizer on the new corpus ────────────────────────────────────
if ! done_marker "2-tokenizer"; then
    log "── stage 2: tokenizer ──"
    if python3 -m training.tokenizer.train_tokenizer \
        --clean "$D/corpus/clean-$VER" \
        --out "$D/models/tokenizer-$VER" \
        --vocab-size 16384 >>"$RUN/2-tokenizer.log" 2>&1; then
        mark "2-tokenizer"
        log "   tokenizer trained"
    else
        log "   tokenizer FAILED"
        tail -10 "$RUN/2-tokenizer.log"
        exit 1
    fi
fi

# ── 3. tokenize into shards ────────────────────────────────────────────────
if ! done_marker "3-shards"; then
    log "── stage 3: shards ──"
    python3 - >>"$RUN/3-shards.log" 2>&1 <<PY
from pathlib import Path
from training.data import tokenize_corpus
idx = tokenize_corpus(
    [Path("$D/corpus/clean-$VER")],
    Path("$D/models/tokenizer-$VER/tokenizer.json"),
    Path("$D/corpus/tokenized-$VER"),
)
print(f"{idx.total_tokens:,} tokens across {len(idx.shards)} shard(s), "
      f"{idx.documents:,} documents")
for k, v in sorted(idx.by_source.items(), key=lambda x: -x[1])[:20]:
    print(f"  {k:<20} {v:>12,}  {v/idx.total_tokens:5.1%}")
PY
    if [[ $? -eq 0 ]]; then
        mark "3-shards"
        log "   shards built"
        cat "$RUN/3-shards.log" | head -3
    else
        log "   sharding FAILED"
        tail -10 "$RUN/3-shards.log"
        exit 1
    fi
fi

# ── 4. pretrain tiny (quick validation, ~20-30 min) ────────────────────────
if ! $FROM_SMALL && ! done_marker "4-tiny"; then
    log "── stage 4: pretrain tiny ──"
    # tiny at 18,886 tok/s, Chinchilla 20*14.6M = 292M tokens = 4,460 steps
    # On a bigger corpus the epoch cap might be lower — plan_steps handles it.
    STEPS=$(python3 - "$D/corpus/tokenized-$VER" <<'PY'
import json, sys
from pathlib import Path
data = Path(sys.argv[1])
total = json.loads((data / "index.json").read_text())["total_tokens"]
batch_tokens = 65536
chinchilla = (20 * 14_600_000) // batch_tokens
epoch = max(1, total // batch_tokens)
epoch_cap = epoch * 4
budget = int(1.5 * 3600 * 18886) // batch_tokens   # 1.5h budget for tiny
steps = max(1, min(budget, chinchilla, epoch_cap))
print(steps)
PY
    )
    log "   planned $STEPS steps for tiny"
    if python3 -m training.pretrain --model tiny \
        --data "$D/corpus/tokenized-$VER" \
        --out "$D/models/checkpoints-$VER" \
        --micro-batch 8 \
        --max-steps "$STEPS" >>"$RUN/4-tiny.log" 2>&1; then
        mark "4-tiny"
        log "   tiny pretrain complete"
        grep -E '(val_ppl|best)' "$RUN/4-tiny.log" | tail -5
    else
        log "   tiny pretrain FAILED — see $RUN/4-tiny.log"
        tail -20 "$RUN/4-tiny.log"
        exit 1
    fi
fi

if $TINY_ONLY; then
    log "════ tiny-only run complete ════"
    exit 0
fi

# ── 5. pretrain small (the real training run, ~6-9h) ────────────────────────
if ! done_marker "5-small"; then
    log "── stage 5: pretrain small ──"
    HOURS=${HOURS:-9}
    STEPS=$(python3 - "$D/corpus/tokenized-$VER" "$HOURS" <<'PY'
import json, sys
from pathlib import Path
data, hours = Path(sys.argv[1]), float(sys.argv[2])
total = json.loads((data / "index.json").read_text())["total_tokens"]
batch_tokens = 65536
TPS = 6495
chinchilla = (20 * 61_500_000) // batch_tokens
epoch = max(1, total // batch_tokens)
epoch_cap = epoch * 4
budget = int(hours * 3600 * TPS) // batch_tokens
steps = max(1, min(budget, chinchilla, epoch_cap))
why = min((budget, "wall-clock"), (chinchilla, "Chinchilla"), (epoch_cap, "4-epoch"))
print(steps, file=sys.stdout)
print(f"corpus {total:,} tokens = {total/batch_tokens:,.0f} steps/epoch", file=sys.stderr)
print(f"budget {budget:,} | chinchilla {chinchilla:,} | 4 epochs {epoch_cap:,}", file=sys.stderr)
print(f"-> {steps:,} steps, bound by {why[1]}", file=sys.stderr)
PY
    )
    log "   planned $STEPS steps for small (${HOURS:-9}h budget)"

    RESUME=""
    [[ -f "$D/models/checkpoints-$VER/small/state.json" ]] && RESUME="--resume"

    TRY=1
    MAX_RETRIES=20
    while (( TRY <= MAX_RETRIES )); do
        log "   small attempt $TRY/$MAX_RETRIES $RESUME"
        if python3 -m training.pretrain --model small \
            --data "$D/corpus/tokenized-$VER" \
            --out "$D/models/checkpoints-$VER" \
            --micro-batch 4 \
            --max-steps "$STEPS" $RESUME >>"$RUN/5-small.log" 2>&1; then
            mark "5-small"
            log "   small pretrain complete"
            grep -E '(val_ppl|best)' "$RUN/5-small.log" | tail -5
            break
        fi
        RESUME="--resume"; TRY=$((TRY+1))
        log "   small died — retrying in 60s"
        sleep 60
    done
fi

# ── 6. SFT on the best checkpoint ──────────────────────────────────────────
if ! done_marker "6-sft"; then
    log "── stage 6: SFT ──"
    # Pick the best available checkpoint
    if [[ -d "$D/models/checkpoints-$VER/small/best" ]]; then
        BASE="$D/models/checkpoints-$VER/small/best"
        MODEL_NAME="small"
    elif [[ -d "$D/models/checkpoints-$VER/small" ]]; then
        BASE="$D/models/checkpoints-$VER/small"
        MODEL_NAME="small"
    elif [[ -d "$D/models/checkpoints-$VER/tiny/best" ]]; then
        BASE="$D/models/checkpoints-$VER/tiny/best"
        MODEL_NAME="tiny"
    else
        log "   no checkpoint to SFT"
        exit 1
    fi
    log "   SFT base: $BASE"

    TRAJ="$D/corpus/trajectories-$VER"
    python3 -m training.trajectories --out "$TRAJ" >>"$RUN/6-sft.log" 2>&1 || true

    if python3 -m training.sft --checkpoint "$BASE" \
        --tokenizer "$D/models/tokenizer-$VER/tokenizer.json" \
        --trajectories "$TRAJ" \
        --out "$D/models/checkpoints-$VER/$MODEL_NAME-sft" \
        --replay "$D/corpus/tokenized-$VER" >>"$RUN/6-sft.log" 2>&1; then
        mark "6-sft"
        log "   SFT complete"
    else
        log "   SFT failed — continuing to verify base model"
    fi
fi

# ── 7. verify ───────────────────────────────────────────────────────────────
log "── stage 7: verify ──"
TOK="$D/models/tokenizer-$VER/tokenizer.json"
ROOT="$D/models/checkpoints-$VER"

if [[ -d "$ROOT/small-sft" ]]; then CK="$ROOT/small-sft"; NAME="small-sft"
elif [[ -d "$ROOT/small/best" ]]; then CK="$ROOT/small/best"; NAME="small/best"
elif [[ -d "$ROOT/tiny-sft" ]]; then CK="$ROOT/tiny-sft"; NAME="tiny-sft"
elif [[ -d "$ROOT/tiny/best" ]]; then CK="$ROOT/tiny/best"; NAME="tiny/best"
else log "   no checkpoint to verify"; exit 1
fi
log "   verifying $NAME"

{
    echo "=== whetbench: $NAME ==="
    python3 -m bench.whetbench --checkpoint "$CK" --tokenizer "$TOK" \
        --json "$RUN/bench-whet.json" 2>&1 || true

    echo; echo "=== agentbench ==="
    python3 -m bench.agentbench --baseline --runs 3 \
        --json "$RUN/agent-baseline.json" 2>&1 || true
    python3 -m bench.agentbench --runs 3 --model "$CK" --tokenizer "$TOK" \
        --json "$RUN/agent-model.json" 2>&1 || true

    echo; echo "=== test suite ==="
    python3 -m pytest tests/ -q 2>&1 || true

    echo; echo "=== lab ==="
    python3 -m lab.run --both --model "$CK" --tokenizer "$TOK" 2>&1 || true
} >>"$RUN/7-verify.log" 2>&1

# ── 8. export GGUF for Momus embedding ─────────────────────────────────────
if ! done_marker "8-gguf"; then
    log "── stage 8: GGUF export ──"
    for QUANT in f16 q8_0; do
        GGUF_OUT="$D/models/whetstone-${NAME%%/*}-$VER-${QUANT}.gguf"
        if python3 scripts/export_gguf.py \
            --checkpoint "$CK" \
            --tokenizer "$TOK" \
            --out "$GGUF_OUT" \
            --quantize "$QUANT" \
            --no-verify >>"$RUN/8-gguf.log" 2>&1; then
            GGUF_SIZE=$(du -sh "$GGUF_OUT" | cut -f1)
            log "   GGUF exported: $GGUF_OUT ($GGUF_SIZE) [$QUANT]"
        else
            log "   GGUF export failed for $QUANT — see $RUN/8-gguf.log"
            tail -10 "$RUN/8-gguf.log"
        fi
    done
    mark "8-gguf"
fi

log "════ train_v11 complete ════"
log "checkpoints: $D/models/checkpoints-$VER"
log "logs: $RUN"
ls -1 "$D/models/whetstone-"*"-$VER-"*.gguf 2>/dev/null | while read f; do
    log "GGUF: $f ($(du -sh "$f" | cut -f1))"
done
