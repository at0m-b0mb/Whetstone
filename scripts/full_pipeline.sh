#!/bin/bash
# ═══════════════════════════════════════════════════════════════════
# Whetstone FULL Training Pipeline — Corpus to Deployable Model
# ═══════════════════════════════════════════════════════════════════
#
# This is the COMPLETE pipeline. It builds the corpus from all 71
# sources, trains the domain tokenizer, creates shards, trains the
# model staircase (tiny -> small -> base), evaluates on whetbench,
# and exports the final model in the format the app needs.
#
# The staircase:
#   tiny  — 14.6M params,  ~4.3h,  18,886 tok/s  (sanity check)
#   small — 61.5M params,  ~2.2d,   6,495 tok/s  (working model)
#   base  — 151M  params,  ~7.8d,   4,493 tok/s  (production)
#
# Each stage can resume from checkpoints. If the script is
# interrupted, just run it again — it picks up where it left off.
#
# Usage:
#   cd <repo-root>
#   bash scripts/full_pipeline.sh [OPTIONS]
#
# Options:
#   --version VER    Corpus/model version tag (default: v11)
#   --stage STAGE    Start from this stage (build|verify|tokenizer|shard|tiny|small|base|eval|export)
#   --stop-after S   Stop after this stage
#   --only SIZE      Train only one model size (tiny|small|base)
#   --micro-batch N  Micro batch size (default: 8 for tiny, 4 for small/base)
#
# Examples:
#   bash scripts/full_pipeline.sh                          # full pipeline
#   bash scripts/full_pipeline.sh --only tiny              # just tiny
#   bash scripts/full_pipeline.sh --stage small            # resume from small
#   bash scripts/full_pipeline.sh --version v12 --only base  # v12 base only
# ═══════════════════════════════════════════════════════════════════

set -euo pipefail

# ─── Defaults ─────────────────────────────────────────────────────
PROJ="${WHETSTONE_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
SSD="${WHETSTONE_DATA:-/Volumes/at0m_b0mb/whetstone}"
VER="v11"
START_STAGE="build"
STOP_STAGE="export"
ONLY_SIZE=""
VOCAB=16384
MICRO_TINY=8
MICRO_SMALL=4
MICRO_BASE=4

# ─── Parse args ───────────────────────────────────────────────────
while [ $# -gt 0 ]; do
    case "$1" in
        --version)  VER="$2"; shift 2 ;;
        --stage)    START_STAGE="$2"; shift 2 ;;
        --stop-after) STOP_STAGE="$2"; shift 2 ;;
        --only)     ONLY_SIZE="$2"; shift 2 ;;
        --micro-batch) MICRO_TINY="$2"; MICRO_SMALL="$2"; MICRO_BASE="$2"; shift 2 ;;
        *) echo "Unknown option: $1"; exit 1 ;;
    esac
done

CORPUS="$SSD/corpus/clean-$VER"
CACHE="$SSD/cache"
TOKENIZER="$SSD/models/tokenizer-$VER"
SHARDS="$SSD/corpus/tokenized-$VER"
CHECKPOINTS="$SSD/models/checkpoints-$VER"
EVAL_DIR="$SSD/models/eval-$VER"
EXPORT_DIR="$SSD/models/export-$VER"

cd "$PROJ"

# ─── Colors ───────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
MAGENTA='\033[0;35m'
BOLD='\033[1m'
NC='\033[0m'

banner() {
    echo ""
    echo -e "${CYAN}═══════════════════════════════════════════════════════════════${NC}"
    echo -e "${BOLD}  $1${NC}"
    echo -e "${CYAN}═══════════════════════════════════════════════════════════════${NC}"
    echo ""
}

step()  { echo -e "${GREEN}[$(date +%H:%M:%S)]${NC} ${BOLD}$1${NC}"; }
info()  { echo -e "${CYAN}[$(date +%H:%M:%S)]${NC} $1"; }
warn()  { echo -e "${YELLOW}[$(date +%H:%M:%S)] WARNING:${NC} $1"; }
fail()  { echo -e "${RED}[$(date +%H:%M:%S)] FAILED:${NC} $1"; exit 1; }
timer() { echo -e "${MAGENTA}[$(date +%H:%M:%S)] TIME:${NC} $1"; }

STAGES=(build verify tokenizer shard tiny small base eval export)

stage_index() {
    for i in "${!STAGES[@]}"; do
        if [ "${STAGES[$i]}" = "$1" ]; then echo "$i"; return; fi
    done
    echo "-1"
}

should_run() {
    local idx
    idx=$(stage_index "$1")
    local start_idx
    start_idx=$(stage_index "$START_STAGE")
    local stop_idx
    stop_idx=$(stage_index "$STOP_STAGE")
    [ "$idx" -ge "$start_idx" ] && [ "$idx" -le "$stop_idx" ]
}

should_train() {
    local size="$1"
    if [ -n "$ONLY_SIZE" ] && [ "$ONLY_SIZE" != "$size" ]; then
        return 1
    fi
    return 0
}

# Keep Mac awake
caffeinate -dims &
CAFF_PID=$!
trap "kill $CAFF_PID 2>/dev/null; echo ''; timer 'Pipeline finished at $(date).'" EXIT

PIPELINE_START=$(date +%s)

banner "WHETSTONE $VER — FULL TRAINING PIPELINE"
echo -e "  ${CYAN}Project:${NC}      $PROJ"
echo -e "  ${CYAN}Data:${NC}         $SSD"
echo -e "  ${CYAN}Version:${NC}      $VER"
echo -e "  ${CYAN}Start stage:${NC}  $START_STAGE"
echo -e "  ${CYAN}Stop after:${NC}   $STOP_STAGE"
echo -e "  ${CYAN}Only size:${NC}    ${ONLY_SIZE:-all (tiny -> small -> base)}"
echo ""

# ─── Check SSD ────────────────────────────────────────────────────
if [ ! -d "$SSD" ]; then
    fail "Data directory not found: $SSD. Mount the external SSD first."
fi

# ══════════════════════════════════════════════════════════════════
# STAGE: BUILD CORPUS
# ══════════════════════════════════════════════════════════════════
if should_run "build"; then
    banner "STAGE 1/9: BUILD CORPUS (71 sources)"
    STAGE_START=$(date +%s)

    if ls "$CORPUS"/*.jsonl >/dev/null 2>&1; then
        JSONL_COUNT=$(ls "$CORPUS"/*.jsonl | wc -l | tr -d ' ')
        step "Corpus already built: $JSONL_COUNT files. Skipping."
    else
        # Check if a build is already running
        BUILD_PID=$(pgrep -f "build.*clean-$VER" 2>/dev/null || true)
        if [ -n "$BUILD_PID" ]; then
            step "Build already running (PID $BUILD_PID). Waiting..."
            while kill -0 "$BUILD_PID" 2>/dev/null; do
                sleep 30
            done
        else
            step "Starting corpus build (71 sources, 2-4 hours with network)..."
            python3 -m training.corpus.build \
                --out "$CORPUS" \
                --cache "$CACHE" \
                --max-register-multiple 1.6 \
                --max-source-share 0.15
        fi

        if ! ls "$CORPUS"/*.jsonl >/dev/null 2>&1; then
            fail "Build produced no output. Check logs."
        fi

        JSONL_COUNT=$(ls "$CORPUS"/*.jsonl | wc -l | tr -d ' ')
        CORPUS_SIZE=$(du -sh "$CORPUS" | cut -f1)
        step "Build complete: $JSONL_COUNT sources, $CORPUS_SIZE"
    fi

    timer "Build stage: $(( ($(date +%s) - STAGE_START) / 60 )) min"
fi

# ══════════════════════════════════════════════════════════════════
# STAGE: VERIFY CORPUS (PII GATE)
# ══════════════════════════════════════════════════════════════════
if should_run "verify"; then
    banner "STAGE 2/9: VERIFY CORPUS (PII gate)"
    STAGE_START=$(date +%s)

    if python3 scripts/gate_corpus.py "$CORPUS"; then
        step "Corpus PASSED PII verification."
    else
        CODE=$?
        if [ $CODE -eq 2 ]; then
            warn "PII findings present, acceptance token allows proceeding."
        else
            fail "Corpus FAILED PII gate (exit $CODE). Cannot proceed."
        fi
    fi

    timer "Verify stage: $(( ($(date +%s) - STAGE_START) )) sec"
fi

# ══════════════════════════════════════════════════════════════════
# STAGE: TRAIN TOKENIZER
# ══════════════════════════════════════════════════════════════════
if should_run "tokenizer"; then
    banner "STAGE 3/9: TRAIN DOMAIN TOKENIZER (BPE, vocab=$VOCAB)"
    STAGE_START=$(date +%s)

    if [ -f "$TOKENIZER/tokenizer.json" ]; then
        step "Tokenizer exists at $TOKENIZER. Skipping."
    else
        step "Training BPE tokenizer with held-out split..."
        python3 -m training.tokenizer.train_tokenizer \
            --clean \
            "$CORPUS" \
            --out "$TOKENIZER" \
            --vocab-size "$VOCAB"
        step "Tokenizer saved to $TOKENIZER"
    fi

    timer "Tokenizer stage: $(( ($(date +%s) - STAGE_START) / 60 )) min"
fi

# ══════════════════════════════════════════════════════════════════
# STAGE: CREATE SHARDS
# ══════════════════════════════════════════════════════════════════
if should_run "shard"; then
    banner "STAGE 4/9: TOKENIZE + SHARD CORPUS"
    STAGE_START=$(date +%s)

    if [ -d "$SHARDS" ] && ls "$SHARDS"/*.bin >/dev/null 2>&1; then
        SHARD_COUNT=$(ls "$SHARDS"/*.bin | wc -l | tr -d ' ')
        step "Shards exist: $SHARD_COUNT files. Skipping."
    else
        step "Tokenizing corpus into uint16 shards..."
        python3 -c "
from pathlib import Path
from training.data import tokenize_corpus
tokenize_corpus(
    [Path('$CORPUS')],
    Path('$TOKENIZER/tokenizer.json'),
    Path('$SHARDS'),
)
"
        SHARD_COUNT=$(ls "$SHARDS"/*.bin 2>/dev/null | wc -l | tr -d ' ')
        SHARD_SIZE=$(du -sh "$SHARDS" | cut -f1)
        step "Sharding complete: $SHARD_COUNT files, $SHARD_SIZE"
    fi

    timer "Shard stage: $(( ($(date +%s) - STAGE_START) / 60 )) min"
fi

# ══════════════════════════════════════════════════════════════════
# STAGE: PRETRAIN TINY (14.6M params, ~4.3h)
# ══════════════════════════════════════════════════════════════════
if should_run "tiny" && should_train "tiny"; then
    banner "STAGE 5/9: PRETRAIN TINY (14.6M params, ~4.3h)"
    STAGE_START=$(date +%s)

    if [ -f "$CHECKPOINTS/tiny/state.json" ]; then
        EXISTING_STEP=$(python3 -c "import json; print(json.load(open('$CHECKPOINTS/tiny/state.json'))['step'])" 2>/dev/null || echo "0")
        step "Resuming tiny from step $EXISTING_STEP..."
    else
        step "Starting tiny pretraining from scratch..."
    fi

    python3 -m training.pretrain \
        --model tiny \
        --data "$SHARDS" \
        --out "$CHECKPOINTS" \
        --micro-batch "$MICRO_TINY"

    # Print result
    python3 -c "
import json
with open('$CHECKPOINTS/tiny/state.json') as f:
    s = json.load(f)
print(f'  Tiny done: step {s[\"step\"]}, val_ppl={s[\"val_ppl\"]:.2f}, val_loss={s[\"val_loss\"]:.4f}')
" 2>/dev/null || true

    timer "Tiny stage: $(( ($(date +%s) - STAGE_START) / 3600 ))h $(( (($(date +%s) - STAGE_START) % 3600) / 60 ))m"
fi

# ══════════════════════════════════════════════════════════════════
# STAGE: PRETRAIN SMALL (61.5M params, ~2.2 days)
# ══════════════════════════════════════════════════════════════════
if should_run "small" && should_train "small"; then
    banner "STAGE 6/9: PRETRAIN SMALL (61.5M params, ~2.2 days)"
    STAGE_START=$(date +%s)

    if [ -f "$CHECKPOINTS/small/state.json" ]; then
        EXISTING_STEP=$(python3 -c "import json; print(json.load(open('$CHECKPOINTS/small/state.json'))['step'])" 2>/dev/null || echo "0")
        step "Resuming small from step $EXISTING_STEP..."
    else
        step "Starting small pretraining..."
    fi

    python3 -m training.pretrain \
        --model small \
        --data "$SHARDS" \
        --out "$CHECKPOINTS" \
        --micro-batch "$MICRO_SMALL"

    python3 -c "
import json
with open('$CHECKPOINTS/small/state.json') as f:
    s = json.load(f)
print(f'  Small done: step {s[\"step\"]}, val_ppl={s[\"val_ppl\"]:.2f}, val_loss={s[\"val_loss\"]:.4f}')
" 2>/dev/null || true

    timer "Small stage: $(( ($(date +%s) - STAGE_START) / 3600 ))h $(( (($(date +%s) - STAGE_START) % 3600) / 60 ))m"
fi

# ══════════════════════════════════════════════════════════════════
# STAGE: PRETRAIN BASE (151M params, ~7.8 days)
# ══════════════════════════════════════════════════════════════════
if should_run "base" && should_train "base"; then
    banner "STAGE 7/9: PRETRAIN BASE (151M params, ~7.8 days)"
    STAGE_START=$(date +%s)

    if [ -f "$CHECKPOINTS/base/state.json" ]; then
        EXISTING_STEP=$(python3 -c "import json; print(json.load(open('$CHECKPOINTS/base/state.json'))['step'])" 2>/dev/null || echo "0")
        step "Resuming base from step $EXISTING_STEP..."
    else
        step "Starting base pretraining..."
    fi

    python3 -m training.pretrain \
        --model base \
        --data "$SHARDS" \
        --out "$CHECKPOINTS" \
        --micro-batch "$MICRO_BASE"

    python3 -c "
import json
with open('$CHECKPOINTS/base/state.json') as f:
    s = json.load(f)
print(f'  Base done: step {s[\"step\"]}, val_ppl={s[\"val_ppl\"]:.2f}, val_loss={s[\"val_loss\"]:.4f}')
" 2>/dev/null || true

    timer "Base stage: $(( ($(date +%s) - STAGE_START) / 3600 ))h $(( (($(date +%s) - STAGE_START) % 3600) / 60 ))m"
fi

# ══════════════════════════════════════════════════════════════════
# STAGE: EVALUATE (whetbench)
# ══════════════════════════════════════════════════════════════════
if should_run "eval"; then
    banner "STAGE 8/9: EVALUATE ON WHETBENCH"
    STAGE_START=$(date +%s)

    mkdir -p "$EVAL_DIR"

    for size in tiny small base; do
        if [ -n "$ONLY_SIZE" ] && [ "$ONLY_SIZE" != "$size" ]; then continue; fi
        if [ ! -f "$CHECKPOINTS/$size/state.json" ]; then continue; fi

        step "Evaluating $size model..."
        if [ -f "scripts/whetbench.py" ]; then
            python3 scripts/whetbench.py \
                --model "$CHECKPOINTS/$size" \
                --tokenizer "$TOKENIZER" \
                --out "$EVAL_DIR/$size-whetbench.json" 2>&1 || warn "whetbench failed for $size"
        elif [ -f "training/eval.py" ]; then
            python3 -m training.eval \
                --model "$CHECKPOINTS/$size" \
                --tokenizer "$TOKENIZER" \
                --out "$EVAL_DIR/$size-eval.json" 2>&1 || warn "eval failed for $size"
        else
            warn "No evaluation script found. Skipping."
            break
        fi
    done

    timer "Eval stage: $(( ($(date +%s) - STAGE_START) / 60 )) min"
fi

# ══════════════════════════════════════════════════════════════════
# STAGE: EXPORT (format for the app)
# ══════════════════════════════════════════════════════════════════
if should_run "export"; then
    banner "STAGE 9/9: EXPORT FOR APP"
    STAGE_START=$(date +%s)

    mkdir -p "$EXPORT_DIR"

    # Determine the best model to export (largest trained)
    BEST_SIZE=""
    for size in base small tiny; do
        if [ -n "$ONLY_SIZE" ] && [ "$ONLY_SIZE" != "$size" ]; then continue; fi
        if [ -f "$CHECKPOINTS/$size/state.json" ]; then
            BEST_SIZE="$size"
            break
        fi
    done

    if [ -z "$BEST_SIZE" ]; then
        warn "No trained model found to export."
    else
        step "Exporting $BEST_SIZE model for app integration..."

        # Copy the model weights + tokenizer together
        cp -r "$CHECKPOINTS/$BEST_SIZE" "$EXPORT_DIR/model"
        cp -r "$TOKENIZER" "$EXPORT_DIR/tokenizer"

        # Also save the protocol module (needed for inference)
        if [ -f "training/tokenizer/protocol.py" ]; then
            cp "training/tokenizer/protocol.py" "$EXPORT_DIR/"
        fi

        # Write a metadata file for the app
        python3 -c "
import json, os
state_path = '$CHECKPOINTS/$BEST_SIZE/state.json'
with open(state_path) as f:
    state = json.load(f)
meta = {
    'version': '$VER',
    'model_size': '$BEST_SIZE',
    'step': state['step'],
    'val_ppl': state['val_ppl'],
    'val_loss': state['val_loss'],
    'tokens_seen': state.get('tokens_seen', 'unknown'),
    'vocab_size': $VOCAB,
    'tokenizer_path': 'tokenizer/tokenizer.json',
    'model_path': 'model/',
    'protocol_path': 'protocol.py',
    'corpus_version': '$VER',
    'adapter_count': 71,
}
out = '$EXPORT_DIR/model_meta.json'
with open(out, 'w') as f:
    json.dump(meta, f, indent=2)
print(f'  Metadata written to {out}')
print(f'  Model: $BEST_SIZE, step {state[\"step\"]}, val_ppl={state[\"val_ppl\"]:.2f}')
"

        EXPORT_SIZE=$(du -sh "$EXPORT_DIR" | cut -f1)
        step "Export complete: $EXPORT_DIR ($EXPORT_SIZE)"
        step "Contents: model weights + tokenizer + protocol + metadata"
    fi

    timer "Export stage: $(( ($(date +%s) - STAGE_START) )) sec"
fi

# ══════════════════════════════════════════════════════════════════
# SUMMARY
# ══════════════════════════════════════════════════════════════════
TOTAL_TIME=$(( ($(date +%s) - PIPELINE_START) ))
HOURS=$(( TOTAL_TIME / 3600 ))
MINS=$(( (TOTAL_TIME % 3600) / 60 ))

banner "PIPELINE COMPLETE"

echo -e "${GREEN}${BOLD}Results:${NC}"
echo ""

# Show all trained models
python3 -c "
import json, os

print(f'  {\"Model\":>8s}  {\"Step\":>6s}  {\"Val PPL\":>8s}  {\"Val Loss\":>9s}  {\"Tokens\":>12s}')
print('  ' + '-' * 50)
for size in ['tiny', 'small', 'base']:
    path = '$CHECKPOINTS/' + size + '/state.json'
    if os.path.exists(path):
        with open(path) as f:
            s = json.load(f)
        print(f'  {size:>8s}  {s[\"step\"]:6d}  {s[\"val_ppl\"]:8.2f}  {s[\"val_loss\"]:9.4f}  {s.get(\"tokens_seen\", \"?\"):>12}')

# Compare against v9 baseline
v9 = '$SSD/models/checkpoints-v9/tiny/state.json'
if os.path.exists(v9):
    with open(v9) as f:
        s = json.load(f)
    print()
    print(f'  v9 baseline: val_ppl={s[\"val_ppl\"]:.2f}, val_loss={s[\"val_loss\"]:.4f}')
" 2>/dev/null || true

echo ""

if [ -d "$EXPORT_DIR" ]; then
    echo -e "  ${CYAN}Export directory:${NC}  $EXPORT_DIR"
    echo -e "  ${CYAN}To use in app:${NC}    load model_meta.json for paths"
fi

echo ""
timer "Total pipeline time: ${HOURS}h ${MINS}m"
echo ""
