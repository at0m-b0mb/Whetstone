#!/bin/bash
# ═══════════════════════════════════════════════════════════════════
# Whetstone v10 Training Pipeline — Run Without Claude
# ═══════════════════════════════════════════════════════════════════
# Copy this into a terminal and it handles the full pipeline:
#   1. Wait for corpus v10 build to finish (if still running)
#   2. Verify corpus (PII gate)
#   3. Train domain tokenizer
#   4. Create training shards
#   5. Pretrain tiny model (~4.3h on M4 Pro)
#
# Usage:  bash scripts/train_v10.sh   (from the repo root)
# ═══════════════════════════════════════════════════════════════════

set -euo pipefail

PROJ="${WHETSTONE_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
SSD="${WHETSTONE_DATA:-/Volumes/at0m_b0mb/whetstone}"
VER="v10"
CORPUS="$SSD/corpus/clean-$VER"
TOKENIZER="$SSD/models/tokenizer-$VER"
SHARDS="$SSD/corpus/tokenized-$VER"
CHECKPOINTS="$SSD/models/checkpoints-$VER"
VOCAB=16384
MICRO_BATCH=8
MODEL_SIZE="tiny"

cd "$PROJ"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

banner() {
    echo ""
    echo -e "${CYAN}═══════════════════════════════════════════════════════════════${NC}"
    echo -e "${BOLD}  $1${NC}"
    echo -e "${CYAN}═══════════════════════════════════════════════════════════════${NC}"
    echo ""
}

step() { echo -e "${GREEN}[$(date +%H:%M:%S)]${NC} ${BOLD}$1${NC}"; }
warn() { echo -e "${YELLOW}[$(date +%H:%M:%S)] WARNING:${NC} $1"; }
fail() { echo -e "${RED}[$(date +%H:%M:%S)] FAILED:${NC} $1"; exit 1; }

# Keep the Mac awake
caffeinate -dims &
CAFF_PID=$!
trap "kill $CAFF_PID 2>/dev/null; echo 'Done.'" EXIT

banner "WHETSTONE $VER TRAINING PIPELINE"

# ─── Stage 1: Wait for corpus build ───────────────────────────────
BUILD_PID=$(pgrep -f "build.*clean-$VER" 2>/dev/null || true)
if [ -n "$BUILD_PID" ]; then
    step "Corpus build still running (PID $BUILD_PID). Waiting..."
    while kill -0 "$BUILD_PID" 2>/dev/null; do
        # Show Wikipedia progress if still downloading
        if [ -d "$SSD/cache/wikipedia/pages" ]; then
            COUNT=$(ls "$SSD/cache/wikipedia/pages/" 2>/dev/null | wc -l | tr -d ' ')
            echo -ne "\r  Wikipedia: $COUNT/9074 articles...  "
        fi
        sleep 30
    done
    echo ""
    step "Build process finished."
fi

# Check the corpus exists
if ! ls "$CORPUS"/*.jsonl >/dev/null 2>&1; then
    fail "No JSONL files in $CORPUS — build may have failed. Check the build terminal."
fi

JSONL_COUNT=$(ls "$CORPUS"/*.jsonl | wc -l | tr -d ' ')
CORPUS_SIZE=$(du -sh "$CORPUS" | cut -f1)
step "Corpus ready: $JSONL_COUNT files, $CORPUS_SIZE"

# ─── Stage 2: Verify corpus (PII gate) ───────────────────────────
banner "STAGE 2: CORPUS VERIFICATION"
step "Running PII verification gate..."

if python3 scripts/gate_corpus.py "$CORPUS"; then
    step "Corpus PASSED verification gate."
else
    CODE=$?
    if [ $CODE -eq 2 ]; then
        warn "Corpus has PII findings but acceptance token allows proceeding."
    else
        fail "Corpus FAILED PII gate (exit $CODE). Fix PII issues before training."
    fi
fi

# ─── Stage 3: Train tokenizer ────────────────────────────────────
banner "STAGE 3: TOKENIZER TRAINING"
if [ -f "$TOKENIZER/tokenizer.json" ]; then
    step "Tokenizer already exists at $TOKENIZER — skipping."
else
    step "Training BPE tokenizer (vocab=$VOCAB, clean split)..."
    python3 -m training.tokenizer.train_tokenizer \
        --clean \
        "$CORPUS" \
        --out "$TOKENIZER" \
        --vocab-size "$VOCAB"
    step "Tokenizer saved to $TOKENIZER"
fi

# ─── Stage 4: Create shards ──────────────────────────────────────
banner "STAGE 4: SHARDING"
if [ -d "$SHARDS" ] && ls "$SHARDS"/*.bin >/dev/null 2>&1; then
    step "Shards already exist at $SHARDS — skipping."
else
    step "Tokenizing corpus into shards..."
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
    step "Sharding complete: $SHARD_COUNT shard files"
fi

# ─── Stage 5: Pretrain ────────────────────────────────────────────
banner "STAGE 5: PRETRAIN ($MODEL_SIZE)"
step "Starting $MODEL_SIZE pretraining..."
step "Estimated time: ~4.3 hours on M4 Pro (18,886 tok/s)"
step "Checkpoints saved every 500 steps to $CHECKPOINTS"
echo ""

python3 -m training.pretrain \
    --model "$MODEL_SIZE" \
    --data "$SHARDS" \
    --out "$CHECKPOINTS" \
    --micro-batch "$MICRO_BATCH"

banner "TRAINING COMPLETE"
step "Model checkpoints: $CHECKPOINTS"

# Show final stats
if [ -f "$CHECKPOINTS/$MODEL_SIZE/state.json" ]; then
    echo ""
    step "Final checkpoint state:"
    python3 -c "
import json
with open('$CHECKPOINTS/$MODEL_SIZE/state.json') as f:
    s = json.load(f)
print(f'  Step:     {s[\"step\"]}')
print(f'  Val PPL:  {s[\"val_ppl\"]:.2f}')
print(f'  Val Loss: {s[\"val_loss\"]:.4f}')
print(f'  Tokens:   {s.get(\"tokens_seen\", \"?\")}')
"
fi

echo ""
echo -e "${GREEN}${BOLD}All done! v10 tiny model trained.${NC}"
echo -e "Compare against v9 baseline: val_ppl=9.52, val_loss=2.253"
echo ""
