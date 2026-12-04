#!/bin/bash
# ═══════════════════════════════════════════════════════════════════
# Whetstone v11 — Build Corpus WITH New Sources + Train
# ═══════════════════════════════════════════════════════════════════
# Run this AFTER v10 training is done. It builds a new corpus that
# includes the 8 new red/blue team sources:
#
#   RED:  PayloadsAllTheThings, WADComs, LOLDrivers, Caldera Stockpile
#   BLUE: Azure Sentinel (KQL), OSQuery, MITRE CAR, Chronicle (YARA-L)
#
# Then trains a v11 tiny model and compares against v10.
#
# Usage:  bash scripts/build_and_train_v11.sh   (from the repo root)
# ═══════════════════════════════════════════════════════════════════

set -euo pipefail

PROJ="${WHETSTONE_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
SSD="${WHETSTONE_DATA:-/Volumes/at0m_b0mb/whetstone}"
VER="v11"
CORPUS="$SSD/corpus/clean-$VER"
CACHE="$SSD/cache"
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

caffeinate -dims &
CAFF_PID=$!
trap "kill $CAFF_PID 2>/dev/null; echo 'Done.'" EXIT

banner "WHETSTONE $VER — NEW RED/BLUE SOURCES + TRAIN"

# ─── Stage 1: Build corpus v11 ────────────────────────────────────
banner "STAGE 1: BUILD CORPUS $VER (71 sources incl. 8 new)"
step "New RED sources: payloadsallthethings, wadcoms, loldrivers, caldera"
step "New BLUE sources: sentinel, osquerykit, car, chronicle"
echo ""

if ls "$CORPUS"/*.jsonl >/dev/null 2>&1; then
    JSONL_COUNT=$(ls "$CORPUS"/*.jsonl | wc -l | tr -d ' ')
    step "Corpus already built: $JSONL_COUNT files. Skipping build."
else
    step "Starting corpus build (this takes 2-4 hours with network fetches)..."
    python3 -m training.corpus.build \
        --out "$CORPUS" \
        --cache "$CACHE" \
        --max-register-multiple 1.6 \
        --max-source-share 0.15

    JSONL_COUNT=$(ls "$CORPUS"/*.jsonl 2>/dev/null | wc -l | tr -d ' ')
    CORPUS_SIZE=$(du -sh "$CORPUS" | cut -f1)
    step "Build complete: $JSONL_COUNT sources, $CORPUS_SIZE"
fi

# ─── Stage 2: Verify corpus ──────────────────────────────────────
banner "STAGE 2: PII VERIFICATION"
step "Running PII gate..."
if python3 scripts/gate_corpus.py "$CORPUS"; then
    step "Corpus PASSED."
else
    CODE=$?
    if [ $CODE -eq 2 ]; then
        warn "PII findings present but acceptance token allows proceeding."
    else
        fail "PII gate failed (exit $CODE). Fix before training."
    fi
fi

# ─── Stage 3: Tokenizer ──────────────────────────────────────────
banner "STAGE 3: TRAIN TOKENIZER"
if [ -f "$TOKENIZER/tokenizer.json" ]; then
    step "Tokenizer exists. Skipping."
else
    step "Training BPE tokenizer..."
    python3 -m training.tokenizer.train_tokenizer \
        --clean \
        "$CORPUS" \
        --out "$TOKENIZER" \
        --vocab-size "$VOCAB"
    step "Tokenizer saved."
fi

# ─── Stage 4: Shards ─────────────────────────────────────────────
banner "STAGE 4: SHARDING"
if [ -d "$SHARDS" ] && ls "$SHARDS"/*.bin >/dev/null 2>&1; then
    step "Shards exist. Skipping."
else
    step "Tokenizing corpus..."
    python3 -c "
from pathlib import Path
from training.data import tokenize_corpus
tokenize_corpus(
    [Path('$CORPUS')],
    Path('$TOKENIZER/tokenizer.json'),
    Path('$SHARDS'),
)
"
    step "Sharding complete."
fi

# ─── Stage 5: Pretrain ────────────────────────────────────────────
banner "STAGE 5: PRETRAIN $MODEL_SIZE"
step "Starting training (~4.3h on M4 Pro)..."

python3 -m training.pretrain \
    --model "$MODEL_SIZE" \
    --data "$SHARDS" \
    --out "$CHECKPOINTS" \
    --micro-batch "$MICRO_BATCH"

# ─── Stage 6: Compare ────────────────────────────────────────────
banner "RESULTS: v11 vs v10 vs v9"
python3 -c "
import json, os

versions = {}
for ver in ['v9', 'v10', 'v11']:
    path = f'$SSD/models/checkpoints-{ver}/tiny/state.json'
    if os.path.exists(path):
        with open(path) as f:
            s = json.load(f)
        versions[ver] = s

if not versions:
    print('No checkpoints found to compare.')
else:
    print(f'{\"Version\":>8s}  {\"Step\":>6s}  {\"Val PPL\":>8s}  {\"Val Loss\":>9s}  {\"Tokens\":>12s}')
    print('-' * 50)
    for ver, s in sorted(versions.items()):
        print(f'{ver:>8s}  {s[\"step\"]:6d}  {s[\"val_ppl\"]:8.2f}  {s[\"val_loss\"]:9.4f}  {s.get(\"tokens_seen\", \"?\"):>12}')
"

echo ""
echo -e "${GREEN}${BOLD}All done! v11 model trained with 8 new red/blue team sources.${NC}"
echo ""
