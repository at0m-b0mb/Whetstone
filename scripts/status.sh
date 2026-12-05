#!/usr/bin/env bash
# Quick status check for all Whetstone training pipelines.
# Run: ./scripts/status.sh

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
D="${WHETSTONE_DATA:-$REPO/data}"
SSD="/Volumes/at0m_b0mb/whetstone"

echo "═══════════════════════════════════════════════════════════════"
echo "  WHETSTONE TRAINING STATUS  —  $(date)"
echo "═══════════════════════════════════════════════════════════════"

echo
echo "── SYSTEM ─────────────────────────────────────────────────────"
printf "  caffeinate:  "
pgrep -q caffeinate && echo "RUNNING (Mac won't sleep)" || echo "NOT RUNNING"
printf "  Power:       "
pmset -g batt 2>/dev/null | grep -q "AC Power" && echo "AC (plugged in)" || echo "Battery"
echo "  Uptime:      $(uptime | sed 's/.*up /up /' | sed 's/,.*//')"

echo
echo "── CORPUS BUILDS ─────────────────────────────────────────────"
for VER in v11 v12; do
    if [[ "$VER" == "v11" ]]; then
        CORPUS="$D/corpus/clean-$VER"
    else
        CORPUS="$SSD/corpus/clean-$VER"
    fi
    printf "  $VER corpus:  "
    COUNT=$(ls "$CORPUS"/*.jsonl 2>/dev/null | wc -l | tr -d ' ')
    if [[ "$COUNT" -gt 0 ]]; then
        SIZE=$(du -sh "$CORPUS" | cut -f1)
        echo "DONE ($COUNT files, $SIZE)"
    else
        PID=$(pgrep -f "corpus.build.*clean-$VER" 2>/dev/null | head -1)
        if [[ -n "$PID" ]]; then
            CPU=$(ps -p "$PID" -o %cpu= 2>/dev/null | tr -d ' ')
            ELAPSED=$(ps -p "$PID" -o etime= 2>/dev/null | tr -d ' ')
            echo "BUILDING (PID $PID, ${CPU}% CPU, elapsed $ELAPSED)"
        else
            echo "NOT STARTED / FAILED"
        fi
    fi
done

echo
echo "── WATCHERS ───────────────────────────────────────────────────"
printf "  v11 watcher: "
PID=$(pgrep -f "watch_and_train\.sh" 2>/dev/null | head -1)
if [[ -n "$PID" ]]; then
    echo "WATCHING (PID $PID)"
else
    echo "not running"
fi
printf "  v12 watcher: "
PID=$(pgrep -f "watch_and_train_v12\.sh" 2>/dev/null | head -1)
if [[ -n "$PID" ]]; then
    echo "WATCHING (PID $PID)"
else
    echo "not running"
fi

echo
echo "── TRAINING RUNS ─────────────────────────────────────────────"
for VER in v11 v12; do
    RUN="$D/runs/train-$VER"
    printf "  $VER train:   "
    if [[ ! -d "$RUN/markers" ]]; then
        echo "not started"
        continue
    fi

    STAGES=("1-gate" "2-tokenizer" "3-shards" "4-tiny" "5-small" "6-sft" "7-verify" "8-gguf")
    NAMES=("gate" "tokenizer" "shards" "tiny" "small" "SFT" "verify" "GGUF")
    LAST_DONE=""
    NEXT=""
    for i in "${!STAGES[@]}"; do
        if [[ -f "$RUN/markers/${STAGES[$i]}" ]]; then
            LAST_DONE="${NAMES[$i]}"
        elif [[ -z "$NEXT" ]]; then
            NEXT="${NAMES[$i]}"
        fi
    done

    if [[ -z "$NEXT" && -n "$LAST_DONE" ]]; then
        echo "COMPLETE (all 8 stages done)"
    elif [[ -n "$LAST_DONE" ]]; then
        TRAIN_PID=$(pgrep -f "training\.(pretrain|sft|tokenizer)" 2>/dev/null | head -1)
        if [[ -n "$TRAIN_PID" ]]; then
            echo "IN PROGRESS — last: $LAST_DONE, running: $NEXT (PID $TRAIN_PID)"
        else
            echo "PAUSED — last: $LAST_DONE, next: $NEXT"
        fi
    else
        echo "STARTING (no stages complete yet)"
    fi

    if [[ -f "$RUN/supervisor.log" ]]; then
        echo "            last log: $(tail -1 "$RUN/supervisor.log")"
    fi
done

echo
echo "── CHECKPOINTS ─────────────────────────────────────────────────"
for VER in v11 v12; do
    ROOT="$D/models/checkpoints-$VER"
    if [[ -d "$ROOT" ]]; then
        echo "  $VER:"
        for MODEL in tiny small tiny-sft small-sft; do
            DIR="$ROOT/$MODEL"
            if [[ -d "$DIR/best" ]]; then
                SIZE=$(du -sh "$DIR/best" | cut -f1)
                echo "    $MODEL/best: $SIZE"
            elif [[ -d "$DIR" ]]; then
                SIZE=$(du -sh "$DIR" | cut -f1)
                echo "    $MODEL: $SIZE"
            fi
        done
    fi
done

echo
echo "── GGUF MODELS ─────────────────────────────────────────────────"
for f in "$D/models/whetstone-"*.gguf; do
    [[ -f "$f" ]] || continue
    SIZE=$(du -sh "$f" | cut -f1)
    echo "  $(basename "$f"): $SIZE"
done
[[ ! -f "$D/models/whetstone-"*.gguf ]] 2>/dev/null && echo "  (none yet)"

echo
echo "═══════════════════════════════════════════════════════════════"
echo "  Logs:"
echo "    v11 watcher: $D/runs/watch_v11.log"
echo "    v12 watcher: $D/runs/watch_v12.log"
echo "    v11 train:   $D/runs/train-v11/supervisor.log"
echo "    v12 train:   $D/runs/train-v12/supervisor.log"
echo "═══════════════════════════════════════════════════════════════"
