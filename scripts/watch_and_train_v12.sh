#!/usr/bin/env bash
# Watch the v12 corpus build (SSD), then launch training automatically.
#
# Usage:
#   ./scripts/watch_and_train_v12.sh          # watch v12, train tiny then small
#   ./scripts/watch_and_train_v12.sh --tiny   # watch v12, train tiny only

set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SSD="/Volumes/at0m_b0mb/whetstone"
CORPUS="$SSD/corpus/clean-v12"
TINY_FLAG=""
[[ "${1:-}" == "--tiny" ]] && TINY_FLAG="--tiny-only"

echo "$(date '+%H:%M:%S')  Watching for v12 corpus build to complete..."
echo "              Looking for .jsonl files in: $CORPUS"

while true; do
    COUNT=$(ls "$CORPUS"/*.jsonl 2>/dev/null | wc -l | tr -d ' ')
    if [[ "$COUNT" -gt 0 ]]; then
        SIZE=$(du -sh "$CORPUS" | cut -f1)
        echo "$(date '+%H:%M:%S')  BUILD COMPLETE: $COUNT source files, $SIZE total"
        echo "$(date '+%H:%M:%S')  Launching v12 training pipeline..."
        exec "$REPO/scripts/train_v12.sh" $TINY_FLAG
    fi

    BUILD_PID="$(pgrep -f 'corpus.build.*clean-v12' 2>/dev/null || pgrep -f 'corpus\.build.*v12' 2>/dev/null || echo '')"
    if [[ -z "$BUILD_PID" ]]; then
        if [[ "$COUNT" -eq 0 ]]; then
            echo "$(date '+%H:%M:%S')  WARNING: Build process not found and no output yet."
            echo "              Waiting another cycle in case files are being written..."
            sleep 10
            COUNT2=$(ls "$CORPUS"/*.jsonl 2>/dev/null | wc -l | tr -d ' ')
            if [[ "$COUNT2" -eq 0 ]]; then
                echo "$(date '+%H:%M:%S')  Build process ended with no output. Check for errors."
                exit 1
            fi
        fi
    fi

    sleep 30
done
