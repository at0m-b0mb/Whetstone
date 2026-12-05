#!/usr/bin/env bash
# Watch the v11 corpus build, then launch training automatically.
#
# Usage:
#   ./scripts/watch_and_train.sh          # watch v11, train tiny then small
#   ./scripts/watch_and_train.sh --tiny   # watch v11, train tiny only
#
# Checks every 30 seconds for the v11 build to complete (JSONL files appear
# in clean-v11/), then runs the full training pipeline.

set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
D="${WHETSTONE_DATA:-$REPO/data}"
CORPUS="$D/corpus/clean-v11"
TINY_FLAG=""
[[ "${1:-}" == "--tiny" ]] && TINY_FLAG="--tiny-only"

echo "$(date '+%H:%M:%S')  Watching for v11 corpus build to complete..."
echo "              Looking for .jsonl files in: $CORPUS"

while true; do
    # Count JSONL files
    COUNT=$(ls "$CORPUS"/*.jsonl 2>/dev/null | wc -l | tr -d ' ')
    if [[ "$COUNT" -gt 0 ]]; then
        SIZE=$(du -sh "$CORPUS" | cut -f1)
        echo "$(date '+%H:%M:%S')  BUILD COMPLETE: $COUNT source files, $SIZE total"
        echo "$(date '+%H:%M:%S')  Launching training pipeline..."
        exec "$REPO/scripts/train_v11.sh" $TINY_FLAG
    fi

    # Check if build process is still alive (match the actual command line)
    BUILD_PID="$(pgrep -f 'corpus.build.*clean-v11' 2>/dev/null || pgrep -f 'corpus\.build.*v11' 2>/dev/null || echo '')"
    if [[ -z "$BUILD_PID" ]]; then
        # Build process gone but no output — might have failed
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
