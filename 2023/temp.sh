#!/bin/bash

BASE_DIR="."  # Root of your repository

# Multi-word sequences (all words must appear in the same file)
SEQUENCES=(
    "remote code execution"
    "command injection"
    "arbitrary code execution"
    "code execution"
    "command execution"
    "code injection"
    "command injection"
)

# Single-word keywords (alone is enough)
SINGLE_KEYWORDS=(
    "rce"
)

for dir in $(find "$BASE_DIR" -type d); do
    contains_rce=false

    # Check each file in the directory
    for file in "$dir"/*; do
        [ -f "$file" ] || continue  # skip if not a file

        # Check multi-word sequences
        for seq in "${SEQUENCES[@]}"; do
            words=($seq)
            match=true
            for w in "${words[@]}"; do
                if ! grep -iq "$w" "$file"; then
                    match=false
                    break
                fi
            done
            if [ "$match" = true ]; then
                contains_rce=true
                break 2
            fi
        done

        # Check single keywords
        for kw in "${SINGLE_KEYWORDS[@]}"; do
            if grep -iq "$kw" "$file"; then
                contains_rce=true
                break 2
            fi
        done
    done

    # Print folder if it does NOT contain any RCE keywords
    if [ "$contains_rce" = false ]; then
        echo "$dir"
        rm -rf "$dir"
    fi
done
