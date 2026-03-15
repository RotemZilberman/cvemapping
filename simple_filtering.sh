#!/bin/bash

BASE_DIR="."

SEQUENCES=(
    "remote code execution"
    "command injection"
    "arbitrary code execution"
    "arbitrary execute command"
    "code execution"
    "command execution"
    "code injection"
)

SINGLE_KEYWORDS=(
    "rce"
)

# iterate over CVE folders
find "$BASE_DIR" -type d -name "CVE-*" | while read -r dir; do
    contains_rce=false

    # scan files inside folder recursively
    for file in "$dir"/*; do
        [ -f "$file" ] || continue

        # check multi-word sequences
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

        # check single keywords
        for kw in "${SINGLE_KEYWORDS[@]}"; do
            if grep -iq "$kw" "$file"; then
                contains_rce=true
                break 2
            fi
        done
    done

    # remove folder if no RCE found
    if [ "$contains_rce" = false ]; then
        echo "Removing $dir"
        rm -rf "$dir"
    fi

done
