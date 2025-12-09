#!/usr/bin/env bash

# -------------------------------------------------------------------
# Advanced Timestamp Outlier Correlator
# Forensic Hot Zone Finder with Anti-Forensic Detection Enhancements
# -------------------------------------------------------------------

RED="\e[31m"
GREEN="\e[32m"
YELLOW="\e[33m"
CYAN="\e[36m"
MAGENTA="\e[35m"
RESET="\e[0m"

MAX_FILES=5
declare -a FILES=()

echo -e "${CYAN}=== Advanced Timestamp Outlier Correlator ===${RESET}"
echo "Detects suspicious file activity, timestamp tampering, hash changes, and filesystem anomalies."
echo ""

read -p "Enter suspicious process start time (YYYY-MM-DD HH:MM:SS): " SUSPICIOUS_TIME
SUSP_EPOCH=$(date -d "$SUSPICIOUS_TIME" +%s 2>/dev/null)

if [[ -z "$SUSP_EPOCH" ]]; then
    echo -e "${RED}Invalid timestamp format.${RESET}"
    exit 1
fi

echo ""
echo "Enter up to $MAX_FILES file paths to analyze:"

for ((i=1;i<=MAX_FILES;i++)); do
    read -p "File $i: " FPATH
    [[ -z "$FPATH" ]] && break
    if [[ -e "$FPATH" ]]; then
        FILES+=("$FPATH")
    else
        echo -e "${RED}File not found: $FPATH${RESET}"
    fi
done

if [[ ${#FILES[@]} -eq 0 ]]; then
    echo -e "${RED}No valid files provided.${RESET}"
    exit 1
fi

echo ""
echo -e "${CYAN}=== FORMSIC ANALYSIS RESULTS ===${RESET}"
echo ""

# Table header
printf "${MAGENTA}%-40s %-20s %-20s %-20s %-20s %-10s %-64s${RESET}\n" \
       "FILE" "CTIME" "MTIME" "ATIME" "BTIME" "OWNER" "SHA256"

detect_highlight() {
    local DIFF=$1
    local TEXT=$2
    if (( DIFF < 30 && DIFF > -30 )); then
        echo -e "${YELLOW}${TEXT}${RESET}"
    else
        echo -e "${GREEN}${TEXT}${RESET}"
    fi
}

timestamp_anomaly() {
    local T=$1
    local EPOCH=$(date -d "$T" +%s)
    local NOW=$(date +%s)

    if (( EPOCH > NOW + 60 )); then
        echo -e "${RED}FUTURE TIME DETECTED${RESET}"
    elif (( NOW - EPOCH > 315360000 )); then # >10 years old
        echo -e "${RED}IMPLAUSIBLE OLD TIMESTAMP${RESET}"
    fi
}

extract_ext4_metadata() {
    local FILE=$1
    local DEV=$(df "$FILE" --output=source | tail -1)
    local INODE=$(stat -c %i "$FILE")

    if [[ $(stat -f --format=%T "$FILE") == "ext2/ext3" || \
          $(stat -f --format=%T "$FILE") == "ext2" || \
          $(stat -f --format=%T "$FILE") == "ext4" ]]; then

        echo -e "${CYAN}EXT4 Metadata for $FILE:${RESET}"
        debugfs -R "stat <$INODE>" "$DEV" 2>/dev/null
        echo ""
    else
        echo -e "${MAGENTA}Skipping ext4 metadata (not ext filesystem).${RESET}"
    fi
}

# Reference timestamps for cross-file consistency
declare -a MTIMES
declare -a CTIMES

for FILE in "${FILES[@]}"; do
    # Pull metadata
    CT=$(stat -c %y "$FILE")
    MT=$(stat -c %y "$FILE")
    AT=$(stat -c %x "$FILE")
    BT=$(stat -c %w "$FILE")    # birth time may be "-"
    HASH=$(sha256sum "$FILE" | awk '{print $1}')
    OWNER=$(stat -c %U "$FILE")

    BT_OUT="$BT"
    [[ "$BT" == "-" ]] && BT_OUT="N/A"

    MTIMES+=("$MT")
    CTIMES+=("$CT")

    # Correlation checks
    CT_EPOCH=$(stat -c %Z "$FILE")
    MT_EPOCH=$(stat -c %Y "$FILE")
    AT_EPOCH=$(stat -c %X "$FILE")
    BT_EPOCH=$( [[ "$BT" != "-" ]] && date -d "$BT" +%s || echo 0 )

    CT_H=$(detect_highlight "$((SUSP_EPOCH - CT_EPOCH))" "$CT")
    MT_H=$(detect_highlight "$((SUSP_EPOCH - MT_EPOCH))" "$MT")
    AT_H=$(detect_highlight "$((SUSP_EPOCH - AT_EPOCH))" "$AT")
    BT_H="$BT_OUT"

    printf "%-40s %-20s %-20s %-20s %-20s %-10s %-64s\n" \
        "$FILE" "$CT_H" "$MT_H" "$AT_H" "$BT_H" "$OWNER" "$HASH"

    echo -e "${MAGENTA}Anomaly Checks:${RESET}"
    timestamp_anomaly "$CT"
    timestamp_anomaly "$MT"
    timestamp_anomaly "$AT"
    [[ "$BT" != "-" ]] && timestamp_anomaly "$BT"

    extract_ext4_metadata "$FILE"

    echo "---------------------------------------------------------------"
done

echo ""
echo -e "${CYAN}Cross-file consistency analysis:${RESET}"

# Check if multiple files have identical MTIME or CTIME patterns (indicates mass tampering)
if [[ ${#MTIMES[@]} -gt 1 ]]; then
    DUP_M=$(printf "%s\n" "${MTIMES[@]}" | sort | uniq -d)
    [[ ! -z "$DUP_M" ]] && echo -e "${RED}Multiple files share identical MTIME → Possible batch modification.${RESET}"
fi

if [[ ${#CTIMES[@]} -gt 1 ]]; then
    DUP_C=$(printf "%s\n" "${CTIMES[@]}" | sort | uniq -d)
    [[ ! -z "$DUP_C" ]] && echo -e "${RED}Multiple files share identical CTIME → Possible mass touch + metadata rewrite.${RESET}"
fi

echo ""
echo -e "${YELLOW}Yellow = within ±30s of suspicious timestamp${RESET}"
echo -e "${RED}Red = anomaly detected (future time, impossible age, batch modification)${RESET}"
echo -e "${GREEN}Green = normal${RESET}"
echo ""
echo -e "${CYAN}Forensic analysis complete.${RESET}"
