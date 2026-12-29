#!/bin/bash
# test-pf-syntax.sh — parse-only checks of the pf rule syntaxes algiz
# generates, on this Mac. Runs `pfctl -nf` (parse, do NOT load) against each
# candidate so we can verify the exact shapes algiz-core's pf module emits.
# Safe: nothing is loaded into the kernel; the main ruleset is untouched.
#
# Usage: sudo ./Scripts/test-pf-syntax.sh

set -u

if [[ $EUID -ne 0 ]]; then
    echo "error: run with sudo (pfctl needs root even for parse-only checks)" >&2
    exit 1
fi

TMP="$(mktemp -d /tmp/algiz-pf-test.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

# A numeric uid standing in for a service account uid (200-499 range).
TEST_UID=401

declare -a NAMES RULES

NAMES+=("FAIL-CLOSED shipped shape: unqualified block + loopback + general allowlist")
RULES+=('block drop out proto { tcp, udp, icmp, ipv6-icmp } all
pass out on lo0 inet proto { tcp, udp, icmp } from 127.0.0.0/8 to 127.0.0.0/8
pass out on lo0 inet6 proto { tcp, udp, ipv6-icmp } from ::1 to ::1
pass out proto { tcp, udp, icmp, ipv6-icmp } all user { 0, 65, 501 }')

NAMES+=("egress allowlist pass: hostname + port + trailing user qualifier")
RULES+=("block drop out proto { tcp, udp, icmp, ipv6-icmp } all
pass out on lo0 inet proto { tcp, udp, icmp } from 127.0.0.0/8 to 127.0.0.0/8
pass out proto tcp from any to api.example.com port 443 user { $TEST_UID }
pass out proto { tcp, udp, icmp, ipv6-icmp } all user { 0, 501 }")

NAMES+=("egress allowlist pass: IP literal + udp + port")
RULES+=("block drop out proto { tcp, udp, icmp, ipv6-icmp } all
pass out proto udp from any to 192.0.2.10 port 53 user { $TEST_UID }
pass out proto { tcp, udp, icmp, ipv6-icmp } all user { 0, 501 }")

NAMES+=("egress allowlist pass: no port (any port)")
RULES+=("block drop out proto { tcp, udp, icmp, ipv6-icmp } all
pass out proto tcp from any to api.example.com user { $TEST_UID }
pass out proto { tcp, udp, icmp, ipv6-icmp } all user { 0, 501 }")

NAMES+=("sanity: no user qualifier at all")
RULES+=('block drop out proto { tcp, udp, icmp, ipv6-icmp } all')

pass=0 fail=0
for i in "${!NAMES[@]}"; do
    f="$TMP/rules-$i.conf"
    printf '%s\n' "${RULES[$i]}" > "$f"
    if out="$(pfctl -nf "$f" 2>&1)"; then
        echo "PARSE OK   : ${NAMES[$i]}"
        pass=$((pass+1))
    else
        echo "SYNTAX ERR : ${NAMES[$i]}"
        echo "             $(echo "$out" | grep -i 'syntax error' | head -1)"
        fail=$((fail+1))
    fi
done

echo
echo "parse-ok: $pass   syntax-error: $fail"
echo "note: pfctl -n parses only; no rules were loaded."
echo "note: if the allowlist candidates fail to parse on this macOS version,"
echo "      adjust algiz-core's pf module BEFORE enacting any profile."
