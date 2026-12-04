#!/usr/bin/env bash
# The CVE gate shared by promote.yml (deciding promotion) and audit.yml
# (re-checking what is already promoted). One copy, so the two workflows cannot
# disagree about what "actionable" or "urgent" means.
#
# Inputs (environment):
#   IMAGE_REF   image to scan, by digest
#   HAS_NEWER   optional JSON {"<vendor binary>": true|false} from the
#               newer-release probe; absent means "no newer release known"
#
# Outputs ($GITHUB_OUTPUT):
#   high_count             HIGH/CRITICAL findings in the image
#   fixable_count          ...with a fix published anywhere upstream
#   actionable_count       ...that a base re-pin or a pin bump here would clear
#   stable_blocking_count  ...actionable AND urgent (see below)
#   stable_blocked         stable_blocking_count != 0
#   secure_blocked         actionable_count != 0
#   fix_grace_days / epss_threshold   the policy values, for the predicate
#
# A scan that cannot produce a trustworthy answer exits non-zero and writes
# none of the counts: a failure is never reported as a clean image.
#
# ── What "actionable" means ─────────────────────────────────────────────────
# A gate on the raw count was unsatisfiable: the image bundles vendor-built Go
# binaries, and most of their findings are Go stdlib advisories that only the
# vendor's next build applies. So a finding is actionable only when a remedy
# exists on our side:
#
#   OS packages              -> ours (re-pin WOLFI_DIGEST)         actionable
#   kics, cbomkit-theia      -> ours (we build them from source)   actionable
#   vendor module, newer rel -> bumping that pin may clear it      actionable
#   vendor module, on latest -> no released fix exists yet         reported
#   vendor binary, stdlib    -> only a vendor rebuild clears it    reported
#   no fix in existence      -> nobody can clear it                reported
#
# The stdlib carve-out holds even when a newer release exists: a newer release
# does not imply a newer toolchain (Syft v1.51.1 shipped fourteen days after
# Go 1.26.6 and was still built with go1.26.3).
#
# ── What "urgent" means (the :stable policy) ────────────────────────────────
# :secure promotes only with ZERO actionable findings. :stable promotes unless
# an actionable finding is urgent:
#
#   on CISA's known-exploited list (Grype's knownExploited)
#   EPSS >= EPSS_THRESHOLD (likely to be exploited in the next 30 days)
#   its fix has been published for more than FIX_GRACE_DAYS
#   Grype has no fix date for it (fails closed: age unknown = old)
#
# An advisory published yesterday, unexploited, does not hold back every user
# of :stable; one being exploited, or one we have sat on past the grace
# period, does. New advisories land most weeks, so a zero-actionable rule
# alone kept :stable shut for months at a time.

set -euo pipefail

# Policy. Changing these changes what :stable promises; update README.md
# "Image tags and release channels" in the same commit.
FIX_GRACE_DAYS=14
EPSS_THRESHOLD=0.1

# Binaries somebody else builds and signs. Never kics or cbomkit-theia: we
# compile those, so every stdlib finding in them is ours to clear with
# GO_VERSION.
VENDOR_BINARIES='["syft","grype","betterleaks","osv-scanner"]'

: "${IMAGE_REF:?IMAGE_REF must name the image to scan}"
echo "Scanning $IMAGE_REF for CVEs..."

set +e
SCAN_JSON=$(grype "$IMAGE_REF" -o json 2>/tmp/grype-stderr.log)
GRYPE_EXIT=$?
set -e

if [ "$GRYPE_EXIT" -ne 0 ] || ! echo "$SCAN_JSON" | jq -e '.matches | type == "array"' >/dev/null 2>&1; then
  echo "::error::Grype scan of $IMAGE_REF failed or returned unparseable output (exit $GRYPE_EXIT)."
  echo "::error::This is a SCAN FAILURE, not a clean result — no determination can be made this run."
  cat /tmp/grype-stderr.log
  exit 1
fi

# A plain variable, not `${HAS_NEWER:-{\}}`, which bash expands to the literal
# `{\}` -- not JSON.
NEWER_JSON="${HAS_NEWER:-}"
[ -n "$NEWER_JSON" ] || NEWER_JSON='{}'

# $owner is bound before `$vendors | index($owner)`: `index(.owner)` would
# read `.` as the $vendors array, not the finding.
FINDINGS=$(echo "$SCAN_JSON" | jq -c \
  --argjson vendors "$VENDOR_BINARIES" \
  --argjson newer "$NEWER_JSON" \
  --argjson grace "$FIX_GRACE_DAYS" \
  --argjson epss_min "$EPSS_THRESHOLD" '
  [ .matches[]
    | select(.vulnerability.severity | ascii_downcase | test("high|critical"))
    | (((.artifact.locations[0].path // "") | split("/") | last) // "") as $owner
    | ([ (.vulnerability.fix.available // [])[] | (.date // "")
         | select(test("^[0-9]{4}-[0-9]{2}-[0-9]{2}")) | .[0:10] ] | min) as $fixed_on
    | { id: .vulnerability.id,
        pkg: "\(.artifact.name // "?")@\(.artifact.version // "?")",
        owner: $owner,
        fixable: ((.vulnerability.fix.state // "") == "fixed"),
        stdlib: ((.artifact.name // "") == "stdlib"),
        vendor: (($vendors | index($owner)) != null),
        bumpable: (($newer[$owner]) == true),
        kev: (((.vulnerability.knownExploited // []) | length) > 0),
        epss: ([ (.vulnerability.epss // [])[] | (.epss // 0) ] | max // 0),
        fix_age: (if $fixed_on == null then null
                  else ((now - ($fixed_on + "T00:00:00Z" | fromdateiso8601)) / 86400 | floor)
                  end) }
    | .actionable = (.fixable and ((.vendor | not) or ((.stdlib | not) and .bumpable)))
    | .urgent = [ (if .kev then "known exploited" else empty end),
                  (if .epss >= $epss_min then "EPSS \(.epss)" else empty end),
                  (if .fix_age == null then "fix date unknown"
                   elif .fix_age > $grace then "fix out \(.fix_age)d"
                   else empty end) ] ]')

count() { echo "$FINDINGS" | jq -r "$1"; }
HIGH_COUNT=$(count 'length')
FIXABLE_COUNT=$(count 'map(select(.fixable)) | length')
ACTIONABLE_COUNT=$(count 'map(select(.actionable)) | length')
STABLE_BLOCKING_COUNT=$(count 'map(select(.actionable and (.urgent | length > 0))) | length')

{
  echo "high_count=$HIGH_COUNT"
  echo "fixable_count=$FIXABLE_COUNT"
  echo "actionable_count=$ACTIONABLE_COUNT"
  echo "stable_blocking_count=$STABLE_BLOCKING_COUNT"
  echo "stable_blocked=$([ "$STABLE_BLOCKING_COUNT" = 0 ] && echo false || echo true)"
  echo "secure_blocked=$([ "$ACTIONABLE_COUNT" = 0 ] && echo false || echo true)"
  echo "fix_grace_days=$FIX_GRACE_DAYS"
  echo "epss_threshold=$EPSS_THRESHOLD"
} >> "$GITHUB_OUTPUT"

echo "$HIGH_COUNT HIGH/CRITICAL total; $FIXABLE_COUNT have an upstream fix;" \
     "$ACTIONABLE_COUNT actionable here; $STABLE_BLOCKING_COUNT of those urgent"

# Name every actionable finding and which channel it holds back, so the log
# alone says what to bump.
echo "$FINDINGS" | jq -r '
  .[] | select(.actionable)
  | "  \(.owner): \(.id) in \(.pkg) -- "
    + (if (.urgent | length) > 0
       then "blocks :stable and :secure (\(.urgent | join(", ")))"
       else "blocks :secure only (fix out \(.fix_age)d)" end)'
