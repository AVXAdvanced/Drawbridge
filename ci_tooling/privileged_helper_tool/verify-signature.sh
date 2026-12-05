#!/bin/zsh --no-rcs
# ------------------------------------------------------
# verify-signature.sh
# ------------------------------------------------------
# Self signed builds are not notarized, so Gatekeeper
# warns on first launch. This tells you whether the app
# and helper you are about to run are the ones YOU signed:
#   - both signatures are valid (codesign --verify --strict)
#   - both carry the same leaf certificate
#   - that is your certificate (signing keychain, or the
#     SHA-256 you pass / wrote down when creating it)
#   - the app satisfies the exact requirement the helper
#     enforces, incl. the hardened runtime
#   - the helper is root:wheel 4755
#
# Usage:
#   ./verify-signature.sh [app] [helper] [expected SHA-256]
#   BRIDGEPATCHER_CERT_SHA256=<sha256> ./verify-signature.sh
#   (OCLP_CERT_NAME / OCLP_CLIENT_ID: names before the rename, still read)
# ------------------------------------------------------

CERT_NAME="${BRIDGEPATCHER_CERT_NAME:-${OCLP_CERT_NAME:-BridgePatcher Self Signed}}"  # OCLP_*: legacy variable names
CLIENT_ID="${BRIDGEPATCHER_CLIENT_ID:-${OCLP_CLIENT_ID:-com.bridgepatcher.bridgepatcher}}"  # OCLP_*: legacy variable names
SIGNING_KEYCHAIN="${HOME}/Library/Keychains/bridgepatcher-signing.keychain-db"
# Keychain and certificate name of setups from before the rename to BridgePatcher
LEGACY_SIGNING_KEYCHAIN="${HOME}/Library/Keychains/oclp-signing.keychain-db"
LEGACY_CERT_NAME="OCLP Self Signed"
if [[ ! -f "$SIGNING_KEYCHAIN" && -f "$LEGACY_SIGNING_KEYCHAIN" ]]; then
    SIGNING_KEYCHAIN="$LEGACY_SIGNING_KEYCHAIN"
fi
# No name given and the new one isn't in the keychain
certNameGiven="${BRIDGEPATCHER_CERT_NAME:-$OCLP_CERT_NAME}"  # OCLP_*: legacy variable names
if [[ -z "$certNameGiven" && -f "$SIGNING_KEYCHAIN" ]] \
   && ! /usr/bin/security find-certificate -c "$CERT_NAME" "$SIGNING_KEYCHAIN" >/dev/null 2>&1; then
    CERT_NAME="$LEGACY_CERT_NAME"
fi

appPath="${1:-/Library/Application Support/albert-mueller/BridgePatcher/BridgePatcher.app}"
helperPath="${2:-/Library/PrivilegedHelperTools/com.bridgepatcher.privileged-helper}"
expectedSHA256="${3:-$BRIDGEPATCHER_CERT_SHA256}"
expectedSHA256="${expectedSHA256:u}"

failed=0
function _fail() { echo "[!] $1"; failed=1 }

# The helper pins the SHA-256 of its certificate. A SHA-1 (what this script and
# create-signing-certificate.sh used before) can't be compared with it.
legacyExpectedSHA1="${BRIDGEPATCHER_CERT_SHA1:-$OCLP_CERT_SHA1}"  # OCLP_*: legacy variable names
if [[ ${#expectedSHA256} -eq 40 || ( -z "$expectedSHA256" && -n "$legacyExpectedSHA1" ) ]]; then
    echo "[!] That's a SHA-1. The helper pins the certificate's SHA-256: run ./create-signing-certificate.sh"
    echo "    to print it, and pass it as 3rd argument or BRIDGEPATCHER_CERT_SHA256."
    exit 1
fi

# Hash of the leaf certificate a binary is signed with: $1 = path, $2 = 256 or 1
function _leafHash() {
    local tmpDir=$(/usr/bin/mktemp -d)
    /usr/bin/codesign -d --extract-certificates="$tmpDir/cert" "$1" >/dev/null 2>&1
    [[ -f "$tmpDir/cert0" ]] && /usr/bin/shasum -a "$2" "$tmpDir/cert0" | /usr/bin/awk '{ print toupper($1) }'
    /bin/rm -rf "$tmpDir"
}

for label target in "App   " "$appPath" "Helper" "$helperPath"; do
    if [[ ! -e "$target" ]]; then
        _fail "$label not found: $target"
    elif /usr/bin/codesign --verify --strict --deep "$target" 2>/dev/null; then
        echo "[ok] $label signature valid"
    else
        _fail "$label signature INVALID or missing: $target"
    fi
done

appSHA256=$(_leafHash "$appPath" 256)
helperSHA256=$(_leafHash "$helperPath" 256)
# Only for the code requirement below: its language takes no other certificate hash
helperSHA1=$(_leafHash "$helperPath" 1)

if [[ -z "$expectedSHA256" && -f "$SIGNING_KEYCHAIN" ]]; then
    expectedSHA256=$(/usr/bin/security find-certificate -c "$CERT_NAME" -p "$SIGNING_KEYCHAIN" 2>/dev/null \
        | /usr/bin/openssl x509 -noout -fingerprint -sha256 2>/dev/null \
        | /usr/bin/sed 's/^.*=//; s/://g')
    expectedSHA256="${expectedSHA256:u}"
fi

echo
echo "Leaf certificate SHA-256"
echo "  app:      ${appSHA256:-<none>}"
echo "  helper:   ${helperSHA256:-<none>}"
echo "  expected: ${expectedSHA256:-<unknown - pass it as 3rd argument or BRIDGEPATCHER_CERT_SHA256>}"
echo

[[ -z "$appSHA256" || "$appSHA256" != "$helperSHA256" ]] && \
    _fail "App and helper are NOT signed with the same certificate - the helper will refuse the app."
if [[ -n "$expectedSHA256" ]]; then
    [[ "$helperSHA256" != "$expectedSHA256" ]] && _fail "Helper is NOT signed with your certificate. Do not use it."
    [[ "$appSHA256"    != "$expectedSHA256" ]] && _fail "App is NOT signed with your certificate. Do not run it."
else
    _fail "No expected SHA-256 to compare against - cannot tell whether this is your build."
fi

# Same requirement the helper enforces at runtime (it also compares the SHA-256 above)
if [[ -n "$helperSHA1" ]] && /usr/bin/codesign --verify --strict \
        -R="identifier \"$CLIENT_ID\" and certificate leaf = H\"$helperSHA1\"" "$appPath" 2>/dev/null; then
    echo "[ok] App satisfies the helper's requirement (identifier $CLIENT_ID + leaf pin)"
else
    _fail "App does NOT satisfy: identifier \"$CLIENT_ID\" and certificate leaf = H\"$helperSHA1\""
fi

if /usr/bin/codesign -dvv "$appPath" 2>&1 | /usr/bin/grep -q "flags=.*runtime"; then
    echo "[ok] App uses the hardened runtime"
else
    _fail "App does not use the hardened runtime - the helper will refuse it (error 172)."
fi

helperMode=$(/usr/bin/stat -f "%Su:%Sg %Lp" "$helperPath" 2>/dev/null)
if [[ "$helperMode" == "root:wheel 4755" ]]; then
    echo "[ok] Helper permissions: $helperMode"
else
    _fail "Helper permissions are \"$helperMode\", expected \"root:wheel 4755\""
fi

echo
if [[ $failed -eq 0 ]]; then
    echo "All checks passed - this is your own build. The Gatekeeper warning is expected (not notarized)."
else
    echo "Some checks failed - see above."
fi
exit $failed
