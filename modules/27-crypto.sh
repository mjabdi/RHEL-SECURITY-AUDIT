#!/usr/bin/env bash
# modules/27-crypto.sh - Cryptographic posture audit
# Audit: OpenSSL version, weak TLS ciphers, SHA1/MD5 trust, weak certificates.

MODULE_TITLE="Cryptography"
MODULE_ID="27-crypto"

module_27_crypto_run() {
    local mod="27-crypto"

    # ---- OpenSSL version ----
    local openssl_ver=""
    if cmd_exists openssl; then
        openssl_ver="$(openssl version 2>/dev/null)"
    fi
    if [[ -n "$openssl_ver" ]]; then
        # Parse version number
        local ver_num
        ver_num="$(awk '{print $2}' <<<"$openssl_ver")"
        # Split into major.minor.patch_letter for comparison
        local major minor
        major="$(cut -d. -f1 <<<"$ver_num")"
        minor="$(cut -d. -f2 <<<"$ver_num")"
        local weak=0
        # OpenSSL 1.0.x and 1.1.0 are EOL. 1.1.1 is in LTS support until 2025.
        if [[ "$major" -lt 1 ]] || { [[ "$major" -eq 1 ]] && ( [[ "$minor" -lt 1 ]] || [[ "$minor" -eq 0 ]] ); }; then
            weak=1
        elif [[ "$major" -eq 1 ]] && [[ "$minor" -eq 1 ]] && [[ "$ver_num" < "1.1.1" ]]; then
            weak=1
        fi
        if [[ $weak -eq 1 ]]; then
            emit_warn "$mod" "OpenSSL ${openssl_ver} may be unsupported/EOL" \
                "OpenSSL ${ver_num}" \
                "Upgrade to a supported OpenSSL version (>= 1.1.1 or 3.x)." \
                "$(ref_get crypto.openssl)" "MEDIUM"
        else
            emit_pass "$mod" "OpenSSL version: ${openssl_ver}" \
                "OpenSSL ${ver_num}" "" "$(ref_get crypto.openssl)" "LOW"
        fi
    else
        emit_warn "$mod" "openssl binary not found" \
            "openssl absent" \
            "Install openssl." "$(ref_get crypto.openssl)" "LOW"
    fi

    # ---- System-wide crypto policy (RHEL) ----
    if file_readable /etc/crypto-policies/config; then
        local policy
        policy="$(cat /etc/crypto-policies/config 2>/dev/null)"
        policy="$(trim "${policy:-}")"
        case "$policy" in
            FUTURE|FIPS|DEFAULT|NEXT)
                emit_pass "$mod" "Crypto policy: ${policy}" \
                    "Policy: ${policy}" "" "$(ref_get crypto.weak_tls)" "LOW"
                ;;
            LEGACY)
                emit_warn "$mod" "Crypto policy is LEGACY (allows SHA1, weak ciphers)" \
                    "Policy: LEGACY" \
                    "Move to DEFAULT or stricter: update-crypto-policies --set DEFAULT." \
                    "$(ref_get crypto.weak_tls)" "MEDIUM"
                ;;
            *)
                emit_warn "$mod" "Crypto policy unknown: '${policy}'" \
                    "Policy: ${policy}" \
                    "Set a known policy: update-crypto-policies --set DEFAULT." \
                    "$(ref_get crypto.weak_tls)" "MEDIUM"
                ;;
        esac
    fi

    # ---- SHA1 / MD5 enabled in OpenSSL config (ssh/config & generic) ----
    local weak_digests=0
    if file_readable /etc/pki/tls/openssl.cnf; then
        if grep -qE '^\s*(md5|sha1)' /etc/pki/tls/openssl.cnf 2>/dev/null; then
            weak_digests=1
        fi
    fi
    # Check for SHA1/MD5 in trusted CA signatures (best-effort)
    if cmd_exists openssl && file_exists /etc/pki/tls/certs; then
        local sha1_cas
        sha1_cas="$(find /etc/pki/tls/certs /etc/ssl/certs -type f 2>/dev/null | head -50 | while IFS= read -r cert; do
            openssl x509 -in "$cert" -noout -text 2>/dev/null | grep -q 'sha1 With RSA' && echo "$cert"
        done)"
        if [[ -n "$sha1_cas" ]]; then
            emit_warn "$mod" "CA certificates signed with SHA1 found" \
                "SHA1-signed CAs: $(printf '%s' "$sha1_cas" | head -5 | tr '\n' ' ')" \
                "Replace SHA1-signed CAs with SHA256-signed equivalents." \
                "$(ref_get crypto.weak_tls)" "MEDIUM"
        fi
    fi
    [[ $weak_digests -eq 0 ]] && emit_pass "$mod" "No SHA1/MD5 digests configured in OpenSSL" \
        "No weak digest in openssl.cnf" "" "$(ref_get crypto.weak_tls)" "LOW"

    # ---- Check for weak SSH host key algorithms enabled at the SSH layer is in module 03 ----

    # ---- Check GnuPG version ----
    if cmd_exists gpg; then
        local gpg_ver
        gpg_ver="$(gpg --version 2>/dev/null | head -1)"
        emit_info "$mod" "GnuPG version: ${gpg_ver}" \
            "${gpg_ver}" "Keep GnuPG updated." "$(ref_get crypto.openssl)" "LOW"
    fi
}
