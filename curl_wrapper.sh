#!/bin/sh
# Browser-impersonating curl wrapper backed by static curl-impersonate (BoringSSL).
# Keeps 100% curl CLI compatibility while applying Chrome TLS/H2 fingerprints.
# Escape hatches: CURL_RAW=1 or /usr/bin/curl; override profile via CURL_IMPERSONATE.

dir=${0%/*}
if [ "$dir" = "$0" ]; then
    dir="."
fi
bin="$dir/curl-impersonate"

if [ "${CURL_RAW:-0}" = "1" ] || [ ! -x "$bin" ]; then
    if [ -x /usr/bin/curl ]; then
        exec /usr/bin/curl "$@"
    fi
    exec "$bin" "$@"
fi

has_impersonate=0
is_meta=0
has_compressed=0
has_max_filesize=0
is_non_get=0
has_uir=0
has_auth=0
has_gh_api_url=0
expect=""

for arg in "$@"; do
    if [ -n "$expect" ]; then
        case "$expect" in
            method)
                case "$arg" in
                    GET|get|HEAD|head) ;;
                    *) is_non_get=1 ;;
                esac
                ;;
            header)
                case "$arg" in
                    [Uu][Pp][Gg][Rr][Aa][Dd][Ee]-[Ii][Nn][Ss][Ee][Cc][Uu][Rr][Ee]-[Rr][Ee][Qq][Uu][Ee][Ss][Tt][Ss]:*)
                        has_uir=1
                        ;;
                    [Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn]:*)
                        has_auth=1
                        ;;
                esac
                ;;
        esac
        expect=""
        continue
    fi

    case "$arg" in
        --impersonate|--impersonate=*)
            has_impersonate=1
            ;;
        -V|--version|-h|--help|-M|--manual)
            is_meta=1
            ;;
        --compressed|--no-compressed)
            has_compressed=1
            ;;
        --max-filesize)
            has_max_filesize=1
            expect="skip"
            ;;
        --max-filesize=*)
            has_max_filesize=1
            ;;
        -X|--request)
            expect="method"
            ;;
        -X*)
            m=${arg#-X}
            case "$m" in
                GET|get|HEAD|head) ;;
                *) is_non_get=1 ;;
            esac
            ;;
        --request=*)
            m=${arg#--request=}
            case "$m" in
                GET|get|HEAD|head) ;;
                *) is_non_get=1 ;;
            esac
            ;;
        -d|-d*|--data|--data=*|--data-raw|--data-raw=*|--data-binary|--data-binary=*|--data-urlencode|--data-urlencode=*|--data-ascii|--data-ascii=*|--json|--json=*|-F|-F*|--form|--form=*|-T|-T*|--upload-file|--upload-file=*)
            is_non_get=1
            ;;
        -u|--user|--oauth2-bearer)
            has_auth=1
            expect="skip"
            ;;
        -u*|--user=*|--oauth2-bearer=*)
            has_auth=1
            ;;
        -H|--header)
            expect="header"
            ;;
        -H*)
            h=${arg#-H}
            case "$h" in
                [Uu][Pp][Gg][Rr][Aa][Dd][Ee]-[Ii][Nn][Ss][Ee][Cc][Uu][Rr][Ee]-[Rr][Ee][Qq][Uu][Ee][Ss][Tt][Ss]:*)
                    has_uir=1
                    ;;
                [Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn]:*)
                    has_auth=1
                    ;;
            esac
            ;;
        --header=*)
            h=${arg#--header=}
            case "$h" in
                [Uu][Pp][Gg][Rr][Aa][Dd][Ee]-[Ii][Nn][Ss][Ee][Cc][Uu][Rr][Ee]-[Rr][Ee][Qq][Uu][Ee][Ss][Tt][Ss]:*)
                    has_uir=1
                    ;;
                [Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn]:*)
                    has_auth=1
                    ;;
            esac
            ;;
        https://api.github.com|https://api.github.com/*|http://api.github.com|http://api.github.com/*)
            has_gh_api_url=1
            ;;
    esac
done

if [ "$is_meta" = "1" ]; then
    exec "$bin" "$@"
fi

# Plan B: Transparently route unauthenticated GET/HEAD https://api.github.com/... requests
# through the local Reverse-WS centralized GitHub token RPC (SW_GITHUB_API_URL).
if [ "$has_gh_api_url" = "1" ] && [ "$is_non_get" = "0" ] && [ "$has_auth" = "0" ] && [ -n "${SW_GITHUB_API_URL:-}" ]; then
    gh_base="${SW_GITHUB_API_URL%/}"
    n_args=$#
    i=0
    while [ "$i" -lt "$n_args" ]; do
        arg=$1
        shift
        case "$arg" in
            https://api.github.com)
                arg="${gh_base}/"
                ;;
            https://api.github.com/*)
                arg="${gh_base}/${arg#https://api.github.com/}"
                ;;
            http://api.github.com)
                arg="${gh_base}/"
                ;;
            http://api.github.com/*)
                arg="${gh_base}/${arg#http://api.github.com/}"
                ;;
        esac
        set -- "$@" "$arg"
        i=$((i + 1))
    done
    max_fs="${CURL_MAX_FILESIZE:-10485760}"
    if [ "$has_max_filesize" = "0" ] && [ -n "$max_fs" ] && [ "$max_fs" != "0" ]; then
        set -- --max-filesize "$max_fs" "$@"
    fi
    exec "$bin" "$@"
fi

max_fs="${CURL_MAX_FILESIZE:-10485760}"
if [ "$has_max_filesize" = "0" ] && [ -n "$max_fs" ] && [ "$max_fs" != "0" ]; then
    set -- --max-filesize "$max_fs" "$@"
fi

if [ "$has_impersonate" = "1" ]; then
    exec "$bin" "$@"
fi

profile="${CURL_IMPERSONATE:-chrome154}"

if [ "$is_non_get" = "1" ] && [ "$has_uir" = "0" ]; then
    set -- -H "Upgrade-Insecure-Requests:" "$@"
fi
set -- --impersonate "$profile" "$@"
if [ "$has_compressed" = "0" ]; then
    set -- --compressed "$@"
fi
exec "$bin" "$@"
