#!/usr/bin/env bash
#
# SARA by SQRTech — external tool installer.
#
# Installs the open-source command-line tools the sara's wrappers shell out
# to. Everything here is DETECTION / ENUMERATION tooling — there is no
# exploitation tool in this list by design (no sqlmap, no active fuzzers, no
# active-audit scanners).
#
# Tools that Homebrew packages go there. The two that it doesn't (whatweb, which
# is an unpackaged Ruby program, and wafw00f, a Python package) are installed
# self-contained under tools/ and symlinked into tools/bin/. The sara puts
# tools/bin/ on PATH automatically, so nothing needs a system-wide change.
#
# Idempotent: a tool already on PATH (or already in tools/bin) is left alone.
#
# Usage:
#   tools/install.sh            # install everything missing
#   tools/install.sh --list     # just show what is / isn't installed
#   tools/install.sh nikto gau  # install only the named tools
#
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN="$HERE/bin"; VENDOR="$HERE/vendor"; VENV="$HERE/venv"; WORDLISTS="$HERE/wordlists"
mkdir -p "$BIN" "$VENDOR" "$WORDLISTS"
export PATH="$BIN:$PATH"

# name | method | spec | purpose
#   method: brew | pip | git | go
TOOLS=(
  "nmap|brew|nmap|port & service/version discovery"
  "nuclei|brew|nuclei|template-based vuln/misconfig detection"
  "subfinder|brew|subfinder|passive subdomain enumeration"
  "httpx|brew|httpx|HTTP fingerprinting (status/title/server/tech)"
  "feroxbuster|brew|feroxbuster|content/path discovery"
  "ffuf|brew|ffuf|content discovery (alternative)"
  "gobuster|brew|gobuster|content/dns discovery (alternative)"
  "nikto|brew|nikto|web-server misconfig / known-file detection"
  "katana|brew|katana|web crawler / endpoint enumeration"
  "gau|brew|gau|passive archive URL discovery"
  "whatweb|whatweb|https://github.com/urbanadventurer/WhatWeb.git|passive web technology fingerprint"
  "wafw00f|pip|wafw00f|WAF/CDN detection"
  "waybackurls|go|github.com/tomnomnom/waybackurls@latest|archive URL discovery (optional; gau covers this)"
  "naabu|brew|naabu|fast TCP port discovery"
  "masscan|brew|masscan|high-speed TCP port sweep (needs root to run)"
  "amass|brew|amass|subdomain / attack-surface enumeration (passive)"
  "arjun|pip|arjun|HTTP parameter discovery"
  "dnsx|brew|dnsx|DNS resolution & records at scale"
  "tlsx|brew|tlsx|TLS config / certificate grabber"
  "dnstwist|pip|dnstwist|typosquat / look-alike domain detection"
  "theHarvester|pipgit|https://github.com/laramies/theHarvester.git|passive OSINT (emails/hosts/subdomains)"
  "wpscan|gem|wpscan|WordPress enumeration (no brute-force)"
)

WORDLIST_URL="https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt"

c_green=$'\033[32m'; c_red=$'\033[31m'; c_yellow=$'\033[33m'; c_dim=$'\033[2m'; c_off=$'\033[0m'
have() { command -v "$1" >/dev/null 2>&1; }
OS="$(uname -s)"

ONLY=(); LIST_ONLY=0
for a in "$@"; do
  case "$a" in
    --list) LIST_ONLY=1 ;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) ONLY+=("$a") ;;
  esac
done
wants() { [ ${#ONLY[@]} -eq 0 ] && return 0; for n in "${ONLY[@]}"; do [ "$n" = "$1" ] && return 0; done; return 1; }

# ---- per-method installers ---------------------------------------------------
_brew() {  # _brew <formula>
  have brew || { echo "Homebrew not found — install it: https://brew.sh"; return 1; }
  brew install "$1"
}
_pip() {   # _pip <name> <package>  -> isolated venv + symlink into tools/bin
  local name="$1" pkg="$2"
  [ -d "$VENV" ] || python3 -m venv "$VENV" || return 1
  "$VENV/bin/pip" install --quiet --upgrade pip >/dev/null 2>&1
  "$VENV/bin/pip" install --quiet "$pkg" || return 1
  [ -x "$VENV/bin/$name" ] || return 1
  ln -sf "$VENV/bin/$name" "$BIN/$name"
}
_git() {   # _git <name> <repo>  -> shallow clone + symlink the executable
  local name="$1" repo="$2" dst="$VENDOR/$name"
  if [ ! -d "$dst/.git" ]; then git clone --depth 1 "$repo" "$dst" || return 1; fi
  local exe="$dst/$name"
  [ -x "$exe" ] || exe="$(find "$dst" -maxdepth 2 -name "$name" -type f -perm -u+x 2>/dev/null | head -1)"
  [ -n "$exe" ] && [ -f "$exe" ] || return 1
  chmod +x "$exe"; ln -sf "$exe" "$BIN/$name"
}
_go() {    # _go <name> <gopath>  (optional; needs Go)
  have go || { echo "Go not installed — skipping optional $1 (gau already covers this)"; return 1; }
  GOBIN="$BIN" go install "$2"
}
_pipgit() {  # _pipgit <name> <repo>  -> own venv, install from a git checkout, symlink console script
  local name="$1" repo="$2" venv="$HERE/venv-$name" dst="$VENDOR/$name"
  have python3 || { echo "python3 required for $name"; return 1; }
  [ -d "$dst/.git" ] || git clone --depth 1 "$repo" "$dst" || return 1
  [ -d "$venv" ] || python3 -m venv "$venv" || return 1
  "$venv/bin/pip" install --quiet --upgrade pip >/dev/null 2>&1
  "$venv/bin/pip" install --quiet "$dst" || return 1
  local exe="$venv/bin/$name"
  [ -x "$exe" ] || exe="$venv/bin/$(ls "$venv/bin" | grep -ix "$name" | head -1)"
  [ -x "$exe" ] || return 1
  ln -sf "$exe" "$BIN/$name"
}
_gem() {   # _gem <name> <gem>  -> local gem dir + wrapper (like whatweb)
  have gem || { echo "ruby/gem required for $1"; return 1; }
  local name="$1" gemname="$2" gemdir="$VENDOR/$name-gems"
  # wpscan's deps (public_suffix, nokogiri) need Ruby >= 3.2; macOS system Ruby
  # is 2.6. Prefer a Homebrew Ruby when the default is too old.
  local RUBY=ruby GEM=gem RBIN=""
  local rv; rv="$(ruby -e 'print RUBY_VERSION' 2>/dev/null)"
  case "$rv" in
    3.[2-9]*|3.1[0-9]*|[4-9].*) ;;   # new enough
    *)
      if [ -x /opt/homebrew/opt/ruby/bin/ruby ]; then RBIN=/opt/homebrew/opt/ruby/bin
      elif have brew; then echo "installing a modern Ruby for $name..."; brew install ruby >/dev/null 2>&1 && RBIN=/opt/homebrew/opt/ruby/bin; fi
      [ -n "$RBIN" ] && { RUBY="$RBIN/ruby"; GEM="$RBIN/gem"; }
      ;;
  esac
  mkdir -p "$gemdir"
  "$GEM" install --no-document --install-dir "$gemdir" "$gemname" || return 1
  [ -x "$gemdir/bin/$name" ] || return 1
  rm -f "$BIN/$name"
  cat > "$BIN/$name" <<WRAP
#!/bin/sh
export GEM_HOME="$gemdir"
export GEM_PATH="\$GEM_HOME:\$("$RUBY" -e 'print Gem.default_path.join(":")' 2>/dev/null)"
${RBIN:+PATH="$RBIN:\$PATH"; export PATH}
exec "$gemdir/bin/$name" "\$@"
WRAP
  chmod +x "$BIN/$name"
}
WHATWEB_TAG="v0.6.4"
_whatweb() {  # whatweb is a Ruby program Homebrew doesn't package: self-contained
  local repo="$1" dst="$VENDOR/whatweb" gemdir="$VENDOR/whatweb-gems"
  have ruby || { echo "ruby not found — whatweb needs Ruby"; return 1; }
  if [ ! -d "$dst/.git" ]; then
    # Pin a stable release tag: master can hang on older system Ruby (2.6).
    git clone --depth 1 --branch "$WHATWEB_TAG" "$repo" "$dst" || return 1
  fi
  mkdir -p "$gemdir"
  # Pinned to versions that still support macOS system Ruby 2.6 (newer
  # public_suffix needs Ruby >= 3.2). Harmless on newer Ruby too.
  [ -d "$gemdir"/gems/public_suffix-* ] 2>/dev/null || \
    gem install --no-document --install-dir "$gemdir" public_suffix -v 4.0.7 || return 1
  [ -d "$gemdir"/gems/addressable-* ] 2>/dev/null || \
    gem install --no-document --install-dir "$gemdir" addressable -v 2.8.1 --ignore-dependencies || return 1
  rm -f "$BIN/whatweb"   # ensure we write a wrapper, not through a symlink
  cat > "$BIN/whatweb" <<WRAP
#!/bin/sh
# self-contained whatweb: run from its checkout (lib/ resolves) with a local gem
# home that EXTENDS the system gem path.
export GEM_HOME="$gemdir"
export GEM_PATH="\$GEM_HOME:\$(ruby -e 'print Gem.default_path.join(":")' 2>/dev/null)"
exec "$dst/whatweb" "\$@"
WRAP
  chmod +x "$BIN/whatweb"
}

install_one() {
  local name="$1" method="$2" spec="$3"
  case "$method" in
    brew)    _brew "$spec" ;;
    pip)     _pip  "$name" "$spec" ;;
    pipgit)  _pipgit "$name" "$spec" ;;
    gem)     _gem  "$name" "$spec" ;;
    git)     _git  "$name" "$spec" ;;
    whatweb) _whatweb "$spec" ;;
    go)      _go   "$name" "$spec" ;;
    *) echo "unknown method $method"; return 1 ;;
  esac
}

printf '\n%s== SARA by SQRTech tool setup ==%s  (%s)\n' "$c_dim" "$c_off" "$OS"
printf '%sDetection/enumeration only. Installed tools are skipped. tools/bin is on the sara PATH.%s\n\n' "$c_dim" "$c_off"

declare -i ok=0 skip=0 fail=0
for row in "${TOOLS[@]}"; do
  IFS='|' read -r name method spec purpose <<<"$row"
  wants "$name" || continue
  if have "$name"; then
    printf '  %s[ok]%s   %-13s %salready installed%s\n' "$c_green" "$c_off" "$name" "$c_dim" "$c_off"; skip+=1; continue
  fi
  if [ "$LIST_ONLY" -eq 1 ]; then
    printf '  %s[  ]%s   %-13s %s%s (%s)%s\n' "$c_red" "$c_off" "$name" "$c_dim" "$purpose" "$method" "$c_off"; continue
  fi
  printf '  %s..%s   installing %-13s %s(%s via %s)%s\n' "$c_yellow" "$c_off" "$name" "$c_dim" "$purpose" "$method" "$c_off"
  if install_one "$name" "$method" "$spec" >/tmp/recon_install_$name.log 2>&1 && have "$name"; then
    printf '  %s[ok]%s   %-13s installed\n' "$c_green" "$c_off" "$name"; ok+=1
  else
    if [ "$method" = "go" ]; then
      printf '  %s[--]%s   %-13s skipped (optional; gau covers it)\n' "$c_yellow" "$c_off" "$name"
    else
      printf '  %s[!!]%s   %-13s FAILED (see /tmp/recon_install_%s.log)\n' "$c_red" "$c_off" "$name" "$name"; fail+=1
    fi
  fi
done

if [ "$LIST_ONLY" -eq 0 ] && [ ${#ONLY[@]} -eq 0 ]; then
  if [ ! -s "$WORDLISTS/common.txt" ]; then
    printf '\n  %s..%s   fetching content-discovery wordlist\n' "$c_yellow" "$c_off"
    if curl -fsSL "$WORDLIST_URL" -o "$WORDLISTS/common.txt" 2>/dev/null; then
      printf '  %s[ok]%s   wordlist -> tools/wordlists/common.txt (%s lines)\n' "$c_green" "$c_off" "$(wc -l <"$WORDLISTS/common.txt" | tr -d ' ')"
    else
      printf '  %s[!!]%s   wordlist download failed — pass wordlist= to the content tool\n' "$c_red" "$c_off"
    fi
  else
    printf '\n  %s[ok]%s   wordlist already present\n' "$c_green" "$c_off"
  fi
fi

printf '\n%s== summary ==%s  installed:%d  already:%d  failed:%d\n' "$c_dim" "$c_off" "$ok" "$skip" "$fail"
printf '%sBurp Suite Pro (the `burp` tool) is a separate GUI install: enable its REST API\n' "$c_dim"
printf 'and set SARA_BURP_URL. It is wired crawl-only (no active audit). See README.%s\n\n' "$c_off"
[ "$fail" -eq 0 ]
