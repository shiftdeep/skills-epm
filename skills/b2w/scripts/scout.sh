#!/usr/bin/env bash
# scout.sh — fast, read-only recon sweep for the black-2-white skill.
#
# Usage:  ./scripts/scout.sh [repo_root]      (default: current directory)
# Output: a compact text summary on stdout. Touches nothing in the repo.
#
# This is orientation, not analysis. Every number it prints must still be
# verified by reading the code before it goes into the report.

set -uo pipefail

ROOT="${1:-$(pwd)}"
cd "$ROOT" || { echo "cannot cd to $ROOT" >&2; exit 1; }

hr() { printf '\n=== %s ===\n' "$1"; }
have() { command -v "$1" >/dev/null 2>&1; }

hr "FINGERPRINT"
echo "path:   $ROOT"
if git rev-parse --git-dir >/dev/null 2>&1; then
  git rev-parse HEAD
  git log -1 --format='commit: %h %ad %s' --date=iso
  git remote -v | sed 's/^/remote: /'
  echo "branch: $(git rev-parse --abbrev-ref HEAD)  (behind: $(git rev-list --count HEAD..@{u} 2>/dev/null || echo n/a))"
else
  echo "not a git repo"
fi

hr "STACK MANIFESTS"
find . -maxdepth 3 \( -name go.mod -o -name package.json -o -name pyproject.toml \
  -o -name Cargo.toml -o -name pom.xml -o -name 'build.gradle*' \
  -o -name 'requirements*.txt' -o -name Dockerfile -o -name 'docker-compose*.y*ml' \) \
  -not -path '*/node_modules/*' -not -path './gen/*' | sort

hr "SOURCE SIZE"
for lang in go ts tsx py java; do
  n=$(find . -name "*.$lang" -not -path '*/node_modules/*' -not -path './gen/*' 2>/dev/null | wc -l | tr -d ' ')
  [ "$n" != "0" ] && echo "$lang files: $n"
done

hr "PROTO / RPC SURFACE"
if ls proto >/dev/null 2>&1; then
  echo "proto files: $(find proto -name '*.proto' | wc -l | tr -d ' ')"
  echo "services:   $(grep -rhoE '^\s*service\s+\w+' proto --include='*.proto' | awk '{print $2}' | sort -u | wc -l | tr -d ' ')"
  echo "rpcs:       $(grep -rhoE '^\s*rpc\s+\w+' proto --include='*.proto' | awk '{print $2}' | sort -u | wc -l | tr -d ' ')"
  echo "--- services ---"
  grep -rhoE '^\s*service\s+\w+' proto --include='*.proto' | awk '{print $2}' | sort -u | tr '\n' ' '; echo
else
  echo "no proto/ dir"
fi

hr "HTTP ROUTE REGISTRATION (grep)"
grep -rn --include='*.go' -E 'mux\.Handle|HandleFunc\(|http\.Handle\(|PathPrefix' . \
  2>/dev/null | grep -v '_test.go' | grep -v '^./gen/' | head -40
echo "--- connect handlers ---"
grep -rn --include='*.go' -E 'connect\.New[A-Za-z]+Handler|NewServiceHandler' services 2>/dev/null \
  | grep -v '_test.go' | head -30

hr "AUTH / AUTHZ"
echo "--- cedar policies ---"
find . -name '*.cedar' -not -path '*/node_modules/*' | sort | head -30
echo "--- authorize call sites ---"
grep -rn --include='*.go' -c 'Authorize(' pkg services 2>/dev/null | grep -v ':0$' | head -20
echo "--- interceptors ---"
ls pkg/auth 2>/dev/null | grep -E 'interceptor|admin|apikey' | head -20

hr "DOMAIN CLIENT METHODS (rule-2 candidates)"
grep -rn --include='*.go' -E '^func \(c \*Client\)' pkg/domain 2>/dev/null | wc -l | sed 's/^/count: /'

hr "INPUT SINKS"
echo "--- raw SQL built by string formatting ---"
grep -rn --include='*.go' -E 'fmt\.Sprintf\("(SELECT|INSERT|UPDATE|DELETE)' . 2>/dev/null \
  | grep -v '_test.go' | grep -v '^./gen/' | head -20
echo "--- exec.Command ---"
grep -rn --include='*.go' 'exec.Command' . 2>/dev/null | grep -v '_test.go' | head -10
echo "--- template engines ---"
grep -rn --include='*.go' -E 'html/template|text/template|template\.New' . 2>/dev/null \
  | grep -v '_test.go' | head -10
echo "--- outbound http requests ---"
grep -rn --include='*.go' 'http.NewRequest' . 2>/dev/null | grep -v '_test.go' | grep -v '^./gen/' | head -20
echo "--- file path joins ---"
grep -rn --include='*.go' 'filepath.Join' . 2>/dev/null | grep -v '_test.go' | head -10
echo "--- redirects ---"
grep -rn --include='*.go' 'http.Redirect' . 2>/dev/null | grep -v '_test.go' | head -10

hr "CRYPTO SMELLS"
grep -rn --include='*.go' -E 'crypto/md5|crypto/sha1|math/rand\.|InsecureSkipVerify|ECB|NoPadding' . 2>/dev/null \
  | grep -v '_test.go' | grep -v '^./gen/' | head -20

hr "PII + LOGGING"
echo "PII markers: $(grep -rn '// PII:' --include='*.go' . 2>/dev/null | grep -v '^./gen/' | wc -l | tr -d ' ')"
echo "--- non-slog logging ---"
grep -rn --include='*.go' -E '\bfmt\.Print|\blog\.Print' . 2>/dev/null | grep -v '_test.go' | head -10

hr "AI / LLM SURFACE"
grep -rIn --include='*.go' -iE 'prompt|llm|ai-agents|aiagents|adversemedia|model' . 2>/dev/null \
  | grep -v '_test.go' | grep -v '^./gen/' | grep -viE 'prompt:|// ' | head -25
echo "--- AI service dirs ---"
ls -d services/*agent* services/*ai* pkg/adaptors/aiagents pkg/adversemediasqs 2>/dev/null

hr "QUEUE / ASYNC"
grep -rn --include='*.go' -iE 'nats|sqs|jetstream|outbox' . 2>/dev/null \
  | grep -v '_test.go' | grep -v '^./gen/' | grep -E 'func |Publish|Subscribe|Consume' | head -15

hr "DEPENDENCIES (direct)"
if [ -f go.mod ]; then
  awk '/^require \(/{f=1;next}/^\)/{f=0}f&&!/indirect/{print "  "$1" "$2}' go.mod | head -40
fi
for p in web/portal/package.json clients/python/pyproject.toml; do
  [ -f "$p" ] && echo "--- $p ---" && head -30 "$p"
done

hr "SCANNER AVAILABILITY"
for t in semgrep gosec govulncheck osv-scanner gitleaks trivy grype syft deepsast \
         pip-audit npm audit bandit snyk; do
  if have "$t"; then echo "  [x] $t"; else echo "  [ ] $t"; fi
done
echo "docker: $(have docker && echo yes || echo no)"

hr "CI WORKFLOWS"
ls .github/workflows 2>/dev/null | tr '\n' ' '; echo

hr "DONE"
echo "Next: read docs/ (adr/, reference/, specs/) for the intended security model,"
echo "then verify each number above by reading the code."
