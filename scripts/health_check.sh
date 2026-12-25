#!/usr/bin/env bash
set -euo pipefail

URL="http://127.0.0.1:5000"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --url)
            URL="$2"
            shift 2
            ;;
        *)
            echo "Usage: $0 [--url <base_url>]" >&2
            exit 2
            ;;
    esac
done

python3 -B -c "
import json, sys, urllib.request
base = sys.argv[1].rstrip('/')
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
with opener.open(base + '/health', timeout=3) as resp:
    if resp.status != 200:
        print(f'UNHEALTHY: HTTP {resp.status}', file=sys.stderr)
        sys.exit(1)
    data = json.loads(resp.read(4096).decode('utf-8'))
    if data.get('status') != 'healthy':
        print('UNHEALTHY: unexpected payload', file=sys.stderr)
        sys.exit(1)
print(f'HEALTHY: {base}/health (HTTP 200)')
" "${URL}"
