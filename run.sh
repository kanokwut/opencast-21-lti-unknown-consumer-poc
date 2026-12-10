#!/bin/sh
# Opencast 21.0 LTI 1.1 unknown-consumer launch. Local lab only, bound to 127.0.0.1:8981.
# Needs docker with compose, curl and python3.
set -e
cd "$(dirname "$0")"

docker compose up -d --build

# Belt and braces: make sure the opensearch hostname is set in custom.properties as well as in the
# environment. Appending it is idempotent and sets the same value the entrypoint does.
docker compose exec -T opencast sh -c '
  f=/opencast/etc/custom.properties
  grep -q "^org.opencastproject.opensearch.server.hostname" "$f" ||
    printf "\norg.opencastproject.opensearch.server.hostname=opensearch\n" >> "$f"'
docker compose restart opencast

echo "waiting for Opencast..."
until python3 forge.py ctl-real 2>/dev/null | grep -q "user='lti:"; do sleep 5; done

for c in ctl-real ctl-wrong ctl-guess forged forged-plain; do
  python3 forge.py "$c"
  echo
done
