#!/bin/bash
# Two disposable containers, an isolated network and no host or production volumes.
set -euo pipefail
cd "$(dirname "$0")"
tag="ow-apptest-$$-$RANDOM"
webui="ghcr.io/open-webui/open-webui:v0.14.0-slim"
docker image inspect "$webui" >/dev/null
image=$(docker build -q .)
docker image inspect "$image" --format 'Tested {{.Os}}/{{.Architecture}} image {{.Id}}'
docker network create --internal "$tag" >/dev/null
webid=""
cleanup() {
    if [ -n "$webid" ]; then docker stop -t 3 "$webid" >/dev/null 2>&1 || true; fi
    docker network rm "$tag" >/dev/null 2>&1 || true
}
trap cleanup EXIT
webid=$(docker run -d --rm --network "$tag" --network-alias webui --name "$tag-ui" \
    -e OFFLINE_MODE=true -e HF_HUB_OFFLINE=1 -e ENABLE_VERSION_UPDATE_CHECK=false \
    -e ENABLE_SIGNUP=true -e ENABLE_CHANNELS=true -e ENABLE_APPS=true \
    -e ENABLE_OLLAMA_API=false -e ENABLE_OPENAI_API=false -e ENABLE_RAG_WEB_SEARCH=false \
    -e APP_ALLOWED_PRIVATE_ORIGINS=http://connector:8000 -e WEBUI_URL=http://webui:8080 \
    -e WEBUI_SECRET_KEY="$(openssl rand -hex 32)" -e DO_NOT_TRACK=true \
    -e RAG_EMBEDDING_MODEL_AUTO_UPDATE=false -e RAG_RERANKING_MODEL_AUTO_UPDATE=false \
    "$webui")
echo "Disposable Open WebUI starting on an internal Docker network"
if ! docker run --rm -i --network "$tag" --network-alias connector \
        --name "$tag-test" --read-only --tmpfs /tmp:rw,nosuid,nodev,size=16m --cap-drop ALL \
        --security-opt=no-new-privileges "$image" python - < lab.py; then
    docker logs --tail 45 "$webid" 2>&1 | grep -E 'Error|ERROR|Exception|Failed|WARNING' | cut -c1-160 | tail -8 || true
    exit 1
fi
