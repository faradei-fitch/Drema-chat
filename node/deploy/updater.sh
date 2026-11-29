#!/bin/sh
# The updater of a community node (compose.yaml, service `updater`). Once a day, at a random
# minute so that nodes do not all update at once:
#   1. pulls the `stable` image; if it is the one running, nothing else happens;
#   2. checks its cosign signature with /deploy/cosign.pub — no key or a bad signature, and the
#      image is not used (the tag goes back to the running one);
#   3. recreates the node with it and waits for Docker's health check to say `healthy`;
#   4. if that does not happen within 120 s, goes back to the previous image and remembers the
#      bad one, so it is not tried again.
# The running node is not touched until a new image is downloaded and checked.
set -u

IMAGE="${DREMA_NODE_IMAGE:?}"
CONTAINER="${DREMA_NODE_CONTAINER:-drema-node}"
COSIGN="${DREMA_COSIGN_IMAGE:-gcr.io/projectsigstore/cosign:v2.4.1}"
# Extra flags for `cosign verify` (a private registry, a key without the transparency log).
COSIGN_FLAGS="${DREMA_COSIGN_FLAGS:-}"
KEY=/deploy/cosign.pub
BAD=/state/bad-images
GOOD=/state/good-image
PROJECT="docker compose --project-directory /deploy -f /deploy/compose.yaml -p drema-node"

say() { printf '{"ts":"%s","event":"%s","detail":"%s"}\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" "${2:-}"; }

image_id() { docker image inspect --format '{{.Id}}' "$1" 2>/dev/null; }
running_id() { docker inspect --format '{{.Image}}' "$CONTAINER" 2>/dev/null; }

wait_healthy() {
	i=0
	while [ $i -lt 24 ]; do
		sleep 5
		state="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$CONTAINER" 2>/dev/null)"
		[ "$state" = healthy ] && return 0
		[ "$state" = unhealthy ] && return 1
		i=$((i + 1))
	done
	return 1
}

# The pullable reference (repository@sha256:…) of a local image: what a rollback goes back to.
# Images are kept by digest, not by local tags: a store may drop an image once no tag names it.
REPO="${IMAGE%:*}"
ref_of() {
	docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$1" 2>/dev/null | grep "^$REPO@" | head -n 1
}

# Puts the node on the image `ref` (fetched again if it is gone here) and recreates it.
use_ref() {
	{ docker image inspect "$1" >/dev/null 2>&1 || docker pull -q "$1" >/dev/null 2>&1; } &&
		docker tag "$1" "$IMAGE" && $PROJECT up -d --no-deps node >/dev/null 2>&1
}

health() { docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$CONTAINER" 2>/dev/null; }

update_once() {
	current="$(running_id)"
	if [ -z "$current" ]; then
		say no_node "container $CONTAINER not found; nothing to update"
		return
	fi
	current_ref="$(ref_of "$current")"
	# A node left on an image that failed before (a rollback that did not finish): back to the
	# last one that was healthy.
	if [ -f "$BAD" ] && grep -qx "$current" "$BAD" && [ -s "$GOOD" ]; then
		good="$(cat "$GOOD")"
		say rollback "running $current failed before; back to $good"
		use_ref "$good" && wait_healthy && say rolled_back "$good"
		return
	fi
	if [ "$(health)" = healthy ] && [ -n "$current_ref" ]; then
		echo "$current_ref" >"$GOOD"
	fi
	if ! docker pull -q "$IMAGE" >/dev/null 2>&1; then
		say pull_failed "$IMAGE"
		return
	fi
	new="$(image_id "$IMAGE")"
	if [ -z "$new" ] || [ "$new" = "$current" ]; then
		say up_to_date "$new"
		return
	fi
	if [ -f "$BAD" ] && grep -qx "$new" "$BAD"; then
		say skipped_bad "$new"
		[ -n "$current_ref" ] && docker tag "$current_ref" "$IMAGE"
		return
	fi
	digest="$(ref_of "$IMAGE")"
	if [ ! -s "$KEY" ] || [ -z "$digest" ] ||
		! docker run --rm --network host \
			-v "$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/deploy"}}{{.Source}}{{end}}{{end}}' "$(hostname)")/cosign.pub:/cosign.pub:ro" \
			"$COSIGN" verify --key /cosign.pub $COSIGN_FLAGS "$digest" >/dev/null 2>&1; then
		say signature_refused "$digest"
		[ -n "$current_ref" ] && docker tag "$current_ref" "$IMAGE"
		return
	fi
	say updating "$digest"
	if $PROJECT up -d --no-deps node >/dev/null 2>&1 && wait_healthy; then
		echo "$digest" >"$GOOD"
		say updated "$digest"
		return
	fi
	echo "$new" >>"$BAD"
	back="${current_ref:-$(cat "$GOOD" 2>/dev/null)}"
	say rollback "$digest did not become healthy; back to $back"
	if [ -n "$back" ] && use_ref "$back" && wait_healthy; then
		say rolled_back "$back"
	else
		say rollback_unhealthy "$back"
	fi
}

if [ "${1:-}" = once ]; then
	update_once
	exit 0
fi

# A random start within the first hour, then once a day.
sleep $(($(od -An -N2 -tu2 /dev/urandom | tr -d ' ') % 3600))
while :; do
	update_once
	sleep 86400
done
