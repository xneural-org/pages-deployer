#!/usr/bin/env bash
# Uploads a directory to a pages-deployer, see action.yml. The deployer accepts a gzipped tar of
# regular files and directories, authenticated with a GitHub Actions OIDC token for its audience.
set -euo pipefail

# The message can hold text the deployer sent. Line breaks in it are escaped, so it cannot start a
# workflow command of its own.
fail() {
	local message="$*"
	message="${message//'%'/%25}"
	message="${message//$'\r'/%0D}"
	message="${message//$'\n'/%0A}"
	echo "::error title=Pages deploy failed::${message}"
	exit 1
}

url="${INPUT_URL:-}"
url="${url%/}"
directory="${INPUT_DIRECTORY:-}"
audience="${INPUT_AUDIENCE:-${url}}"
connect_timeout="${INPUT_CONNECT_TIMEOUT_SECONDS:-10}"
upload_timeout="${INPUT_UPLOAD_TIMEOUT_SECONDS:-600}"

[[ -n ${url} ]] || fail "The url input is empty."
# The token must not travel unencrypted: whoever reads it can deploy with it first. Plain HTTP is
# for a deployer on the runner itself.
loopback='^http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?(/|$)'
[[ ${url} == https://* || ${url} =~ ${loopback} ]] ||
	fail "The url input must start with https://. Plain http is accepted for 127.0.0.1, localhost and [::1] only."
[[ -n ${directory} ]] || fail "The directory input is empty."
[[ -d ${directory} ]] || fail "The directory ${directory} does not exist."
[[ ${connect_timeout} =~ ^[1-9][0-9]*$ ]] || fail "The connect-timeout-seconds input must be a positive whole number."
[[ ${upload_timeout} =~ ^[1-9][0-9]*$ ]] || fail "The upload-timeout-seconds input must be a positive whole number."
if [[ -z ${ACTIONS_ID_TOKEN_REQUEST_URL:-} || -z ${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-} ]]; then
	fail "No OIDC token available. Give the job the id-token: write permission."
fi
# --hard-dereference and --sort are GNU tar options.
tar_version="$(tar --version 2>/dev/null || true)"
[[ ${tar_version} == *"GNU tar"* ]] || fail "GNU tar is required, use a Linux runner."
command -v jq >/dev/null || fail "jq is required."

# Files that hold the token are readable by the runner's user only, and so is the archive.
umask 077
work="$(mktemp -d "${RUNNER_TEMP:-/tmp}/pages-deploy.XXXXXX")"
trap 'rm -rf "${work}"' EXIT

# Publishing the repository's history is never intended.
excludes=(--exclude=.git)
while IFS= read -r pattern; do
	# Trim surrounding whitespace, and skip blank lines.
	pattern="${pattern#"${pattern%%[![:space:]]*}"}"
	pattern="${pattern%"${pattern##*[![:space:]]}"}"
	[[ -n ${pattern} ]] && excludes+=("--exclude=${pattern}")
done <<<"${INPUT_EXCLUDE:-}"

# --hard-dereference stores every hard link as a regular file, because the deployer rejects link
# entries. Owner and order are fixed, so the archive does not depend on the runner.
archive="${work}/site.tar.gz"
tar --create --gzip --file "${archive}" --directory "${directory}" \
	--hard-dereference --sort=name --owner=0 --group=0 --numeric-owner \
	"${excludes[@]}" .

# The deployer rejects anything but regular files and directories. Symlinks are not followed
# either: they could point outside the directory and upload what is there.
listing="$(tar --list --verbose --gzip --file "${archive}")"
unsupported="$(grep -v '^[-d]' <<<"${listing}" || true)"
if [[ -n ${unsupported} ]]; then
	echo "${unsupported}"
	fail "The site contains symlinks or other entries that are not regular files or directories. Remove them, or leave them out with the exclude input."
fi
files="$(grep -c '^-' <<<"${listing}" || true)"
size="$(du -h "${archive}" | cut -f1)"
echo "Archive of ${directory}: ${files} files, ${size} compressed"

# The token goes into header files rather than onto the command line, where other processes could
# read it. Every run requests a new token, because the deployer accepts each token once.
printf 'Authorization: Bearer %s\n' "${ACTIONS_ID_TOKEN_REQUEST_TOKEN}" >"${work}/request-auth"
token="$(curl --silent --show-error --fail-with-body --retry 3 --get \
	--connect-timeout "${connect_timeout}" --max-time 30 \
	--header "@${work}/request-auth" \
	--data-urlencode "audience=${audience}" \
	"${ACTIONS_ID_TOKEN_REQUEST_URL}" | jq -r '.value // empty')" ||
	fail "Could not request an OIDC token from GitHub."
[[ -n ${token} ]] || fail "GitHub returned no OIDC token."
echo "::add-mask::${token}"
printf 'Authorization: Bearer %s\n' "${token}" >"${work}/deploy-auth"

# No retries: the token is spent once the deployer accepts it, so a retry needs a new token, which
# rerunning the job requests.
response="${work}/response.json"
# curl can fail after the deployer answered, e.g. when it rejects an oversized upload before reading
# all of it. Only a missing status means the deployer did not answer.
curl_exit=0
status="$(curl --silent --show-error --request POST \
	--connect-timeout "${connect_timeout}" --max-time "${upload_timeout}" \
	--header "@${work}/deploy-auth" \
	--header "Content-Type: application/gzip" \
	--upload-file "${archive}" \
	--output "${response}" --write-out '%{http_code}' \
	"${url}/_deploy")" || curl_exit=$?
if [[ -z ${status} || ${status} == 000 ]]; then
	# 28 is curl's exit code for a timeout.
	if [[ ${curl_exit} == 28 ]]; then
		fail "No answer from ${url}/_deploy within the timeout. The connect-timeout-seconds and upload-timeout-seconds inputs raise it."
	fi
	fail "Could not reach ${url}/_deploy."
fi

# field prints a field of the deployer's answer on one line. A line break in it would add lines of
# its own to the step's outputs and summary.
field() {
	jq -r --arg key "$1" '(.[$key] // "") | tostring | gsub("[[:cntrl:]]"; " ")' "${response}" 2>/dev/null || true
}

if [[ ${status} != 200 ]]; then
	message="$(field error)"
	[[ -n ${message} ]] || message="$(head -c 500 "${response}")"
	case "${status}" in
	401) hint=" Rerun the job to deploy with a new token. If that fails too, the audience input does not match the deployer's -audience." ;;
	403) hint=" The deployer does not allow this repository's owner, this workflow event or this ref." ;;
	413) hint=" Make the site smaller, or leave files out with the exclude input." ;;
	*) hint="" ;;
	esac
	fail "HTTP ${status}: ${message}.${hint}"
fi

repository="$(field repository)"
release="$(field release)"
site_url="$(field url)"
{
	echo "repository=${repository}"
	echo "release=${release}"
	echo "url=${site_url}"
} >>"${GITHUB_OUTPUT:?}"

echo "Published ${repository} release ${release}${site_url:+ at ${site_url}}"
if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
	echo "Published ${repository} release \`${release}\`${site_url:+ at <${site_url}>}" >>"${GITHUB_STEP_SUMMARY}"
fi
