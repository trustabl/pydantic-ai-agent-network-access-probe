"""Resolve the Probe binary (`autofix`), latest release or a pinned one: cached, else downloaded and checksum-verified."""

from __future__ import annotations

import functools
import hashlib
import json
import os
import platform
import re
import shutil
import tarfile
import tempfile
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

RELEASE_URL = 'https://github.com/trustabl/agent-network-access-probe/releases/download'
LATEST_URL = 'https://github.com/trustabl/agent-network-access-probe/releases/latest'
API_LATEST_URL = 'https://api.github.com/repos/trustabl/agent-network-access-probe/releases/latest'

# One path segment: the version lands in /releases/download/v<version>/ and in a
# cache folder name, so a slash, '..' or URL metacharacter must never get through.
_VERSION_RE = re.compile(r'^[0-9A-Za-z][0-9A-Za-z.+-]*$')


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


def _latest_from_redirect() -> str | None:
    """Read the tag from github.com's /releases/latest redirect (no REST rate limit)."""
    opener = urllib.request.build_opener(_NoRedirect)
    request = urllib.request.Request(LATEST_URL, method='HEAD')
    try:
        with opener.open(request, timeout=30) as response:
            location = response.headers.get('Location')
    except urllib.error.HTTPError as error:
        location = error.headers.get('Location')
    except OSError:
        return None
    match = re.search(r'/releases/tag/([^/?#]+)', location or '')
    return match.group(1) if match else None


def _latest_from_api() -> str | None:
    """Fallback: the REST API's latest release. Uses GITHUB_TOKEN when set."""
    request = urllib.request.Request(API_LATEST_URL)
    request.add_header('Accept', 'application/vnd.github+json')
    token = os.environ.get('GITHUB_TOKEN')
    if token:
        request.add_header('Authorization', f'Bearer {token}')
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response).get('tag_name') or None
    except (OSError, ValueError):
        return None


@functools.lru_cache(maxsize=1)
def latest_version() -> str:
    """The newest Probe release, without the leading `v`.

    GitHub's "latest" release never points at a pre-release or a draft. Resolved
    once per process.
    """
    tag = _latest_from_redirect() or _latest_from_api()
    if not tag:
        raise RuntimeError(
            'Could not resolve the latest Probe release (tried the github.com redirect '
            "and the GitHub API). Pin an exact version instead, for example 0.5.1."
        )
    return _normalize(tag)


def _normalize(version: str) -> str:
    version = version.strip()
    version = version[1:] if version.startswith('v') else version
    if not _VERSION_RE.match(version) or '..' in version:
        raise RuntimeError(f'Invalid Probe version {version!r}: give one release tag, such as 0.5.1.')
    return version


def resolve_version(version: str) -> str:
    """Map a requested version to a release number. `'latest'` (or empty) is the
    newest release; anything else pins exactly that release."""
    if not version or version == 'latest':
        return latest_version()
    return _normalize(version)


def platform_asset(version: str) -> tuple[str, str]:
    """Return the release asset name and the binary name inside it.

    Windows ARM64 takes the amd64 build, which runs under emulation; there is
    no native windows/arm64 asset.
    """
    system = platform.system().lower()
    machine = platform.machine().lower()

    if machine in ('x86_64', 'amd64'):
        arch = 'amd64'
    elif machine in ('aarch64', 'arm64'):
        arch = 'arm64'
    else:
        raise RuntimeError(f'Unsupported architecture: {platform.machine()}')

    if system == 'windows':
        arch = 'amd64'  # ponytail: no native windows/arm64 build; emulation works
        return f'autofix_{version}_windows_{arch}.zip', 'autofix.exe'
    if system == 'darwin':
        return f'autofix_{version}_darwin_{arch}.tar.gz', 'autofix'
    if system == 'linux':
        return f'autofix_{version}_linux_{arch}.tar.gz', 'autofix'
    raise RuntimeError(f'Unsupported platform: {platform.system()}')


def cache_dir(version: str) -> Path:
    """Where a verified Probe of this version is kept: the same folder the Probe MCP server uses."""
    return Path.home() / '.trustabl-probe' / f'v{version}'


def _fetch(url: str, dest: Path) -> None:
    with urllib.request.urlopen(url, timeout=120) as response, dest.open('wb') as out:
        shutil.copyfileobj(response, out)


def _expected_sha256(version: str, asset: str) -> str:
    """Read this asset's digest out of the release's `checksums.txt`."""
    with urllib.request.urlopen(f'{RELEASE_URL}/v{version}/checksums.txt', timeout=60) as response:
        text = response.read().decode('utf-8')
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip('*') == asset:
            return parts[0]
    raise RuntimeError(f'{asset} is not listed in checksums.txt for v{version}')


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()


def ensure_binary(version: str) -> Path:
    """Return a path to Probe, downloading and verifying it if needed.

    Nothing is executed before the archive's SHA-256 matches the digest published
    in the release's `checksums.txt`. A mismatch deletes the download and raises.
    `version` is `'latest'` or an exact release; the cache is keyed by the
    resolved release, so a new release is downloaded once and then reused.
    """
    version = resolve_version(version)
    asset, binary_name = platform_asset(version)
    target = cache_dir(version) / binary_name
    if target.exists():
        return target

    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp) / asset
        _fetch(f'{RELEASE_URL}/v{version}/{asset}', archive)

        expected = _expected_sha256(version, asset)
        actual = _sha256(archive)
        if actual != expected:
            archive.unlink(missing_ok=True)
            raise RuntimeError(
                f'Checksum mismatch for {asset}: expected {expected}, got {actual}. '
                'The download was discarded and nothing was executed.'
            )

        if asset.endswith('.zip'):
            with zipfile.ZipFile(archive) as zf:
                zf.extract(binary_name, target.parent)
        else:
            with tarfile.open(archive) as tf:
                member = tf.getmember(binary_name)
                tf.extract(member, target.parent)

    target.chmod(target.stat().st_mode | 0o755)
    return target
