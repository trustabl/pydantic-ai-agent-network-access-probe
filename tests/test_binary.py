"""Version resolution: 'latest' follows GitHub's latest release, anything else pins."""

import pytest

from pydantic_ai_agent_network_access_probe import _binary


@pytest.fixture(autouse=True)
def _fresh_cache():
    _binary.latest_version.cache_clear()
    yield
    _binary.latest_version.cache_clear()


def test_explicit_version_pins_exactly(monkeypatch):
    monkeypatch.setattr(_binary, '_latest_from_redirect', lambda: pytest.fail('resolved latest for a pin'))
    assert _binary.resolve_version('1.2.3') == '1.2.3'
    assert _binary.resolve_version('v1.2.3') == '1.2.3'


@pytest.mark.parametrize('version', ['latest', ''])
def test_latest_reads_the_redirect(monkeypatch, version):
    monkeypatch.setattr(_binary, '_latest_from_redirect', lambda: 'v9.8.7')
    monkeypatch.setattr(_binary, '_latest_from_api', lambda: pytest.fail('API used despite a redirect'))
    assert _binary.resolve_version(version) == '9.8.7'


def test_latest_falls_back_to_the_api(monkeypatch):
    monkeypatch.setattr(_binary, '_latest_from_redirect', lambda: None)
    monkeypatch.setattr(_binary, '_latest_from_api', lambda: 'v9.8.6')
    assert _binary.resolve_version('latest') == '9.8.6'


def test_unresolvable_latest_fails_closed(monkeypatch):
    monkeypatch.setattr(_binary, '_latest_from_redirect', lambda: None)
    monkeypatch.setattr(_binary, '_latest_from_api', lambda: None)
    with pytest.raises(RuntimeError, match='Could not resolve the latest'):
        _binary.resolve_version('latest')


@pytest.mark.parametrize('version', ['../1.0.0', '1.0/evil', 'a b', '1.0.0?x', 'x:y', '1..2'])
def test_versions_that_would_escape_the_url_are_rejected(version):
    with pytest.raises(RuntimeError, match='Invalid'):
        _binary.resolve_version(version)


def test_the_cache_is_keyed_by_the_resolved_version(monkeypatch, tmp_path):
    monkeypatch.setattr(_binary, '_latest_from_redirect', lambda: 'v9.8.7')
    monkeypatch.setattr(_binary, 'cache_dir', lambda v: tmp_path / v)
    _, binary_name = _binary.platform_asset('9.8.7')
    cached = tmp_path / '9.8.7' / binary_name
    cached.parent.mkdir()
    cached.write_text('')
    assert _binary.ensure_binary('latest') == cached
