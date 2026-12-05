"""The server's own key files (evidence Ed25519 and SLH-DSA keys, the secrets-at-rest key) are read only when they are
regular files of this server's own that nobody else can read or write, never through a link (ship review, 0.17.0)."""

import os

import pytest

from nimstead import evidence, keys, sso

LOADERS = {"ed25519": (lambda: evidence.signing_key(), "KEY_FILE", evidence),
           "slh-dsa": (lambda: evidence.slh_key(), "SLH_KEY_FILE", evidence),
           "secret": (lambda: sso._fernet(), "SECRET_KEY_FILE", sso)}
posix = pytest.mark.skipif(os.name == "nt", reason="POSIX owners and modes")


@pytest.fixture(autouse=True)
def _keys_in_tmp(tmp_path, monkeypatch):
    """Each test makes its own keys, never in the working directory."""
    for _, attr, mod in LOADERS.values():
        monkeypatch.setattr(mod, attr, tmp_path / attr.lower())


def path_of(name):
    _, attr, mod = LOADERS[name]
    return getattr(mod, attr)


@pytest.mark.parametrize("name", LOADERS)
def test_a_key_the_server_made_is_read_back(name):
    load = LOADERS[name][0]
    load()
    assert load() is not None
    if os.name != "nt":
        assert path_of(name).stat().st_mode & 0o777 == 0o600


@posix
@pytest.mark.parametrize("name", LOADERS)
def test_a_key_file_others_can_read_is_refused(name):
    load = LOADERS[name][0]
    load()
    path_of(name).chmod(0o640)
    with pytest.raises(keys.KeyError_, match="chmod 600"):
        load()


@posix
@pytest.mark.parametrize("name", LOADERS)
def test_a_key_file_of_another_user_is_refused(name, monkeypatch):
    load = LOADERS[name][0]
    load()
    monkeypatch.setattr(os, "geteuid", lambda: os.stat(path_of(name)).st_uid + 1)
    with pytest.raises(keys.KeyError_, match="belongs to"):
        load()


@pytest.mark.parametrize("name", LOADERS)
def test_a_key_file_that_is_a_link_is_refused(name, tmp_path, monkeypatch):
    load, attr, mod = LOADERS[name]
    real = tmp_path / "elsewhere" / "key"
    real.parent.mkdir()
    monkeypatch.setattr(mod, attr, real)
    load()  # a good key, made where the link will point
    link = tmp_path / "link"
    try:
        link.symlink_to(real)
    except OSError:
        pytest.skip("symlinks need a privilege here")
    monkeypatch.setattr(mod, attr, link)
    with pytest.raises(keys.KeyError_, match="link"):
        load()


@pytest.mark.parametrize("name", LOADERS)
def test_a_key_path_that_is_a_folder_is_refused(name, monkeypatch, tmp_path):
    _, attr, mod = LOADERS[name]
    (tmp_path / "dir").mkdir()
    monkeypatch.setattr(mod, attr, tmp_path / "dir")
    with pytest.raises(keys.KeyError_, match="not a regular file"):
        LOADERS[name][0]()
