import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from ape_grid.accounts import AccountContainer, GridAccount


@pytest.fixture
def data_folder(tmp_path) -> Path:
    return tmp_path


@pytest.fixture
def container(data_folder):
    c = MagicMock(spec=AccountContainer)
    c.data_folder = data_folder
    c.name = "grid"
    return c


def test_save_and_delete_account(data_folder):
    # Use the real class methods against a minimal stub
    class _Stub(AccountContainer):
        @property
        def data_folder(self):
            return data_folder

    stub = _Stub.__new__(_Stub)
    object.__setattr__(stub, "__dict__", {})
    AccountContainer.save_account(stub, "alice", "0xabc", "m/44'/60'/0'/0/0")
    path = data_folder / "alice.json"
    assert path.exists()
    assert json.loads(path.read_text())["hdpath"] == "m/44'/60'/0'/0/0"

    AccountContainer.delete_account(stub, "alice")
    assert not path.exists()


def test_grid_account_alias(tmp_path):
    file = tmp_path / "bob.json"
    file.write_text(json.dumps({"address": "0x0", "hdpath": "m/44'/60'/1'/0/0"}))

    acct = GridAccount.__new__(GridAccount)
    object.__setattr__(acct, "__dict__", {"account_file_path": file})
    assert acct.alias == "bob"
    assert acct.hdpath.path == "m/44'/60'/1'/0/0"


def test_sign_unsupported_type_raises(tmp_path):
    from ape_grid.exceptions import GridSigningError

    file = tmp_path / "carol.json"
    file.write_text(json.dumps({"address": "0x0", "hdpath": "m/44'/60'/0'/0/0"}))
    acct = GridAccount.__new__(GridAccount)
    object.__setattr__(acct, "__dict__", {"account_file_path": file})

    with patch("ape_grid.accounts._echo_object_to_sign"):
        with pytest.raises(GridSigningError):
            acct.sign_message(object())
