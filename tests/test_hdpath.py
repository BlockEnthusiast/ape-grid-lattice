import pytest

from ape_grid.hdpath import HDAccountPath, HDBasePath, HDPath


def test_hdpath_requires_m_prefix():
    with pytest.raises(ValueError):
        HDPath("44'/60'/0'/0/0")


def test_hdpath_strips_trailing_slash():
    assert str(HDPath("m/44'/60'/0'/0/0/")) == "m/44'/60'/0'/0/0"


def test_hd_account_path_as_bytes_length():
    path = HDAccountPath("m/44'/60'/0'/0/0")
    data = path.as_bytes()
    # 1 byte depth + 5 * 4 bytes indices
    assert len(data) == 1 + 5 * 4
    assert data[0] == 5


def test_hd_base_path_default():
    base = HDBasePath()
    assert base.get_account_path(3).path == "m/44'/60'/3'/0/0"


def test_hd_base_path_custom():
    base = HDBasePath("m/44'/60'/0'/0/{x}")
    assert base.get_account_path(7).path == "m/44'/60'/0'/0/7"


def test_hd_base_path_requires_placeholder():
    with pytest.raises(ValueError):
        HDBasePath("m/44'/60'/0'/0/0")
