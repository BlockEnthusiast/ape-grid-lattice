"""
Tests for the GridAccountAlias Click parameter type.
"""

from unittest.mock import MagicMock, patch

import click
import pytest

from ape_grid.choices import GridAccountAlias


def test_grid_account_alias_resolves_grid_account():
    from ape_grid.accounts import GridAccount

    fake = MagicMock(spec=GridAccount)
    fake.alias = "my-acct"

    alias_type = GridAccountAlias()
    with patch.object(alias_type.__class__.__bases__[0], "convert", return_value=fake):
        result = alias_type.convert("my-acct", None, None)
        assert result is fake


def test_grid_account_alias_rejects_non_grid_account():
    not_a_grid_account = MagicMock()  # not a GridAccount instance

    alias_type = GridAccountAlias()
    with patch.object(
        alias_type.__class__.__bases__[0], "convert", return_value=not_a_grid_account
    ):
        with pytest.raises(click.UsageError, match="not a Grid account"):
            alias_type.convert("not-grid", None, None)


def test_grid_account_alias_passes_through_none():
    alias_type = GridAccountAlias()
    with patch.object(alias_type.__class__.__bases__[0], "convert", return_value=None):
        assert alias_type.convert("missing", None, None) is None
