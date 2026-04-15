"""
Click parameter types for Grid accounts.

Use these in CLI commands instead of `click.argument("alias")` so that the
string is auto-resolved to a `GridAccount` instance and rejected if the
alias doesn't belong to the Grid plugin.
"""

from typing import TYPE_CHECKING, Optional

import click
from ape.cli.choices import Alias

if TYPE_CHECKING:
    from ape_grid.accounts import GridAccount


class GridAccountAlias(Alias):
    """A Click choice that resolves to a `GridAccount` (Grid plugin only)."""

    name = "grid_account_alias"

    def __init__(self):
        # Filter the alias universe to Grid accounts only.
        from ape_grid.accounts import GridAccount

        super().__init__(key=GridAccount)

    def convert(self, value, param, ctx) -> Optional["GridAccount"]:
        from ape_grid.accounts import GridAccount

        account = super().convert(value, param, ctx)
        if account is None:
            return None
        if not isinstance(account, GridAccount):
            self.fail(f"'{value}' is not a Grid account.", param, ctx)
        return account


grid_account_alias = GridAccountAlias()


def existing_alias_argument(**kwargs):
    """`@click.argument` resolving to an existing GridAccount."""
    return click.argument("alias", type=grid_account_alias, **kwargs)


class _NonExistingAlias(click.ParamType):
    """Reject any alias already registered with an account."""

    name = "alias"

    def convert(self, value, param, ctx) -> str:
        from ape.utils.basemodel import ManagerAccessMixin

        existing = {a.alias for a in ManagerAccessMixin.account_manager}
        if value in existing:
            self.fail(f"Account alias '{value}' is already in use.", param, ctx)
        return value


def non_existing_alias_argument(**kwargs):
    """`@click.argument` validating that an alias is NOT yet in use."""
    return click.argument("alias", type=_NonExistingAlias(), **kwargs)
