from ape import plugins


@plugins.register(plugins.AccountPlugin)
def account_types():
    from ape_grid.accounts import AccountContainer, GridAccount

    return AccountContainer, GridAccount


def __getattr__(name: str):
    if name in ("AccountContainer", "GridAccount"):
        import ape_grid.accounts as accounts_module

        return getattr(accounts_module, name)

    raise AttributeError(name)


__all__ = ["AccountContainer", "GridAccount"]
