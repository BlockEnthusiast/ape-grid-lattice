from ape import plugins
from ape.api import PluginConfig

from ape_grid.utils import DEFAULT_ETHEREUM_HD_PATH


class GridConfig(PluginConfig):
    """Plugin configuration surfaced via `ape-config.yaml`:

        grid:
          hd_path: "m/44'/60'/0'/0/{x}"
    """

    hd_path: str = DEFAULT_ETHEREUM_HD_PATH


@plugins.register(plugins.Config)
def config_class():
    return GridConfig


@plugins.register(plugins.AccountPlugin)
def account_types():
    from ape_grid.accounts import AccountContainer, GridAccount

    return AccountContainer, GridAccount


def __getattr__(name: str):
    if name in ("AccountContainer", "GridAccount"):
        import ape_grid.accounts as accounts_module

        return getattr(accounts_module, name)

    raise AttributeError(name)


__all__ = ["AccountContainer", "GridAccount", "GridConfig"]
