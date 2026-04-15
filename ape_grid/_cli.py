from typing import TYPE_CHECKING, cast

import click
from ape.cli.arguments import existing_alias_argument, non_existing_alias_argument
from ape.cli.options import ape_cli_context, skip_confirmation_option

from ape_grid.client import hd_path_to_indices
from ape_grid.utils import DEFAULT_ETHEREUM_HD_PATH

if TYPE_CHECKING:
    from ape_grid.accounts import GridAccount


@click.group(short_help="Manage Grid hardware wallet accounts")
def cli():
    """Commands for managing Grid (Lattice1) hardware wallet accounts."""


def _filter_accounts(acct) -> bool:
    from ape_grid.accounts import GridAccount

    return isinstance(acct, GridAccount)


def _resolve_default_hd_path(cli_ctx) -> str:
    from ape_grid import GridConfig

    try:
        cfg = cast(GridConfig, cli_ctx.config_manager.get_config("grid"))
        return cfg.hd_path
    except Exception:
        return DEFAULT_ETHEREUM_HD_PATH


# ---- pairing ----

@cli.command()
@click.argument("device_id")
@ape_cli_context()
def init(cli_ctx, device_id):
    """Save the 6-character Grid device id (run before `pair`)."""
    from ape_grid.client import save_device_id

    save_device_id(device_id)
    cli_ctx.logger.success(f"Saved device id '{device_id}'.")


@cli.command()
@click.option("--device-id", "device_id", default=None,
              help="Override saved device id.")
@click.option("--secret", "secret", default=None,
              help="Pairing secret (skip to be prompted after device shows it).")
@ape_cli_context()
def pair(cli_ctx, device_id, secret):
    """
    Pair this client with the Grid device.

    Connect handshake happens first; the Lattice then displays an 8-character
    code on-screen. Enter it when prompted (masked input).
    """
    from ape_grid.client import make_lattice, save_device_id

    if device_id:
        save_device_id(device_id)

    lattice = make_lattice(device_id)
    cli_ctx.logger.info("Connecting to device…")
    result = lattice.connect()
    if result.is_paired:
        cli_ctx.logger.success("Already paired with this device.")
        return

    cli_ctx.logger.info(
        "Pairing mode active on the Lattice (60s). "
        "Enter the 8-character code shown on its screen."
    )
    if not secret:
        secret = click.prompt("Pairing secret", hide_input=True).strip()

    lattice.pair(secret)
    cli_ctx.logger.success("Pairing successful.")


# ---- account management ----

@cli.command(name="list")
@ape_cli_context()
def _list(cli_ctx):
    """List your Grid accounts."""
    from ape_grid.accounts import GridAccount

    grid_accounts = list(
        cli_ctx.account_manager.get_accounts_by_type(type_=GridAccount)
    )
    if not grid_accounts:
        cli_ctx.logger.warning("No Grid accounts found.")
        return

    header = f"Found {len(grid_accounts)} Grid account"
    header += "s:" if len(grid_accounts) > 1 else ":"
    click.echo(header)
    for account in grid_accounts:
        click.echo(f"  {account.address} (alias: '{account.alias}') ({account.hdpath})")


@cli.command()
@non_existing_alias_argument()
@click.option(
    "--hd-path",
    "hd_path_template",
    default=None,
    help="HD path template — use {x} as the account index placeholder. "
         "Defaults to the plugin config (`grid.hd_path` in ape-config.yaml) or "
         f"'{DEFAULT_ETHEREUM_HD_PATH}'.",
)
@click.option("--count", default=5, show_default=True,
              help="How many addresses to fetch and choose from.")
@ape_cli_context()
def add(cli_ctx, alias, hd_path_template, count):
    """Add a Grid account."""
    from ape_grid.client import get_dongle
    from ape_grid.hdpath import HDBasePath

    template = hd_path_template or _resolve_default_hd_path(cli_ctx)
    base = HDBasePath(template)
    lattice = get_dongle()

    container = cli_ctx.account_manager.containers["grid"]
    candidates: list[tuple[str, str]] = []
    for i in range(count):
        path = base.get_account_path(i)
        addrs = lattice.get_addresses(hd_path_to_indices(path.path), n=1)
        if not addrs:
            continue
        addr = addrs[0]
        candidates.append((path.path, addr))
        click.echo(f"  [{i}] {addr}  ({path.path})")

    if not candidates:
        cli_ctx.abort("No addresses returned from device.")

    idx = click.prompt("Select account", type=click.IntRange(0, len(candidates) - 1))
    chosen_path, chosen_addr = candidates[idx]
    container.save_account(alias, chosen_addr, chosen_path)
    cli_ctx.logger.success(f"Account '{chosen_addr}' added with alias '{alias}'.")


@cli.command()
@existing_alias_argument(account_type=_filter_accounts)
@ape_cli_context()
def delete(cli_ctx, alias):
    """Remove a Grid account."""
    container = cli_ctx.account_manager.containers["grid"]
    name = alias.alias if hasattr(alias, "alias") else alias
    container.delete_account(name)
    cli_ctx.logger.success(f"Account '{name}' has been removed.")


@cli.command(name="delete-all")
@skip_confirmation_option("Skip confirmation when removing all accounts.")
@ape_cli_context()
def delete_all(cli_ctx, skip_confirmation):
    """Remove all Grid accounts."""
    from ape_grid.accounts import GridAccount

    container = cli_ctx.account_manager.containers["grid"]
    grid_accounts = list(
        cli_ctx.account_manager.get_accounts_by_type(type_=GridAccount)
    )
    if not grid_accounts:
        cli_ctx.logger.warning("No Grid accounts found.")
        return

    if not skip_confirmation and not click.confirm("Remove ALL Grid accounts?"):
        cli_ctx.logger.info("No accounts were removed.")
        return

    for acct in grid_accounts:
        container.delete_account(acct.alias)
        cli_ctx.logger.success(f"Account '{acct.alias}' has been removed.")


# ---- signing ----

@cli.command(name="sign-message")
@existing_alias_argument(account_type=_filter_accounts)
@click.argument("message")
@ape_cli_context()
def sign_message(cli_ctx, alias, message):
    """Sign a message with a Grid account."""
    from eth_account import Account
    from eth_account.messages import encode_defunct

    eip191 = encode_defunct(text=message)
    sig = alias.sign_message(eip191)
    if sig is None:
        cli_ctx.abort("Signing failed or was rejected on the device.")

    sig_bytes = sig.encode_rsv()
    # Verify locally before returning
    signer = Account.recover_message(eip191, signature=sig_bytes)
    if signer.lower() != alias.address.lower():
        cli_ctx.abort(
            f"Signer mismatch: got {signer}, expected {alias.address}."
        )
    click.echo(f"Signature: {sig_bytes.hex()}")


@cli.command(name="verify-message")
@click.argument("message")
@click.argument("signature")
@ape_cli_context()
def verify_message(cli_ctx, message, signature):
    """Recover and display the signer of a message."""
    from eth_account import Account
    from eth_account.messages import encode_defunct

    try:
        signer = Account.recover_message(encode_defunct(text=message), signature=signature)
    except ValueError:
        cli_ctx.abort("Message cannot be verified. Check the signature and try again.")

    alias = (
        cli_ctx.account_manager[signer].alias
        if signer in cli_ctx.account_manager
        else "n/a"
    )
    click.echo(f"Signer: {signer}  (alias: {alias})")
