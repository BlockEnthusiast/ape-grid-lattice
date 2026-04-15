from typing import TYPE_CHECKING, Optional

import click
import rich

from ape_grid.choices import (
    existing_alias_argument,
    non_existing_alias_argument,
)

if TYPE_CHECKING:
    from ape_grid.accounts import GridAccount


@click.group(short_help="Manage Grid hardware wallet accounts")
def cli():
    """Commands for managing Grid (Lattice1) hardware wallet accounts."""


# ---- helpers ----

def _get_grid_accounts() -> list["GridAccount"]:
    from ape.utils.basemodel import ManagerAccessMixin

    from ape_grid.accounts import GridAccount

    return [a for a in ManagerAccessMixin.account_manager if isinstance(a, GridAccount)]


def _get_container():
    from ape.utils.basemodel import ManagerAccessMixin

    return ManagerAccessMixin.account_manager.containers["grid"]


from ape_grid.client import hd_path_to_indices


# ---- pairing ----

@cli.command(short_help="Save a Grid device id (run before pair)")
@click.argument("device_id")
def init(device_id):
    from ape_grid.client import save_device_id

    save_device_id(device_id)
    rich.print(f"Saved device id [bold]{device_id}[/bold].")


@cli.command(short_help="Pair this client with the Grid device")
@click.option("--device-id", "device_id", default=None,
              help="Override saved device id.")
@click.option("--secret", "secret", default=None,
              help="Pairing secret (skip to be prompted after the device shows it).")
def pair(device_id, secret):
    """
    Run after `ape grid init <device_id>`. The Lattice will display an
    8-character pairing code only AFTER the connect handshake — this command
    does the connect first, then prompts for the code.
    """
    from ape_grid.client import make_lattice, save_device_id

    if device_id:
        save_device_id(device_id)

    lattice = make_lattice(device_id)
    rich.print("Connecting to device…")
    result = lattice.connect()
    if result.is_paired:
        rich.print("Already paired with this device.")
        return

    rich.print(
        "[bold]Pairing mode active on the Lattice (60s).[/bold] "
        "Enter the 8-character code shown on its screen."
    )
    if not secret:
        secret = click.prompt("Pairing secret", hide_input=True).strip()

    lattice.pair(secret)
    rich.print("[bold green]Pairing successful.[/bold green]")


# ---- account management ----

@cli.command(name="list", short_help="List your Grid accounts")
def _list():
    accounts = _get_grid_accounts()
    if not accounts:
        rich.print("No Grid accounts found.")
        return
    for account in accounts:
        rich.print(f"{account.alias} - {account.address} ({account.hdpath})")


@cli.command(short_help="Add a Grid account")
@non_existing_alias_argument()
@click.option(
    "--hd-path",
    "hd_path_template",
    default="m/44'/60'/0'/0/{x}",
    show_default=True,
    help="HD path template — use {x} as the account index placeholder.",
)
@click.option("--count", default=5, show_default=True,
              help="How many addresses to fetch and choose from.")
def add(alias, hd_path_template, count):
    from ape_grid.client import get_dongle
    from ape_grid.hdpath import HDBasePath

    container = _get_container()
    base = HDBasePath(hd_path_template)
    lattice = get_dongle()

    candidates: list[tuple[str, str]] = []
    for i in range(count):
        path = base.get_account_path(i)
        addrs = lattice.get_addresses(hd_path_to_indices(path.path), n=1)
        if not addrs:
            continue
        addr = addrs[0]
        candidates.append((path.path, addr))
        rich.print(f"  [{i}] {addr}  ({path.path})")

    if not candidates:
        raise click.ClickException("No addresses returned from device.")

    idx = click.prompt("Select account", type=click.IntRange(0, len(candidates) - 1))
    chosen_path, chosen_addr = candidates[idx]
    container.save_account(alias, chosen_addr, chosen_path)
    rich.print(f"Added Grid account [bold]{alias}[/bold] ({chosen_addr}).")


@cli.command(short_help="Delete a Grid account")
@existing_alias_argument()
def delete(alias):
    # `alias` here is a resolved GridAccount; container deletion is by name.
    name = alias.alias
    _get_container().delete_account(name)
    rich.print(f"Deleted Grid account '{name}'.")


@cli.command(name="delete-all", short_help="Delete all Grid accounts")
@click.confirmation_option(prompt="Delete ALL Grid accounts?")
def delete_all():
    container = _get_container()
    for alias in list(container.aliases):
        container.delete_account(alias)
    rich.print("Deleted all Grid accounts.")


# ---- signing ----

@cli.command(name="sign-message", short_help="Sign a message with a Grid account")
@existing_alias_argument()
@click.argument("message")
def sign_message(alias, message):
    sig = alias.sign_message(message)
    if sig is None:
        raise click.ClickException("Signing failed or was rejected on the device.")
    rich.print(f"Signature: {sig.encode_rsv().hex()}")


@cli.command(name="verify-message", short_help="Verify a signed message")
@click.argument("message")
@click.argument("signature")
def verify_message(message, signature):
    from eth_account import Account
    from eth_account.messages import encode_defunct

    signer = Account.recover_message(encode_defunct(text=message), signature=signature)
    rich.print(f"Signer: {signer}")
