"""Interactive terminal menu built on Rich."""

from __future__ import annotations

from pathlib import Path

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.prompt import Confirm, Prompt

from . import crypto, signature
from .errors import Key_Not_Found_Error, Signet_Error
from .keystore import Signet_Store
from .presentation import print_key_summary, print_key_table, print_verify_result

MENU_ITEMS = (
    ("1", "Generate a signing key"),
    ("2", "List keys and trust status"),
    ("3", "Sign a file"),
    ("4", "Verify a signature"),
    ("5", "Import a public key"),
    ("6", "Trust a key"),
    ("7", "Exit"),
)


def _header(console: Console) -> None:
    console.print("[bold cyan]SIGNET[/bold cyan]")
    console.print("Document signing and verification.")
    console.print("[dim]Type a number and press Enter. Ctrl+C exits.[/dim]")
    console.print()


def _menu(console: Console) -> None:
    for key, label in MENU_ITEMS:
        console.print(f"  [bold cyan]{key}[/bold cyan]  {label}")


def _pause(console: Console) -> None:
    Prompt.ask("Press Enter to continue", default="")


def _clean_path(raw: str) -> Path:
    return Path(raw.strip().strip("\"'")).expanduser()


def _generate_key(console: Console, store: Signet_Store) -> None:
    name = Prompt.ask("Key name")
    algorithm = Prompt.ask(
        "Algorithm", choices=["ed25519", "rsa"], default="ed25519"
    )
    rsa_bits = crypto.DEFAULT_RSA_BITS
    if algorithm == "rsa":
        rsa_bits = int(
            Prompt.ask("RSA key size", choices=["2048", "3072", "4096"], default="3072")
        )

    passphrase: bytes | None = None
    if Confirm.ask("Protect the private key with a passphrase?", default=True):
        first = Prompt.ask("Passphrase", password=True)
        if not first:
            raise Signet_Error(
                "A passphrase is required here. Answer no to store an "
                "unencrypted demo key."
            )
        second = Prompt.ask("Confirm passphrase", password=True)
        if first != second:
            raise Signet_Error("Passphrases do not match. Try again.")
        passphrase = first.encode()

    resolved_algorithm = (
        crypto.ALGORITHM_RSA_PSS_SHA256
        if algorithm == "rsa"
        else crypto.ALGORITHM_ED25519
    )

    if algorithm == "rsa":
        with console.status("Generating RSA key...", spinner="dots"):
            metadata = store.generate_key(
                name, resolved_algorithm, passphrase, rsa_bits
            )
    else:
        metadata = store.generate_key(
            name, resolved_algorithm, passphrase, rsa_bits
        )

    console.print("[green]Key generated.[/green]")
    console.print()
    print_key_summary(console, metadata)
    console.print(
        f"public key  {escape(str(store.public_key_path(metadata.key_id)))}"
    )


def _list_keys(console: Console, store: Signet_Store) -> None:
    print_key_table(
        console,
        store.list_keys(),
        lambda metadata: store.is_trusted(metadata.key_id, metadata.fingerprint),
    )


def _sign_file(console: Console, store: Signet_Store) -> None:
    signing_keys = [key for key in store.list_keys() if key.has_private]
    if not signing_keys:
        console.print("No private keys yet. Generate a keypair first.")
        return

    print_key_table(
        console,
        signing_keys,
        lambda metadata: store.is_trusted(metadata.key_id, metadata.fingerprint),
    )

    token = Prompt.ask("Key id or name")
    metadata = store.get_key(token)

    file_path = _clean_path(Prompt.ask("File to sign"))
    if not file_path.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")

    signer = Prompt.ask("Signer label", default=metadata.name)

    passphrase: bytes | None = None
    if metadata.private_encrypted:
        passphrase = Prompt.ask("Key passphrase", password=True).encode()

    private_key = store.load_private_key(metadata.key_id, passphrase)
    with console.status("Signing file...", spinner="dots"):
        record, output_path = signature.create_signature(
            file_path,
            private_key,
            metadata.algorithm,
            metadata.key_id,
            signer,
        )
    console.print(
        f"[green]Signed[/green] {escape(file_path.name)} as "
        f"{escape(signer)}."
    )
    console.print(f"Signature  {escape(str(output_path))}")
    console.print(f"SHA-256    {record['sha256']}")


def _verify_file(console: Console, store: Signet_Store) -> None:
    file_path = _clean_path(Prompt.ask("File to verify"))
    default_sig = str(file_path.with_name(file_path.name + ".sig"))
    signature_path = _clean_path(
        Prompt.ask("Signature file", default=default_sig)
    )

    record = signature.load_signature(signature_path)
    trusted: bool | None = None

    try:
        metadata = store.get_key(record["key_id"])
    except Key_Not_Found_Error:
        console.print(
            "Signer key is not in the keystore. Import the public key, or "
            "enter its path below."
        )
        pem_path = Prompt.ask(
            "Public key PEM path (blank to abort)", default=""
        )
        if not pem_path.strip():
            return
        public_key = crypto.load_public_key(_clean_path(pem_path).read_bytes())
    else:
        public_key = store.load_public_key(metadata.key_id)
        actual_fingerprint = crypto.public_key_fingerprint(public_key)
        trusted = store.is_trusted(metadata.key_id, actual_fingerprint)

    with console.status("Verifying file...", spinner="dots"):
        result = signature.verify_record(file_path, record, public_key, trusted)
    print_verify_result(console, result)


def _import_key(console: Console, store: Signet_Store) -> None:
    pem_path = _clean_path(Prompt.ask("Public key PEM path"))
    name = Prompt.ask("Local key name (blank for automatic)", default="")
    metadata = store.import_public_key(
        pem_path.read_bytes(), name or None
    )
    console.print("[green]Public key imported.[/green]")
    console.print()
    print_key_summary(console, metadata)


def _trust_key(console: Console, store: Signet_Store) -> None:
    print_key_table(
        console,
        store.list_keys(),
        lambda metadata: store.is_trusted(metadata.key_id, metadata.fingerprint),
    )
    token = Prompt.ask("Key id or name to trust")
    note = Prompt.ask("Trust note (optional)", default="")
    entry = store.trust_key(token, note)
    console.print(
        f"[green]Trusted[/green] {escape(entry['name'])} ({entry['key_id']})"
    )


def run_tui(store: Signet_Store) -> int:
    console = Console()
    actions = {
        "1": _generate_key,
        "2": _list_keys,
        "3": _sign_file,
        "4": _verify_file,
        "5": _import_key,
        "6": _trust_key,
    }

    while True:
        console.clear()
        _header(console)
        _menu(console)
        choice = Prompt.ask("Select", choices=[key for key, _ in MENU_ITEMS], default="7")

        if choice == "7":
            console.print("Goodbye.")
            return 0

        try:
            actions[choice](console, store)
        except (Signet_Error, FileNotFoundError, ValueError) as exc:
            console.print(
                Panel(escape(str(exc)), title="Error", border_style="red")
            )

        _pause(console)
