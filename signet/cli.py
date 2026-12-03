"""Command line entry points for Signet."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

from rich.console import Console
from rich.markup import escape

from . import __version__, crypto, signature
from .errors import Key_Not_Found_Error, Signet_Error
from .keystore import Signet_Store
from .presentation import (
    print_key_summary,
    print_key_table,
    print_verify_result,
    verify_result_to_dict,
)

PASSWORD_ENV_DEFAULT = "SIGNET_PASSPHRASE"
EXIT_OK = 0
EXIT_FAIL = 1
EXIT_ERROR = 2

console = Console()


def _algorithm_from_choice(choice: str) -> str:
    if choice == "rsa":
        return crypto.ALGORITHM_RSA_PSS_SHA256
    return crypto.ALGORITHM_ED25519


def _store(args: argparse.Namespace) -> Signet_Store:
    home = getattr(args, "home", None)
    return Signet_Store(home)


def _resolve_new_passphrase(args: argparse.Namespace) -> bytes | None:
    if getattr(args, "no_password", False):
        return None

    env_name = getattr(args, "password_env", PASSWORD_ENV_DEFAULT)
    env_value = os.environ.get(env_name)
    if env_value is not None:
        return env_value.encode() or None

    first = getpass.getpass("Passphrase (blank to skip): ")
    if not first:
        console.print(
            "[yellow]Private key will be stored without a passphrase.[/yellow]"
        )
        return None

    second = getpass.getpass("Confirm passphrase: ")
    if first != second:
        raise Signet_Error("Passphrases do not match")
    return first.encode()


def _resolve_existing_passphrase(
    args: argparse.Namespace, metadata
) -> bytes | None:
    if not metadata.private_encrypted:
        return None

    env_name = getattr(args, "password_env", PASSWORD_ENV_DEFAULT)
    env_value = os.environ.get(env_name)
    if env_value is not None:
        return env_value.encode()
    return getpass.getpass("Passphrase: ").encode()


def cmd_keygen(args: argparse.Namespace) -> int:
    store = _store(args)
    passphrase = _resolve_new_passphrase(args)
    metadata = store.generate_key(
        args.name,
        _algorithm_from_choice(args.algorithm),
        passphrase,
        args.rsa_bits,
    )
    print_key_summary(console, metadata)
    console.print("Public key file:")
    console.print(
        f"  [cyan]{escape(str(store.public_key_path(metadata.key_id)))}[/cyan]"
    )
    return EXIT_OK


def cmd_keys(args: argparse.Namespace) -> int:
    store = _store(args)
    keys = store.list_keys()
    print_key_table(
        console,
        keys,
        lambda metadata: store.is_trusted(metadata.key_id, metadata.fingerprint),
    )
    return EXIT_OK


def cmd_sign(args: argparse.Namespace) -> int:
    store = _store(args)
    metadata = store.get_key(args.key)
    if not metadata.has_private:
        raise Signet_Error(
            f"Key '{metadata.name}' has no private material and cannot sign"
        )

    passphrase = _resolve_existing_passphrase(args, metadata)
    private_key = store.load_private_key(metadata.key_id, passphrase)
    signer = args.signer or metadata.name

    record, output_path = signature.create_signature(
        Path(args.file),
        private_key,
        metadata.algorithm,
        metadata.key_id,
        signer,
        Path(args.output) if args.output else None,
    )
    console.print(
        f"[green]Signed[/green] {escape(record['file'])} with "
        f"{escape(metadata.name)} ({metadata.key_id})"
    )
    console.print("Signature file:")
    console.print(f"  [cyan]{escape(str(output_path))}[/cyan]")
    return EXIT_OK


def cmd_verify(args: argparse.Namespace) -> int:
    store = _store(args)
    signature_path = Path(args.sig) if args.sig else Path(str(args.file) + ".sig")
    record = signature.load_signature(signature_path)

    trusted: bool | None = None
    if args.pubkey:
        public_key = crypto.load_public_key(Path(args.pubkey).read_bytes())
        expected_id = record.get("key_id")
        actual_id = crypto.key_id_from_fingerprint(
            crypto.public_key_fingerprint(public_key)
        )
        if expected_id and actual_id != expected_id and not args.json:
            console.print(
                f"[yellow]Provided public key id {actual_id} does not match "
                f"the record key id {expected_id}.[/yellow]"
            )
    else:
        try:
            metadata = store.get_key(record["key_id"])
        except Key_Not_Found_Error as exc:
            raise Signet_Error(
                "Signer key is not in the keystore. Import it first or pass "
                "--pubkey with a PEM file."
            ) from exc
        public_key = store.load_public_key(metadata.key_id)
        actual_fingerprint = crypto.public_key_fingerprint(public_key)
        trusted = store.is_trusted(metadata.key_id, actual_fingerprint)

    result = signature.verify_record(
        Path(args.file), record, public_key, trusted
    )

    if args.json:
        print(json.dumps(verify_result_to_dict(result), indent=2))
    else:
        print_verify_result(console, result)

    if args.require_trusted and trusted is not True:
        if not args.json:
            console.print("[red]Signer key is not trusted.[/red]")
        return EXIT_FAIL
    return EXIT_OK if result.status == signature.STATUS_VALID else EXIT_FAIL


def cmd_import(args: argparse.Namespace) -> int:
    store = _store(args)
    pem_data = Path(args.pubkey).read_bytes()
    metadata = store.import_public_key(pem_data, args.name)
    console.print(
        f"[green]Imported[/green] public key {escape(metadata.name)} "
        f"({metadata.key_id})"
    )
    console.print(f"Fingerprint {metadata.fingerprint}")
    return EXIT_OK


def cmd_trust(args: argparse.Namespace) -> int:
    store = _store(args)
    entry = store.trust_key(args.key, args.note or "")
    console.print(
        f"[green]Trusted[/green] {escape(entry['name'])} ({entry['key_id']})"
    )
    console.print(f"Fingerprint {entry['fingerprint']}")
    return EXIT_OK


def cmd_untrust(args: argparse.Namespace) -> int:
    store = _store(args)
    removed = store.untrust_key(args.key)
    if removed:
        console.print(f"[yellow]Removed trust for[/yellow] {escape(args.key)}")
    else:
        console.print(
            f"[yellow]No trust entry found for[/yellow] {escape(args.key)}"
        )
    return EXIT_OK


def cmd_tui(args: argparse.Namespace) -> int:
    from .tui import run_tui

    return run_tui(_store(args))


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--home",
        type=Path,
        default=argparse.SUPPRESS,
        help="Override the Signet home directory",
    )

    parser = argparse.ArgumentParser(
        prog="signet",
        description="Sign and verify documents with local public key cryptography.",
    )
    parser.add_argument(
        "--version", action="version", version=f"signet {__version__}"
    )
    parser.add_argument(
        "--home",
        type=Path,
        default=None,
        help="Override the Signet home directory",
    )
    subparsers = parser.add_subparsers(dest="command")

    keygen = subparsers.add_parser(
        "keygen", parents=[common], help="Generate a new signing keypair"
    )
    keygen.add_argument("--name", required=True, help="Human readable key name")
    keygen.add_argument(
        "--algorithm",
        choices=["ed25519", "rsa"],
        default="ed25519",
        help="Signature algorithm",
    )
    keygen.add_argument(
        "--rsa-bits",
        type=int,
        default=crypto.DEFAULT_RSA_BITS,
        help="RSA key size when --algorithm rsa is used",
    )
    keygen.add_argument(
        "--no-password",
        action="store_true",
        help="Store the private key without a passphrase",
    )
    keygen.add_argument(
        "--password-env",
        default=PASSWORD_ENV_DEFAULT,
        help="Environment variable holding the passphrase",
    )
    keygen.set_defaults(func=cmd_keygen)

    keys = subparsers.add_parser(
        "keys", parents=[common], aliases=["list"], help="List known keys"
    )
    keys.set_defaults(func=cmd_keys)

    sign = subparsers.add_parser(
        "sign", parents=[common], help="Sign a file"
    )
    sign.add_argument("file", help="File to sign")
    sign.add_argument("--key", required=True, help="Key id or key name")
    sign.add_argument("--signer", default=None, help="Signer label")
    sign.add_argument("--output", default=None, help="Signature output path")
    sign.add_argument(
        "--password-env",
        default=PASSWORD_ENV_DEFAULT,
        help="Environment variable holding the passphrase",
    )
    sign.set_defaults(func=cmd_sign)

    verify = subparsers.add_parser(
        "verify", parents=[common], help="Verify a file against a signature"
    )
    verify.add_argument("file", help="File to verify")
    verify.add_argument(
        "--sig", default=None, help="Signature file (default: <file>.sig)"
    )
    verify.add_argument(
        "--pubkey",
        default=None,
        help="Verify with an external public key PEM instead of the keystore",
    )
    verify.add_argument(
        "--require-trusted",
        action="store_true",
        help="Fail unless the signer key is in the trust store",
    )
    verify.add_argument(
        "--json", action="store_true", help="Emit machine readable JSON"
    )
    verify.set_defaults(func=cmd_verify)

    import_key = subparsers.add_parser(
        "import", parents=[common], help="Import a public key PEM"
    )
    import_key.add_argument("pubkey", help="Path to a public key PEM file")
    import_key.add_argument("--name", default=None, help="Local key name")
    import_key.set_defaults(func=cmd_import)

    trust = subparsers.add_parser(
        "trust", parents=[common], help="Mark a key as trusted"
    )
    trust.add_argument("key", help="Key id or key name")
    trust.add_argument("--note", default="", help="Optional trust note")
    trust.set_defaults(func=cmd_trust)

    untrust = subparsers.add_parser(
        "untrust", parents=[common], help="Remove a trust entry"
    )
    untrust.add_argument("key", help="Key id or key name")
    untrust.set_defaults(func=cmd_untrust)

    tui = subparsers.add_parser(
        "tui", parents=[common], help="Open the interactive menu"
    )
    tui.set_defaults(func=cmd_tui)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if not getattr(args, "command", None):
        return cmd_tui(args)

    try:
        return args.func(args)
    except (Signet_Error, FileNotFoundError, ValueError) as exc:
        console.print(f"[red]Error:[/red] {escape(str(exc))}")
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
