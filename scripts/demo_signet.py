"""End-to-end Signet demo for presentations.

Run from the project directory:

    python312 scripts/demo_signet.py

The demo creates a throwaway keystore, signs a sample contract, verifies it,
tampers with the contract, and shows the tamper being detected.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from rich.console import Console

from signet import signature
from signet.keystore import Signet_Store
from signet.presentation import print_verify_result

SAMPLE_CONTRACT = """\
Service Agreement

This agreement is made between the Client and the Provider.
The Provider will deliver the described work by the stated date.
Payment is due within fourteen days of delivery.
"""


def main() -> None:
    console = Console()
    console.rule("[bold cyan]Signet end-to-end demo[/bold cyan]")

    with tempfile.TemporaryDirectory(prefix="signet-demo-") as temp_dir:
        workdir = Path(temp_dir)
        home = workdir / "home"
        store = Signet_Store(home)

        console.print("\n[bold]1. Generate an Ed25519 signing key[/bold]")
        metadata = store.generate_key("Demo Signer", passphrase=None)
        console.print(f"   key id      {metadata.key_id}")
        console.print(f"   fingerprint {metadata.fingerprint}")

        console.print("\n[bold]2. Create a document and sign it[/bold]")
        document = workdir / "contract.txt"
        document.write_text(SAMPLE_CONTRACT, encoding="utf-8")
        private_key = store.load_private_key(metadata.key_id)
        record, signature_path = signature.create_signature(
            document,
            private_key,
            metadata.algorithm,
            metadata.key_id,
            "Demo Signer",
        )
        console.print(f"   document    {document.name}")
        console.print(f"   signature   {signature_path.name}")
        console.print(f"   sha256      {record['sha256']}")

        console.print("\n[bold]3. Verify the untouched document[/bold]")
        trust = store.trust_key(metadata.key_id, "added during demo")
        public_key = store.load_public_key(metadata.key_id)
        result = signature.verify_file(
            document,
            signature_path,
            public_key,
            trusted=store.is_trusted(metadata.key_id, metadata.fingerprint),
        )
        print_verify_result(console, result)
        console.print(f"   trust note  {trust['note']}")

        console.print("\n[bold]4. Tamper with one character and verify again[/bold]")
        document.write_text(
            SAMPLE_CONTRACT.replace("fourteen", "fourteen thousand"),
            encoding="utf-8",
        )
        result = signature.verify_file(
            document,
            signature_path,
            public_key,
            trusted=store.is_trusted(metadata.key_id, metadata.fingerprint),
        )
        print_verify_result(console, result)

        console.print("\n[bold]5. Restore the document and verify once more[/bold]")
        document.write_text(SAMPLE_CONTRACT, encoding="utf-8")
        result = signature.verify_file(
            document,
            signature_path,
            public_key,
            trusted=store.is_trusted(metadata.key_id, metadata.fingerprint),
        )
        print_verify_result(console, result)

    console.print("\n[green]Demo complete.[/green]")


if __name__ == "__main__":
    main()
