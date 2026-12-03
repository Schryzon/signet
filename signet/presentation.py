"""Rich console rendering shared by the CLI and the TUI."""

from __future__ import annotations

from typing import Any, Callable

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import signature
from .models import Key_Metadata, Verify_Result

STATUS_STYLE = {
    signature.STATUS_VALID: ("green", "Signature valid"),
    signature.STATUS_FILE_MODIFIED: ("red", "File changed after signing"),
    signature.STATUS_SIGNATURE_INVALID: ("red", "Signature invalid"),
    signature.STATUS_FILE_MISSING: ("red", "Signed file missing"),
    signature.STATUS_INVALID_FORMAT: ("yellow", "Signature record invalid"),
}

STATUS_NEXT_STEP = {
    signature.STATUS_VALID: "The file matches the signed digest.",
    signature.STATUS_FILE_MODIFIED: "Do not rely on this copy. The file changed after it was signed.",
    signature.STATUS_SIGNATURE_INVALID: "The record or key does not match. Check the signer key.",
    signature.STATUS_FILE_MISSING: "Restore the signed file, then verify again.",
    signature.STATUS_INVALID_FORMAT: "The signature file is unreadable or from another format.",
}


def trust_label(trusted: bool | None) -> str:
    if trusted is True:
        return "trusted"
    if trusted is False:
        return "not trusted"
    return "unverified"


def private_label(metadata: Key_Metadata) -> str:
    if not metadata.has_private:
        return "no"
    if metadata.private_encrypted:
        return "yes (encrypted)"
    return "yes (plain)"


def print_key_table(
    console: Console,
    keys: list[Key_Metadata],
    is_trusted: Callable[[Key_Metadata], bool],
) -> None:
    if not keys:
        console.print("No keys yet. Generate a keypair first.")
        return

    table = Table(title="Keys", box=box.SIMPLE, show_lines=False)
    table.add_column("Key id", style="cyan", no_wrap=True)
    table.add_column("Name")
    table.add_column("Algorithm")
    table.add_column("Private")
    table.add_column("Trusted")
    table.add_column("Created", style="dim")

    for metadata in keys:
        table.add_row(
            metadata.key_id,
            Text(metadata.name),
            metadata.algorithm,
            private_label(metadata),
            "yes" if is_trusted(metadata) else "no",
            metadata.created_at,
        )
    console.print(table)


def print_key_summary(console: Console, metadata: Key_Metadata) -> None:
    body = Text()
    body.append(metadata.name, style="bold")
    body.append("\n")
    rows = (
        ("key id", metadata.key_id),
        ("algorithm", metadata.algorithm),
        ("fingerprint", metadata.fingerprint),
        ("created", metadata.created_at),
        ("private", private_label(metadata)),
    )
    for label, value in rows:
        body.append(f"{label:<12}", style="dim")
        body.append(f"{value}\n")
    console.print(body)


def print_verify_result(console: Console, result: Verify_Result) -> None:
    style, title = STATUS_STYLE.get(
        result.status, ("yellow", result.status.replace("_", " ").title())
    )
    record = result.record or {}

    body = Text()
    body.append(result.message)
    next_step = STATUS_NEXT_STEP.get(result.status)
    if next_step and result.status != signature.STATUS_VALID:
        body.append("\n")
        body.append(next_step, style="dim")
    body.append("\n\n")
    if record:
        body.append(f"signer      {record.get('signer', '-')}\n")
        body.append(f"key id      {record.get('key_id', '-')}\n")
        body.append(f"algorithm   {record.get('algorithm', '-')}\n")
        body.append(f"file        {record.get('file', '-')}\n")
        body.append(f"sha256      {record.get('sha256', '-')}\n")
        body.append(f"created     {record.get('created_at', '-')}\n")
    body.append(f"trust       {trust_label(result.trusted)}")

    console.print(Panel(body, title=title, border_style=style))


def verify_result_to_dict(result: Verify_Result) -> dict[str, Any]:
    record = result.record or {}
    return {
        "status": result.status,
        "valid": result.status == signature.STATUS_VALID,
        "message": result.message,
        "trusted": result.trusted,
        "signer": record.get("signer"),
        "key_id": record.get("key_id"),
        "algorithm": record.get("algorithm"),
        "file": record.get("file"),
        "file_size": record.get("file_size"),
        "sha256": record.get("sha256"),
        "created_at": record.get("created_at"),
    }
