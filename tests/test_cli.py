from __future__ import annotations

from signet.cli import main
from signet.tui import _clean_path


def test_cli_end_to_end(tmp_path, monkeypatch):
    assert _clean_path('  "note.txt"  ').name == "note.txt"
    monkeypatch.setenv("SIGNET_PASSPHRASE", "secret")
    home = tmp_path / "home"

    assert main(["keygen", "--home", str(home), "--name", "Alice"]) == 0

    document = tmp_path / "note.txt"
    document.write_bytes(b"hello world")

    assert (
        main(["sign", str(document), "--key", "Alice", "--home", str(home)])
        == 0
    )
    assert (tmp_path / "note.txt.sig").exists()

    assert main(["verify", str(document), "--home", str(home), "--json"]) == 0

    document.write_bytes(b"hello WORLD")
    assert main(["verify", str(document), "--home", str(home), "--json"]) == 1

    document.write_bytes(b"hello world")
    assert main(["trust", "Alice", "--home", str(home)]) == 0
    assert (
        main(
            [
                "verify",
                str(document),
                "--home",
                str(home),
                "--require-trusted",
                "--json",
            ]
        )
        == 0
    )

    assert main(["untrust", "Alice", "--home", str(home)]) == 0
    assert (
        main(
            [
                "verify",
                str(document),
                "--home",
                str(home),
                "--require-trusted",
                "--json",
            ]
        )
        == 1
    )
