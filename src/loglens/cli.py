"""Antarmuka command-line (PRD bagian 6.6).

Exit code: 0 = selesai, 1 = ada temuan >= --fail-on, 2 = salah pakai/konfigurasi.
"""

from __future__ import annotations

import glob
import importlib.util
import subprocess
import sys
from pathlib import Path
from typing import Annotated, NoReturn

import typer

from loglens import __version__
from loglens.allowlist import Allowlist, AllowlistError
from loglens.engine import RuleError, load_rules
from loglens.models import Severity
from loglens.pipeline import AnalysisError, AnalyzeConfig, analyze
from loglens.reporting import FORMATS, render_console, write_reports
from loglens.sample_gen import SCENARIOS, write_sample

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="loglens: deteksi brute force dan anomali dari log SSH, web, dan Windows.",
    pretty_exceptions_show_locals=False,
)
rules_app = typer.Typer(no_args_is_help=True, help="Kelola aturan deteksi.")
app.add_typer(rules_app, name="rules")


def _fail(message: str) -> NoReturn:
    typer.secho(f"Error: {message}", fg=typer.colors.RED, err=True)
    raise typer.Exit(2)


def _expand(patterns: list[str]) -> list[Path]:
    """Perluas wildcard sendiri karena PowerShell/CMD tidak melakukannya."""
    paths: list[Path] = []
    for pattern in patterns:
        if Path(pattern).is_file():
            paths.append(Path(pattern))
            continue
        matches = sorted(p for p in map(Path, glob.glob(pattern, recursive=True)) if p.is_file())
        if not matches:
            _fail(f"file tidak ditemukan: {pattern}")
        paths.extend(matches)
    # Hilangkan duplikat agar file yang sama tidak dihitung dua kali.
    return list({p.resolve(): p for p in paths}.values())


def _severity(value: str, option: str) -> Severity:
    try:
        return Severity.parse(value)
    except ValueError as exc:
        _fail(f"{option}: {exc}")


@app.command("analyze")
def analyze_command(
    files: Annotated[list[str], typer.Argument(help="File log (boleh wildcard dan .gz).")],
    log_type: Annotated[str, typer.Option("--type", help="auto | ssh | nginx | winevent")] = "auto",
    year: Annotated[
        int | None, typer.Option(help="Tahun baris pertama untuk syslog tanpa tahun.")
    ] = None,
    tz: Annotated[str, typer.Option(help="Zona waktu log, mis. Asia/Jakarta.")] = "UTC",
    dayfirst: Annotated[
        bool | None,
        typer.Option("--dayfirst/--monthfirst", help="Urutan tanggal CSV Windows."),
    ] = None,
    out: Annotated[Path | None, typer.Option(help="Folder untuk menyimpan laporan.")] = None,
    formats: Annotated[
        str, typer.Option("--format", help="Daftar dipisah koma: md,json,html,csv")
    ] = "md,json,html",
    rules: Annotated[Path | None, typer.Option(help="Folder aturan kustom.")] = None,
    allowlist: Annotated[Path | None, typer.Option(help="File allowlist YAML.")] = None,
    min_severity: Annotated[str, typer.Option(help="low | medium | high | critical")] = "low",
    fail_on: Annotated[
        str | None, typer.Option(help="Exit code 1 jika ada temuan >= severity ini.")
    ] = None,
) -> None:
    """Analisis satu atau beberapa file log."""
    selected = [f.strip().lower() for f in formats.split(",") if f.strip()]
    unknown = [f for f in selected if f not in FORMATS]
    if unknown:
        _fail(f"format tidak dikenal: {', '.join(unknown)} (pilihan: {', '.join(FORMATS)})")
    threshold = _severity(fail_on, "--fail-on") if fail_on else None
    minimum = _severity(min_severity, "--min-severity")

    try:
        config = AnalyzeConfig(
            log_type=log_type,
            year=year,
            tz=tz,
            dayfirst=dayfirst,
            rules_dir=rules,
            allowlist=Allowlist.from_file(allowlist) if allowlist else None,
        )
        result = analyze(_expand(files), config)
    except (AnalysisError, AllowlistError) as exc:
        _fail(str(exc))

    # --fail-on dinilai dari SEMUA temuan; --min-severity hanya menyaring laporan.
    should_fail = threshold is not None and any(f.severity >= threshold for f in result.findings)
    result.findings = [f for f in result.findings if f.severity >= minimum]

    text = render_console(result)
    # Terminal Windows lama bukan UTF-8; ganti karakter yang tidak bisa dicetak.
    encoding = sys.stdout.encoding or "utf-8"
    typer.echo(text.encode(encoding, errors="replace").decode(encoding))

    if out:
        try:
            written = write_reports(result, out, selected)
        except OSError as exc:
            _fail(f"gagal menulis laporan: {exc}")
        typer.echo("")
        for path in written:
            typer.echo(f"Ditulis: {path}")

    if should_fail:
        raise typer.Exit(1)


@rules_app.command("validate")
def rules_validate(
    directory: Annotated[Path | None, typer.Argument(help="Folder aturan.")] = None,
    rules: Annotated[
        Path | None, typer.Option("--rules", help="Folder aturan (sama dengan argumen).")
    ] = None,
) -> None:
    """Periksa sintaks dan skema semua file aturan."""
    try:
        loaded = load_rules(rules or directory)
    except RuleError as exc:
        _fail(str(exc))
    typer.secho(f"OK: {len(loaded)} aturan valid.", fg=typer.colors.GREEN)


@rules_app.command("list")
def rules_list(
    directory: Annotated[Path | None, typer.Argument(help="Folder aturan.")] = None,
    rules: Annotated[
        Path | None, typer.Option("--rules", help="Folder aturan (sama dengan argumen).")
    ] = None,
) -> None:
    """Tampilkan daftar aturan."""
    try:
        loaded = load_rules(rules or directory)
    except RuleError as exc:
        _fail(str(exc))
    for rule in loaded:
        state = "" if rule.enabled else " (nonaktif)"
        typer.echo(
            f"{rule.id}  {rule.severity:<8}  {rule.type:<10}  {rule.title}{state}  "
            f"[{', '.join(rule.mitre)}]"
        )


@app.command("generate-sample")
def generate_sample(
    scenario: Annotated[str, typer.Option(help=f"{' | '.join(SCENARIOS)} | all")] = "all",
    out: Annotated[Path, typer.Option(help="Folder tujuan.")] = Path("data/sample"),
    seed: Annotated[int, typer.Option(help="Seed angka acak.")] = 42,
) -> None:
    """Buat log sintetis untuk demo dan pengujian."""
    names = list(SCENARIOS) if scenario == "all" else [scenario]
    try:
        for name in names:
            for path in write_sample(name, out, seed):
                typer.echo(f"Ditulis: {path}")
    except (ValueError, OSError) as exc:
        _fail(str(exc))


@app.command("dashboard")
def dashboard(
    port: Annotated[int, typer.Option(help="Port lokal.")] = 8501,
    host: Annotated[str, typer.Option(help="Alamat bind. Biarkan 127.0.0.1.")] = "127.0.0.1",
    browser: Annotated[bool, typer.Option(help="Buka browser otomatis.")] = True,
) -> None:
    """Jalankan dashboard web (Streamlit) secara lokal."""
    if importlib.util.find_spec("streamlit") is None:
        _fail('dependensi dashboard belum terpasang. Jalankan: pip install -e ".[dashboard]"')
    if host not in ("127.0.0.1", "localhost", "::1"):
        typer.secho(
            "PERINGATAN: dashboard tidak punya autentikasi. Siapa pun di jaringan bisa "
            "mengaksesnya.",
            fg=typer.colors.YELLOW,
            err=True,
        )
    script = Path(__file__).parent / "dashboard" / "app.py"
    command = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        str(script),
        f"--server.port={port}",
        f"--server.address={host}",
        f"--server.headless={'false' if browser else 'true'}",
        "--server.maxUploadSize=200",
        # Tanpa ini, Streamlit bisa berhenti meminta alamat email saat pertama dijalankan.
        "--server.showEmailPrompt=false",
        "--browser.gatherUsageStats=false",
        "--client.toolbarMode=minimal",
    ]
    raise typer.Exit(subprocess.call(command))


def _version(value: bool) -> None:
    if value:
        typer.echo(f"loglens {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool, typer.Option("--version", callback=_version, is_eager=True, help="Tampilkan versi.")
    ] = False,
) -> None:
    pass


if __name__ == "__main__":
    app()
