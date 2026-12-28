"""Sidebar, cache analisis, dan penyimpanan hasil di session_state."""

from __future__ import annotations

import json
from typing import Any

import streamlit as st

from loglens.allowlist import Allowlist, AllowlistError
from loglens.pipeline import (
    AnalysisError,
    AnalysisResult,
    AnalyzeConfig,
    analyze,
    configured_rules,
)
from loglens.readers import LogSource
from loglens.reporting import build_report
from loglens.sample_gen import SCENARIOS, generate

MAX_UPLOAD_MB = 200
MAX_DECOMPRESSED_MB = 500
SAMPLE_YEAR = 2026  # dataset contoh dibuat untuk tahun ini
TIMEZONES = [
    "UTC",
    "Asia/Jakarta",
    "Asia/Makassar",
    "Asia/Jayapura",
    "Asia/Singapore",
    "Asia/Tokyo",
    "Europe/London",
    "America/New_York",
]

FileList = tuple[tuple[str, bytes], ...]


# FR-40: cache berdasarkan isi file + konfigurasi. `persist` tidak diaktifkan,
# jadi cache hanya ada di memori.
@st.cache_data(show_spinner=False, max_entries=3)
def run_analysis(files: FileList, settings: str) -> AnalysisResult:
    options = json.loads(settings)
    allowlist = options.pop("allowlist")
    config = AnalyzeConfig(
        log_type=options["log_type"],
        year=options["year"],
        tz=options["tz"],
        dayfirst=options["dayfirst"],
        disabled_rules=frozenset(options["disabled_rules"]),
        overrides=options["overrides"],
        allowlist=Allowlist.from_yaml(allowlist) if allowlist.strip() else None,
        keep_events=True,
        max_decompressed_bytes=MAX_DECOMPRESSED_MB * 1024 * 1024,
    )
    bar = st.progress(0.0, text="Membaca log…")

    def on_progress(fraction: float, _name: str) -> None:
        value = min(max(fraction, 0.0), 1.0)
        bar.progress(value, text=f"Memproses log… {value:.0%}")

    result = analyze(
        [LogSource.from_bytes(name, data) for name, data in files], config, progress=on_progress
    )
    bar.empty()
    return result


@st.cache_data(show_spinner=False)
def default_rules() -> list[dict[str, Any]]:
    rules = []
    for rule in configured_rules(AnalyzeConfig()):
        threshold = getattr(rule, "threshold", None)
        if rule.type == "sequence":
            threshold = rule.first.threshold
        rules.append(
            {
                "id": rule.id,
                "title": rule.title,
                "threshold": threshold,
                "window": rule.window,
                "enabled": rule.enabled,
                "minimum": 2 if rule.type == "distinct" else 1,
            }
        )
    return rules


def _rule_settings() -> tuple[list[str], dict[str, dict[str, Any]]]:
    disabled: list[str] = []
    overrides: dict[str, dict[str, Any]] = {}
    with st.expander("Aturan dan ambang"):
        for rule in default_rules():
            rule_id = rule["id"]
            enabled = st.checkbox(
                f"{rule_id} {rule['title']}", value=rule["enabled"], key=f"on_{rule_id}"
            )
            if not enabled:
                disabled.append(rule_id)
                continue
            left, right = st.columns(2)
            changes: dict[str, Any] = {}
            if rule["threshold"] is not None:
                threshold = left.number_input(
                    "Ambang",
                    min_value=rule["minimum"],
                    value=rule["threshold"],
                    key=f"threshold_{rule_id}",
                )
                if threshold != rule["threshold"]:
                    changes["threshold"] = int(threshold)
            window = right.text_input("Jendela", value=rule["window"], key=f"window_{rule_id}")
            if window.strip() != rule["window"]:
                changes["window"] = window.strip()
            if changes:
                overrides[rule_id] = changes
    return disabled, overrides


def _use_uploads() -> None:
    st.session_state["source"] = "upload"


def _collect_files() -> FileList:
    if st.session_state.get("source") == "sample":
        return tuple(generate(st.session_state["scenario_used"]).items())
    uploads = st.session_state.get("uploads") or []
    return tuple((u.name, u.getvalue()) for u in uploads)


def _analyze_and_store(settings: dict[str, Any]) -> None:
    files = _collect_files()
    if not files:
        st.sidebar.error("Unggah file dulu, atau pakai dataset contoh.")
        return
    total = sum(len(data) for _, data in files)
    if total > MAX_UPLOAD_MB * 1024 * 1024:
        st.sidebar.error(
            f"Total unggahan {total / 1024 / 1024:.0f} MB melebihi batas {MAX_UPLOAD_MB} MB. "
            "Gunakan CLI untuk file sebesar ini."
        )
        return
    if st.session_state.get("source") == "sample":
        settings = {**settings, "year": settings["year"] or SAMPLE_YEAR}
    try:
        result = run_analysis(files, json.dumps(settings, sort_keys=True))
    except (AnalysisError, AllowlistError) as exc:
        # Pesan bisa memuat nama file, jadi ditampilkan sebagai teks biasa.
        st.error("Analisis gagal.")
        st.code(str(exc), language=None, wrap_lines=True)
        return
    st.session_state["result"] = result
    st.session_state["report"] = build_report(result)
    st.session_state["result_id"] = st.session_state.get("result_id", 0) + 1


def render_sidebar() -> None:
    with st.sidebar:
        st.file_uploader(
            "Unggah file log",
            accept_multiple_files=True,
            key="uploads",
            on_change=_use_uploads,
            help="Contoh: auth.log, access.log, security.csv/.json, boleh .gz. "
            f"Maksimum {MAX_UPLOAD_MB} MB.",
        )
        scenario = st.selectbox(
            "Dataset contoh (sintetis)",
            list(SCENARIOS),
            index=list(SCENARIOS).index("compromise"),
            key="scenario",
        )
        use_sample = st.button("Pakai dataset contoh", key="load_sample", width="stretch")
        st.divider()
        log_type = st.selectbox("Tipe log", ["auto", "ssh", "nginx", "winevent"], key="log_type")
        tz = st.selectbox("Zona waktu log", TIMEZONES, key="tz")
        year = st.number_input(
            "Tahun (0 = otomatis)", min_value=0, max_value=2100, value=0, key="year"
        )
        dayfirst = st.checkbox("Tanggal CSV: hari/bulan/tahun", key="dayfirst")
        disabled, overrides = _rule_settings()
        with st.expander("Allowlist (YAML)"):
            allowlist = st.text_area(
                "IP dan user yang diabaikan",
                key="allowlist",
                placeholder="ips:\n  - 192.0.2.10\nusers:\n  - backup",
                height=140,
            )
        run = st.button(
            "Analisis ulang" if "result" in st.session_state else "Analisis",
            type="primary",
            key="run",
            width="stretch",
        )
        st.caption(
            "Log diproses di memori, tidak disimpan ke disk. Jangan unggah log sensitif ke "
            "instansi yang bisa diakses publik."
        )

    if use_sample:
        st.session_state["source"] = "sample"
        st.session_state["scenario_used"] = scenario
    if use_sample or run:
        had_result = "result" in st.session_state
        _analyze_and_store(
            {
                "log_type": log_type,
                "tz": tz,
                "year": int(year) or None,
                "dayfirst": True if dayfirst else None,
                "disabled_rules": disabled,
                "overrides": overrides,
                "allowlist": allowlist,
            }
        )
        if not had_result and "result" in st.session_state:
            st.rerun()  # agar label tombol menjadi "Analisis ulang"


def require_result() -> tuple[AnalysisResult, dict[str, Any]]:
    """Hentikan halaman dengan petunjuk bila belum ada analisis."""
    if "result" not in st.session_state:
        st.info(
            "Belum ada analisis. Unggah file log di sidebar lalu klik **Analisis**, "
            "atau klik **Pakai dataset contoh**."
        )
        st.stop()
    return st.session_state["result"], st.session_state["report"]
