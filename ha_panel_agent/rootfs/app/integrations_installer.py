"""Custom integration installer (v0.3.14): GitHub repo -> `custom_components/<domain>` (HACS-like, minimal).

Only github.com repositories, only `custom_components/<domain>/` is extracted (zip-slip safe, size capped).
Gated by `access_integrations` (default off, never inherited from the global level). HA needs a restart afterwards.
"""

from __future__ import annotations

import io
import json
import re
import shutil
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

MAX_ZIP_BYTES = 30 * 1024 * 1024
MAX_UNPACKED_BYTES = 100 * 1024 * 1024
MAX_FILES = 3000
SOURCE_FILE = ".ha_panel_source.json"

_OWNER_RE = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})"
_REPO_RE = r"[A-Za-z0-9._-]{1,100}"
_REPO_FULL = re.compile(rf"^(?:https://github\.com/)?({_OWNER_RE})/({_REPO_RE})(?:\.git)?/?$")
_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$")
_DOMAIN_RE = re.compile(r"^[a-z0-9_]{1,64}$")


class IntegrationInstallError(ValueError):
    pass


def validate_install_params(params: dict[str, Any] | None) -> dict[str, str | None]:
    p = params or {}
    extra = set(p) - {"repo", "ref", "domain"}
    if extra:
        raise IntegrationInstallError(f"Nieznane parametry: {', '.join(sorted(extra))}.")
    repo = p.get("repo")
    if not isinstance(repo, str):
        raise IntegrationInstallError("Podaj repozytorium GitHub (właściciel/repozytorium lub link https://github.com/...).")
    m = _REPO_FULL.match(repo.strip())
    if not m or ".." in repo:
        raise IntegrationInstallError("Dozwolone są tylko repozytoria github.com w formacie właściciel/repozytorium.")
    ref = p.get("ref")
    if ref in (None, ""):
        ref = None
    elif not isinstance(ref, str) or not _REF_RE.match(ref) or ".." in ref or ref.endswith("/"):
        raise IntegrationInstallError("Nieprawidłowa gałąź lub tag.")
    domain = p.get("domain")
    if domain in (None, ""):
        domain = None
    elif not isinstance(domain, str) or not _DOMAIN_RE.match(domain):
        raise IntegrationInstallError("Nieprawidłowa domena integracji.")
    return {"owner": m.group(1), "repo": m.group(2), "ref": ref, "domain": domain}


def zip_url(owner: str, repo: str, ref: str | None) -> str:
    return f"https://codeload.github.com/{owner}/{repo}/zip/{ref or 'HEAD'}"


def _find_domains(names: list[str]) -> dict[str, str]:
    """Map domain -> zip prefix of `custom_components/<domain>/` (having manifest.json)."""
    found: dict[str, str] = {}
    for name in names:
        parts = PurePosixPath(name).parts
        # <root>/custom_components/<domain>/manifest.json (root optional)
        for i in (0, 1):
            if len(parts) == i + 3 and parts[i] == "custom_components" and parts[i + 2] == "manifest.json":
                if _DOMAIN_RE.match(parts[i + 1]):
                    found[parts[i + 1]] = "/".join(parts[: i + 2]) + "/"
    return found


def install_from_zip(
    zip_bytes: bytes, config_dir: Path, *, domain: str | None, source: dict[str, Any]
) -> dict[str, Any]:
    if len(zip_bytes) > MAX_ZIP_BYTES:
        raise IntegrationInstallError("Archiwum repozytorium jest zbyt duże.")
    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes))
    except zipfile.BadZipFile as exc:
        raise IntegrationInstallError("Pobrany plik nie jest poprawnym archiwum ZIP.") from exc
    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_FILES:
            raise IntegrationInstallError("Archiwum zawiera zbyt wiele plików.")
        domains = _find_domains([i.filename for i in infos])
        if not domains:
            raise IntegrationInstallError("W repozytorium nie ma custom_components/<domena>/manifest.json.")
        if domain is None:
            if len(domains) > 1:
                raise IntegrationInstallError(f"Repozytorium zawiera kilka integracji, wybierz domenę: {', '.join(sorted(domains))}.")
            domain = next(iter(domains))
        if domain not in domains:
            raise IntegrationInstallError(f"Brak integracji '{domain}' w repozytorium (dostępne: {', '.join(sorted(domains))}).")
        prefix = domains[domain]
        members = [i for i in infos if i.filename.startswith(prefix) and not i.is_dir()]
        if sum(i.file_size for i in members) > MAX_UNPACKED_BYTES:
            raise IntegrationInstallError("Integracja po rozpakowaniu jest zbyt duża.")

        cc = Path(config_dir) / "custom_components"
        cc.mkdir(parents=True, exist_ok=True)
        tmp = cc / f".ha_panel_tmp_{domain}"
        old = cc / f".ha_panel_old_{domain}"
        target = cc / domain
        for leftover in (tmp, old):
            shutil.rmtree(leftover, ignore_errors=True)
        tmp.mkdir()
        try:
            for info in members:
                rel = PurePosixPath(info.filename[len(prefix):])
                if rel.is_absolute() or ".." in rel.parts or not rel.parts or "\\" in info.filename:
                    raise IntegrationInstallError("Archiwum zawiera niebezpieczną ścieżkę.")
                dest = tmp.joinpath(*rel.parts)
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(zf.read(info))
            manifest = json.loads((tmp / "manifest.json").read_text(encoding="utf-8"))
            (tmp / SOURCE_FILE).write_text(json.dumps(source, ensure_ascii=False), encoding="utf-8")
            replaced = target.exists()
            if replaced:
                target.rename(old)
            try:
                tmp.rename(target)
            except OSError:
                if replaced:
                    old.rename(target)
                raise
            shutil.rmtree(old, ignore_errors=True)
        except (OSError, ValueError, KeyError) as exc:
            shutil.rmtree(tmp, ignore_errors=True)
            if isinstance(exc, IntegrationInstallError):
                raise
            raise IntegrationInstallError(f"Nie udało się zainstalować integracji: {exc}") from exc
    return {
        "domain": domain,
        "name": manifest.get("name") or domain,
        "version": manifest.get("version"),
        "files": len(members),
        "replaced": replaced,
        "restart_required": True,
    }


def list_installed(config_dir: Path) -> list[dict[str, Any]]:
    cc = Path(config_dir) / "custom_components"
    out: list[dict[str, Any]] = []
    if not cc.is_dir():
        return out
    for d in sorted(cc.iterdir()):
        mf = d / "manifest.json"
        if d.name.startswith(".") or not mf.is_file():
            continue
        try:
            manifest = json.loads(mf.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            manifest = {}
        try:
            source = json.loads((d / SOURCE_FILE).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            source = None
        out.append(
            {
                "domain": d.name,
                "name": manifest.get("name") or d.name,
                "version": manifest.get("version"),
                "source": source,
            }
        )
    return out
