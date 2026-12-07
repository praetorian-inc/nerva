#!/usr/bin/env python3
"""Refresh the embedded security-support snapshot. Never commits or merges changes."""
import argparse
from datetime import date, datetime, timezone
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ROOT / "scripts/lifecycle_sources.json"
SNAPSHOT = ROOT / "pkg/plugins/oseol/data/lifecycle.json"
API = "https://endoflife.date/api/v1/products/"
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_ARTIFACT_BYTES = 5 * 1024 * 1024
RELEASE_NAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]*\Z", re.ASCII)
DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z", re.ASCII)
RFC3339_RE = re.compile(
    r"\A(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|([+-])(\d{2}):(\d{2}))\Z",
    re.ASCII,
)
TOP_KEYS = frozenset({"schema_version", "refreshed_at", "products"})
PRODUCT_KEYS = frozenset({"source", "vendor_url", "support", "releases"})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=SNAPSHOT)
    parser.add_argument("--apply-artifact", type=Path, default=None)
    args = parser.parse_args()
    if args.apply_artifact is not None:
        validate_target_path(args.output)
        sources = json.loads(SOURCES.read_text(encoding="utf-8"))
        previous = (
            json.loads(args.output.read_text(encoding="utf-8"))
            if args.output.exists()
            else None
        )
        snapshot = apply_artifact(args.apply_artifact, sources, previous, args.output)
        print(f"Applied lifecycle artifact for {len(snapshot['products'])} products.")
        return
    sources = json.loads(SOURCES.read_text(encoding="utf-8"))
    previous = json.loads(args.output.read_text(encoding="utf-8")) if args.output.exists() else None
    snapshot = refresh(sources, previous)
    if snapshot == previous:
        print("Security-support data is unchanged; no update PR needed.")
        return
    write_snapshot(args.output, snapshot)
    print(f"Updated {len(snapshot['products'])} lifecycle feeds; review the diff before merging.")


def refresh(sources, previous, fetch=None, refreshed_at=None):
    fetch = fetch or fetch_json
    products = {}
    for product, policy in sorted(sources.items()):
        if not re.fullmatch(r"[a-z0-9-]+", product):
            raise ValueError(f"Invalid product identifier: {product}")
        products[product] = normalize_product(product, policy, fetch(API + product))
    snapshot = {"schema_version": 2, "products": products}
    if previous is not None:
        validate_previous(previous, snapshot)
        if previous["products"] == products:
            return previous  # No timestamp-only commits or weekly PR churn.
    snapshot["refreshed_at"] = refreshed_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
    return snapshot


def fetch_json(url):
    for attempt in range(3):
        try:
            request = Request(url, headers={"User-Agent": "nerva-lifecycle-refresh/1", "Accept": "application/json"})
            with urlopen(request, timeout=30) as response:
                if not response.headers.get_content_type() == "application/json":
                    raise ValueError(f"Expected JSON from {url}")
                payload = response.read(MAX_RESPONSE_BYTES + 1)
            if len(payload) > MAX_RESPONSE_BYTES:
                raise ValueError(f"Oversized lifecycle response: {url}")
            return json.loads(payload)
        except (HTTPError, URLError) as error:
            if isinstance(error, HTTPError) and error.code not in (429, 500, 502, 503, 504):
                raise
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)
    raise RuntimeError("Unreachable retry state")


def normalize_product(product, policy, payload):
    if not str(payload.get("schema_version", "")).startswith("1."):
        raise ValueError(f"Unsupported upstream schema for {product}")
    result = payload["result"]
    if result["name"] != product or result["labels"]["eol"] != policy["eol_label"]:
        raise ValueError(f"Lifecycle identity or security-support meaning changed for {product}")
    if not isinstance(result["releases"], list) or not result["releases"]:
        raise ValueError(f"Empty release list for {product}")
    releases = {}
    for release in result["releases"]:
        name = release["name"]
        if not isinstance(name, str) or RELEASE_NAME_RE.match(name) is None:
            raise ValueError(f"Invalid release name in {product}")
        if name in releases:
            raise ValueError(f"Duplicate release {product}/{name}")
        end = release["eolFrom"]  # Never eoasFrom (feature support) or eoesFrom (paid extension).
        if end is not None:
            validate_date(end)
            start = release["releaseDate"]
            validate_date(start)
            if end < start:
                raise ValueError(f"Support ends before release: {product}/{name}")
        releases[name] = end
    if product in ("windows-server", "windows"):
        releases = windows_release_families(releases)
    return {
        "source": API + product,
        "vendor_url": policy["vendor_url"],
        "support": policy["eol_label"],
        "releases": releases,
    }


def validate_date(value):
    if not isinstance(value, str) or DATE_RE.match(value) is None:
        raise ValueError(f"Expected an explicit YYYY-MM-DD security-support date, got {value!r}")
    date.fromisoformat(value)


def _reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key!r}")
        result[key] = value
    return result


def _reject_constant(token: str) -> None:
    raise ValueError(f"Invalid JSON constant: {token!r}")


def validate_https_url(value: object, label: str) -> None:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a string")
    if not value.startswith("https://") or len(value) <= len("https://"):
        raise ValueError(f"{label} must start with https:// and be non-empty after scheme")
    if any(ch.isspace() or ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in value):
        raise ValueError(f"{label} contains whitespace or control characters")


def validate_rfc3339(value: object) -> None:
    if not isinstance(value, str):
        raise ValueError("refreshed_at must be a string")
    match = RFC3339_RE.match(value)
    if match is None:
        raise ValueError(f"refreshed_at is not strict RFC3339: {value!r}")
    if match.group(4) is not None:
        tz_hours = int(match.group(5))
        tz_minutes = int(match.group(6))
        if tz_hours > 23 or tz_minutes > 59:
            raise ValueError(f"refreshed_at has out-of-range timezone offset: {value!r}")
    tz = "+00:00" if match.group(3) == "Z" else match.group(3)
    frac = f".{match.group(2)[:6]:0<6}" if match.group(2) else ""
    try:
        datetime.fromisoformat(f"{match.group(1)}{frac}{tz}")
    except ValueError as exc:
        raise ValueError(f"refreshed_at is not a valid calendar date/time: {exc}") from exc


def read_artifact(artifact_dir: Path) -> bytes:
    artifact_dir = Path(artifact_dir)
    try:
        dir_st = os.lstat(artifact_dir)
    except OSError as exc:
        raise ValueError(f"Cannot stat artifact directory {artifact_dir}: {exc}") from exc
    if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
        raise ValueError(f"Artifact directory is not a real non-symlink directory: {artifact_dir}")

    entries = os.listdir(artifact_dir)
    if entries != ["lifecycle.json"]:
        raise ValueError(
            f"Artifact directory must contain exactly ['lifecycle.json'], found {sorted(entries)!r}"
        )

    artifact_file = artifact_dir / "lifecycle.json"
    try:
        file_st = os.lstat(artifact_file)
    except OSError as exc:
        raise ValueError(f"Cannot stat artifact file {artifact_file}: {exc}") from exc
    if stat.S_ISLNK(file_st.st_mode) or not stat.S_ISREG(file_st.st_mode):
        raise ValueError(f"Artifact file is not a regular non-symlink file: {artifact_file}")
    if file_st.st_size > MAX_ARTIFACT_BYTES:
        raise ValueError(
            f"Artifact file exceeds {MAX_ARTIFACT_BYTES} bytes ({file_st.st_size} bytes)"
        )

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(artifact_file, flags)
    except OSError as exc:
        raise ValueError(f"Cannot open artifact file {artifact_file}: {exc}") from exc
    try:
        fd_st = os.fstat(fd)
        if not stat.S_ISREG(fd_st.st_mode):
            raise ValueError(f"Opened artifact descriptor is not a regular file: {artifact_file}")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            raw = handle.read(MAX_ARTIFACT_BYTES + 1)
    finally:
        if fd >= 0:
            os.close(fd)

    if len(raw) > MAX_ARTIFACT_BYTES:
        raise ValueError(f"Artifact file exceeds {MAX_ARTIFACT_BYTES} bytes")
    return raw


def _validate_product_artifact(product_name: str, product: object, policy: dict) -> None:
    if not isinstance(product, dict) or set(product.keys()) != PRODUCT_KEYS:
        raise ValueError(
            f"Product {product_name!r} must have exact keys: source, vendor_url, support, releases"
        )

    expected_source = API + product_name
    source = product["source"]
    validate_https_url(source, f"products[{product_name!r}].source")
    if source != expected_source:
        raise ValueError(
            f"products[{product_name!r}].source mismatch: expected {expected_source!r}, got {source!r}"
        )

    vendor_url = product["vendor_url"]
    validate_https_url(vendor_url, f"products[{product_name!r}].vendor_url")
    if vendor_url != policy["vendor_url"]:
        raise ValueError(
            f"products[{product_name!r}].vendor_url mismatch: expected {policy['vendor_url']!r}, got {vendor_url!r}"
        )

    support = product["support"]
    if not isinstance(support, str) or not support or support != policy["eol_label"]:
        raise ValueError(
            f"products[{product_name!r}].support mismatch: expected {policy['eol_label']!r}, got {support!r}"
        )

    releases = product["releases"]
    if not isinstance(releases, dict) or not releases:
        raise ValueError(f"products[{product_name!r}].releases must be a non-empty object")

    for release_name, cutoff in releases.items():
        if not isinstance(release_name, str) or RELEASE_NAME_RE.match(release_name) is None:
            raise ValueError(f"Invalid release name in {product_name}: {release_name!r}")
        if cutoff is not None:
            validate_date(cutoff)


def _decode_json_artifact(raw: bytes) -> object:
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError("Artifact payload must be bytes")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise ValueError("Artifact must not start with a UTF-8 BOM")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Artifact is not valid UTF-8: {exc}") from exc
    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicates,
            parse_constant=_reject_constant,
        )
    except (json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"Invalid lifecycle JSON: {exc}") from exc


def validate_snapshot_artifact(raw: bytes, sources: dict, previous: dict | None) -> dict:
    data = _decode_json_artifact(raw)
    if not isinstance(data, dict) or set(data.keys()) != TOP_KEYS:
        raise ValueError(
            "Top-level JSON must be an object with exact keys: schema_version, refreshed_at, products"
        )

    schema_version = data["schema_version"]
    if type(schema_version) is not int or schema_version != 2:
        raise ValueError(f"schema_version must be integer 2, got {schema_version!r}")
    validate_rfc3339(data["refreshed_at"])

    products = data["products"]
    if not isinstance(products, dict) or not products:
        raise ValueError("products must be a non-empty object")
    if not isinstance(sources, dict) or not sources:
        raise ValueError("sources manifest must be a non-empty mapping")
    if set(products.keys()) != set(sources.keys()):
        missing = sorted(set(sources.keys()) - set(products.keys()))
        extra = sorted(set(products.keys()) - set(sources.keys()))
        raise ValueError(
            f"products keys do not match sources manifest (missing={missing!r}, extra={extra!r})"
        )

    for product_name, product in products.items():
        _validate_product_artifact(product_name, product, sources[product_name])

    if previous is not None:
        validate_previous(previous, data)
        if data["products"] == previous["products"]:
            raise ValueError("Artifact contains no product or release changes relative to baseline")

    return data


def apply_artifact(
    artifact_dir: Path,
    sources: dict,
    previous: dict | None,
    output_path: Path,
) -> dict:
    validate_target_path(output_path)
    raw = read_artifact(artifact_dir)
    snapshot = validate_snapshot_artifact(raw, sources, previous)
    write_snapshot(output_path, snapshot)
    return snapshot


def windows_release_families(releases):
    # A banner rarely identifies the service pack. Use the last ordinary support
    # date across the family's SPs, not the original RTM/SP0 support deadline.
    # Keep distinct R2/SAC/LTSC/edition families distinct.
    families = {}
    for name, end in releases.items():
        family = re.sub(r"-sp\d+$", "", name)
        families.setdefault(family, []).append(end)
    for family, ends in families.items():
        releases[family] = None if None in ends else max(ends)
    # Server 2003 R2 shares Server 2003's support lifecycle. See sources doc.
    if "2003" in releases:
        releases.setdefault("2003-r2", releases["2003"])
    return releases


def validate_previous(previous, snapshot):
    if previous.get("schema_version") != 2:
        raise ValueError("Unsupported previous snapshot schema")
    for product, old in previous["products"].items():
        if product not in snapshot["products"]:
            raise ValueError(f"Refresh would remove product {product}")
        new = snapshot["products"][product]["releases"]
        for release, end in old["releases"].items():
            if release not in new:
                raise ValueError(f"Upstream lost release {product}/{release}; refusing partial refresh")
            if end is not None and new[release] is None:
                raise ValueError(f"Upstream lost date {product}/{release}; review manually")


def _target_walk_base(candidate: Path) -> Path | None:
    bases = [ROOT]
    resolved_root = ROOT.resolve()
    if resolved_root != ROOT:
        bases.append(resolved_root)
    temp_root = Path(tempfile.gettempdir())
    bases.append(temp_root)
    resolved_temp = temp_root.resolve()
    if resolved_temp != temp_root:
        bases.append(resolved_temp)
    for base in bases:
        try:
            candidate.parent.relative_to(base)
            return base
        except ValueError:
            continue
    return None


def validate_target_path(path: Path) -> None:
    target = Path(path)
    if ".." in target.parts:
        raise ValueError(f"Target path must not contain '..': {target}")

    candidate = target if target.is_absolute() else Path.cwd().resolve() / target
    base = _target_walk_base(candidate)
    if base is not None:
        current = base
        for part in candidate.parent.relative_to(base).parts:
            current = current / part
            try:
                part_st = os.lstat(current)
            except FileNotFoundError:
                break
            except OSError as exc:
                raise ValueError(f"Cannot stat target directory component {current}: {exc}") from exc
            if stat.S_ISLNK(part_st.st_mode) or not stat.S_ISDIR(part_st.st_mode):
                raise ValueError(
                    f"Target directory component is not a real non-symlink directory: {current}"
                )

    try:
        parent_st = os.lstat(target.parent)
    except FileNotFoundError:
        parent_st = None
    except OSError as exc:
        raise ValueError(f"Cannot stat target parent directory {target.parent}: {exc}") from exc
    if parent_st is not None and (
        stat.S_ISLNK(parent_st.st_mode) or not stat.S_ISDIR(parent_st.st_mode)
    ):
        raise ValueError(f"Target parent is not a real non-symlink directory: {target.parent}")

    if os.path.lexists(target):
        try:
            target_st = os.lstat(target)
        except OSError as exc:
            raise ValueError(f"Cannot stat target file {target}: {exc}") from exc
        if stat.S_ISLNK(target_st.st_mode) or not stat.S_ISREG(target_st.st_mode):
            raise ValueError(f"Target path is not a regular non-symlink file: {target}")


def write_snapshot(path, snapshot):
    # All feeds validate before touching the known-good snapshot. Atomic replace
    # also preserves it if a download, parser, or process fails mid-refresh.
    path = Path(path)
    validate_target_path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as output:
            temporary = output.name
            json.dump(snapshot, output, indent=2, sort_keys=True)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary and os.path.lexists(temporary):
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass


if __name__ == "__main__":
    main()
