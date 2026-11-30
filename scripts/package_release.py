#!/usr/bin/env python3
"""Package each built version (and the merged view) as a separate zip.

Usage:
    python -I package_release.py [--out out] [--dist dist]
                                 [--versions 4.0,5.0] [--merged-only]
                                 [--skip-merged] [--repo URL]

Outputs:
    dist/cwe-<version>.zip     one zip per out/v<version>
    dist/cwe-merged.zip        the merged 1.0-5.0 view

Each zip contains the version's files at the archive root, so unzipping and
opening index.html works directly. The scripts link is rewritten to the
GitHub repository.
"""
import json
import os
import subprocess
import sys
import time
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def version_key(version):
    return tuple(int(p) for p in version.split("."))


def repo_url():
    if os.environ.get("GITHUB_REPOSITORY"):
        server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
        return f"{server}/{os.environ['GITHUB_REPOSITORY']}"
    try:
        url = subprocess.check_output(
            ["git", "-C", ROOT, "config", "--get", "remote.origin.url"],
            text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:
        url = ""
    if not url:
        return "https://github.com/stratum-dev/CWE-Graphs"
    if url.endswith(".git"):
        url = url[:-4]
    if url.startswith("git@"):
        url = "https://github.com/" + url.split(":", 1)[1]
    return url


def patch_index(text, repo):
    return text.replace('<code>../../scripts/</code>',
                        f'<a href="{repo}/tree/main/scripts">scripts</a>')


def build_info(src, label, repo):
    stats = {}
    stats_path = os.path.join(src, "cwe_stats.json")
    if os.path.exists(stats_path):
        with open(stats_path, encoding="utf-8") as fh:
            stats = json.load(fh)
    dag = stats.get("canonical_dag", {})
    lines = [
        "CWE graphs release package",
        f"version: {label}",
        f"nodes: {dag.get('nodes', '')}",
        f"edges: {dag.get('edges', '')}",
        f"cycles: {dag.get('cycles', '')}",
        f"built: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}",
        f"repository: {repo}",
    ]
    for key in ("GITHUB_SHA", "GITHUB_REF_NAME", "GITHUB_RUN_ID"):
        if os.environ.get(key):
            lines.append(f"{key.lower()}: {os.environ[key]}")
    return "\n".join(lines) + "\n"


def package_dir(src, dest, label, repo, compress_level=6):
    if not os.path.isdir(src):
        raise FileNotFoundError(src)
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED,
                         compresslevel=compress_level) as archive:
        for base, dirs, files in os.walk(src):
            dirs.sort()
            for name in sorted(files):
                path = os.path.join(base, name)
                rel = os.path.relpath(path, src).replace(os.sep, "/")
                if name == "index.html":
                    with open(path, encoding="utf-8") as fh:
                        archive.writestr(rel, patch_index(fh.read(), repo))
                else:
                    archive.write(path, rel)
        archive.writestr("BUILD.txt", build_info(src, label, repo))


def main():
    args = sys.argv[1:]
    out_dir = os.path.join(ROOT, "out")
    dist_dir = os.path.join(ROOT, "dist")
    if "--out" in args:
        out_dir = os.path.abspath(args[args.index("--out") + 1])
    if "--dist" in args:
        dist_dir = os.path.abspath(args[args.index("--dist") + 1])
    only = None
    if "--versions" in args:
        only = set(args[args.index("--versions") + 1].split(","))
    merged_only = "--merged-only" in args
    skip_merged = "--skip-merged" in args
    repo = args[args.index("--repo") + 1] if "--repo" in args else repo_url()

    versions = []
    if not merged_only and os.path.isdir(out_dir):
        for name in os.listdir(out_dir):
            if not name.startswith("v"):
                continue
            vdir = os.path.join(out_dir, name)
            if not os.path.isdir(vdir) or not os.path.exists(
                    os.path.join(vdir, "cwe_stats.json")):
                continue
            version = name[1:]
            if only and version not in only:
                continue
            versions.append(version)
        versions.sort(key=version_key)

    os.makedirs(dist_dir, exist_ok=True)
    created = []
    for version in versions:
        src = os.path.join(out_dir, f"v{version}")
        dest = os.path.join(dist_dir, f"cwe-{version}.zip")
        t0 = time.time()
        package_dir(src, dest, version, repo)
        created.append(dest)
        print(f"ZIP  {os.path.relpath(dest, ROOT)}  "
              f"({os.path.getsize(dest) / 1048576:.1f} MB, {time.time() - t0:.1f}s)")

    merged_src = os.path.join(out_dir, "merged")
    if merged_only or (not skip_merged and os.path.isdir(merged_src)):
        if os.path.exists(os.path.join(merged_src, "cwe_stats.json")):
            dest = os.path.join(dist_dir, "cwe-merged.zip")
            t0 = time.time()
            package_dir(merged_src, dest, "merged", repo)
            created.append(dest)
            print(f"ZIP  {os.path.relpath(dest, ROOT)}  "
                  f"({os.path.getsize(dest) / 1048576:.1f} MB, {time.time() - t0:.1f}s)")

    if not created:
        sys.exit("nothing to package")
    print(f"\nCreated {len(created)} zip(s) in {os.path.relpath(dist_dir, ROOT)}")


if __name__ == "__main__":
    main()
