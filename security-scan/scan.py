"""scan.py -- a credential in these commits, or a known critical hole in a locked package or a container image, ends the run with exit 1.

Read from the environment: SCAN_PATH, SCAN_RANGE, SCAN_LOCKFILES, SCAN_IMAGES (see action.yml), GITHUB_EVENT_PATH, RUNNER_TEMP.
Exit 0: nothing found. Exit 1: something found. Exit 2: a check could not run, which is never a pass.
A found credential is printed as its file, line and rule, never as its text.
Blind to: a credential in a shape no rule knows, a package no lock file names, a hole the open database does not have yet (vendors publish
on their own page first), a hole below critical, and a critical one in an image that has no fix yet. The last two are counted and not failed.
"""
import hashlib
import io
import json
import os
import pathlib
import re
import subprocess
import sys
import tarfile
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
TEMP = pathlib.Path(os.environ.get("RUNNER_TEMP") or "/tmp")
CRITICAL = 9.0
TOOLS = {
    "gitleaks": ("https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz",
                 "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"),
    "osv-scanner": ("https://github.com/google/osv-scanner/releases/download/v2.8.0/osv-scanner_linux_amd64",
                    "8ef2f8645e489d8801cfa658c6e7baca2a51e8972170a09e80bedd4ccb768494"),
}


class CannotRun(Exception):
    pass


def tool(name):
    """The path of one scanner, downloaded and held against its SHA-256."""
    url, want = TOOLS[name]
    with urllib.request.urlopen(url, timeout=120) as r:
        data = r.read()
    got = hashlib.sha256(data).hexdigest()
    if got != want:
        raise CannotRun("%s has SHA-256 %s, not %s" % (name, got, want))
    if url.endswith(".tar.gz"):
        with tarfile.open(fileobj=io.BytesIO(data)) as t:
            data = t.extractfile(name).read()
    path = TEMP / name
    path.write_bytes(data)
    path.chmod(0o755)
    return str(path)


def commits(event):
    """The commits of a pull request or a push, as git writes a range; for any other event the last commit."""
    pr = event.get("pull_request")
    if pr:
        return "%s..%s" % (pr["base"]["sha"], pr["head"]["sha"])
    before, after = event.get("before") or "", event.get("after") or ""
    if after and before.strip("0"):
        return "%s..%s" % (before, after)
    return "-1 %s" % (after or "HEAD")


def git(path, *args):
    return subprocess.run(["git", "-C", path, *args], capture_output=True, text=True)


def credentials(path, span):
    """How many credentials the commits hold. A range git cannot read raises: a scan of nothing is no scan."""
    seen = git(path, "rev-list", "--count", *span.split())
    if seen.returncode and ".." in span:                     # a force push leaves a `before` the checkout does not have
        print("the commit before this push is not in the checkout: reading the last commit alone")
        span = "-1 " + span.split("..")[1]
        seen = git(path, "rev-list", "--count", *span.split())
    if seen.returncode:
        raise CannotRun("git cannot read the commits %s: %s" % (span, seen.stderr.strip()[:200]))
    report = TEMP / "gitleaks.json"
    r = subprocess.run([tool("gitleaks"), "git", path, "--log-opts=" + span, "--config", str(HERE / "gitleaks.toml"), "--redact=100", "--no-banner",
                        "--report-format", "json", "--report-path", str(report), "--exit-code", "3"], capture_output=True, text=True)
    if r.returncode not in (0, 3):
        raise CannotRun("gitleaks ended with %d: %s" % (r.returncode, r.stderr.strip()[-300:]))
    found = json.loads(report.read_text(encoding="utf-8") or "[]")
    for f in found:
        print("::error file=%s,line=%s::A credential (%s) in %s line %s, commit %s. Replace the credential first, then take it out of the history." % (
            f["File"], f["StartLine"], f["RuleID"], f["File"], f["StartLine"], f["Commit"][:8]))
    print("credentials: %s commits read, %d found" % (seen.stdout.strip(), len(found)))
    return len(found)


def worst(group, vulns):
    """The score of one hole: its CVSS number, or 10 for a package that is itself an attack, or 9 when only the word critical is given."""
    ids = set(group.get("ids") or []) | set(group.get("aliases") or [])
    if any(i.startswith("MAL-") for i in ids):
        return 10.0
    if re.fullmatch(r"\d+(\.\d+)?", str(group.get("max_severity") or "")):
        return float(group["max_severity"])
    words = [str((v.get("database_specific") or {}).get("severity")).upper() for v in vulns if v.get("id") in ids]
    return CRITICAL if "CRITICAL" in words else 0.0


def has_fix(package, group, vulns):
    """True when the database names a version of the package that closes the hole."""
    ids = set(group.get("ids") or []) | set(group.get("aliases") or [])
    home = str(package.get("ecosystem")).split(":")[0]
    return any("fixed" in event for v in vulns if v.get("id") in ids for a in v.get("affected") or []
               if str((a.get("package") or {}).get("ecosystem")).split(":")[0] == home for r in a.get("ranges") or [] for event in r.get("events") or [])


def count(results, label, only_fixable=False):
    """How many critical holes a scanner's results hold, each printed. label(source) says where it was read."""
    bad = less = waiting = read = lists = 0
    for source in results:
        lists += 1
        for p in source.get("packages") or []:
            read += 1
            for g in p.get("groups") or []:
                vulns = p.get("vulnerabilities") or []
                score = worst(g, vulns)
                if score < CRITICAL:
                    less += 1
                elif only_fixable and not has_fix(p["package"], g, vulns):
                    waiting += 1
                else:
                    bad += 1
                    print("::error::%s %s has a critical hole (%s, %.1f), read in %s" % (
                        p["package"]["name"], p["package"]["version"], (g.get("ids") or ["?"])[0], score, label(source)))
    return read, lists, bad, less, waiting


def image(name):
    """How many critical holes with a fix the packages inside one container image have."""
    r = subprocess.run([tool("osv-scanner"), "scan", "image", "--all-packages", "--format", "json", name], capture_output=True, text=True)
    if r.returncode not in (0, 1):
        raise CannotRun("osv-scanner read nothing in the image %s (%d): %s" % (name, r.returncode, r.stderr.strip()[-300:]))
    read, _, bad, less, waiting = count(json.loads(r.stdout or "{}").get("results") or [], lambda source: name, only_fixable=True)
    if not read:
        raise CannotRun("osv-scanner found no package in the image %s" % name)
    print("image %s: %d packages read, %d critical holes with a fix, %d critical without one, %d lesser ones" % (name, read, bad, waiting, less))
    return bad


def packages(path, lockfiles):
    """How many critical holes the locked packages have."""
    argv = [tool("osv-scanner"), "scan", "source", "--recursive", "--all-packages", "--format", "json"]
    for item in lockfiles:
        kind, _, where = item.partition(":")
        if not (pathlib.Path(path) / where).is_file():
            raise CannotRun("the lock file %s is not there" % where)
        argv += ["--lockfile", "%s:%s" % (kind, pathlib.Path(path) / where)]
    r = subprocess.run(argv + [path], capture_output=True, text=True)
    if r.returncode == 128:
        print("packages: no lock file here")
        return 0
    if r.returncode not in (0, 1):
        raise CannotRun("osv-scanner ended with %d: %s" % (r.returncode, r.stderr.strip()[-300:]))
    read, lists, bad, less, _ = count(json.loads(r.stdout or "{}").get("results") or [], lambda source: os.path.relpath(source["source"]["path"], path))
    print("packages: %d read from %d lists, %d critical holes, %d lesser ones" % (read, lists, bad, less))
    return bad


def main():
    path = str(pathlib.Path(os.environ.get("SCAN_PATH") or ".").resolve())
    event = os.environ.get("GITHUB_EVENT_PATH")
    span = (os.environ.get("SCAN_RANGE") or "").strip() or commits(json.loads(pathlib.Path(event).read_text(encoding="utf-8")) if event else {})
    lockfiles = [x.strip() for x in (os.environ.get("SCAN_LOCKFILES") or "").splitlines() if x.strip()]
    images = (os.environ.get("SCAN_IMAGES") or "").split()
    try:
        return 1 if credentials(path, span) + packages(path, lockfiles) + sum(image(x) for x in images) else 0
    except (CannotRun, OSError, KeyError, ValueError) as e:
        print("::error::THE SCAN DID NOT RUN, so nothing is known: %s: %s" % (type(e).__name__, e))
        return 2


if __name__ == "__main__":
    sys.exit(main())
