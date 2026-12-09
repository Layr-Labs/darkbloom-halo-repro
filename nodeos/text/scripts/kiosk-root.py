#!/usr/bin/python3
"""Build the kiosk root tree from the pinned packages in display/grants.allow.

Usage: kiosk-root.py GRANTS_ALLOW OUT_DIR PROOF

The Containerfile's kiosk-root stage runs this as root in a throwaway Debian
builder, and only for kiosk images (DARKBLOOM_DISPLAY_ASSETS). It writes the
tree to OUT_DIR/usr/lib/darkbloom/kiosk-root; the final stage copies OUT_DIR
into the measured image. dbnode-display@.service runs with RootDirectory= that
tree, so the kiosk sees only these packages' files and the paths its unit binds.

- PROOF is 1 for a display proof image (DARKBLOOM_DISPLAY_PROOF=1), else 0.
  Lines that start with `proof` count only for a proof image (its tree adds
  grim, the screen capture tool, as a third root), lines that start with
  `noproof` only for other images.
- `package NAME VERSION` lines are the whole tree. Each package is fetched at
  exactly that version (apt verifies it against the signed archive) and
  unpacked with dpkg-deb. Maintainer scripts never run.
- Every Depends/Pre-Depends of a listed package must be met by a listed package
  at a matching version, or name a package on an `exclude NAME` line. Every
  listed package must be needed by cage or cog. So the list is exactly the
  dependency closure of cage and cog minus the reviewed exclusions.
- The tree gets the /lib64 loader link, empty mount points for the unit's binds
  and API file systems, and the caches its libraries read (ld.so, fontconfig,
  shared MIME, GSettings schemas), built from the tree's own files.
- The build fails if the tree has a file outside /usr and /etc, a file not owned
  by root, a setuid or setgid file, a file capability, a device node, or a
  shared object whose libraries are not all in the tree.
"""
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

ROOTS = ("cage", "cog")
PROOF_ROOTS = ("grim",)


def mode_line(raw, proof):
    """The words of a grants.allow line for this image kind, without its
    proof/noproof tag; [] for a comment, a blank line or the other kind."""
    line = raw.split("#", 1)[0].split()
    if line and line[0] in ("proof", "noproof"):
        if (line[0] == "proof") != proof:
            return []
        line = line[1:]
    return line
TREE = "usr/lib/darkbloom/kiosk-root"
LOADER = "/usr/lib64/ld-linux-x86-64.so.2"
CHROOT = "/usr/sbin/chroot"
# Empty directories that systemd mounts over or binds into (they cannot be
# created later: the tree is read-only in the image).
# run/darkbloom/display is the feed bind's target. systemd 257 mounts a fresh
# tmpfs on the tree's /run (MountAPIVFS) and creates the target there, so this
# directory is covered at run time; it keeps the target explicit if that
# tmpfs is ever not mounted.
MOUNT_POINTS = ("dev", "proc", "sys", "run", "run/darkbloom/display", "tmp", "var/tmp", "usr/share/darkbloom/display")
TOP_LEVEL = {"usr", "etc"}
NAME = re.compile(r"[a-z0-9][a-z0-9+.-]+\Z")
VERSION = re.compile(r"[0-9][A-Za-z0-9.+~:-]*\Z")


def parse_allow(text, proof):
    """Return ({package: version}, {excluded package: reason}) from grants.allow."""
    packages, excluded = {}, {}
    for number, raw in enumerate(text.splitlines(), 1):
        line = mode_line(raw, proof)
        if not line or line[0] not in ("package", "exclude"):
            continue
        if line[0] == "package":
            if len(line) != 3 or not NAME.fullmatch(line[1]) or not VERSION.fullmatch(line[2]):
                raise SystemExit(f"grants.allow:{number}: expected 'package NAME VERSION'")
            target = packages
            value = line[2]
        else:
            if len(line) < 3 or not NAME.fullmatch(line[1]):
                raise SystemExit(f"grants.allow:{number}: expected 'exclude NAME REASON'")
            target = excluded
            value = " ".join(line[2:])
        if line[1] in packages or line[1] in excluded:
            raise SystemExit(f"grants.allow:{number}: {line[1]} is listed twice")
        target[line[1]] = value
    for root in roots(proof):
        if root not in packages:
            raise SystemExit(f"grants.allow lists no {root} package")
    return packages, excluded


def roots(proof):
    return ROOTS + PROOF_ROOTS if proof else ROOTS


def relations(text):
    """Parse a Depends-style field into [[(name, op, version), ...], ...]."""
    groups = []
    for group in filter(None, (g.strip() for g in text.split(","))):
        alternatives = []
        for alt in group.split("|"):
            match = re.fullmatch(r"\s*([^\s(:]+)(?::[a-z0-9]+)?\s*(?:\(\s*(<<|<=|=|>=|>>)\s*([^\s)]+)\s*\))?\s*", alt)
            if not match:
                raise SystemExit(f"cannot parse dependency '{alt}'")
            alternatives.append(match.groups())
        groups.append(alternatives)
    return groups


def check_closure(control, excluded, compare, proof=False):
    """control: {name: {'Version', 'Depends', 'Pre-Depends', 'Provides'}}. Raise on any gap."""
    provides = {}
    for name, fields in control.items():
        for group in relations(fields.get("Provides", "")):
            for virtual, op, version in group:
                provides.setdefault(virtual, []).append((name, version if op == "=" else None))

    def satisfiers(alternative):
        dep, op, version = alternative
        found = []
        if dep in control and (op is None or compare(control[dep]["Version"], op, version)):
            found.append(dep)
        for provider, provided in provides.get(dep, ()):
            if op is None or (provided is not None and compare(provided, op, version)):
                found.append(provider)
        return found

    errors, reached, used_exclusions, queue = [], set(), set(), list(roots(proof))
    while queue:
        name = queue.pop()
        if name in reached:
            continue
        reached.add(name)
        fields = control[name]
        for group in relations(fields.get("Pre-Depends", "")) + relations(fields.get("Depends", "")):
            met = sorted({p for alternative in group for p in satisfiers(alternative)})
            if met:
                queue.extend(met)
                continue
            dropped = [alt[0] for alt in group if alt[0] in excluded]
            if dropped:
                used_exclusions.update(dropped)
                continue
            errors.append(f"{name} depends on '{' | '.join(a[0] for a in group)}', which is neither listed nor excluded")
    for name in sorted(set(control) - reached):
        errors.append(f"{name} is listed but nothing in {'/'.join(roots(proof))} needs it")
    for name in sorted(set(excluded) - used_exclusions):
        errors.append(f"exclusion {name} is stale: no listed package needs it")
    if errors:
        raise SystemExit("kiosk package list is not the reviewed closure:\n  " + "\n  ".join(errors))


def dpkg_compare(left, op, right):
    return subprocess.run(["dpkg", "--compare-versions", left, op, right]).returncode == 0


def run(*argv, **kwargs):
    subprocess.run(argv, check=True, **kwargs)


def tool_versions(packages):
    """Builder-only tools that build the tree's caches, at the tree's versions."""
    return [f"fontconfig={packages['fontconfig-config']}", "libcap2-bin"]


def fetch(packages, work):
    run("apt-get", "install", "-y", "--no-install-recommends", *tool_versions(packages))
    run("apt-get", "download", *(f"{name}={version}" for name, version in sorted(packages.items())), cwd=work)
    control = {}
    for deb in sorted(Path(work).glob("*.deb")):
        names = ("Package", "Version", "Depends", "Pre-Depends", "Provides")
        values = subprocess.run(["dpkg-deb", "--showformat=" + "\\n".join("${%s}" % n for n in names), "--show", str(deb)],
                                check=True, capture_output=True, text=True).stdout.split("\n")
        fields = dict(zip(names, values + [""] * (len(names) - len(values))))
        if packages.get(fields["Package"]) != fields["Version"] or fields["Package"] in control:
            raise SystemExit(f"unexpected download {deb.name}")
        control[fields["Package"]] = dict(fields, deb=deb)
    if set(control) != set(packages):
        raise SystemExit(f"missing downloads: {sorted(set(packages) - set(control))}")
    return control


def elf_files(root):
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            with open(path, "rb") as f:
                if f.read(4) == b"\x7fELF":
                    yield path


def check_tree(root):
    errors = []
    for entry in sorted(os.listdir(root)):
        if entry not in TOP_LEVEL | {"lib64"} | {p.split("/")[0] for p in MOUNT_POINTS}:
            errors.append(f"unexpected top-level path /{entry}")
    for path in [root, *root.rglob("*")]:
        info = path.lstat()
        mode = info.st_mode
        if info.st_uid != 0 or info.st_gid != 0:
            errors.append(f"/{path.relative_to(root)} is not owned by root")
        if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode) or stat.S_ISLNK(mode)):
            errors.append(f"/{path.relative_to(root)} is not a file, directory or symlink")
        if not stat.S_ISLNK(mode) and mode & (stat.S_ISUID | stat.S_ISGID):
            errors.append(f"/{path.relative_to(root)} is setuid or setgid")
        if not stat.S_ISLNK(mode) and mode & stat.S_IWOTH:
            errors.append(f"/{path.relative_to(root)} is world-writable")
    caps = subprocess.run(["getcap", "-r", str(root)], check=True, capture_output=True, text=True).stdout.strip()
    if caps:
        errors.append("file capabilities in the tree:\n" + caps)
    for path in elf_files(root):
        listed = subprocess.run([CHROOT, str(root), LOADER, "--list", "/" + str(path.relative_to(root))],
                                capture_output=True, text=True, env={})
        if "not found" in listed.stdout:
            errors.append(f"/{path.relative_to(root)} needs a library that is not in the tree:\n{listed.stdout}")
    if errors:
        raise SystemExit("kiosk root tree check failed:\n  " + "\n  ".join(errors))


def build(packages, excluded, out, proof):
    root = out / TREE
    with tempfile.TemporaryDirectory(prefix="kiosk-debs-") as work:
        control = fetch(packages, work)
        check_closure(control, excluded, dpkg_compare, proof)
        root.mkdir(parents=True)
        for name in sorted(control):
            run("dpkg-deb", "--extract", str(control[name]["deb"]), str(root))
    os.symlink("usr/lib64", root / "lib64")
    for point in MOUNT_POINTS:
        (root / point).mkdir(mode=0o755, parents=True, exist_ok=True)
    (root / "var/cache/fontconfig").mkdir(mode=0o755, parents=True)
    (root / "etc/ld.so.conf").write_text("include /etc/ld.so.conf.d/*.conf\n")
    run("ldconfig", "-r", str(root))
    run("fc-cache", "--sysroot", str(root), "--system-only", "--force")
    # The tree's own tools, run inside it: they need nothing outside the tree.
    for command in (("/usr/lib/x86_64-linux-gnu/glib-2.0/glib-compile-schemas", "/usr/share/glib-2.0/schemas"),
                    ("/usr/bin/update-mime-database", "/usr/share/mime")):
        run(CHROOT, str(root), *command, env={})
    check_tree(root)


def main(argv):
    if len(argv) != 4 or argv[3] not in ("0", "1"):
        raise SystemExit(__doc__)
    proof = argv[3] == "1"
    packages, excluded = parse_allow(Path(argv[1]).read_text(), proof)
    out = Path(argv[2])
    if out.exists() and any(out.iterdir()):
        raise SystemExit(f"{out} is not empty")
    os.umask(0o022)
    build(packages, excluded, out, proof)
    print(f"kiosk root: {len(packages)} packages, {len(excluded)} reviewed exclusions")


if __name__ == "__main__":
    main(sys.argv)
