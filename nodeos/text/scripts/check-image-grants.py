#!/usr/bin/python3
"""Check the built root file system's display-stack grants against display/grants.allow.

Usage: check-image-grants.py ROOTFS_TAR GRANTS_ALLOW DISPLAY_KIOSK DISPLAY_PROOF

build.sh runs this on the exported root file system of every image, before the
erofs image is made. It reads what only the built image shows: the units, udev
rules and tmpfiles lines that Debian packages ship, beside the repository's own,
and the final /etc/group. It fails unless these grants are exactly the ones
grants.allow lists (rows of kind `package-*` are the package-shipped ones):

- every unit's (any type, drop-ins applied) DeviceAllow= that can cover the DRM
  card node, and every path setting that names the card node, the feed directory,
  the page or the kiosk tree;
- the kiosk unit's grant settings and fixed confinement (kiosk images only);
- every udev rule line that a card node can reach (GOTO and LABEL followed) and
  that sets an owner, group, mode, tag, symlink, program or label;
- every tmpfiles line, in the image and in the kiosk tree, that names one of
  those objects;
- every supplementary group membership in /etc/group;
- in kiosk images, that no udev rule path gives the card node the uaccess
  (seat ACL) builtin, with the node's tags simulated as udev keeps them.

It also checks the built image against the text engine contract
(engine-contract.json, rules in engine_contract.py): the engine unit's exact
command, environment and limits, engine.env, no manager-wide environment, the
socket directory's tmpfiles line, the agent's restart budget (the contract's
kiosk budget on kiosk images, the default of one job on all others), and every
service that can reach the socket directory. A root service from a package that can reach it must be on the
contract's reviewed `trusted_package_root_units` list (D11); the check prints
the ones that are not.

Rows that name a kiosk-only object are expected only when DISPLAY_KIOSK is 1,
and grants.allow's `proof` lines only when DISPLAY_PROOF is 1 (its `noproof`
lines only when it is 0).
"""
import importlib.util
from pathlib import Path
import sys
import tarfile

SPEC = importlib.util.spec_from_file_location("kiosk_grants", Path(__file__).resolve().with_name("kiosk_grants.py"))
KG = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(KG)
SPEC_EC = importlib.util.spec_from_file_location("engine_contract", Path(__file__).resolve().with_name("engine_contract.py"))
EC = importlib.util.module_from_spec(SPEC_EC)
SPEC_EC.loader.exec_module(EC)
WATCHED = KG.UNIT_DIRS + KG.RULE_DIRS + KG.TMPFILES_DIRS + EC.SYSTEM_CONF_DIRS + ("etc/systemd", "usr/lib/systemd")


class TarView:
    """The image root as the exported tar shows it."""

    def __init__(self, path):
        self.tar = tarfile.open(path, "r:")
        self.members, self.children = {}, {}
        for member in self.tar:
            name = member.name.removeprefix("./").strip("/")
            self.members[name] = member
            kind = "dir" if member.isdir() else "link" if member.issym() else "file"
            # Register the entry and, in case the tar omits directory entries, its parents.
            path = name
            while path:
                parent, _, child = path.rpartition("/")
                if any(parent == w or parent.startswith(w + "/") for w in WATCHED):
                    known = self.children.setdefault(parent, {})
                    if path == name:
                        known[child] = kind
                    else:
                        known.setdefault(child, "dir")
                path = parent

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.tar.close()

    def entries(self, directory):
        return dict(self.children.get(directory, {}))

    def read(self, path):
        return self.tar.extractfile(self.members[path]).read().decode()


def expected_rows(allow, kiosk):
    rows = set()
    unit_kinds = tuple(KG.DISPLAY_UNITS.values())
    for row in map(KG.plain, allow):
        if row[0] == "device" and not KG.covers_card(row[2]):
            continue
        if row[0] not in ("device", "path", "udev", "tmpfiles", "member", "joins", "activates", *unit_kinds):
            continue
        if not kiosk and (row[0] in unit_kinds or KG.is_kiosk_only(row)):
            continue
        rows.add(row)
    return rows


def check(view, allow_text, kiosk, proof=False):
    units, errors = KG.unit_rows(view, card_only=True)
    if not kiosk:
        errors = []
    elif KG.uaccess_reached(view):
        errors.append("image: the DRM card node reaches udev's uaccess builtin (73-seat-late.rules)")
    found = units | KG.udev_rows(view) | KG.tmpfiles_rows(view) | KG.member_rows(view.read("etc/group"))
    return errors + KG.compare(found, expected_rows(KG.allow_rows(allow_text, proof), kiosk), "image")


def engine_check(view, contract, kiosk):
    """The built image against the engine contract."""
    members = {}
    for _, user, group in KG.member_rows(view.read("etc/group")):
        members.setdefault(group, set()).add(user)
    errors = EC.image_errors(view, contract, KG, members, image=True)
    errors += EC.environment_file_errors(view.read(contract["environment_file"].lstrip("/")), contract)
    errors += EC.budget_errors(view, contract, KG, kiosk)
    return errors, EC.socket_reach(view, contract, KG, members)


def main(argv):
    if len(argv) != 5 or argv[3] not in ("0", "1") or argv[4] not in ("0", "1") or argv[3:] == ["0", "1"]:
        raise SystemExit(__doc__)
    contract = EC.load()
    with TarView(argv[1]) as view:
        errors = check(view, Path(argv[2]).read_text(), argv[3] == "1", argv[4] == "1")
        engine_errors, reach = engine_check(view, contract, argv[3] == "1")
    if errors:
        raise SystemExit("display grant check failed; review and list each grant in display/grants.allow:\n  "
                         + "\n  ".join(errors))
    print("display grants match display/grants.allow")
    if engine_errors:
        raise SystemExit("engine contract check failed; review engine-contract.json and the units:\n  "
                         + "\n  ".join(engine_errors))
    print("engine contract holds; services that can reach the engine socket directory:", " ".join(sorted(reach)))


if __name__ == "__main__":
    main(sys.argv)
