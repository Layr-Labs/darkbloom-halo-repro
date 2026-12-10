"""Check an image against the text engine contract (nodeos/text/engine-contract.json).

The contract is the one owner of the boundary between text jobs in
llama-server (invariant J of the warm-engine design): the exact llama-server
command and environment, a UNIX socket that only the agent and the supervisor
can open, the routes and the one request the agent sends, and the restart
budget per image kind. One module owns the rules, so the source checks
(tests/test_engine_contract.py, over the repository's image source) and the
image-build check (check-image-grants.py, over the built root file system)
apply the same ones. A view is the object kiosk_grants.py describes
(`entries(directory)`, `read(path)`).
"""
import json
from pathlib import Path
import re

CONTRACT_PATH = Path(__file__).resolve().parents[1] / "engine-contract.json"
DRAFT_PIN_PATH = Path(__file__).resolve().parents[1] / "draft-model.json"
# Capabilities that let a root process open, re-own or re-mode a file it has
# no permission bits for, or reach another process's view of one.
DAC_CAPS = {"CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER", "CAP_CHOWN", "CAP_SYS_ADMIN", "CAP_SYS_PTRACE",
            "CAP_SETUID", "CAP_SETGID", "CAP_SYS_CHROOT"}
# The engine unit's settings that the contract fixes besides the command and
# the environment (dbnode-llama.service).
FIXED = {
    "PrivateNetwork": ["yes"], "PrivateIPC": ["yes"], "RemoveIPC": ["yes"], "PrivateTmp": ["yes"],
    "ProtectSystem": ["strict"], "ProtectHome": ["yes"], "NoNewPrivileges": ["yes"], "CapabilityBoundingSet": [],
    "RestrictAddressFamilies": ["AF_UNIX AF_NETLINK"], "TemporaryFileSystem": ["/dev/shm:mode=1777"],
    "MemorySwapMax": ["0"], "KillMode": ["control-group"], "Restart": ["no"], "UMask": ["0007"],
}
SYSTEM_CONF_DIRS = ("etc/systemd/system.conf.d", "usr/lib/systemd/system.conf.d")


def load(path=CONTRACT_PATH):
    return json.loads(Path(path).read_text())


def budget_flags(contract, kind):
    """The dbnode flags that set a budget: [] for images without the kiosk,
    which run the agent's default (budget 1). The kiosk drop-in always passes
    the contract's kiosk budget, also when it equals the default."""
    if kind == "default":
        return []
    budget = contract["budget"][kind]
    return ["-engine-recycle-jobs", str(budget["jobs"]), "-engine-recycle-age", budget["age"]]


def draft_errors(contract, pin):
    """The draft model in the arguments is the pinned one (draft-model.json):
    the path that build.sh stages it to and the speculation type of its kind."""
    args = contract["args"]
    if "--spec-draft-model" not in args:
        return []
    errors = []

    def value(flag):
        i = args.index(flag) + 1 if flag in args else len(args)
        return args[i] if i < len(args) else None
    if value("--spec-draft-model") != pin["image_path"]:
        errors.append(f"contract: --spec-draft-model must be the pinned draft model {pin['image_path']}")
    if value("--spec-type") != pin["kind"]:
        errors.append(f"contract: --spec-type must be the pinned draft model's kind {pin['kind']}")
    return errors


def words(values):
    return [w for v in values for w in v.split()]


def last(values, default=""):
    return values[-1] if values else default


def covers(path, target):
    path = path.rstrip("/") or "/"
    return target == path or target.startswith(path.rstrip("/") + "/")


def contract_errors(contract):
    """The contract's own rules (D7, D1, D2)."""
    errors = []
    args = contract["args"]
    warm = any(budget["jobs"] > 1 for budget in contract["budget"].values())
    for arg in args:
        if any(arg == p or arg.startswith(p) for p in contract["denied_arg_prefixes"]):
            errors.append(f"contract: llama-server argument {arg} is denied")
        if warm and any(arg == p or arg.startswith(p) for p in contract["speculation_arg_prefixes"]):
            errors.append(f"contract: speculative decoding ({arg}) is denied while a budget is above 1 job (D7)")
    if args[args.index("--host") + 1] != contract["socket"] or not contract["socket"].endswith(".sock"):
        errors.append("contract: --host must be the contract socket (a .sock path)")
    if args.count("--parallel") != 1 or args[args.index("--parallel") + 1] != "1":
        errors.append("contract: llama-server must run one slot")
    for key in list(contract["environment"]) + contract["environment_file_keys"]:
        if key.startswith(tuple(contract["denied_environment_prefixes"])):
            errors.append(f"contract: environment variable {key} is denied")
    if contract["budget"]["default"]["jobs"] != 1:
        errors.append("contract: images without the kiosk keep a restart after every job (budget 1)")
    for kind, budget in contract["budget"].items():
        if not 1 <= budget["jobs"] <= 64 or not re.fullmatch(r"([1-9]|[1-5][0-9]|60)m", budget["age"]):
            errors.append(f"contract: budget {kind} is outside 1-64 jobs and 1m-60m")
    socket_dir = contract["socket"].rpartition("/")[0]
    if socket_dir != f"/run/{contract['runtime_directory']['name']}" or not covers(contract["socket_parent"]["path"], socket_dir):
        errors.append("contract: the socket must be in the runtime directory under the stable parent")
    return errors


def exec_start(s):
    values = [v for v in s.get("ExecStart", []) if v]
    return values[0].split() if len(values) == 1 else None


def unit_errors(view, contract, kg):
    """The engine unit (drop-ins applied) against the contract."""
    name = contract["unit"]
    s = kg.settings(kg.effective(view, name))
    errors = []
    if exec_start(s) != [contract["program"], *contract["args"]]:
        errors.append(f"{name}: ExecStart= is not the contract's program and arguments")
    env = dict(w.split("=", 1) for w in words(s.get("Environment", [])))
    if env != contract["environment"]:
        errors.append(f"{name}: Environment= is {env}, the contract has {contract['environment']}")
    if s.get("EnvironmentFile", []) != [contract["environment_file"]]:
        errors.append(f"{name}: EnvironmentFile= must be exactly {contract['environment_file']}")
    for key in ("PassEnvironment", "UnsetEnvironment", "SetCredential", "LoadCredential", "ImportCredential",
                "ReadWritePaths", "BindPaths", "StateDirectory", "CacheDirectory", "LogsDirectory",
                "ConfigurationDirectory", "WorkingDirectory", "IPAddressAllow", "NetworkNamespacePath",
                "JoinsNamespaceOf", "IPCNamespacePath", "AmbientCapabilities", "DynamicUser"):
        if s.get(key):
            errors.append(f"{name}: {key}= is not allowed by the contract")
    runtime = contract["runtime_directory"]
    if (s.get("RuntimeDirectory"), s.get("RuntimeDirectoryMode")) != ([runtime["name"]], [runtime["mode"]]):
        errors.append(f"{name}: RuntimeDirectory= must be {runtime['name']} mode {runtime['mode']}")
    if (last(s.get("User", [])), last(s.get("Group", []))) != (runtime["user"], runtime["group"]):
        errors.append(f"{name}: must run as {runtime['user']}:{runtime['group']}")
    if last(s.get("RuntimeDirectoryPreserve", []), "no") != "no":
        errors.append(f"{name}: the runtime directory must be removed at each stop")
    for key, value in FIXED.items():
        if s.get(key) != value:
            errors.append(f"{name}: {key}= is {s.get(key)}, the contract needs {value}")
    if s.get("MemoryMax") != [contract["memory_max"]]:
        errors.append(f"{name}: MemoryMax= must be the contract's {contract['memory_max']}")
    if s.get("RuntimeMaxSec") != [contract["runtime_max"]]:
        errors.append(f"{name}: RuntimeMaxSec= must be the contract's {contract['runtime_max']}")
    # With no ReadWritePaths= and no other directory setting (above), the
    # engine can write only its runtime directory, its private /tmp and
    # /var/tmp, and its private /dev/shm, all new at each start.
    if contract["environment"]["HOME"] != f"/run/{runtime['name']}":
        errors.append(f"{name}: HOME must be the runtime directory")
    return errors


def environment_file_errors(text, contract):
    keys = [line.split("=", 1)[0] for line in text.splitlines() if line.strip() and not line.startswith("#")]
    if keys != contract["environment_file_keys"]:
        return [f"{contract['environment_file']}: keys are {keys}, the contract has {contract['environment_file_keys']}"]
    return []


def system_conf_errors(view, kg):
    """No manager-wide environment reaches the engine."""
    errors = []
    paths = [p for p in ("etc/systemd/system.conf", "usr/lib/systemd/system.conf") if exists(view, p)]
    for directory in SYSTEM_CONF_DIRS:
        paths += [f"{directory}/{n}" for n, kind in view.entries(directory).items() if kind == "file" and n.endswith(".conf")]
    for path in paths:
        manager = kg.parse(view.read(path)).get("Manager", {})
        for key in ("DefaultEnvironment", "ManagerEnvironment"):
            if any(manager.get(key, [])):
                errors.append(f"{path}: {key}= would add to the engine's environment")
    return errors


def exists(view, path):
    directory, _, name = path.rpartition("/")
    return view.entries(directory).get(name) == "file"


def hidden(s, target):
    """Whether the unit's mount namespace hides `target`."""
    for value in s.get("InaccessiblePaths", []):
        if any(covers(t.lstrip("-+"), target) for t in value.split()):
            return True
    for value in s.get("TemporaryFileSystem", []):
        if any(covers(t.split(":", 1)[0].lstrip("-+"), target) for t in value.split()):
            return True
    # A unit with its own root sees only what it binds in.
    if last(s.get("RootDirectory", [])) or last(s.get("RootImage", [])):
        binds = [t.split(":")[-1] for key in ("BindPaths", "BindReadOnlyPaths") for v in s.get(key, []) for t in v.split()]
        return not any(covers(b.lstrip("-+"), target) or covers(target, b.lstrip("-+")) for b in binds)
    return False


def caps_reach(s):
    """Whether the bounding set keeps a capability that bypasses file modes.
    No CapabilityBoundingSet= keeps every capability; an empty assignment
    (kept as an empty list) clears the set."""
    allowed = set() if "CapabilityBoundingSet" in s else None
    removed = set()
    for value in s.get("CapabilityBoundingSet", []):
        if value.startswith("~"):
            listed = set(value[1:].split())
            if allowed is None:
                removed |= listed
            else:
                allowed -= listed
        else:
            allowed = (allowed or set()) | set(value.split())
    return bool(DAC_CAPS - removed) if allowed is None else bool(allowed & DAC_CAPS)


def socket_reach(view, contract, kg, members):
    """Every service that can open the socket directory: a member of its group
    (or the engine user), or root with a capability that bypasses file modes.
    `members` maps a group to its supplementary members (/etc/group)."""
    target = contract["socket_parent"]["path"]
    group = contract["socket_group"]
    reach = set()
    for name in kg.unit_names(view):
        if not name.endswith(".service"):
            continue
        s = kg.settings(kg.effective(view, name))
        if not s or hidden(s, target):
            continue
        user = last(s.get("User", []), "root")
        dynamic = last(s.get("DynamicUser", []), "no") == "yes"
        groups = {last(s.get("Group", []))} | set(words(s.get("SupplementaryGroups", [])))
        member = user == contract["runtime_directory"]["user"] or group in groups or user in members.get(group, set())
        root = user in ("root", "0") and not dynamic
        if member or (root and caps_reach(s)):
            reach.add(name)
    return reach


def reach_errors(view, contract, kg, members, image=False):
    """Every unit that can reach the socket is listed, and the listed clients can.
    The image check also accepts the reviewed package units (D11)."""
    reach = socket_reach(view, contract, kg, members)
    allowed = set(contract["socket_clients"]) | set(contract["trusted_root_units"])
    if image:
        allowed |= set(contract.get("trusted_package_root_units", []))
    errors = [f"{n}: can reach {contract['socket_parent']['path']} and is not listed in engine-contract.json"
              for n in sorted(reach - allowed)]
    errors += [f"{n}: a socket client that cannot reach {contract['socket_parent']['path']}"
               for n in sorted(set(contract["socket_clients"]) - reach)]
    for name in contract["socket_hidden_from"]:
        s = kg.settings(kg.effective(view, name))
        if name in reach or not hidden(s, contract["socket_parent"]["path"]):
            errors.append(f"{name}: must not see {contract['socket_parent']['path']}")
    return errors, reach


def tmpfiles_errors(view, contract):
    """The socket's stable parent comes from tmpfiles with the contract's owner and mode."""
    parent = contract["socket_parent"]
    want = ["d", parent["path"], parent["mode"], parent["user"], parent["group"], "-", "-"]
    found = []
    for directory in ("etc/tmpfiles.d", "usr/lib/tmpfiles.d"):
        for name, kind in view.entries(directory).items():
            if kind == "file" and name.endswith(".conf"):
                for line in view.read(f"{directory}/{name}").splitlines():
                    fields = line.split()
                    if len(fields) > 1 and not fields[0].startswith("#") and covers(parent["path"], fields[1]):
                        found.append(fields)
    return [] if found == [want] else [f"tmpfiles: {parent['path']} must be exactly {' '.join(want)}, found {found}"]


def budget_errors(view, contract, kg, kiosk):
    """D1, D2: only the kiosk image's agent gets a budget above one job, and
    it is the contract's; every other image runs the agent's default."""
    s = kg.settings(kg.effective(view, "dbnode.service"))
    values = [v for v in s.get("ExecStart", []) if v]
    argv = values[-1].split() if values else []
    flags = [a for a in argv if a.startswith("-engine-recycle-") and a != "-engine-recycle"]
    want = budget_flags(contract, "kiosk" if kiosk else "default")
    found = [w for i, a in enumerate(argv) if a in flags for w in argv[i:i + 2]]
    return [] if found == want else [f"dbnode.service: restart budget flags are {found}, the contract needs {want}"]


def image_errors(view, contract, kg, members, image=False):
    """Every rule that the image source or the built image can show."""
    errors = contract_errors(contract) + draft_errors(contract, load(DRAFT_PIN_PATH))
    errors += unit_errors(view, contract, kg) + system_conf_errors(view, kg)
    errors += tmpfiles_errors(view, contract)
    errors += reach_errors(view, contract, kg, members, image)[0]
    return errors
