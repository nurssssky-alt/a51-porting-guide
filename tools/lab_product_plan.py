from dataclasses import dataclass

@dataclass(frozen=True)
class Module:
    requires: tuple = ()
    roles: tuple = ()
    queries: tuple = ()
    min_api: int = 23
    native_abis: tuple = ()
    reviewed: bool = True

# Все имена и сведения вымышлены. BASE — неизменяемая основа.
BASE = {"BASE"}
MOD = {
    "LabReader": Module(("LabDecoder",), ("read-pdf",), ("LabCatalog",)),
    "LabAltReader": Module(("LabDecoder",), ("read-pdf",)),
    "LabDecoder": Module(),
    "LabNotes": Module(),
    "LabCatalog": Module(),
    "LabArmOnly": Module(native_abis=("arm64-v8a",)),
    "LabNewApi": Module(min_api=35),
    "LabIncomplete": Module(("UnknownDependency",)),
    "LabReview": Module(reviewed=False),
}

def plan(current, add, omit, required_roles, provider, api=34, abi="x86_64"):
    current, add, omit = map(set, (current, add, omit))
    if BASE & omit or add & omit:
        raise ValueError("conflicting changes or base omission")
    if (current | add | omit | set(provider.values())) - (MOD.keys() | BASE):
        raise ValueError("unknown module")
    if any(not MOD[n].reviewed for n in omit):
        raise ValueError("unreviewed omission")
    if set(provider) != set(required_roles):
        raise ValueError("explicit provider required for every role")
    for role, name in provider.items():
        if name not in MOD or role not in MOD[name].roles:
            raise ValueError("provider does not declare role")
    result, why = set(BASE), {n: "locked baseline" for n in BASE}
    queue = [(n, "explicit product choice") for n in sorted((current | add) - omit)]
    queue += [(n, "required role: " + r) for r, n in sorted(provider.items())]
    while queue:
        name, reason = queue.pop(0)
        if name in omit:
            raise ValueError("omission breaks " + reason + ": " + name)
        if name in result:
            continue
        if name not in MOD:
            raise ValueError("unresolved dependency: " + name)
        m = MOD[name]
        if not m.reviewed or m.min_api > api:
            raise ValueError("unreviewed or incompatible API: " + name)
        if m.native_abis and abi not in m.native_abis:
            raise ValueError("incompatible ABI: " + name)
        result.add(name)
        why[name] = reason
        queue += [(d, "requirement of " + name) for d in m.requires]
        # queries специально не являются рёбрами обязательной установки.
    return result, why

current = {"LabReader", "LabDecoder", "LabNotes", "LabCatalog"}
roles = {"read-pdf"}
default = {"read-pdf": "LabReader"}
result, why = plan(current, [], ["LabCatalog"], roles, default)
assert result == {"BASE", "LabReader", "LabDecoder", "LabNotes"}
assert "LabCatalog" not in result
print("PASS: optional catalog not selected")

result, why = plan(current, ["LabAltReader"], ["LabReader", "LabCatalog"],
                   roles, {"read-pdf": "LabAltReader"})
assert result == {"BASE", "LabAltReader", "LabDecoder", "LabNotes"}
print("PASS: explicit compatible replacement; helper retained")

result, why = plan({"LabNotes"}, [], [], roles, default)
assert why["LabDecoder"] == "requirement of LabReader"
print("PASS: transitive install requirement included")

negative = [
    ([], ["BASE"], roles, default, "locked base"),
    ([], ["LabDecoder"], roles, default, "required helper"),
    ([], ["LabReader"], roles, default, "required role"),
    ([], [], roles, {"read-pdf": "LabNotes"}, "wrong role"),
    ([], [], roles, {}, "unspecified provider"),
    (["LabArmOnly"], [], roles, default, "ABI"),
    (["LabNewApi"], [], roles, default, "API"),
    (["LabIncomplete"], [], roles, default, "unresolved requirement"),
    ([], ["LabReview"], roles, default, "unreviewed omission"),
    ([], ["NotKnown"], roles, default, "unknown module"),
]
for add, omit, required, provider, case in negative:
    try:
        plan(current, add, omit, required, provider)
    except ValueError as e:
        print("PASS: blocked", case, "-", e)
    else:
        raise AssertionError("unexpectedly accepted: " + case)
print("13/13 static synthetic cases passed; device tests NOT_RUN")
