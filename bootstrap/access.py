import os
import sys
from pathlib import Path

import yaml

H = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(H / "cube-sso/bootstrap"))
from identity import apply, entry, find, rows, sec

os.umask(0o077)

cfg = yaml.safe_load((H / "src/Portal/config.yaml").read_text())["cloudflare"]
slug = cfg["client_id"]
team = cfg["team"]
f = Path(cfg["client_secret_file"])
assert f.is_file() and len(f.read_text().strip()) >= 32
a = []
for name in ["portal"]:
    p = find("providers/oauth2", name)
    uris = {r["url"] for r in p["redirect_uris"]}
    uris.update([u.replace(os.environ["IN"], os.environ["OUT"]) for u in uris])
    attrs = {
        k: p[k]
        for k in [
            "authorization_flow",
            "invalidation_flow",
            "signing_key",
            "grant_types",
            "property_mappings",
            "sub_mode",
            "include_claims_in_id_token",
        ]
    }
    attrs.update(
        client_id=name,
        client_secret=sec(name),
        redirect_uris=[
            dict(url=u, matching_mode="strict", redirect_uri_type="authorization")
            for u in sorted(uris)
        ],
    )
    a.append(entry("providers_oauth2.oauth2provider", dict(name=name), attrs))
rootcheck = 'request.user.is_active and request.user.is_superuser and request.user.type=="internal"'
expr = (
    "return {\n"
    + "".join(
        f'    "{k}": "allow" if ({rootcheck}) or (request.user.is_active and ak_is_group_member(request.user, name="cube-external-{n}")) else "deny",\n'
        for k, n in [("external_iam", "iam"), ("ssh_external_m", "m")]
    )
    + f'    "cube_native_admin": "allow" if {rootcheck} else "deny",\n'
    + "}"
)
# An installation with no published applications has no dynamic claims yet.
existing = next(
    (r["expression"] for r in rows("propertymappings/provider/scope")
     if r.get("name") == "Cube Cloudflare lab grants"),
    "",
)
expr = (
    expr[:-1]
    + "".join(
        "    " + l.strip() + "\n"
        for l in existing.splitlines()
        if l.strip().startswith(('"external_', '"ssh_external_'))
        and not l.strip().startswith(('"external_iam"', '"ssh_external_m"'))
    )
    + "}"
)
email = 'return {"email":request.user.email} if request.user.is_active and request.user.type=="internal" else {}'
for k, s, t in [("email", "email", email), ("grants", "profile", expr)]:
    a.append(
        entry(
            "providers_oauth2.scopemapping",
            dict(name="Cube Cloudflare lab " + k),
            dict(scope_name=s, expression=t),
        )
    )
apply("cfscopes", a)
attrs.update(
    client_id=slug,
    client_secret=f.read_text(),
    property_mappings=[
        r["pk"]
        for r in rows("propertymappings/provider/scope")
        if (r["scope_name"] == "openid" and r["name"] != "Cube web session")
        or r["name"].startswith("Cube Cloudflare lab ")
    ],
    redirect_uris=[
        dict(
            url="https://" + team + ".cloudflareaccess.com/cdn-cgi/access/callback",
            matching_mode="strict",
            redirect_uri_type="authorization",
        )
    ],
)
apply("cfauth", [entry("providers_oauth2.oauth2provider", dict(name=slug), attrs)])
apply(
    "cfapp",
    [
        entry(
            "core.application",
            dict(slug=slug),
            dict(
                name="Cube Access",
                provider=find("providers/oauth2", slug)["pk"],
                meta_hide=True,
            ),
        )
    ],
)
