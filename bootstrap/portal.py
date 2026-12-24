import json
import os
import sys
from pathlib import Path

H = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(H / "cube-sso/bootstrap"))
from identity import api, apply, entry, find, rows, sec

os.umask(0o077)
sys.path.insert(0, str(H / "cube-portal/policy"))
import engine as e


def build():
    if any(app.get("slug") == "portal" for app in rows("core/applications")):
        raise SystemExit("Portal already configured")
    find("policies/expression", "ldap access")
    owner = next(u for u in rows("core/users") if u["username"] == "akadmin")
    assert owner["is_superuser"]
    (H / "owner").write_text(owner["uuid"])
    flows = {r["slug"]: r["pk"] for r in rows("flows/instances")}
    shared = dict(invalidation_flow=flows["default-provider-invalidation-flow"])
    sign = next(
        r["pk"]
        for r in rows("crypto/certificatekeypairs")
        if "Self-signed" in r["name"]
    )
    scopes = [
        r["pk"]
        for r in rows("propertymappings/provider/scope")
        if r["scope_name"] in ("openid", "email", "profile")
    ]
    assert len(scopes) == 3
    urls = ["https://" + os.environ["PORTAL"] + "/oidc/callback"]
    roles = ["Cube status reader", "Cube POSIX membership bridge"]
    a = [
        entry(
            "rbac.role",
            dict(name=name),
            dict(permissions=["authentik_core.view_user", "authentik_core.view_group"]),
        )
        for name in roles
    ]
    a += [
        entry(
            "providers_oauth2.oauth2provider",
            dict(name="portal"),
            dict(
                authorization_flow=flows[
                    "default-provider-authorization-implicit-consent"
                ],
                grant_types=["authorization_code"],
                client_id="portal",
                client_secret=sec("portal"),
                redirect_uris=[
                    dict(
                        matching_mode="strict",
                        url=url,
                        redirect_uri_type="authorization",
                    )
                    for url in urls
                ],
                sub_mode="user_uuid",
                include_claims_in_id_token=True,
                signing_key=sign,
                property_mappings=scopes,
                **shared,
            ),
        ),
    ]
    apply("providers", a)
    print("providers ready")
    roleids = [find("rbac/roles", r)["pk"] for r in roles]
    group_names = sorted(e.MANAGED - e.LOCAL_GROUPS)
    a = []
    for name in group_names:
        gid = e.GIDS.get(name, 31000 if name == "cube-compute" else None)
        a.append(
            entry(
                "core.group",
                dict(name=name),
                dict(attributes={"gidNumber": gid} if gid else {}),
                permissions=[
                    dict(permission="authentik_core." + p, role=roleids[1])
                    for p in ["add_user_to_group", "remove_user_from_group"]
                ],
            )
        )
    a.extend(
        [
            entry("core.group", dict(name=e.NATIVE), dict(is_superuser=True)),
            entry(
                "core.group",
                dict(name="primary-akadmin"),
                dict(attributes={"gidNumber": 21030}),
            ),
            entry(
                "core.user",
                dict(username="akadmin"),
                dict(
                    attributes={
                        **owner["attributes"],
                        "uidNumber": 21030,
                        "gidNumber": 21030,
                        "loginShell": "/bin/bash",
                    }
                ),
            ),
        ]
    )
    for i, u in enumerate(["CUBE_STATUS_READER", "CUBE_POSIX_ROLES"]):
        a.append(
            entry(
                "core.user",
                dict(username=u),
                dict(
                    name=roles[i],
                    type="service_account",
                    roles=[roleids[i]],
                ),
            )
        )
    a.append(
        entry(
            "core.application",
            dict(slug="portal"),
            dict(
                name="Cube Portal",
                meta_hide=True,
                provider=find("providers/oauth2", "portal")["pk"],
            ),
        )
    )
    apply(
        "directory-base",
        [{k: v for k, v in x.items() if k != "permissions"} for x in a],
    )
    apply("directory", a)
    print("directory ready")
    users = {r["username"]: r for r in rows("core/users")}
    a = [
        entry(
            "core.token",
            dict(identifier=u),
            dict(user=users[u]["pk"], expiring=False, intent="api"),
        )
        for u in ["CUBE_STATUS_READER", "CUBE_POSIX_ROLES"]
    ]
    a += [
        entry(
            "policies_expression.expressionpolicy",
            dict(name="ldap access"),
            dict(
                expression='return request.user.username == "CUBE_LDAP_READER" or ak_is_group_member(request.user, name="cube-compute")'
            ),
        ),
    ]
    apply("apps", a)

    def token(u):
        return api("core/tokens/" + u + "/view_key/")["key"]

    groups = {
        g["name"]: g["pk"] for g in rows("core/groups") if g["name"] in group_names
    }
    assert len(groups) == len(group_names)
    (H / "posix").write_text(
        json.dumps(dict(groups=groups, token=token("CUBE_POSIX_ROLES")))
    )
    (H / "config").write_text(json.dumps(dict(token=token("CUBE_STATUS_READER"))))


build()
(H / "guard/owner").write_text((H / "owner").read_text())
(H / "native-group").write_text(find("core/groups", e.NATIVE)["pk"])
(H / "owner-email").write_text(
    next(u for u in rows("core/users") if u["username"] == "akadmin")["email"]
)

role = "Cube web session logout"
name = "CUBE_WEB_LOGOUT"
apply(
    "session-role",
    [
        entry(
            "rbac.role",
            dict(name=role),
            dict(
                permissions=[
                    "authentik_core.view_authenticatedsession",
                    "authentik_core.delete_authenticatedsession",
                    "authentik_core.view_user",
                ]
            ),
        ),
        entry(
            "providers_oauth2.scopemapping",
            dict(name="Cube web session"),
            dict(
                scope_name="openid",
                expression='return {"cube_session": str(token.session.uuid)} if token.session else {}',
            ),
        ),
    ],
)
scope = find("propertymappings/provider/scope", "Cube web session")
p = find("providers/oauth2", "portal")
apply(
    "session-user",
    [
        entry(
            "core.user",
            dict(username=name),
            dict(
                name=role,
                type="service_account",
                roles=[find("rbac/roles", role)["pk"]],
            ),
        ),
        entry(
            "providers_oauth2.oauth2provider",
            dict(name="portal"),
            dict(
                property_mappings=list(set(p["property_mappings"] + [scope["pk"]])),
                client_secret=sec("portal"),
            ),
        ),
    ],
)
u = next(r for r in rows("core/users") if r["username"] == name)
apply(
    "session-token",
    [
        entry(
            "core.token",
            dict(identifier=name),
            dict(user=u["pk"], intent="api", expiring=False),
        )
    ],
)

(H / "guard/slo").write_text(api("core/tokens/" + name + "/view_key/")["key"])
