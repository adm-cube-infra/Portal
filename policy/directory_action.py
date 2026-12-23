"""Run in the lab authentik runtime. A single operation is one database transaction."""

import json, sys, re
from authentik.root.setup import setup

setup()
import django

django.setup()
from django.db import transaction, connection
from django.db.models import Q
from authentik.core.models import User, Group
from authentik.stages.password.models import PasswordDevice

ARCHIVE = "users/cube-archive/"


@transaction.atomic
def perform(data):
    users = User.objects.select_for_update()
    if data["action"] == "display-name":
        u = users.get(uuid=data["uuid"], type="internal", is_active=True)
        name = data["name"].strip()
        if (
            not name
            or len(name) > 64
            or not name.isprintable()
            or u.path.startswith(ARCHIVE)
        ):
            raise PermissionError()
        if u.name != data["previous"]:
            return {"error": "名称已在其他页面更新，请重新载入"}
        u.name = name
        u.save(update_fields=["name"])
        return {"name": name}
    if data["action"] == "sync-external":
        from authentik.providers.oauth2.models import ScopeMapping

        scope = ScopeMapping.objects.select_for_update().get(
            name="Cube Cloudflare lab grants", scope_name="profile"
        )
        original = scope.expression
        expr = original.rstrip()
        if not expr.startswith("return {") or not expr.endswith("}"):
            raise PermissionError()
        for node, ids in data["members"].items():
            if not re.fullmatch(r"c[1-9][0-9]{0,2}", node):
                raise PermissionError()
            name = "cube-external-" + node
            group, _ = Group.objects.get_or_create(
                name=name, defaults={"attributes": {"CUBE_NODE": node}}
            )
            if (
                group.is_superuser
                or group.parents.exists()
                or group.roles.exists()
                or group.attributes.get("CUBE_NODE") != node
            ):
                raise PermissionError()
            members = list(
                users.filter(uuid__in=ids, is_active=True, type="internal").exclude(
                    path__startswith=ARCHIVE
                )
            )
            if sorted(str(x.uuid) for x in members) != ids:
                raise PermissionError()
            if set(group.users.values_list("pk", flat=True)) != {u.pk for u in members}:
                group.users.set(members)
            if (
                sorted(str(x) for x in group.users.values_list("uuid", flat=True))
                != ids
            ):
                raise PermissionError()
            line = f'    "ssh_external_{node}": "allow" if request.user.is_active and ak_is_group_member(request.user, name="{name}") else "deny",\n'
            if data["enabled"][node] and line not in expr:
                if f'"ssh_external_{node}"' in expr:
                    raise PermissionError()
                expr = expr[:-1] + line + "}"
            if not data["enabled"][node]:
                expr = expr.replace(line, "")
        if expr != original.rstrip():
            scope.expression = expr
            scope.save()
        return {"matched": True}
    if data["action"] == "sync-native":
        group = Group.objects.select_for_update().get(
            pk=data["group"], name="cube-authentik-roots", is_superuser=True
        )
        if group.parents.exists() or group.roles.exists():
            raise PermissionError()
        members = list(
            users.filter(
                uuid__in=data["members"], type="internal", is_active=True
            ).exclude(path__startswith=ARCHIVE)
        )
        group.users.set(members)
        return {"members": sorted(str(u.uuid) for u in members)}
    # Claim before any mutation. A recovery probe that wins this race
    # seals an unstarted request, including a delayed docker exec.
    ident = data["operation"]
    if not re.fullmatch("[a-f0-9]{32}", ident):
        raise PermissionError()
    with connection.cursor() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS cube_iam_receipts(
            id varchar(32) PRIMARY KEY, subject uuid, activated boolean DEFAULT false,
            action text NOT NULL, username text NOT NULL)""")
        c.execute(
            "INSERT INTO cube_iam_receipts(id,action,username) VALUES(%s,%s,%s) ON CONFLICT DO NOTHING",
            [ident, data["action"], data["username"]],
        )
        claimed = c.rowcount == 1
        if data["action"] in ("probe", "activate") or not claimed:
            c.execute(
                "SELECT subject,activated,action,username FROM cube_iam_receipts WHERE id=%s FOR UPDATE",
                [ident],
            )
            subject, active, action, name = c.fetchone()
            if name != data["username"]:
                raise PermissionError()
            if data["action"] == "probe":
                return {"uuid": str(subject) if subject else None}
            if (
                data["action"] != "activate"
                or action != "create"
                or str(subject) != data["uuid"]
            ):
                raise PermissionError()
            if not active:
                user = users.get(
                    uuid=subject, username=name, type="internal", path="users/cube"
                )
                user.is_active = True
                user.save(update_fields=["is_active"])
                c.execute(
                    "UPDATE cube_iam_receipts SET activated=true WHERE id=%s", [ident]
                )
            return {"uuid": str(subject)}
    actor = users.get(pk=data["actor"], is_active=True, type="internal")
    if actor.is_superuser != data["root"] or actor.path.startswith(ARCHIVE):
        raise PermissionError()
    if (
        not actor.is_superuser
        and not actor.groups.filter(name="cube-iam-admins").exists()
    ):
        raise PermissionError()
    op = data["action"]
    name = data["username"]
    if op in ("create", "email"):
        from django.core.validators import validate_email
        from django.core.exceptions import ValidationError

        email = data["email"]
        try:
            validate_email(email)
        except ValidationError:
            return {"error": "邮箱格式无效"}
        with connection.cursor() as c:
            c.execute("SELECT pg_advisory_xact_lock(71932,10)")
        if User.objects.filter(email__iexact=email).exists() or email in (
            "akadmin@example.test",
            "root@example.com",
        ):
            return {"error": "邮箱已占用。"}
    if op == "email":
        u = users.get(uuid=data["uuid"], username=name, type="internal")
        if (
            u.path.startswith(ARCHIVE)
            or u.email != data["previous"]
            or (
                not actor.is_superuser
                and (
                    u.pk == actor.pk
                    or u.is_superuser
                    or u.groups.filter(
                        name__in=["cube-iam-admins", "cube-authentik-roots"]
                    ).exists()
                )
            )
        ):
            raise PermissionError
        u.email = email
        u.save(update_fields=["email"])
        from authentik.core.models import AuthenticatedSession

        for session in AuthenticatedSession.objects.filter(user=u):
            session.delete()
    elif op == "create":
        if (
            not re.fullmatch("[a-z][a-z0-9_-]{2,30}", name)
            or not 12 <= len(data["password"]) <= 128
        ):
            raise PermissionError()
        if (
            User.objects.filter(
                Q(username__iexact=name) | Q(email__iexact=email)
            ).exists()
            or Group.objects.filter(name__iexact="primary-" + name).exists()
        ):
            return {"error": "用户名或邮箱已占用。归档账号的身份不能复用。"}
        occupied = set(data["reserved_numbers"])
        for attrs in list(User.objects.values_list("attributes", flat=True)) + list(
            Group.objects.values_list("attributes", flat=True)
        ):
            for key in ("uidNumber", "gidNumber"):
                if str(attrs.get(key, "")).isdigit():
                    occupied.add(int(attrs[key]))
        number = next(i for i in range(22000, 30000) if i not in occupied)
        Group.objects.create(name="primary-" + name, attributes={"gidNumber": number})
        u = User.objects.create(
            username=name,
            name=data["name"],
            path="users/cube",
            type="internal",
            email=email,
            is_active=False,
            attributes=dict(uidNumber=number, gidNumber=number, loginShell="/bin/bash"),
        )
        PasswordDevice.set_password(u, data["password"])
    else:
        u = users.get(uuid=data["uuid"], username=name, type="internal")
        if (
            u.pk == actor.pk
            or u.is_superuser
            or u.path.startswith(ARCHIVE) != (op == "restore")
            or (op != "restore" and u.is_active != data["active"])
            or u.roles.exists()
            or u.groups.exclude(name__startswith="cube-").exists()
        ):
            raise PermissionError()
        if (
            not actor.is_superuser
            and u.groups.filter(name__in=data["protected_groups"]).exists()
        ):
            raise PermissionError()
        if op == "restore":
            if not actor.is_superuser or not 12 <= len(data["password"]) <= 128:
                raise PermissionError()
            from authentik.stages.authenticator_totp.models import TOTPDevice
            from authentik.stages.authenticator_static.models import StaticDevice
            from authentik.stages.authenticator_webauthn.models import WebAuthnDevice

            for device in (TOTPDevice, StaticDevice, WebAuthnDevice):
                device.objects.filter(user=u).delete()
            u.path = u.path.removeprefix(ARCHIVE)
            PasswordDevice.set_password(u, data["password"])
        elif op not in ("disable", "enable", "archive"):
            raise PermissionError()
        u.is_active = op == "enable"
        if op == "archive":
            u.path = ARCHIVE + u.path
            u.groups.clear()
            PasswordDevice.set_password(u, None)
        u.save()
    with connection.cursor() as c:
        c.execute(
            "UPDATE cube_iam_receipts SET subject=%s WHERE id=%s", [str(u.uuid), ident]
        )
    return {"uuid": str(u.uuid)}


try:
    result = perform(json.load(sys.stdin))
except (PermissionError, User.DoesNotExist):
    result = {"denied": True}
print("CUBE_RESULT " + json.dumps(result))
