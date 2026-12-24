"""Immutable global instance identities. The caller owns the transaction."""
from uuid import UUID, uuid4


class Conflict(ValueError):
    pass


def canonical(value):
    if not isinstance(value, str):
        raise ValueError("实例 UUID 必须是完整的 36 位字符串")
    try:
        uid = UUID(value)
    except ValueError:
        raise ValueError("实例 UUID 格式无效") from None
    if str(uid) != value.lower() or uid.int in (0, 2**128 - 1):
        raise ValueError("请使用有效的完整实例 UUID")
    return str(uid)


def allocate(db, requested, kind, ref):
    """Reserve without overwriting a row, including when two writers race."""
    assigned = requested not in (None, "")
    for _ in range(16):
        uid = canonical(requested) if assigned else str(uuid4())
        if db.execute(
            """INSERT INTO cube_instances(instance,kind,ref) VALUES(%s,%s,%s)
            ON CONFLICT DO NOTHING RETURNING instance""", (uid, kind, ref)
        ).fetchone():
            return uid
        if assigned or db.execute("SELECT 1 FROM cube_instances WHERE ref=%s", (ref,)).fetchone():
            raise Conflict("实例 UUID 或编号已登记，已移除的标识也不能复用")
    raise Conflict("无法分配实例 UUID，请重试")


def infrastructure():
    import storage
    titles = {"management": "管理节点", "portal": "Cube Portal", "sso": "Cube ID · SSO"}
    with storage.connect() as db:
        return [dict(id=ref, kind=kind, title=titles[kind], instance=uid)
                for ref, kind, uid in db.execute(
                    "SELECT ref,kind,instance::text FROM cube_instances WHERE ref IN ('m','portal','sso') ORDER BY ref"
                )]
