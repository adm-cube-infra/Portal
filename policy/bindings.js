"use strict";
(() => {
  const dialog = $("#bindings");
  const names = {
    free: "可关联",
    bound: "已关联",
    frozen: "已冻结",
    past: "已停止共享",
    record: "已共享",
  };
  const verbs = {
    bind: "关联",
    freeze: "解除并冻结",
    restore: "恢复独立登录",
    release: "停止共享",
  };
  const outcomes = {
    done: "成功",
    pending: "开始",
    check: "待核查",
    rejected: "未执行",
  };
  const options = (obj) =>
    entries(obj)
      .map(([k, v]) => `<option value="${esc(k)}">${esc(v)}</option>`)
      .join("");
  const date = (t) => (t ? new Date(t * 1000).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai", hour12: false }) : "—");
  let serial = 0,
    writing = false;
  dialog.oncancel = (e) => {
    if (writing) e.preventDefault();
  };
  window.addEventListener("pagehide", () => {
    if (dialog.open) dialog.close();
  });
  dialog.onclose = () => {
    ++serial;
    dialog.replaceChildren();
  };
  $("#bindings-open").onclick = () => {
    const apps=state.bindingApps;
    if (state.delegated || state.personal) return;
    const users = Object.fromEntries(
      entries(state.users).map(([k, u]) => [k, u.username]),
    );
    if (state.bindingOwner) users[state.bindingOwner] = state.emailTargets[state.bindingOwner];
    users[state.actorId] = state.username;
    dialog.innerHTML = `<div class="dialog-head"><h2>身份关联</h2><button id="link-exit">关闭</button></div>
    <div class="dialog-body"><div class="link-line"><select id="link-user" aria-label="Cube ID">${options(Object.fromEntries(entries(users).map(([key, username]) => [key, userLabel(key) || username])))}</select><select id="link-app" aria-label="应用">${options(apps)}</select><button id="link-events">操作记录</button></div><section id="link-results" aria-live="polite"></section></div>`;
    const who = $("#link-user"),
      service = $("#link-app"),
      box = $("#link-results");
    who.value = kind === "users" && users[id] ? id : state.actorId;
    $("#link-exit").onclick = () => dialog.close();
    async function show(history = false) {
      const ticket = ++serial,
        target = who.value,
        app = service.value,
        name = users[target],
        records = app.startsWith("records-");
      const query = { target, app, version: state.version };
      box.textContent = "正在读取…";
      try {
        const data = await request("bindings", {
          ...query,
          op: history ? "history" : "list",
        });
        if (ticket !== serial) return;
        if (history) {
          box.innerHTML =
            data.events
              .map(
                (x) =>
                  `<div class="link-line"><div>${esc(x.actor)} · ${esc(apps[x.app])} · ${esc(verbs[x.op])} · ${esc(x.label)}<small>${date(x.at)}</small></div>${esc(outcomes[x.result])}</div>`,
              )
              .join("") || "暂无记录";
          return;
        }
        const linked = data.rows.some((x) => x.state === "bound");
        box.innerHTML =
          '<div class="link-line"><input type="search" placeholder="搜索账号或 UID" aria-label="搜索账号"><button>刷新</button></div><div></div>';
        const list = box.lastElementChild,
          search = box.querySelector("input");
        box.querySelector("button").onclick = () => show();
        function render() {
          list.replaceChildren();
          for (const row of data.rows
            .filter((x) =>
              x.label.toLowerCase().includes(search.value.toLowerCase()),
            )
            .sort(
              (a, b) =>
                Number(b.state === "bound") - Number(a.state === "bound"),
            )) {
            const line = document.createElement("div");
            line.className = "link-line";
            line.innerHTML = `<div>${esc(row.label)}<small>${names[row.state]}${row.localAdmin ? " · 本地管理员" : ""}${records ? " · " + date(row.first) + " 至 " + date(row.last) : ""}</small></div>`;
            const ops =
              row.state === "bound"
                ? ["freeze", "restore"]
                : row.state === "record"
                  ? ["release"]
                  : row.state === "frozen"
                    ? ["bind", "restore"]
                    : ["bind"];
            for (const op of ops) {
              if (op === "bind" && linked) continue;
              const btn = document.createElement("button");
              btn.textContent = verbs[op];
              btn.onclick = async () => {
                const turn = ++serial;
                box.textContent = "正在检查账号、权限和运行状态…";
                let preview;
                try {
                  preview = await request("bindings", {
                    ...query,
                    op,
                    id: row.id,
                    stamp: data.stamp,
                    preview: true,
                  });
                } catch (e) {
                  preview = { blockers: [e.message] };
                }
                if (turn !== serial) return;
                const disabled = !preview.ticket;
                const items = (lines) =>
                  "<ul>" +
                  lines.map((x) => "<li>" + esc(x) + "</li>").join("") +
                  "</ul>";
                const head = `<h3>操作预览 · ${verbs[op]}</h3><p>${esc(name)} · ${esc(apps[app])} · ${esc(row.label)}</p>`;
                if (disabled) {
                  box.innerHTML =
                    head +
                    "<strong>暂时无法执行</strong>" +
                    items(preview.blockers || ["请刷新后重试"]) +
                    "<button>返回列表</button>";
                  box.querySelector("button").onclick = () => show();
                  return;
                }
                const note = records
                  ? ""
                  : op === "bind"
                    ? (row.localAdmin ? "原独立密码将失效。" : "原独立密码将失效，应用权限仍需单独授予。")
                    : op === "freeze"
                      ? "冻结原账号，保留数据。"
                      : "重设独立密码，新密码仅显示一次。";
                box.innerHTML =
                  head +
                  items(preview.plan) +
                  `<p>${note}</p><label>输入 Cube ID <strong>${esc(name)}</strong> 确认 <input autocomplete="off"></label><div class="link-line"><button>取消</button><button disabled>${verbs[op]}</button></div><p role="alert"></p>`;
                const input = box.querySelector("input"),
                  [cancel, submit] = box.querySelectorAll("button");
                cancel.onclick = () => show();
                const status = box.querySelector('[role="alert"]');
                let idle = false;
                const active = () =>
                  turn === serial && submit.isConnected && !writing;
                const refresh = () => {
                  submit.disabled = !idle || writing || input.value !== name;
                };
                input.oninput = refresh;
                input.focus();
                async function monitor() {
                  let revision;
                  status.textContent = "正在核对操作状态…";
                  while (active()) {
                    try {
                      const result = await request(
                        "bindings-status",
                        { revision },
                        AbortSignal.timeout(18000),
                      );
                      if (!active()) return;
                      if (result.busy !== false) {
                        idle = false;
                        status.textContent =
                          "正在执行上一笔身份操作，完成后即可提交。";
                      } else {
                        idle = true;
                        status.textContent = "";
                      }
                      revision = result.revision;
                      refresh();
                    } catch (e) {
                      if (!active()) return;
                      idle = false;
                      refresh();
                      status.textContent = "暂时无法确认操作状态，正在重试。";
                      revision = undefined;
                      await new Promise((resolve) => setTimeout(resolve, 2000));
                    }
                  }
                }
                monitor();
                submit.onclick = async () => {
                  if (!active() || !idle || submit.disabled) return;
                  writing = true;
                  status.textContent = "正在执行，请等待核验完成…";
                  dialog
                    .querySelectorAll("button,select,input")
                    .forEach((x) => (x.disabled = true));
                  try {
                    const result = await request("bindings", {
                      ...query,
                      op,
                      id: row.id,
                      stamp: data.stamp,
                      ticket: preview.ticket,
                      confirm: input.value,
                    });
                    if (result.revision) {
                      submitted(result);
                      monitor();
                    }
                    box.innerHTML = `<p>${verbs[op]}成功 · ${esc(result.login || row.label)}</p>${result.notice ? "<p>" + esc(result.notice) + "</p>" : ""}${result.password ? "<p>新密码 <code>" + esc(result.password) + "</code></p>" : ""}<button>返回列表</button>`;
                  } catch (e) {
                    box.innerHTML =
                      "<p>" + esc(e.message) + "</p><button>重新核对</button>";
                  } finally {
                    writing = false;
                    dialog
                      .querySelectorAll("button,select")
                      .forEach((x) => (x.disabled = false));
                  }
                  box.querySelector("button").onclick = () => show();
                };
              };
              line.append(btn);
            }
            list.append(line);
          }
          if (!list.childElementCount)
            list.textContent = "没有匹配的账号或记录";
        }
        search.oninput = render;
        render();
      } catch (e) {
        if (ticket === serial) box.textContent = e.message;
      }
    }
    who.onchange = service.onchange = () => show();
    $("#link-events").onclick = () => show(true);
    dialog.showModal();
    show();
  };
})();
