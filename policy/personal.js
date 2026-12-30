"use strict";
const stamp = (us) =>
  new Date(us / 1000).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai", hour12: false });
const nodeLabel = (n) =>
  state.nodeLabels?.[n] || state.personal?.find(app=>app.node===n)?.title || state.apps?.find(a=>a.id===n)?.title || n;
function actionLabel(a) {
  return (
    {
      "add-key": "登记公钥",
      "revoke-key": "撤销公钥",
      "revoke-and-close": "撤销并断连",
      "close-session": "退出 SSH 会话",
      "close-node": "退出 SSH 并清理任务",
    }[a] || a
  );
}
function cred(r) {
  return r.auth === "password" ? "密码" : r.fp || "认证方式待核对";
}
function displayResult(r) {
  if (!r) return "等待节点回执";
  const [type, count] = r.split(":");
  return (
    {
      closed: "已断开 " + count + " 条",
      gone: "无匹配连接",
      unknown: "已断开 " + count + " 条，另有来源不明的连接",
      failed: "执行失败",
    }[type] || "待核对"
  );
}
const rec = (a, b) =>
  '<div class="record"><strong>' +
  esc(a) +
  "</strong><span>" +
  esc(b) +
  "</span></div>";
const sessionTitle = (r) =>
  nodeLabel(r.n || r.node) +
  (r.external ? " · 外网入口 · " : " · 内网入口 · ") +
  r.ip +
  " · " +
  stamp(r.at);
let profileSeq = 0;
async function loadProfile(subject, notice = "") {
  const serial = ++profileSeq,
    own = !subject,
    dest = $(own ? "#profile" : "#key-admin");
  if (!own) dest.hidden = false;
  const payload = own ? {} : { subject };
  const current = () => serial === profileSeq && (own || subject === id);
  if (!own || !dest.children.length)
    dest.textContent = "正在核对身份和节点连接…";
  try {
    const d = await request("profile", payload);
    if (!current()) return;
    const hosts = entries(d.hosts),
      list = entries(d.info).flatMap(([n, v]) =>
        v.sessions.map((x) => ({ ...x, n, online: v.online })),
      );
    const config = hosts
      .map(
        ([n, h]) =>
          (d.lan?.[n]?.ip === h ? "# " + d.lan[n].name + " / " + h + "\n" : "") +
          "Host cube-" +
          n +
          "\n    HostName " +
          sshHost(d.lan?.[n], h) +
          "\n    User " +
          d.username +
          (SSH_PORT === 22 ? "" : "\n    Port " + SSH_PORT) +
          (d.external?.[n]
            ? "\n\nHost cube-" +
              n +
              "-external\n    HostName " +
              d.external[n] +
              "\n    User " +
              d.username +
              "\n    ProxyCommand cloudflared access ssh --hostname %h"
            : ""),
      )
      .join("\n\n");
    const title = (s) => "<h2>" + esc(s) + "</h2>",
      detail = (s, x) =>
        "<details><summary>" + esc(s) + "</summary>" + x + "</details>";
    const block = (head, body) => {
      const key = {
        账户与安全: "account",
        我的生效权限与策略: "permissions",
        关联账号与用量: "linked",
        "SSH 连接": "connect",
        "SSH 公钥": "keys",
      }[head];
      return (
        '<section data-page="' + key + '">' + (own ? "" : title(head)) + body + "</section>"
      );
    };
    let html =
      (own ? "" : '<div class="bar"><strong>' + esc(d.username + " · 凭据管理") +
      '</strong><button data-refresh>刷新状态</button></div>') + '<p class="ok" role="status">' +
      esc(notice) +
      "</p>";
    if (own) {
      html += block(
        "账户与安全",
        (state.iam ? identityControls() : "") + "<p>Cube ID　" +
          esc(d.subject) +
          '</p><a href="/if/user/settings">Cube ID 账号设置</a> · <a href="/if/flow/default-password-change/?next=%2Fif%2Fuser%2Fsettings">修改密码</a>' +
          detail(
            "最近的 Cube ID 登录",
            '<div data-recent-logins role="status"></div>',
          ),
      );
      html += block(
        "我的生效权限与策略",
        d.rights
          .map((x) =>
            rec(x.title, (x.value ? "已启用" : "已关闭") + " · " + x.source),
          )
          .join(""),
      );
      let accounts = "";
      for (const app of d.linkedApps || [])
        accounts += '<div id="linked-' + esc(app.id) + '">正在核对关联身份…</div>';
      for (const ledger of d.ledgers || [])
        accounts += '<div id="usage-mini-' + esc(ledger.id) + '">正在加载本人用量…</div>';
      if (accounts) html += block("关联账号与用量", accounts);
      const sites = state.personal.filter(app => app.origin);
      const web = sites.length ? title("网页应用") + sites.map(app =>
        '<article class="endpoint"><strong>' + esc(app.title) + '</strong>' +
        '<span>内网 · <a target="_blank" rel="noopener" href="' + esc(app.origin) + '">' + esc(app.origin) + '</a>' +
        (app.lan?.ip ? ' · ' + esc(app.lan.ip) : '') + '</span>' +
        (app.publicOrigin ? '<span>外网 · <a target="_blank" rel="noopener" href="' + esc(app.publicOrigin) + '">' + esc(app.publicOrigin) + '</a></span>' : '') +
        '</article>').join("") : "";
      if (hosts.length || sites.length)
        html += block(
          "SSH 连接",
          (hosts.length ? title("SSH") + hosts
            .map(
              ([n, h]) =>
                '<article class="endpoint ssh-node" tabindex="-1" data-host="' + esc(n) + '">' +
                rec(
                  nodeLabel(n),
                  "UID " + ((n === "m" ? d.managementUid : d.info[n]?.uid) ?? "未报告") +
                    (n === "m" || d.info[n]?.online ? "" : " · 节点回执过期"),
                ) +
                "<div>" + connectionLines(d.lan?.[n], h, d.external?.[n], d.externalStatus?.[n]) + "</div>" +
                '<div class="record"><code>' +
                esc(sshCommand(d.username, d.lan?.[n], h)) +
                "</code><button data-copy>复制 " + esc(nodeLabel(n)) + " 内网命令</button></div>" +
                (d.external?.[n] ? '<div class="record"><code>' +
                esc("ssh -o 'ProxyCommand=cloudflared access ssh --hostname %h' " + d.username + "@" + d.external[n]) +
                "</code><button data-copy>复制 " + esc(nodeLabel(n)) + " 外网命令</button></div>" : "") + "</article>",
            )
            .join("") +
            '<details class="ssh-config"><summary>' +
              title("SSH 配置 · VS Code Remote SSH") +
              "</summary><p>添加到 ~/.ssh/config</p>" +
                (Object.keys(d.external || {}).length
                  ? "<p>使用 VS Code 或命令行从外网连接需安装 cloudflared。</p>"
                  : "") +
                "<pre>" +
                esc(config) +
                "</pre><button data-config>复制配置</button></details>" : "") + web,
        );
    }
    if (d.keys) {
      const receipts = d.results.length
          ? detail(
              "断连回执",
              d.results
                .map((r) =>
                  rec(
                    nodeLabel(r.node) + " · " + stamp(r.at),
                    displayResult(r.result) + " · " + r.item,
                  ),
                )
                .join(""),
            )
          : "";
      const audit = title("公钥与连接审计") + (
        d.audit
          .map((r) =>
            rec(
              actionLabel(r.action) + " · " + r.actor + " · " + stamp(r.at),
              r.item,
            ),
          )
          .join("") || "<p>暂无变更</p>");
      html += block(
        "SSH 公钥",
          d.keys
            .map(
              (k, i) =>
                '<article><div class="bar"><strong>' +
                esc(k.label) +
                '</strong><button data-revoke="' +
                i +
                '">撤销</button></div><p>' +
                esc(k.body.split(" ")[0]) +
                " · " +
                stamp(k.created) +
                "</p><code>" +
                esc(k.fp) +
                "</code>" +
                detail("查看公钥", "<code>" + esc(k.body) + "</code>") +
                "</article>",
            )
            .join("") +
          (own
            ? '<div class="new-key"><h2>添加公钥</h2><label>设备备注<input id="key-label" placeholder="例如 实验室工作站" maxlength="80"></label><label>OpenSSH 公钥<textarea id="key-text" rows="3" placeholder="ssh-ed25519 …"></textarea></label><p>粘贴 .pub 文件中的单行公钥。</p><button data-add>添加公钥</button></div>'
            : "") + '<article class="key-audit">' + audit + receipts + "</article>",
      );
      if (own && hosts.some(([n]) => n !== "m")) {
        html +=
          '<div id="ssh-mine" data-page="ssh"></div>' +
          '<details open data-page="ssh"><summary>最近观测到的 SSH 连接</summary>' +
          '<div id="ssh-history">正在读取…</div></details>';
      }
    }
    dest.innerHTML = html;
    if (own) {
      for (const item of dest.querySelectorAll(":scope > details"))
        item.dataset.page = item.previousElementSibling.dataset.page;
      const recent = dest.querySelector("[data-recent-logins]");
      let loading = false;
      recent?.closest("details").addEventListener("toggle", async (event) => {
        if (!event.currentTarget.open || loading) return;
        loading = true;
        recent.textContent = "正在读取…";
        try {
          const { events } = await request("recent-logins");
          recent.innerHTML = events.map(([at, ip]) => rec(stamp(at * 1e6), ip || "未记录"))
            .join("") || "近 30 天暂无登录记录";
        } catch {
          recent.textContent = "登录记录暂时无法读取，请重新展开重试。";
        } finally {
          loading = false;
        }
      });
      const linked = dest.querySelector('[data-page="linked"]');
      if (linked) {
        let generation = 0;
        linked.addEventListener("activate", async () => {
          const check = ++generation;
          const latest = () => check === generation && linked.isConnected;
          for (const app of d.linkedApps || []) {
            const row = document.getElementById("linked-" + app.id);
            if (row) request("linked-account", {instance: app.id})
              .then(r => { if (latest()) row.innerHTML = rec(app.title, r.login || "尚未关联"); })
              .catch(() => { if (latest()) row.innerHTML = rec(app.title, "暂时无法核对"); });
          }
          await Promise.all((d.ledgers || []).map(async ledger => {
            const mini = document.getElementById("usage-mini-" + ledger.id);
            if (!mini) return;
            try {
              const u = await request("usage", {instance: ledger.id});
              if (!latest()) return;
              mini.innerHTML =
                rec(
                  ledger.title,
                  {
                    ok: "已关联 · 近七天本人用量",
                    no_nodes: "暂无已关联的个人用量记录",
                    empty: "近七天暂无本人用量",
                    disabled: "台账账户已停用",
                    unlinked: "请先通过 Cube ID 登录台账",
                  }[u.state],
                ) +
                (u.state === "ok"
                  ? [
                      ["cpu", "CPU 核·小时"],
                      ["gpu", "GPU 卡·小时"],
                      ["ram", "RAM 峰值 GiB"],
                      ["login", "登录节点小时"],
                    ]
                      .map(([key, label]) => rec(label, u[key] == null ? "N/A" : Number(u[key]).toLocaleString("zh-CN", {maximumFractionDigits: 4})))
                      .join("")
                  : "");
            } catch {
              if (latest()) mini.textContent = ledger.title + " 暂时不可用，请稍后刷新。";
            }
          }));
        });
      }
      if (state.iam) setupIdentity();
      personalNav();
      showPersonal();

    }
    const status = dest.querySelector('[role="status"]');
    const perform = async (route, data) => {
      dest.inert = true;
      try {
        await request(route, { ...payload, ...data });
        if (current())
          await loadProfile(
            subject,
            data.close || route === "close-session"
              ? "请求已提交，请刷新查看各节点回执。"
              : "已保存",
          );
      } finally {
        dest.inert = false;
      }
    };
    dest.onclick = async (ev) => {
      const btn = ev.target.closest("button");
      if (!btn || !current()) return;
      const a = btn.dataset;
      try {
        if ("refresh" in a) return await loadProfile(subject);
        if ("copy" in a || "config" in a) {
          await navigator.clipboard.writeText(
            "copy" in a
              ? btn.previousElementSibling.textContent
              : config + "\n",
          );
          btn.textContent = "已复制";
          return;
        }
        if ("add" in a) {
          const key = $("#key-text").value.trim();
          if (/PRIVATE KEY|[\r\n]/.test(key))
            throw Error("只允许粘贴一行 .pub 公钥");
          await perform("add-key", { label: $("#key-label").value, key });
        }
        if ("revoke" in a) {
          const k = d.keys[a.revoke],
            dialog = document.createElement("dialog");
          dialog.innerHTML =
            '<div class="dialog-head">' + title("撤销公钥 · " + k.label) +
            '<button>取消</button></div><div class="dialog-body"><code>'  +
            esc(k.fp) +
            "</code>" +
            (list
              .filter((r) => r.fp === k.fp)
              .map((r) => rec(sessionTitle(r), r.online ? "匹配" : "上次快照"))
              .join("") || "<p>当前快照未发现匹配连接。</p>") +
            '<label><input id="disconnect-key" type="checkbox" checked> 同时断开计算节点上使用此公钥建立的连接</label><p>对应的端口转发和提权进程也会中断。</p><button id="confirm-revoke">确认撤销</button></div>';
          document.body.append(dialog);
          dialog.onclose = () => dialog.remove();
          dialog.querySelector("button").onclick = () => dialog.close();
          dialog.querySelector("#confirm-revoke").onclick = async () => {
            const close = dialog.querySelector("input").checked;
            dialog.close();
            try {
              await perform("revoke-key", { id: k.id, close });
            } catch (e) {
              alert(e.message);
            }
          };
          dialog.showModal();
        }
      } catch (e) {
        alert(e.message);
      }
    };

  } catch (e) {
    if (current()) {
      dest.textContent = e.message;
      if (own) $("#status").textContent = e.message;
    }
  }
}

const sessionReads = new WeakMap();
function stopSessionRead(area) {
  clearTimeout(sessionReads.get(area)?.timer);
  sessionReads.delete(area);
}
function beginSessionRead(area, refresh) {
  const prior = sessionReads.get(area);
  clearTimeout(prior?.timer);
  const read = {};
  sessionReads.set(area, read);
  const current = () => area.isConnected && sessionReads.get(area) === read && !area.inert;
  const visible = () => !document.hidden && !area.closest("[hidden]");
  const again = () => {
    if (!current()) return;
    read.timer = setTimeout(() => {
      if (!current()) return;
      if (visible()) refresh();
      else again();
    }, 5000);
  };
  return { prior, read, current, again };
}

function frozenMac(s) {
  return ["Mac OS X", "macOS"].includes(s.os) && s.osVersion === "10.15.7";
}

function showLoginDetails(s, username, time, area) {
  const dialog = document.createElement("dialog");
  dialog.setAttribute("aria-label", "登录详情");
  const rows = [
    ["账号", username],
    ["登录标识", s.id],
    ["设备", s.device],
    ["品牌", s.brand],
    ["型号", s.model],
    ["操作系统", s.os],
    ["系统版本", frozenMac(s) ? "浏览器未提供真实版本" : s.osVersion],
    ["浏览器", s.browser],
    ["浏览器版本", s.browserVersion],
    ["登录入口", s.source],
    ["登录起点", s.loginApp],
    ["来源IP", s.ip],
    ["最近活动", time(s.last)],
    ["到期时间", time(s.expires)],
    ["User-Agent", s.userAgent],
  ];
  dialog.innerHTML = `<div class="dialog-head"><h2>登录详情${s.current ? " · 当前设备" : ""}</h2>
    <button type="button" autofocus>关闭</button></div>
    <div class="dialog-body" tabindex="0"><dl class="login-details">${rows.map(([key, value]) =>
      `<dt>${key}</dt><dd>${esc(value && value !== "Other" ? value : "未记录")}</dd>`
    ).join("")}</dl></div>`;
  dialog.querySelector("button").onclick = () => dialog.close();
  dialog.onclose = () => {
    dialog.remove();
    // Polling can replace the original trigger while the dialog is open.
    const trigger = Array.from(area.querySelectorAll("[data-login-details]"))
      .find(button => button.dataset.loginDetails === s.id);
    trigger?.focus({preventScroll: true});
  };
  document.body.append(dialog);
  dialog.showModal();
}

async function loadWebSessions(
  notice = "",
  subject,
  area = $("#web-sessions"),
  background = false,
) {
  const payload = subject ? { subject } : {};
  const { prior, read, current, again } = beginSessionRead(area, () => loadWebSessions("", subject, area, true));
  if (!background) area.textContent = "正在读取登录设备…";
  const time = (value) =>
    value ? new Date(value).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai", hour12: false }) : "未知";
  try {
    const { sessions, username, own } = await request("web-sessions", payload);
    if (!current()) return;
    read.signature = JSON.stringify([username, own, sessions]);
    if (background && prior?.signature === read.signature && area.querySelector("section")) return;
    area.innerHTML =
      `<section><div class="ssh-heading"><h2>${subject ? esc(username) + " · 登录设备 · " : ""}${sessions.length} 处登录</h2>
      <small>每 5 秒自动更新</small></div>
      <div class="ssh-actions">
      <button data-end="others" ${!sessions.some((s) => !s.current) ? "disabled" : ""}>${own ? "退出其他所有设备" : "退出所有设备"}</button></div>
      <p role="status">${esc(notice)}</p>` +
      (!sessions.length ? "<p>暂无登录设备</p>" : "") +
      sessions
        .map((s) => {
          const device = [s.device, s.os, s.browser]
            .filter(name => name && name !== "Other").join(" · ") || "未知设备";
          const versions = [
            !frozenMac(s) && s.osVersion && "系统版本 " + s.osVersion,
            s.browserVersion && "浏览器版本 " + s.browserVersion,
          ].filter(Boolean).join(" · ") || "版本未记录";
          const entry = [
            s.source ? s.source + "入口" : "入口未记录",
            "登录起点 " + (s.loginApp || "未记录"),
            s.ip && "来源IP " + s.ip,
          ].filter(Boolean).join(" · ");
          return `<div class="record login-device"><div class="login-info">
          <strong>${esc(device)}</strong>
          <small class="login-versions"><span>${esc(versions)}</span>
          <button type="button" data-login-details="${esc(s.id)}" aria-haspopup="dialog">查看指纹 <span aria-hidden="true">↗</span></button></small>
          <small>${esc(entry)}</small>
          <small><span>最近活动 ${time(s.last)}</span><span>到期时间 ${time(s.expires)}</span></small></div>
          ${s.current ? "<strong>当前设备</strong>" : '<button data-end="' + esc(s.id) + '">退出此设备</button>'}</div>`;
        })
        .join("") +
      "</section>";
    area.querySelectorAll("[data-login-details]").forEach((button, i) => {
      button.onclick = () => showLoginDetails(sessions[i], username, time, area);
    });
    area.querySelectorAll("[data-end]").forEach((button) => {
      button.onclick = async () => {
        const end = button.dataset.end;
        if (
          !confirm(
            username +
              " · " +
              (end === "others"
                ? own
                  ? "仅保留当前浏览器的登录，其他浏览器和设备上的 Cube ID 及关联应用都将退出。确定继续吗？"
                  : "让该用户在所有设备上退出 Cube ID 及关联应用？"
                : "在所选设备的这个浏览器中退出 Cube ID 及关联应用？"),
          )
        )
          return;
        stopSessionRead(area);
        area.inert = true;
        let message;
        try {
          const result = await request("web-sessions", { ...payload, end });
          message = "已在 " + result.closed + " 处退出登录。" +
            (result.failed ? result.failed + " 处退出失败，请重试。" : "");
        } catch (error) {
          message = error.message;
        } finally {
          area.inert = false;
        }
        if (area.isConnected && !area.closest("[hidden]"))
          await loadWebSessions(message, subject, area);
      };
    });
  } catch (error) {
    if (current()) area.textContent = "无法读取登录设备。" + error.message;
  } finally {
    again();
  }
}

async function loadSSH(area, subject, notice = "", background = false) {
  const { prior, read, current, again } = beginSessionRead(area, () => loadSSH(area, subject, "", true));
  const payload = subject ? { subject } : {};
  if (!background) area.textContent = "正在读取 SSH 会话…";
  try {
    const { username, nodes, info, results, history = [] } = await request(
      "ssh-sessions",
      payload,
    );
    if (!current()) return;
    const list = !subject && $("#ssh-history");
    if (list) {
      read.history = JSON.stringify(history);
      if (read.history !== prior?.history)
        list.innerHTML = history.map(r => rec(sessionTitle(r), cred(r))).join("") || "暂无记录";
    }
    const signature = JSON.stringify([username, nodes, results,
      nodes.map(n => [info[n]?.online, info[n]?.sessions])]);
    if (background && signature === prior?.signature && area.querySelector("section")) {
      read.signature = signature;
      return;
    }
    read.signature = signature;
    const count = (n) => (info[n]?.online ? info[n].sessions.length : 0);
    const total = nodes.reduce((sum, n) => sum + count(n), 0);
    const ready = nodes.length && nodes.every((n) => info[n]?.online);
    area.innerHTML =
      `<section><div class="ssh-heading"><h2>${subject ? esc(username) + " · " : ""}${total} 条在线</h2>
      <small>每 5 秒自动更新</small></div>
      <div class="ssh-actions"><button data-bulk="all" ${ready ? "" : "disabled"}>${total ? "退出所有计算节点并结束任务" : "结束所有计算节点的任务"}</button></div>
      <p role="status">${esc(notice)}</p>` +
      nodes
        .map((n) => {
          const x = info[n];
          if (!x?.online) return `<p>${esc(nodeLabel(n))} · 暂无有效回执</p>`;
          return (
            `<article><div class="record"><strong>${esc(nodeLabel(n))} · ${count(n)} 条</strong>
          <button data-bulk="${esc(n)}">${count(n) ? "退出此节点并结束任务" : "结束此节点的任务"}</button></div>` +
            x.sessions
              .map(
                (
                  r,
                ) => `<div class="record"><span>${esc(r.ip || "未知来源")} · ${r.external ? "外网" : "内网"} · ${stamp(r.at)}<br>${esc(cred(r))} · ${esc(r.id.slice(0, 8))}</span>
          <button data-node="${esc(n)}" data-close="${esc(r.id)}">退出此会话</button></div>`,
              )
              .join("") +
            "</article>"
          );
        })
        .join("") +
      results
        .slice(0, 4)
        .map(
          (r) =>
            `<small class="record">${esc(nodeLabel(r.node))} · ${stamp(r.at)} · ${r.kind === "all" ? "全部任务" : "单条"} · ${esc(displayResult(r.result))}</small>`,
        )
        .join("") +
      "</section>";
    area.onclick = async (ev) => {
      const btn = ev.target.closest("button");
      if (!btn) return;
      ev.stopPropagation();
      const d = btn.dataset;
      const node = d.bulk || d.node;
      const label = node === "all" ? "所有计算节点" : nodeLabel(node);
      if (
        !confirm(
          username +
            " · " +
            label +
            (d.bulk
              ? "：强制退出并结束该用户全部任务？未保存的数据可能丢失。"
              : "：退出此 SSH 会话并结束会话内任务？复用连接也会断开。"),
        )
      )
        return;
      stopSessionRead(area);
      area.inert = true;
      let message;
      try {
        await request(d.bulk ? "close-node" : "close-session", {
          ...payload,
          node,
          ...(d.close ? { id: d.close } : {}),
        });
        message = "已提交，等待节点回执。";
      } catch (error) {
        message = error.message;
      } finally {
        area.inert = false;
      }
      await loadSSH(area, subject, message);
    };
  } catch (error) {
    if (current()) {
      area.textContent = error.message;
      if (!subject && $("#ssh-history")) $("#ssh-history").textContent = "暂时无法读取，等待自动更新。";
    }
  } finally {
    again();
  }
}

function appIcon(title) {
  return (
    {
      "Cube AI": "ai",
      "Leaf · Overleaf": "overleaf",
      "Cube Usage": "usage",
      "Cube IAM": "shield",
      BMC: "settings",
    }[title] || "cube"
  );
}
const destinations = {
  apps: ["grid", "我的应用"],
  account: ["user", "账户与安全"],
  permissions: ["shield", "生效权限"],
  linked: ["usage", "关联与用量"],
  web: ["system", "登录设备"],
  ssh: ["terminal", "SSH 会话"],
  connect: ["server", "连接配置"],
  keys: ["key", "SSH 公钥"],
};
function personalNav() {
  $("#personal-nav").innerHTML =
    '<div class="who">' +
    (state.avatar ? '<canvas class="portrait" width="112" height="112" aria-label="头像"></canvas>' : cubeIcon("user")) +
    "<div><strong>" + esc(state.name) + "</strong>" +
    (state.name !== state.username ? "<small>" + esc(state.username) + "</small>" : "") +
    "</div></div>" +
    Object.entries(destinations)
      .filter(
        ([k]) =>
          k === "apps" ||
          (k === "web" && state.iam) ||
          document.querySelector('#profile [data-page="' + k + '"]'),
      )
      .map(
        ([k, [icon, label]]) =>
          '<a href="#' + k + '">' + cubeIcon(icon) + label + "</a>",
      )
      .join("");
  paintAvatar();
}
function showPersonal(refresh = false) {
  if ($("#workspace").hidden) return;
  const links = Array.from(document.querySelectorAll("#personal-nav a"));
  const [section, host] = location.hash.split("/");
  const selected = links.find((a) => a.hash === section) || links[0];
  if (!selected) return;
  const key = selected.hash.slice(1);
  const nav = $("#personal-nav");
  if (nav.scrollWidth > nav.clientWidth)
    nav.scrollLeft += selected.getBoundingClientRect().left - nav.getBoundingClientRect().left - (nav.clientWidth-selected.offsetWidth)/2;
  for (const a of links) {
    if (a === selected) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  const viewport = $(".personal-scroll");
  if (viewport.dataset.page !== key) {
    viewport.dataset.page = key;
    viewport.scrollTop = 0;
  }
  $("#page-title").textContent = destinations[key][1];
  document.title = destinations[key][1] + " · Cube ID";
  $("#app-count").hidden = key !== "apps";
  const reload = refresh && refreshPages.has(key);
  $("#mine").hidden = key !== "apps";
  const web = $("#web-sessions");
  web.hidden = key !== "web";
  if (web.hidden) stopSessionRead(web);
  else if (!web.inert && !sessionReads.has(web)) loadWebSessions();
  $("#profile").hidden = ["apps", "web"].includes(key);
  for (const pane of document.querySelectorAll("#profile > [data-page]")) {
    const entering = pane.hidden || !pane.hasAttribute("data-visited");
    pane.hidden = pane.dataset.page !== key;
    if (!reload && key === "linked" && !pane.hidden && entering) {
      pane.dataset.visited = "true";
      pane.dispatchEvent(new Event("activate"));
    }
  }
  const ssh = $("#ssh-mine");
  if (ssh && key === "ssh" && !ssh.inert) loadSSH(ssh);
  else if (ssh) {
    stopSessionRead(ssh);
  }
  if (key === "connect") {
    for (const card of viewport.querySelectorAll(".ssh-node")) {
      const match = card.dataset.host === host;
      card.classList.toggle("located", match);
      if (match) {
        card.focus({preventScroll: true});
        card.scrollIntoView({block: "start"});
      }
    }
  }
  if (reload) loadProfile();
}
const refreshPages = new Set(["linked", "keys", "connect"]);
window.addEventListener("hashchange", () => showPersonal(true));
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && location.hash === "#linked" && !$("#workspace").hidden)
    document.querySelector('#profile [data-page="linked"]:not([hidden])')?.dispatchEvent(new Event("activate"));
});
document.addEventListener("DOMContentLoaded", () => {
  $("#personal-nav").addEventListener("click", event => {
    const link = event.target.closest("a");
    if (!link || link.hash !== location.hash || !refreshPages.has(link.hash.slice(1))) return;
    if (event.defaultPrevented || event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    loadProfile();
  });
});

function identityControls() {
  return `<div class="profile-fields">
    <div class="portrait-tools">
      <canvas class="portrait" width="112" height="112" aria-label="个人头像"></canvas>
      <input id="photo-file" type="file" accept="image/jpeg,image/png,image/webp" hidden>
      <button id="photo-pick">上传头像</button><button id="photo-clear">移除头像</button>
    </div>
    <div class="name-row"><label>名称<input id="my-name" maxlength="64" value="${esc(state.name)}"></label>
      <button id="name-save">保存名称</button></div>
    <small>用户名　${esc(state.username)}</small>
    <span id="identity-status" role="status"></span></div>`;
}
function paintAvatar() {
  for (const canvas of document.querySelectorAll(".portrait")) {
    canvas.hidden = !state.avatar;
    if (!state.avatar) continue;
    const ctx = canvas.getContext("2d");
    const frame = ctx.createImageData(112,112);
    const rgb = atob(state.avatar);
    for (let i=0,j=0;i<frame.data.length;i+=4) {
      for (let c=0;c<3;c++) frame.data[i+c] = rgb.charCodeAt(j++);
      frame.data[i+3] = 255;
    }
    ctx.putImageData(frame,0,0);
  }
  if ($("#photo-clear")) $("#photo-clear").hidden = !state.avatar;
}
function setupIdentity() {
  const status = $("#identity-status");
  const file = $("#photo-file");
  const panel = $(".profile-fields");
  async function save(route, read) {
    panel.inert = true;
    status.textContent = "保存中…";
    try {
      const value = await read();
      Object.assign(state, await request(route, {value}));
      $("#my-name").value = state.name;
      personalNav();
      showPersonal();
      status.textContent = "已保存";
    } catch (e) {
      status.textContent = e.message;
    } finally {
      panel.inert = false;
      file.value = "";
    }
  }
  $("#name-save").onclick = () => save("display-name", () => $("#my-name").value);
  $("#photo-clear").onclick = () => save("avatar", () => "");
  $("#photo-pick").onclick = () => file.click();
  file.onchange = () => {
    const picture = file.files[0];
    if (!picture) return;
    save("avatar", async () => {
      if (!["image/jpeg","image/png","image/webp"].includes(picture.type) || picture.size > 8*1024*1024)
        throw Error("请选择不超过 8 MB 的 JPG、PNG 或 WebP 图片");
      const image = await createImageBitmap(picture);
      const canvas = document.createElement("canvas");
      canvas.width = canvas.height = 112;
      const ctx = canvas.getContext("2d");
      const side = Math.min(image.width,image.height);
      ctx.fillStyle = "#fff";
      ctx.fillRect(0,0,112,112);
      ctx.drawImage(image,(image.width-side)/2,(image.height-side)/2,side,side,0,0,112,112);
      image.close();
      const pixels = ctx.getImageData(0,0,112,112).data;
      let rgb = "";
      for (let i=0;i<pixels.length;i+=4) rgb += String.fromCharCode(pixels[i],pixels[i+1],pixels[i+2]);
      return btoa(rgb);
    });
  };
}
