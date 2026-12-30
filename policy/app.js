"use strict";
const $ = (s) => document.querySelector(s);
const esc = (v) =>
  String(v).replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
const entries = Object.entries;
const tabs = { users: "账号", roles: "角色", global: "全局" };
let state,
  kind = "users",
  id,
  edit,
  original,
  target,
  simulation,
  timer,
  seq = 0,
  busy = false;
const dirty = () => JSON.stringify(edit) !== original;
const discard = () => !dirty() || confirm("放弃未保存的变更？");
async function request(route, body = {}, signal) {
  const r = await fetch("/cube-sessions/api/" + route, {
    signal,
    method: "POST",
    headers: {
      "X-Cube-Request": "console",
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
  });
  window.cubeClockResponse?.(r);
  if (r.status === 401) {
    if (accountDialog?.open) {
      throw Object.assign(Error("登录已过期，请重新登录后再提交。"), {status:401});
    }
    const next = location.pathname + location.search + location.hash;
    location.replace("/oidc/login?next=" + encodeURIComponent(next));
    throw Error("正在跳转到 Cube ID 登录页…");
  }
  if (r.redirected || !r.headers.get("content-type")?.includes("application/json")) {
    throw Error("未收到有效回执，请检查登录状态。");
  }
  const data = await r.json();
  if (!r.ok) {
    const error = new Error(data.error || "服务暂不可用");
    error.status = r.status;
    throw error;
  }
  return data;
}
function userLabel(key) {
  const row = state.directory?.[key] || state.users[key];
  return row ? (row.name || row.username) + "<" + row.username + ">" +
    (row.note ? "(" + row.note + ")" : "") : "";
}
function items() {
  return entries(kind === "users" ? state.users : state.config.roles)
    .filter(([k]) => !state.delegated || (k !== state.actorId && !state.superusers.includes(k)))
    .map(([k, x]) => [k, kind === "users" ? userLabel(k) : x.name])
    .sort((a, b) => a[1].localeCompare(b[1], "zh"));
}
function internalLabel(lan, target) {
  if (!lan) return esc(target || "");
  if (lan.name === lan.ip && (!target || target === lan.ip)) return esc(lan.ip);
  const resolved = lan.ip || "解析失败";
  return esc(lan.name + " / " + resolved +
    (target && lan.ip !== target ? " · 配置地址 " + target : ""));
}
const SSH_PORT = 22;
function sshHost(lan, ip) {
  return lan?.name || ip;
}
function sshCommand(user, lan, ip, port = SSH_PORT) {
  return "ssh " + (Number(port) === 22 ? "" : "-p " + port + " ") +
    user + "@" + sshHost(lan, ip);
}
function connectionLines(lan, ip, wan, status) {
  return "<small>内网访问：" + internalLabel(lan, ip) + ":" + SSH_PORT + "</small>" +
    (wan ? "<br><small>外网访问：" + esc(wan) + ':443 · <a href="https://' + esc(wan) + '/" target="_blank" rel="noopener noreferrer">浏览器连接 ↗</a></small>' : "") +
    (!wan && status ? "<br><small>" + esc(status) + "</small>" : "");
}
function personal() {
  document.title = (state.iam ? "个人中心" : state.personal[0]?.title || "节点") + " · Cube ID";
  $("#workspace").hidden = false;
  $("#manage-link").hidden = !state.manager;
  if (!state.iam) {
    $(".brand").href = $("#my-link").href = location.pathname + location.search;
  }
  $("#my-link").setAttribute("aria-current", "page");
  personalNav();

  loadProfile();
  $("main").hidden = true;
  $("#status").textContent = "";
  const mine = $("#mine");
  mine.hidden = false;
  const cards = state.personal.filter(app => app.node !== "iam");
  if (state.iam && state.nativeAdmin) {
    cards.push({ title: "authentik 管理后台", icon: "m", links: { "进入后台": "/if/admin/" } });
  }
  $("#app-count").textContent = cards.length + " 个应用";
  $(".hero").append($("#pattern").content.cloneNode(true));
  mine.innerHTML = '<div class="app-grid">' + cards.map(app => {
    const icon = app.icon || (app.host ? (app.node === "m" ? "m" : "server") :
      ({ai:"ai",overleaf:"leaf",usage:"usage",bmc:"server"})[app.kind]);
    const image = icon && icon !== "server" ? '<img class="app-icon" alt="" src="/static/cube/'+icon+'.svg">' :
      '<div class="tile-icon">'+cubeIcon(icon || "cube")+'</div>';
    const actions = app.host
      ? '<a class="goto-ssh" href="#connect/' + esc(app.node) + '">连接配置 →</a>'
      : entries(app.links).map(([name,url])=>'<a target="_blank" rel="noopener" href="'+esc(url)+'">'+esc(name)+'</a>').join(" ") ||
        '<small>当前网络无可用入口</small>';
    return '<section>'+image+'<h2>'+esc(app.title.replace("Leaf · ",""))+'</h2>'+actions+'</section>';
  }).join("")+"</div>";
  showPersonal();
}
function locked(key) {
  return (
    state.delegated &&
    (state.locked.includes(key) ||
      state.protectedSSH?.[id]?.includes(key) ||
      (["iam", "external_iam"].includes(key) && state.reserved.includes(id)))
  );
}
function modeField(app) {
  const mode = (edit.modes || state.config.modes)[app.id];
  if (kind !== "global")
    return "<p>外网访问 · " + esc(state.modes[mode]) + "</p>";
  return (
    '<label>外网访问模式 <select data-mode="' +
    esc(app.id) +
    '">' +
    entries(state.modes)
      .map(
        ([key, label]) =>
          '<option value="' +
          key +
          '" ' +
          (key === mode ? "selected" : "") +
          ">" +
          esc(label) +
          "</option>",
      )
      .join("") +
    "</select></label>"
  );
}
function application(app) {
  const fields = entries(app.fields).filter(([k]) => !locked(k));
  if (!fields.length) return "";
  return (
    '<div class="application" data-app="' +
    esc(app.id) +
    '"><h4>' +
    esc(app.title) +
    (app.lan || app.host ? "<small>" + internalLabel(app.lan,app.host) + "</small>" : "") +
    "</h4>" +
    (app.hint && app.id !== "iam" ? "<p>" + esc(app.hint) + "</p>" : "") +
    (!state.delegated && app.id === "iam" ? "<p>超级管理员继承全部应用、节点与原生后台权限，可继续授权。</p>" : "") +
    (!state.delegated && app.id === "ai" ? "<p>超级管理员可管理 Cube AI 系统设置与密钥。</p>" : "") +
    modeField(app) +
    rows(
      Object.fromEntries(
        fields.filter(
          ([key]) =>
            kind === "global" ||
            key !== app.external ||
            state.config.modes[app.id] === "separate",
        ),
      ),
    ) +
    "</div>"
  );
}
async function load(message = "") {
  clearTimeout(timer);
  seq++;
  if(!waitingFor) $("main").hidden = true;
  $("#denied").hidden = true;
  try {
    $("#web-sessions").hidden = $("#mine").hidden = $("#profile").hidden = true;
    state = await request("state", {
      node: new URLSearchParams(location.search).get("node"),
      personal: location.pathname === "/" && !new URLSearchParams(location.search).has("node"),
    });
    $("#module-open").hidden = $("#bindings-open").hidden = Boolean(state.personal || state.delegated);
    $("#history-open").hidden = $("#cert-open").hidden = Boolean(state.personal || state.delegated);
    if (!$("#cert-open").hidden && location.hash === "#certificates") $("#cert-open").click();
    paintAvatar();
    if (state.personal) return personal();
    monitor();
    document.title = "授权管理 · Cube ID";
    if (state.delegated) kind = "users";
    $("#manage-link").hidden = false;
    $("#manage-link").setAttribute("aria-current", "page");
    $("#rev").textContent =
      "上次由 " + state.config.actor + " 保存";
    $("#status").textContent = message;
    select(id);
    $("main").hidden = false;
  } catch (e) {
    if (e.status === 403) {
      $("#workspace").hidden = $("#manage-link").hidden = true;
      const node = new URLSearchParams(location.search).get("node");
      const title = node ? "节点访问" : "个人中心";
      document.title = title + " · Cube ID";
      $("#denied-title").textContent = title;
      $("#denied-title").after($("#status"));
      $("#status").textContent = "当前账号无权访问" + title + "。";
      $("#denied").hidden = false;
      return;
    }
    $("#status").textContent = e.message;
  }
}
function select(key) {
  previewOpen.clear();
  profileSeq++;
  $("#tools").replaceChildren();
  $("#subject-title").replaceChildren();
  $("#session-admin").replaceChildren();
  $("#key-admin").replaceChildren();
  const c = state.config;
  const global = kind === "global",
    role = kind === "roles";
  const all = items();
  $("#remove").hidden = !role || (!key && !all.length) || key === "";
  id = global
    ? null
    : role && (key === "" || !all.length)
      ? ""
      : all.find(([k]) => k === key)?.[0] || all[0]?.[0];
  accountControls();
  toggleTool();
  const empty = !id && !role && !global;
  $("#choose-account").hidden = global || empty;
  $("#choose-account").textContent =
    (role ? "选择角色" : "选择账号") +
    " · " +
    (all.find(([k]) => k === id)?.[1] || "新建角色");
  $("#choose-account").setAttribute("aria-expanded", "false");
  $("footer").hidden = empty;
  $("#result").hidden = empty;
  if (empty) {
    clearTimeout(timer);
    seq++;
    edit = undefined;
    original = undefined;
    $("#editor").textContent = "暂无可管理账号";
    $("#list").replaceChildren();
    return;
  }
  if (
    !global &&
    !role &&
    (!state.delegated ||
      (!state.reserved.includes(id) &&
        !state.protectedSSH?.[id]?.length &&
        !state.effective[id].ssh_m.value))
  ) {
    const targetId = id,
      btn = document.createElement("button");
    btn.textContent = "查看公钥与审计";
    btn.type = "button";
    btn.onclick = () => {
      if (toggleTool("key-admin", btn)) loadProfile(targetId);
    };
    $("#tools").append(btn);
  }
  if (
    !global &&
    !role &&
    id &&
    (!state.delegated || !state.reserved.includes(id))
  ) {
    const target = id,
      container = $("#session-admin");
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = "管理活动会话";
    button.onclick = () => {
      if (!toggleTool("session-admin", button)) return;
      const web = document.createElement("div"),
        ssh = document.createElement("div");
      container.replaceChildren(web, ssh);
      loadWebSessions("", target, web);
      loadSSH(ssh, target);
    };
    $("#tools").append(button);
  }
  simulation = null;
  edit = global
    ? {
        type: kind,
        modes: { ...c.modes },
        defaults: { ...c.defaults },
        force: { ...c.force },
      }
    : { type: kind, id, roles: [], rules: {}, ...structuredClone(c[kind][id]) };
  original = JSON.stringify(edit);
  $("nav").innerHTML = entries(tabs)
    .filter(([k]) => !state.delegated || k === "users")
    .map(
      ([k, label]) =>
        '<button data-tab="' +
        k +
        '" aria-pressed="' +
        (k === kind) +
        '">' +
        label +
        "</button>",
    )
    .join("");
  $("#list").innerHTML = global
    ? "<p>全局强制优先于个人和角色设置。</p>"
    : '<input id="filter" placeholder="搜索' +
      tabs[kind] +
      '" type="search">' +
      (role ? '<button data-key="">＋ 新建角色</button>' : "") +
      all
        .map(
          ([k, label]) =>
            '<button data-key="' +
            esc(k) +
            '" aria-pressed="' +
            (id === k) +
            '">' +
            esc(label) +
            (!role && !state.users[k].is_active ? " · 禁用" : "") +
            "</button>",
        )
        .join("");
  if (!global)
    $("#filter").oninput = (e) =>
      document
        .querySelectorAll("[data-key]")
        .forEach(
          (b) =>
            (b.hidden =
              !!b.dataset.key &&
              !b.textContent
                .toLowerCase()
                .includes(e.target.value.toLowerCase())),
        );
  const title = global
    ? "<h2>全局默认与强制约束</h2>"
    : role
      ? '<label>角色名<input id="name" maxlength="48" value="' +
        esc(edit.name || "") +
        '" placeholder="输入角色名"></label>'
      : "<h2>" +
        esc(userLabel(id)) +
        "</h2><small>" +
        esc(state.users[id].email || "暂无邮箱") +
        "</small>";
  const links = global
    ? ""
    : "<details" +
      (role ? " open" : "") +
      "><summary>" +
      (role ? "继承角色" : "分配角色") +
      '<small id="assigned"></small></summary><div class="links">' +
      entries(c.roles)
        .filter(([k]) => k !== id && !state.roleKeys[k].some(locked))
        .map(
          ([k, r]) =>
            '<label><input type="checkbox" data-link="' +
            esc(k) +
            '" ' +
            (edit.roles.includes(k) ? "checked" : "") +
            ">" +
            esc(r.name) +
            "</label>",
        )
        .join("") +
      "</div></details>";
  $("#subject-title").innerHTML = title;
  if ($("#name"))
    $("#name").oninput = () => {
      edit.name = $("#name").value;
      saveContext();
      simulate();
    };
  $("#editor").innerHTML =
    (links ? '<div id="role-links">' + links + "</div>" : "") +
    '<div id="app-panes">' +
    "<h3>应用授权</h3>" +
    '<div id="app-menu" role="group" aria-label="选择应用"></div>' +
    state.apps.map(application).join("") +
    (state.delegated
      ? ""
      : '<div class="application" data-app="safety">' +
        "<h3>安全策略</h3><p>角色冲突时优先开启。关闭清理可能保留 root 会话。</p>" +
        rows(state.safety) +
        "</div>") +
    "</div>";
  setupApps();
  target = role ? "sample" : global ? Object.keys(state.users)[0] : id;
  $("#target").innerHTML =
    kind === "users"
      ? ""
      : '<select aria-label="预览账号">' +
        (role
          ? '<option value="sample">仅继承本角色 · 已配对示例</option>'
          : "") +
        entries(state.users)
          .map(
            ([k, u]) =>
              '<option value="' + esc(k) + '">' + esc(userLabel(k)) + "</option>",
          )
          .join("") +
        "</select>";
  if ($("#target select"))
    $("#target select").onchange = (e) => {
      target = e.target.value;
      preview();
    };
  simulate();
}
let selectedApp = "",
  allPreview = false,
  previewOpen = new Map();
function toggleTool(which, button) {
  const open = !!button && button.getAttribute("aria-pressed") !== "true";
  for (const b of document.querySelectorAll("#tools button"))
    b.setAttribute("aria-pressed", String(open && b === button));
  for (const key of ["key-admin", "session-admin"])
    $("#" + key).hidden = !open || which !== key;
  $("#editor").hidden = $("footer").hidden = $("#result").hidden = open;
  $(".layout").classList.toggle("tool-open", open);
  return open;
}
$("#toggle-admin-actions").onclick = function () {
  this.setAttribute("aria-expanded", String(this.getAttribute("aria-expanded") !== "true"));
};
function saveContext() {
  const who = kind === "global" ? "全局默认" : kind === "roles"
    ? "角色 " + (edit.name || "新建角色") : state.users[id].username;
  const app = $("#mobile-app")?.selectedOptions[0]?.text;
  $("#save-context").textContent = [who, app].filter(Boolean).join(" · ");
}
function setupApps() {
  const panes = Array.from(document.querySelectorAll("#editor [data-app]"));
  const menu = $("#app-menu");
  const available = panes.map(
    (p) =>
      state.apps.find((a) => a.id === p.dataset.app) || {
        id: "safety",
        title: "安全策略",
        fields: state.safety,
      },
  );
  function choose(app) {
    if (selectedApp !== app.id && allPreview) previewOpen.set("app:" + app.id, true);
    selectedApp = app.id;
    picker.value = app.id;
    saveContext();
    for (const pane of panes) pane.hidden = pane.dataset.app !== app.id;
    for (const b of menu.children)
      b.setAttribute("aria-pressed", String(b.dataset.pick === app.id));
    preview();
  }
  const picker = document.createElement("select");
  picker.id = "mobile-app";
  picker.setAttribute("aria-label", "选择应用");
  picker.onchange = () => choose(available[picker.selectedIndex]);
  menu.before(picker);
  for (const app of available) {
    picker.add(new Option(app.title, app.id));
    const b = document.createElement("button");
    b.type = "button";
    b.dataset.pick = app.id;
    b.innerHTML =
      cubeIcon(
        app.host
          ? "server"
          : app.id === "safety"
            ? "shield"
            : appIcon(app.title),
      ) + esc(app.title.replace("Leaf · ", ""));
    b.onclick = () => choose(app);
    menu.append(b);
  }
  if (available.length)
    choose(available.find((a) => a.id === selectedApp) || available[0]);
}
$("#view-all").onclick = () => {
  allPreview = !allPreview;
  $("#view-all").textContent = allPreview ? "当前应用" : "查看全部";
  $("#view-all").setAttribute("aria-pressed", String(allPreview));
  preview();
};
function labels(k) {
  return k in state.access ? ["允许", "拒绝"] : ["开启", "关闭"];
}
function rows(group) {
  const global = kind === "global";
  return entries(group)
    .map(([k, label]) => {
      const v = (global ? edit.defaults : edit.rules)[k];
      const opts = global ? (state.rootKeys.includes(k) ? [false] : [true, false]) : [undefined, true, false];
      return (
        '<div class="row"><span>' +
        esc(label) +
        '</span><div class="opts">' +
        opts
          .map(
            (x) =>
              '<label><input type="radio" name="' +
              k +
              '" value="' +
              x +
              '" ' +
              (v === x ? "checked" : "") +
              "><span>" +
              (x === undefined ? "继承" : labels(k)[+!x]) +
              "</span></label>",
          )
          .join("") +
        "</div>" +
        (global
          ? '<label><input type="checkbox" data-force="' +
            k +
            '" ' +
            (k in edit.force ? "checked" : "") +
            ">强制" +
            labels(k)[+(k in state.access)] +
            "</label>"
          : "") +
        "</div>"
      );
    })
    .join("");
}
function impactPanel() {
  const diff = entries(simulation.changed).filter(([, keys]) => keys.length);
  if (!diff.length) return '<div class="impact">生效值无变化</div>';
  const fields = new Map(state.apps.flatMap(a => Object.keys(a.fields).map(k => [k,a])));
  const affected = new Set(diff.flatMap(([,keys]) => keys.map(k => fields.get(k)?.title || "安全策略")));
  const workloads = Object.values(simulation.workload).flat();
  function sum(key) {
    const value = workloads.reduce((n,r)=>n+(r[key]??0),0);
    return workloads.some(r=>r[key]==null) ? (value ? value+" + 未知" : "未知") : value;
  }
  const totals = workloads.length ? " · 预计断开 "+sum("sessions")+" 个 SSH 会话，结束 "+sum("tasks")+" 个进程" : "";
  const names = {...state.access,...state.safety};
  const output = '<section class="policy-impact"><strong>涉及 '+diff.length+' 个账号 · '+affected.size+' 项应用或策略'+totals+'</strong>'+
    '<div class="impact-controls"><input aria-label="筛选账号" placeholder="搜索姓名、账号或备注"><select aria-label="筛选应用"><option value="">全部应用</option>'+
    Array.from(affected,v=>'<option>'+esc(v)+'</option>').join("")+
    '</select><select aria-label="筛选变更"><option value="">全部变化</option><option>授权</option><option>撤权</option><option>安全策略</option></select></div>'+
    '<div class="impact-list">'+diff.map(([u,keys])=>{
      const load=(simulation.workload[u]||[]).map(x=>{
        const title=state.apps.find(a=>a.id===x.node)?.title||x.node;
        return '<small>'+esc(title)+' · 预计断开 SSH '+(x.sessions??"未知")+' · 结束进程 '+(x.tasks??"未知")+'</small>';
      }).join("");
      const rows=keys.map(k=>{
        const old=simulation.previous[u][k],next=simulation.effective[u][k];
        const type=k in state.safety?"安全策略":next.value?"授权":"撤权";
        return '<div data-app="'+esc(fields.get(k)?.title||"安全策略")+'" data-type="'+type+'">'+esc(names[k])+' · '+labels(k)[+!old.value]+' → <b class="'+(next.value?"yes":"no")+'">'+labels(k)[+!next.value]+'</b><small>'+esc(old.source)+' → '+esc(next.source)+'</small></div>';
      }).join("");
      return '<article><b>'+esc(userLabel(u))+'</b>'+load+rows+'</article>';
    }).join("")+'</div><small class="empty" hidden>没有匹配的变化</small>'+
    (workloads.length?'<small>估算来自最近 20 秒的节点采样，不含管理机。独立任务可能包含多个进程。</small>':'')+'</section>';
  return output;
}
$("#preview").addEventListener("input",ev=>{
  const panel=ev.target.closest(".policy-impact");
  if(!panel)return;
  const [q,a,t]=panel.querySelectorAll("input,select");
  for(const card of panel.querySelectorAll("article")){
    for(const row of card.querySelectorAll("[data-app]"))
      row.hidden=!!((a.value&&a.value!==row.dataset.app)||(t.value&&t.value!==row.dataset.type));
    card.hidden=!card.querySelector("b").textContent.toLowerCase().includes(q.value.trim().toLowerCase())||!card.querySelector("[data-app]:not([hidden])");
  }
  panel.querySelector(".empty").hidden=!!panel.querySelector("article:not([hidden])");
});
function previewRule(key, name, result) {
  const cfg = kind === "global" ? edit : state.config;
  const person = kind === "users" ? edit : state.config.users[target];
  const label = value => labels(key)[+!value];
  const lines = [["生效依据", result.source]];
  if (key in cfg.force) lines.push(["全局强制", label(cfg.force[key])]);
  if (target !== "sample") {
    const direct = person?.rules?.[key];
    lines.push(["个人设置", direct == null ? "继承" : label(direct)]);
  }
  if (key in cfg.defaults) lines.push(["全局默认", label(cfg.defaults[key])]);
  const previous = simulation.previous?.[target]?.[key];
  if (previous && previous.value !== result.value)
    lines.unshift(["变更前", label(previous.value) + " · " + previous.source]);
  const expanded = previewOpen.get("rule:" + key) ? " open" : "";
  return `<details class="preview-rule" data-preview="rule:${esc(key)}"${expanded}>
    <summary><span>${esc(name)}</span><b class="${result.value ? "yes" : "no"}">${label(result.value)}</b></summary>
    <div class="preview-reason"><dl>${lines.map(([k,v]) =>
      `<dt>${k}</dt><dd>${esc(v)}</dd>`).join("")}</dl>${result.detail.map(t => "<p>" + esc(t) + "</p>").join("")}</div>
  </details>`;
}
$("#preview").addEventListener("toggle", event => {
  const node = event.target;
  if (node.dataset.preview && node.isConnected)
    previewOpen.set(node.dataset.preview, node.open);
}, true);
function preview() {
  if (!simulation) return;
  const data = (target === "sample" ? simulation.example : simulation.effective[target]) || {};
  const groups = [...state.apps, {id:"safety", title:"安全策略", fields:state.safety}];
  const tree = groups.map(app => {
    if (!allPreview && app.id !== selectedApp) return "";
    const fields = entries(app.fields).filter(([k]) => !locked(k) && data[k]);
    if (!fields.length) return "";
    const rules = fields.map(([k, name]) => previewRule(k, name, data[k])).join("");
    if (!allPreview) return '<h3 class="preview-title">' + esc(app.title) + '</h3>' + rules;
    const enabled = fields.filter(([k]) => data[k].value).length;
    const expanded = previewOpen.get("app:" + app.id) ?? (app.id === selectedApp);
    const label = app.id === "safety" ? "开启" : "允许";
    return `<details class="preview-group" data-preview="app:${esc(app.id)}"${expanded ? " open" : ""}>
      <summary><strong>${esc(app.title)}</strong><span>${label} ${enabled}/${fields.length}</span></summary>
      <div class="preview-branch">${rules}</div></details>`;
  }).join("");
  $("#preview").innerHTML = impactPanel() + tree;
}
function simulate() {
  if ($("#assigned")) {
    const labels = Array.from(
      document.querySelectorAll("[data-link]:checked"),
      (input) => input.parentElement.textContent,
    );
    $("#assigned").textContent = labels.length
      ? labels.slice(0, 2).join("、") +
        (labels.length > 2 ? " 等 " + labels.length + " 项" : "")
      : "未选择角色";
  }
  const n = ++seq;
  clearTimeout(timer);
  simulation = null;
  $("#save").disabled = true;
  $("#hint").textContent = dirty() ? "正在核对变更…" : "";
  if (blocked) {
    $("#hint").textContent = "";
    $("#preview").textContent = "同步完成后自动预览";
    return;
  }
  $("#preview").textContent = "计算中…";
  if (kind === "roles" && !edit.name?.trim()) {
    $("#preview").textContent = "请先输入角色名";
    return;
  }
  timer = setTimeout(async () => {
    try {
      const r = await request("preview", { version: state.version, base:state.config.revision, userVersion:state.userVersions[edit.id], edit });
      if (n !== seq) return;
      simulation = r;
      preview();
      $("#save").disabled = !dirty() || blocked;
      $("#hint").textContent = dirty()
        ? "将改变 " + entries(r.changed).length + " 个账号的生效值"
        : "";
    } catch (e) {
      if (n === seq) {
        $("#preview").textContent = e.message;
        $("#hint").textContent = "预览未通过";
      }
    }
  }, 160);
}
$("nav").onclick = (e) => {
  if (e.target.dataset.tab && discard()) {
    kind = e.target.dataset.tab;
    select();
  }
};
$("#choose-account").onclick = () => {
  const b = $("#choose-account");
  b.setAttribute(
    "aria-expanded",
    String(b.getAttribute("aria-expanded") !== "true"),
  );
};
$("#list").onclick = (e) => {
  if ("key" in e.target.dataset && discard()) select(e.target.dataset.key);
};
$("#editor").oninput = ({ target: t }) => {
  if (t.id === "mobile-app") return;
  if (t.dataset.mode) edit.modes[t.dataset.mode] = t.value;
  else if (t.id === "name") edit.name = t.value;
  else if (t.dataset.link)
    edit.roles = edit.roles
      .filter((k) => state.roleKeys[k].some(locked))
      .concat(
        Array.from(
          document.querySelectorAll("[data-link]:checked"),
          (x) => x.dataset.link,
        ),
      );
  else if (t.dataset.force) {
    const k = t.dataset.force;
    if (t.checked) edit.force[k] = k in state.safety;
    else delete edit.force[k];
  } else if (t.value === "undefined") delete edit.rules[t.name];
  else (edit.rules || edit.defaults)[t.name] = t.value === "true";
  $("#status").textContent = "";
  simulate();
};
$("#remove").onclick = async () => {
  if (blocked || busy || !id || kind !== "roles" || !discard()) return;
  busy = true;
  $("main").inert = true;
  try {
    const body = { version: state.version, base:state.config.revision, edit: { type: "delete", id } };
    body.previewId=(await request("preview", body)).previewId;
    if (!confirm("删除未被引用的角色“" + state.config.roles[id].name + "”？"))
      return;
    submitted(await request("save", body));
    id = undefined;
    original = JSON.stringify(edit);
    await load();
  } catch (e) {
    $("#hint").textContent = e.message;
  } finally {
    busy = false;
    $("main").inert = false;
  }
};
$("#reset").onclick = () => select(id);
$("#reload").onclick = () => {
  if (discard()) load();
};
$("#save").onclick = async () => {
  if (
    blocked || !simulation ||
    busy ||
    !dirty() ||
    !confirm(
      "保存并下发策略？将改变 " +
        entries(simulation.changed).length +
        " 个账号的生效值。已终止的会话或任务无法还原。"+(document.querySelector(".policy-impact strong")?.textContent||""),
    )
  )
    return;
  busy = true;
  $("main").inert = true;
  try {
    const r = await request("save", { previewId:simulation.previewId, version: state.version, base:state.config.revision, userVersion:state.userVersions[edit.id], edit });
    submitted(r);
    id = r.id;
    original = JSON.stringify(edit);
    await load();
  } catch (e) {
    $("#hint").textContent = e.message;
  } finally {
    busy = false;
    $("main").inert = false;
  }
};
window.onbeforeunload = (e) => {
  if (dirty() || (busy && accountDialog.open)) e.preventDefault();
};
const accountDialog = $("#account-dialog");
const accountForm = $("#account-form");
let pendingAccount;
const accountLabels = {
  create: "新建账号",
  email:"修改邮箱",
  disable: "禁用账号",
  enable: "启用账号",
  archive: "归档删除",
  restore: "恢复账号",
};
function accountControls() {
  const users = kind === "users";
  $("#note-edit").hidden = !users || !canEditNote(id);
  $("#module-open").hidden=state.delegated;
  $("#owner-email").hidden=!users || !state.bindingOwner || !state.emailTargets[state.bindingOwner];
  if(state.bindingOwner){
    const label=state.emailTargets[state.bindingOwner];
    $("#owner-email").textContent="修改 "+label+" 邮箱";
    $("#owner-active").hidden=!users||state.bindingOwner===state.actorId;
    $("#owner-active").textContent=(state.ownerActive?"禁用 ":"启用 ")+label;
    $("#owner-active").onclick=()=>openAccount(state.ownerActive?"disable":"enable",state.bindingOwner);
  }
  $("#owner-email").onclick=()=>openAccount("email",state.bindingOwner);
  $("#my-note").hidden = !users || state.delegated || !canEditNote(state.actorId);
  $("#directory-export").hidden = !users;
  $("#new-account").hidden = !users;
  $("#archive-list").hidden = !users || state.delegated;
  $("#archive-list").textContent =
    "已归档 (" + Object.keys(state.archived).length + ")";
  const area = $("#account-actions");
  area.replaceChildren();
  if (!users || !id) return;
  const allowed = state.accountActions[id] || [];
  const active = state.users[id].is_active;
  if(state.emailTargets[id]) {
    const button=document.createElement("button");
    button.textContent="修改邮箱";
    button.id="change-email";
    button.onclick=()=>openAccount("email",id);
    button.type="button";
    area.append(button);
  }
  if (!allowed.length) {
    area.append(active ? "账号已启用" : "账号已禁用");
    return;
  }
  const toggle = document.createElement("button");
  toggle.type = "button";
  toggle.id = "account-active";
  toggle.setAttribute("role", "switch");
  toggle.setAttribute("aria-label", "账号启用");
  toggle.setAttribute("aria-checked", String(active));
  toggle.textContent = active ? "已启用" : "已禁用";
  toggle.onclick = () => openAccount(active ? "disable" : "enable", id);
  const remove = document.createElement("button");
  remove.type = "button";
  remove.id = "archive-account";
  remove.textContent = "归档删除";
  remove.onclick = () => openAccount("archive", id);
  area.append(toggle, remove);
  gate();
}
function randomInitialPassword() {
  // 64 characters, so each masked random byte is an unbiased index.
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%_-";
  let password;
  do {
    const bytes = crypto.getRandomValues(new Uint8Array(24));
    password = Array.from(bytes, byte => alphabet[byte & 63]).join("");
  } while (!/[A-Z]/.test(password) || !/[a-z]/.test(password) ||
           !/[0-9]/.test(password) || !/[^a-zA-Z0-9]/.test(password));
  return password;
}

function openAccount(action, key) {
  if (busy || (blocked && action!=="disable") || !discard()) return;
  if (dirty()) select(id);
  const person = action === "restore" ? state.archived[key] : state.users[key];
  const username = person?.username || state.emailTargets[key] || "";
  pendingAccount = { action, key, version: state.version, username };
  const create = action === "create";
  const listing = action === "list";
  accountForm.reset();
  $("#account-submit").disabled = false;
  $("#account-error").textContent = "";
  $("#account-title").textContent = listing
    ? "已归档账号"
    : accountLabels[action] + (username ? " · " + username : "");
  $("#account-help").textContent = {
    email:"验证新邮箱后，用户需要重新登录。业务账号邮箱保持原值。",
    create:
      "新账号默认获得 IAM 普通身份。",
    disable:
      "立即停止访问，保留角色、授权和 SSH 公钥。已终止的任务无法恢复。",
    enable:
      "重新登录后按当前授权访问。",
    archive:
      "归档会禁用账号并清除角色、授权和 SSH 公钥。仅超级管理员可恢复账号。输入用户名确认。",
    restore:
      "保留原身份，仅恢复 IAM 普通权限。重设密码后需单独启用账号。",
    list: "恢复后需单独启用账号。",
  }[action];
  const fields = $("#account-fields");
  fields.replaceChildren();
  if (listing) {
    const rows = entries(state.archived);
    if (!rows.length) fields.textContent = "暂无归档账号";
    for (const [uid, row] of rows) {
      const line = document.createElement("div"),
        btn = document.createElement("button");
      line.className = "archived-row";
      btn.type = "button";
      btn.textContent = "恢复";
      btn.onclick = () => openAccount("restore", uid);
      line.append(row.username, btn);
      fields.append(line);
    }
  }
  if (create)
    fields.innerHTML =
      '<label>用户名<input name="username" required minlength="2" maxlength="31" pattern="(?![Cc][Uu][Bb][Ee][_\\-]|[Aa][Uu][Tt][Hh][Ee][Nn][Tt][Ii][Kk]-)[a-z][a-z0-9_\\-]{1,30}" placeholder="小写字母开头，仅用小写" title="2 至 31 位，小写字母开头，仅用小写，可含数字、短横线和下划线。保留 CUBE_、cube- 和 authentik- 前缀。" autocomplete="off"></label><label>名称（可选）<input name="name" maxlength="64" autocomplete="off"></label>';
  if (create || action === "email")
    fields.insertAdjacentHTML("beforeend",'<label>Cube ID 邮箱<input type="email" name="email" required maxlength="254" autocomplete="off"></label>');
  if (action === "email") {
    fields.insertAdjacentHTML("beforeend",'<button type="button" id="send-email">发送验证码</button><label>邮箱验证码<input required name="code" inputmode="numeric" pattern="[0-9]{8}" maxlength="8" autocomplete="one-time-code"></label>');
    const send=$("#send-email");
    send.onclick=async()=>{
      const inputs=accountForm.elements;
      if (!inputs.email.reportValidity()) return;
      send.disabled=true;
      try{
        await request("email-code",{target:key,email:inputs.email.value});
        $("#account-error").textContent="已发送，有效期 10 分钟。";
      }catch(e){$("#account-error").textContent=e.message}
      finally{send.disabled=false}
    };
  }
  if (create) {
    fields.insertAdjacentHTML("beforeend",
      '<label for="initial-password">初始密码</label>' +
      '<div class="initial-password-row"><input id="initial-password" type="text" name="password" required minlength="12" maxlength="128" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" placeholder="至少 12 位">' +
      '<button type="button" id="generate-password">随机生成</button></div>');
    $("#generate-password").onclick = () => {
      const input = $("#initial-password");
      input.value = randomInitialPassword();
      input.dispatchEvent(new Event("input", { bubbles: true }));
      input.select();
    };
  }
  if (action === "restore")
    fields.insertAdjacentHTML("beforeend",
      '<label>新密码<input type="password" name="password" required minlength="12" maxlength="128" autocomplete="new-password" placeholder="至少 12 位"></label><label>确认密码<input type="password" required name="repeat" autocomplete="new-password"></label>');
  if (action === "archive")
    fields.innerHTML =
      '<label>确认用户名<input required name="confirm" autocomplete="off"></label>';
  $("#account-submit").hidden = listing;
  $("#account-submit").textContent = accountLabels[action] || "";
  $("#account-submit").className = ["disable", "archive"].includes(action)
    ? "danger"
    : "";
  if (!accountDialog.open) accountDialog.showModal();
  (fields.querySelector("input") || $("#account-cancel")).focus();
}
$("#new-account").onclick = () => openAccount("create");
$("#archive-list").onclick = () => openAccount("list");
$("#account-cancel").onclick = () => accountDialog.close();
accountDialog.oncancel = (e) => {
  if (busy) e.preventDefault();
};
accountDialog.onclose = () => {
  if (accountDialog.open) return;
  accountForm.reset();
  $("#account-fields").replaceChildren();
  pendingAccount = null;
};
accountForm.addEventListener("invalid", (event) => {
  $("#account-error").textContent = event.target.validationMessage;
}, true);
accountForm.oninput = () => { if (!busy) $("#account-error").textContent = ""; };

async function reconcileCreation(username) {
  // Never replay a password-bearing request when its response was lost.
  const notice = $("#account-error");
  notice.textContent = "未收到创建回执，正在核对账号列表…";
  for (let n = 0; n < 3; n++) {
    try {
      const fresh = await request("state", {personal:false, node:null}, AbortSignal.timeout(12000));
      const found = entries(fresh.users).find(([, row]) => row.username === username);
      if (found) {
        id = found[0];
        accountDialog.close();
        await load(username + " 已在账号列表中，请核对权限与生效回执。");
        return;
      }
      const progress = await request("sync-status", {}, AbortSignal.timeout(10000));
      if (!progress.recovery && !progress.mine && n > 0) {
        notice.textContent = "尚未查到该账号。请确认网络后重新提交。";
        return;
      }
    } catch { /* keep the form locked until the result is known */ }
    await new Promise(resolve => setTimeout(resolve, 1200));
  }
  pendingAccount.uncertain = true;
  $("#account-submit").disabled = true;
  notice.textContent = "暂时无法核实创建结果。请关闭窗口并刷新账号列表，核实后再操作。";
}

accountForm.onsubmit = async (event) => {
  event.preventDefault();
  if (busy || !pendingAccount || pendingAccount.action === "list" || $("#account-submit").disabled) return;
  if (blocked && pendingAccount.action !== "disable") {
    $("#account-error").textContent = "请等待当前事务完成。";
    return;
  }
  const { action, key, username, version } = pendingAccount;
  const values = Object.fromEntries(new FormData(accountForm));
  if (action === "restore" && values.password !== values.repeat) {
    $("#account-error").textContent = "两次输入的密码不一致。";
    return;
  }
  delete values.repeat;
  const body = { action, version, ...values };
  if (action !== "create") {
    body.id = key;
    body.confirm = values.confirm ?? username;
  }
  busy = true;
  $("#account-fields").inert = true;
  $("#account-cancel").disabled = $("#account-submit").disabled = true;
  const slow = setTimeout(() => {
    $("#account-error").textContent = "目录仍在处理，请等待回执，无需重复提交。";
  }, 6000);
  $("#account-error").textContent = "正在提交…";
  try {
    const result = await request("account", body, AbortSignal.timeout(65000));
    clearTimeout(slow);
    accountDialog.close();
    if(result.pending) {
      await load("目录操作正在恢复 · "+result.operation.slice(0,8));
      return;
    }
    submitted(result);
    id = action === "archive" ? undefined : result.id;
    await load(
      result.username +
        " · " +
        accountLabels[action] +
        "已提交。" +
        (action === "restore" ? "请复核权限后单独启用。" : ""),
    );
  } catch (err) {
    clearTimeout(slow);
    $("#account-submit").disabled = false;
    if (action === "create" && (!err.status || err.status >= 500)) {
      await reconcileCreation(values.username);
    } else {
      $("#account-error").textContent = err.message;
    }
  } finally {
    $("#account-fields").inert = false;
    $("#account-cancel").disabled = false;
    busy = false;
  }
};

const userMenu = $(".user-menu");
document.addEventListener("click", (e) => {
  if (!userMenu.contains(e.target)) userMenu.open = false;
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") userMenu.open = false;
});

let refreshAfterSync = false;
let blocked = true, progressTimer, pollId = 0, waitingFor = 0;
const steps = ["已提交","同步中","同步完成","已生效"];
function drawSteps(stage, conditional=false) {
  $("#steps").innerHTML = steps.map((label,i) =>
    '<span class="'+(i<stage?"passed":"")+'" '+(i===stage-1?'aria-current="step"':'')+'>'+(conditional && i===3?"有条件生效":label)+'</span>').join("");
}
function gate(){
  $("#editor").inert = blocked;
  $("#subject-title").inert = blocked;
  if(blocked) $("#save").disabled=true;
  if (accountDialog.open && pendingAccount && !busy && pendingAccount.action !== "disable")
    $("#account-submit").disabled = blocked || !!pendingAccount.uncertain;
  for(const button of document.querySelectorAll("#change-email,#owner-email,#owner-active,#remove,#archive-account,#new-account,#archive-list,#account-active[aria-checked=false]")) {
    button.disabled=blocked;
  }
}
function submitted(result) {
  ++pollId;
  clearTimeout(progressTimer);
  refreshAfterSync=true;
  waitingFor=result.revision;
  blocked=true;
  gate();
  $("#delivery-version").textContent="版本 "+waitingFor;
  $("#delivery-note").textContent="";
  $("#receipts").textContent="等待回执";
  drawSteps(1);
}
async function monitor() {
  clearTimeout(progressTimer);
  const token=++pollId;
  let delay=1000;
  try {
    const r=await request("sync-status");
    if(token!==pollId) return;
    const wasBlocked=blocked;
    if(waitingFor<=r.effective) waitingFor=0;
    const pending = !!(r.recovery || r.mine || waitingFor);
    if (pending) refreshAfterSync = true;
    // A protected group may change during delivery, after save returned its snapshot.
    // Only replace a clean editor, and keep the gate closed until it is current.
    if (!pending && refreshAfterSync && !dirty() && !accountDialog.open) {
      const fresh = await request("state");
      if (token !== pollId) return;
      if (!dirty() && !accountDialog.open) {
        if (fresh.personal || fresh.delegated !== state.delegated) return location.reload();
        state = fresh;
        $("#rev").textContent = "上次由 " + state.config.actor + " 保存";
        select(id);
      }
    }
    if (!pending) refreshAfterSync = false;
    blocked = pending;
    const waiting=r.rows.filter(x=>!["ok","conditional"].includes(x.result));
    $("#delivery-version").textContent="版本 "+r.revision;
    drawSteps(r.stage,r.conditional);
    $("#delivery-note").textContent=r.recovery?"目录事务恢复中":
      r.conditional ? r.cleanup.join("、")+" · 进程退出超时，后台继续清理"+(waiting.length?" · 另有待确认项":"") :
      r.rows.some(x=>x.result==="draining") ? "等待进程退出，满 60 秒后可有条件生效" :
      waiting.length ? (r.stage===4?"当前有":"还有")+waiting.length+" 项待确认" :
      r.stage===4?"":"正在复核";
    const labels={conditional:"有条件生效 · 继续清理",draining:"等待进程退出",ok:"已确认",pending:"等待确认",failed:"失败，重试中",offline:"离线"};
    $("#receipts").innerHTML=r.rows.map(x=>'<div><span>'+esc(x.title)+'</span><small>'+ (x.revision?'v'+esc(x.revision)+' · ':'')+labels[x.result]+'</small></div>').join("");
    gate();
    if (wasBlocked && !blocked && edit && !simulation) simulate();
    if (blocked) delay=500;
    if(!blocked && r.stage===4 && !r.conditional) delay=$("#receipts").hidden?12000:4000;
  } catch(e) {
    $("#delivery-note").textContent="回执暂不可用，正在重试";
  } finally {
    if(token===pollId) progressTimer=setTimeout(monitor,delay);
  }
}
const historyDialog = $("#history-dialog");
let historyPage = 1, historyBefore, historySeq = 0;
async function loadHistory(page) {
  const seq = ++historySeq;
  const value = $("#history-size").value;
  const size = value === "all" ? value : Number(value);
  $("#history-prev").disabled = $("#history-next").disabled = true;
  $("#history-count").textContent = "正在读取…";
  $("#operations").replaceChildren();
  try {
    const r = await request("receipt-history", {page, size, before: historyBefore});
    if (seq !== historySeq || !historyDialog.open) return;
    historyBefore = r.before;
    historyPage = r.page;
    const actions={policy:"策略",create:"创建",email:"邮箱",enable:"启用",disable:"禁用",archive:"归档",restore:"恢复",maintain:"进入维护",publish:"开通外网",unpublish:"撤下外网",register:"登记应用",bmcOrigin:"修改 BMC 内网入口",rename:"应用改名",remove:"移除应用"};
    const historyRows = (r.history || []).map(x => {
      const revision = "v" + x.revision;
      const status = x.phase === "cancelled" ? "已取消"
        : x.phase !== "saved" ? "处理中"
        : x.revision > r.effective ? revision + " 同步中"
        : x.confirmed && x.confirmed !== x.revision ? revision + " 随 v" + x.confirmed + " 生效"
        : revision + (x.conditional ? " 有条件生效" : " 已生效");
      const title = [x.actor, actions[x.action] || "配置变更", x.subject].filter(Boolean).join(" · ");
      return '<div class="record"><div><strong>' + esc(title) + '</strong><small>' +
        esc(stamp(x.updated * 1e6)) + ' · ' + esc(x.id.slice(0,8)) +
        '</small></div><span>' + esc(status) + '</span></div>';
    }).join("") || "<p>暂无历史回执</p>";
    $("#operations").innerHTML = historyRows;
    $("#history-count").textContent = `共 ${r.total} 条 · 第 ${r.page} / ${r.pages} 页`;
    $("#history-prev").disabled = r.page <= 1;
    $("#history-next").disabled = r.page >= r.pages;
    historyDialog.querySelector(".dialog-body").scrollTop = 0;
  } catch (error) {
    if (seq !== historySeq) return;
    $("#history-count").textContent = error.message;
    const retry = document.createElement("button");
    retry.textContent = "重新读取";
    retry.onclick = () => loadHistory(page);
    $("#operations").replaceChildren(retry);
  }
}
$("#history-open").onclick = () => {
  historyBefore = undefined;
  $("#history-size").value = "20";
  historyDialog.showModal();
  loadHistory(1);
};
$("#history-size").onchange = () => loadHistory(1);
$("#history-prev").onclick = () => loadHistory(historyPage - 1);
$("#history-next").onclick = () => loadHistory(historyPage + 1);
$("#history-dialog .dialog-head button").onclick = () => historyDialog.close();
historyDialog.onclose = () => { ++historySeq; $("#operations").replaceChildren(); };
$("#delivery-toggle").onclick = function () {
  const receipts = $("#receipts");
  receipts.hidden = !receipts.hidden;
  this.setAttribute("aria-expanded", String(!receipts.hidden));
  if (state && !state.personal) monitor();
};
load();

const notes = $("#notes");
const noteUser = $("#note-user");
const noteValue = $("#note-value");
const noteStatus = $("#note-status");
function canEditNote(key) {
  return !!state.directory[key] && (!state.delegated ||
    (key !== state.actorId && !state.reserved.includes(key) && !state.superusers.includes(key)));
}
function noteOptions(key) {
  noteUser.replaceChildren(...entries(state.directory)
    .filter(([uid]) => canEditNote(uid))
    .sort(([,a],[,b]) => a.username.localeCompare(b.username))
    .map(([uid]) => new Option(userLabel(uid), uid)));
  noteUser.value = key;
  noteValue.value = state.directory[key].note;
  noteValue.dataset.rev = state.directory[key].revision;
  noteStatus.textContent = "";
}
function openNote(key) {
  if (!canEditNote(key)) return;
  noteOptions(key);
  notes.showModal();
  noteValue.focus();
}
$("#note-edit").onclick = () => openNote(id);
$("#my-note").onclick = () => openNote(state.actorId);
noteUser.onchange = () => noteOptions(noteUser.value);
$("#note-close").onclick = () => notes.close();
$("#note-save").onclick = async () => {
  const key = noteUser.value;
  notes.inert = true;
  try {
    const result = await request("note", {
      id: key, note: noteValue.value, revision: Number(noteValue.dataset.rev),
    });
    Object.assign(state.directory[key], result);
    noteOptions(key);
    noteStatus.textContent = "已保存";
    // Keep any unsaved role edits intact.
    for (const b of document.querySelectorAll("#list [data-key]")) {
      if (b.dataset.key !== key) continue;
      b.textContent = userLabel(key) + (state.users[key].is_active ? "" : " · 禁用");
    }
    if (id === key && kind === "users") {
      $("#subject-title h2").textContent = userLabel(id);
      $("#choose-account").textContent = "选择账号 · " + userLabel(id);
    }
    if (simulation) preview();
  } catch (e) {
    noteStatus.textContent = e.message;
  } finally {
    notes.inert = false;
  }
};
$("#directory-export").onclick = async (e) => {
  const button = e.currentTarget;
  button.disabled = true;
  try {
    const {xlsx} = await request("export-directory");
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([Uint8Array.from(atob(xlsx), c => c.charCodeAt(0))],
      {type:"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}));
    link.download = "Cube-ID-用户表.xlsx";
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 30000);
  } catch (err) {
    $("#status").textContent = err.message;
  } finally {
    button.disabled = false;
  }
};

function uuidLine(id){
  return '<div class="instance-uuid"><code>UUID · '+esc(id)+'</code><button type="button" data-copy-uuid="'+esc(id)+'">复制 UUID</button></div>';
}
function filterInstances(id){
  const q=$("#"+id+"-query").value.trim().toLowerCase();
  const rows=Array.from($("#"+id).querySelectorAll("[data-instance-row]"));
  for(const el of rows)el.hidden=!!q && el.dataset.instanceRow!==q;
  $("#"+id+"-empty").hidden=!q||rows.some(el=>!el.hidden);
}
for(const id of ["module-list","node-cards"]){
  $("#"+id+"-query").oninput=()=>filterInstances(id);
}
document.addEventListener("click",async event=>{
  const btn=event.target.closest("[data-copy-uuid]");
  if(!btn)return;
  try{await navigator.clipboard.writeText(btn.dataset.copyUuid);btn.textContent="已复制"}
  catch{btn.textContent="请手动复制"}
  setTimeout(()=>btn.textContent="复制 UUID",1800);
});
function downloadConfig(config){
  const url=URL.createObjectURL(new Blob([JSON.stringify(config,null,2)+"\n"],{type:"application/yaml"}));
  const link=document.createElement("a");
  link.download="config.yaml";
  link.href=url;
  link.click();
  setTimeout(()=>URL.revokeObjectURL(url),10000);
}
function clearJoin(){
  $("#join-code").hidden=true;
  $("#join-token").value="";
  $("#join-config").onclick=null;
}
const nodeLabels={archiving:"归档中",new:"待接入",cancelled:"已取消",cancelling:"正在撤销接入",cancel_failed:"撤销待重试",publish:"正在开通外网",unpublish:"正在撤下外网",ticket:"等待安装",claimed:"已认证",prepared:"配置已生成",installing:"安装中",verifying:"等待采样与回执",ready:"待确认启用",active:"已启用",maintain:"进入维护中",maintenance:"维护中",disabled:"已停用",failed:"待恢复",detached:"已解除",detaching:"解除中",archived:"已归档",enable:"启用中",disable:"停用中",rotate:"等待轮换凭据",update:"等待更新组件"};
const nodeOps={cancel:"取消本次接入",publish:"开通外网 SSH",unpublish:"撤下外网 SSH",ticket:"重新签发令牌",enable:"确认启用",maintain:"进入维护",disable:"停用",detach:"强制解除",archive:"永久归档",retry:"重试",rotate:"轮换通信与采集凭据",update:"更新组件"};
let nodePoll,nodeBusy=false,nodeActionError="",nodeSession=null;
async function nodes(data={op:"list"}) {
  const session=nodeSession;
  if(!session||nodeBusy)return;
  clearTimeout(nodePoll);
  nodeBusy=true;
  $("#nodes-register").inert=$("#node-cards").inert=true;
  try{
    if(["ticket","register","cancel"].includes(data.op)){
      clearJoin();
    }
    const readNodes=async()=>{
      for(let i=0;;i++){
        try{return await request("nodes",{op:"list"})}
        catch(err){
          if(i===4||session!==nodeSession)throw err;
          await new Promise(r=>setTimeout(r,1000));
          if(session!==nodeSession)throw err;
        }
      }
    };
    const out=data.op==="list"?await readNodes():await request("nodes",data);
    if(out.revision){submitted(out);monitor();}
    if(session!==nodeSession)return;
    if(out.token){
      $("#join-code").hidden=false;
      $("#join-token").value=out.token;
      $("#join-config").hidden=!out.config;
      if(out.config)$("#join-config").onclick=()=>downloadConfig(out.config);
      $("#join-instance").innerHTML=uuidLine(out.instance);
      $("#join-uid").textContent=out.instance;
      $("#node-cards-query").value="";
      $("#join-code").dataset.node=out.id;
      $("#nodes-register").reset();
    }
    if(data.op!=="list")nodeActionError="";
    const {items,events,occupant,joinOps}=out.items?out:await readNodes();
    if(session!==nodeSession)return;
    $("#node-dns-hint").hidden=!!occupant;
    const current=items.find(x=>x.id===occupant);
    $("#nodes-register button").disabled=blocked||!!occupant;
    $("#node-occupant").textContent=current?
      current.title+" · "+nodeLabels[current.phase]+"，完成后可接入下一台。":occupant?"应用 "+occupant+" 正在接入，请先完成或取消。":"";
    for(const input of $("#nodes-register").querySelectorAll("input"))input.disabled=!!occupant;
    $("#node-cards").innerHTML=items.map(r=>{
      const ops=({new:["ticket"],cancelled:[],publish:["unpublish"],ticket:["ticket"],failed:/^(enable|disable|maintain|detaching|archiving|rotate|publish|unpublish) \//.test(r.detail)?["retry"]:["retry","ticket"],ready:["enable","disable"],active:["maintain","disable"],maintenance:["enable","disable","rotate","update"],disabled:["enable","detach"],detached:["archive","ticket"],archived:[]})[r.phase]||[];
      if(r.canCancel)ops.push("cancel");
      if(r.phase==="active")ops.push(r.wan?"unpublish":"publish");
      if(r.wan&&(r.phase==="maintenance"||(r.phase==="failed"&&r.detail.startsWith("publish / "))))ops.push("unpublish");
      const hint = r.phase==="ticket"&&!r.valid?(r.detail||"令牌已过期，请重新签发"):({prepared:"在节点继续执行 python3 /root/cube-join.py",update:"在节点执行安装命令更新组件",installing:"如执行中断，在节点重新运行安装命令"})[r.phase]||"";
      return '<section data-instance-row="'+esc(r.instance)+'"><strong>'+esc(r.title)+' · '+esc(r.id)+'</strong>'+uuidLine(r.instance)+'<p>'+esc(r.ip)+(r.internalDns?" · "+esc(r.internalDns):"")+(r.externalDns?" · "+esc(r.externalDns)+(r.wan?"":"（未发布）"):"")+' · '+esc(r.phase==="ticket"&&!r.valid?"未接入":nodeLabels[r.phase]||r.phase)+' '+esc(r.detail===hint?"":r.detail)+' '+esc(hint)+'</p>'+
        (r.hostFingerprint?'<p>SSH 主机指纹（ED25519） <code style="overflow-wrap:anywhere">'+esc(r.hostFingerprint)+'</code></p>':'')+
        ops.map(op=>'<button type="button" data-ip="'+esc(r.ip)+'" data-dns="'+esc(r.externalDns)+'" data-node="'+esc(r.id)+'" data-epoch="'+r.epoch+'" data-op="'+op+'" '+(blocked||(occupant&&r.id!==occupant&&joinOps.includes(op))?'disabled':'')+'>'+(op==='cancel'&&r.phase==='cancel_failed'?'重试撤销':(op==="ticket"&&r.phase==="new"?"签发令牌":nodeOps[op]))+'</button>').join("")+'</section>';
    }).join("")||"暂无计算节点";
    filterInstances("node-cards");
    $("#node-events").innerHTML=events.map(x=>'<p>'+esc([x.stamp,x.node,x.actor,nodeLabels[x.phase],x.detail].join(' · '))+'</p>').join("");
    if(!items.some(x=>x.phase==="ticket"&&x.valid&&x.id===$("#join-code").dataset.node)){clearJoin()}
    $("#node-error").textContent=nodeActionError;
  }catch(e){
    if(session!==nodeSession)return;
    if(data.op!=="list")nodeActionError=e.message;
    $("#nodes-register button").disabled=true;
    $("#node-cards").replaceChildren();
    $("#node-error").textContent=e.message;
  }
  finally{
    nodeBusy=false;
    $("#nodes-register").inert=$("#node-cards").inert=false;
    if(nodeSession)nodePoll=setTimeout(()=>nodes(),session===nodeSession?3500:0);
  }
}
function resolvedForm(form, field, submit){
  const input=form.elements[field], hint=form.querySelector("output");
  let timer, revision=0, pending, sending=false;
  function lookup(){
    clearTimeout(timer);
    if(!input.value.trim())return;
    if(pending)return pending;
    const rev=revision, origin=input.value.trim();
    hint.textContent="正在解析…";
    pending=request("modules",{op:"resolve",origin}).then(({ip})=>{
      if(rev!==revision)return;
      hint.textContent=(field==="origin"?"RADIUS 来源 IPv4 · ":"IPv4 · ")+ip;
      return ip;
    }).catch(err=>{
      if(rev===revision){hint.textContent=err.message;pending=null}
    });
    return pending;
  }
  function clear(){
    clearTimeout(timer);revision++;pending=null;hint.textContent="";
  }
  input.oninput=()=>{clear();timer=setTimeout(lookup,500)};
  form.addEventListener("reset",clear);
  form.onsubmit=async e=>{
    e.preventDefault();
    if(sending||blocked||form.querySelector("button").disabled)return;
    sending=true;
    try{
      const resolvedIp=await lookup();
      if(!resolvedIp||!form.closest("dialog")?.open||!form.getClientRects().length||blocked||form.querySelector("button").disabled)return;
      const data=Object.fromEntries(new FormData(form));
      data[field]=input.value.trim();
      await submit({...data,resolvedIp});
    }finally{sending=false}
  };
}
resolvedForm($("#nodes-register"),"internalDns",data=>nodes({op:"register",...data}));
$("#node-cards").onclick=e=>{
  const {node:id,epoch,op}=e.target.dataset;
  const externalDns=op==="publish" && !e.target.dataset.dns ? prompt("外网 SSH 完整域名") : "";
  if(op==="publish"&&!e.target.dataset.dns&&!externalDns)return;
  if(id&&confirm(nodeOps[op]+" · "+id+"？"+(["cancel","detach"].includes(op)?"仅撤销 IAM 侧接入，目标机上的安装和文件会保留。":op==="archive"?"永久封存此 UUID，不能恢复。":"")))nodes({op,id,epoch:Number(epoch),externalDns});
};

// Application instances are managed only from the superuser console.
(() => {
  const dialog = $("#module-dialog"), list=$("#module-list"), form=$("#module-add"), bmc=$("#bmc-add");
  const types={ai:"Cube AI",overleaf:"Overleaf",usage:"Cube Usage",oidc:"OIDC",bmc:"BMC"};
  const labels={ready:"待启用",active:"已启用",maintenance:"维护中",disabled:"已停用"};
  const actions={bmcOrigin:"修改内网入口",rekey:"轮换接入密钥",scope:"管理范围",enable:"启用",disable:"停用",maintain:"维护",rename:"改名",remove:"永久注销",credentials:"手动接入配置",toolkit:"下载 config.yaml",cancel:"取消接入",detach:"强制解除"};
  let catalog, writing=false, timer, pendingDevice, secretTimer;
  const radius=$("#radius-config"), key=$("#radius-secret");
  const manual=$("#manual-config"), config=$("#module-config");
  const manualStatus=$("#manual-status");
  let generation=0;
  function conceal(){
    generation++;
    clearTimeout(secretTimer);
    manual.hidden=true;
    manualStatus.textContent="";
    $("#radius-fields").replaceChildren();
    $("#radius-device").textContent="";
    config.textContent="";
    config.hidden=true;
    $("#module-panel").append(manual);
    key.value="";
    key.type="password";
    $("#radius-show").textContent="显示";
    radius.hidden=true;
    $("#radius-enable").onclick=null;
  }
  $("#manual-close").onclick=()=>{
    const trigger=manual.parentElement.querySelector('[data-act="credentials"]');
    conceal();
    trigger?.focus({preventScroll:true});
  };
  $("#module-list-query").addEventListener("input",conceal);
  window.addEventListener("pagehide",conceal);
  $("#radius-show").onclick=()=>{
    key.type=key.type==="password"?"text":"password";
    $("#radius-show").textContent=key.type==="password"?"显示":"隐藏";
  };
  $("#radius-copy").onclick=async()=>{
    const round=generation;
    try{await navigator.clipboard.writeText(key.value);if(round===generation)manualStatus.textContent="密钥已复制"}
    catch{if(round===generation)manualStatus.textContent="无法访问剪贴板，请显示后手动复制"}
  };
  function showRadius(result,item){
    $("#radius-device").textContent=result.ip;
    const rows=[["实例 UUID",result.instance],["认证方式","RADIUS"],["服务器地址",result.server],["UDP 端口",String(result.port)],
      ...(result.operator?[["操作员",result.operator]]:[]),
      ["管理员",result.administrator],["KVM / VMedia","所有 RADIUS 用户共用设备开关"]];
    if(result.access_claim) rows.push(["Access 声明",result.access_claim]);
    $("#radius-fields").innerHTML=rows.map(([k,v])=>"<dt>"+esc(k)+"</dt><dd>"+esc(v)+"</dd>").join("");
    key.value=result.secret;
    const enable=$("#radius-enable");
    enable.hidden=item.phase!=="ready";
    enable.onclick=()=>write({op:"enable",instance:item.instance});
    radius.hidden=false;
  }
  const notice=msg=>$("#module-notice").textContent=msg;
  function fields(){
    const type=form.elements.kind.value;
    for(const el of form.querySelectorAll("[data-for]")){
      el.hidden=!el.dataset.for.split(" ").includes(type);
      el.querySelectorAll("input").forEach(x=>x.disabled=el.hidden);
    }
  }
  form.elements.kind.onchange=()=>{conceal();fields()};
  const panels=dialog.querySelectorAll(".module-buttons > [aria-controls]");
  function selectPanel(button){
    conceal();
    const compute=button.id==="module-compute";
    for(const option of panels){
      option.setAttribute("aria-pressed",String(option===button));
      document.getElementById(option.getAttribute("aria-controls")).hidden=option!==button;
    }
    $("#module-panel").hidden=compute;
    if(compute && !nodeSession){
      nodeSession={};
      $("#node-cards-query").value="";
      nodes();
    }
    if(!compute && catalog && (blocked||catalog.revision!==state.config.revision))render();
  }
  for(const button of panels){
    button.onclick=()=>selectPanel(button);
  }
  async function render(){
    clearTimeout(timer);
    if(!dialog.open || writing)return;
    try {
      catalog=await request("modules",{op:"list"});
      if(!dialog.open)return;
      const pending=catalog.busy||blocked;
      notice(pending?"策略同步中 · 版本 "+catalog.revision:catalog.occupant?"正在接入 "+catalog.occupant+"，请先完成或取消。":"已生效 · 版本 "+catalog.revision);
      form.querySelector("button").disabled=bmc.querySelector("button").disabled=pending;
      function summary(row,state){
        return '<section data-instance-row="'+esc(row.instance)+'"><div class="bar"><strong>'+esc(row.title)+'</strong><span>'+state+'</span></div><p>'+esc(row.origin||row.id)+'</p>'+uuidLine(row.instance)+'</section>';
      }
      conceal();
      list.innerHTML=catalog.infrastructure.map(x=>summary(x,"基础设施")).join("")+catalog.items.map(item=>{
        const opts={ready:["enable","remove"],active:["maintain","disable"],maintenance:["enable","disable"],disabled:["enable","remove"]}[item.phase];
        const t=item.toolkit, phase=t?.phase;
        const text={ticket:t?.valid?"等待安装 · 令牌 20 分钟有效":"令牌已过期，请重新下载",claimed:"已领取配置 · 等待健康回执",failed:"部署失败 · "+(t?.detail||"")+"，排障后重新运行 bin/up",healthy:"健康检查通过 · 请核对 SSH 主机指纹并确认启用",linked:item.phase==="disabled"?"已停用 · 运行 bin/remove 后自动解除关联":"已关联",detached:"已解除关联 · 恢复请使用原 Toolkit 目录",cancelled:"已取消接入 · 可重新下载配置"};
        const buttons=[...((item.callback||item.radiusIp)?["credentials"]:[]),"rename"];
        if(item.radiusIp)buttons.push("bmcOrigin");
        if(item.receiver){
          if(["ready","disabled"].includes(item.phase)&&(!t||["ticket","detached","cancelled"].includes(phase)))buttons.push("toolkit");
          if(["ticket","claimed","failed","healthy"].includes(phase))buttons.push("cancel");
          if(phase==="linked")buttons.push("detach");
        }
        if(item.phase!=="active"&&(!t||phase==="linked"))buttons.push("rekey");
        if(item.kind==="usage"&&["ready","active"].includes(item.phase)&&!["claimed","failed","healthy"].includes(phase))buttons.push("scope");
        buttons.push(...opts.filter(op=>op!=="enable"||!t||["healthy","linked"].includes(phase)));
        const missing=t?.missingStream?.length?'<p>缺少采集公钥 · '+esc(t.missingStream.join("、"))+'。请先在节点运行 bin/collect 补录公钥，再同步 Usage。</p>':"";
        const sources=t?.pendingSources?.length?'<p>采集配置待同步 · '+esc(t.pendingSources.join("、"))+'。请先在该 Usage 实例运行 bin/up，再在相关节点运行 bin/collect。移除来源后也要同步以关闭旧连接。</p>':t?.configuredSources?'<p>Usage 已配置 '+t.configuredSources.length+' 个节点。请在节点运行 bin/collect，并在台账核对最新采样。</p>':"";
        const status=t?'<p>'+esc(text[phase])+'</p>'+(t.hostFingerprint?'<p>SSH '+esc(t.host)+':'+esc(t.port)+' · <code style="overflow-wrap:anywhere">'+esc(t.hostFingerprint)+'</code></p>':''):'';
        return '<section data-instance-row="'+esc(item.instance)+'"><div class="bar"><strong>'+esc(item.title)+'</strong><span>'+esc(labels[item.phase])+'</span></div><p>'+esc(types[item.kind])+' · '+esc(item.origin)+'</p>'+uuidLine(item.instance)+status+missing+sources+'<div class="module-buttons">'+buttons.map(op=>{
          const disabled=(pending&&!(op==="detach"&&item.stopRevision===catalog.revision))||(op==="toolkit"&&catalog.occupant&&catalog.occupant!==item.id);
          const label=op==="enable"&&phase==="healthy"?"确认启用":actions[op];
          return '<button type="button" data-instance="'+esc(item.instance)+'" data-act="'+op+'" '+(disabled?"disabled":"")+'>'+label+'</button>';
        }).join("")+'</div></section>';
      }).join("")+catalog.removed.map(x=>summary(x,"已移除")).join("");
      filterInstances("module-list");
      if(pending||catalog.occupant&&!pendingDevice)timer=setTimeout(render,2500);
      else if(pendingDevice){
        const instance=pendingDevice;
        pendingDevice=null;
        await write({op:"credentials",instance});
      }
    }catch(e){notice(e.message)}
  }
  async function write(data){
    if(writing || !catalog || ((blocked||catalog.busy)&&data.op!=="detach"))return;
    writing=true;form.inert=bmc.inert=list.inert=true;
    conceal();
    const round=generation;
    const reading=data.op==="credentials";
    try{
      if(reading){
        const row=Array.from(list.children).find(el=>el.dataset.instanceRow===data.instance);
        if(!row || row.hidden)return;
        const item=catalog.items.find(x=>x.instance===data.instance);
        $("#manual-title").textContent=item.title+" · 手动接入配置";
        row.append(manual);
        manualStatus.textContent="正在读取配置…";
        manual.hidden=false;
      }else notice("正在提交…");
      const payload={...data,revision:catalog.revision};
      if(data.op==="scope"){
        const {impact:i,ticket}=await request("modules",{...payload,preview:true});
        const info=["管理范围 · "+(i.allSources?"全部计算节点（含后续接入）":"手动选择"),
          "新增："+(i.added.join("、")||"无"),"移除："+(i.removed.join("、")||"无"),
          "清除直接规则："+(i.users.join("、")||"无"),"清除角色规则："+(i.roles.join("、")||"无"),
          "清除默认允许及强制规则："+(i.defaults.length+i.force.length)+" 项"];
        if(i.removed.length)info.push("移除节点将停止 Cube 账号的个人记录共享，保留历史归属。重新加入需重新授权。");
        if(!dialog.open || !confirm(info.join("\n"))){notice("已取消");return}
        payload.ticket=ticket;
      }
      const result=await request("modules",payload,AbortSignal.timeout(50000));
      if(data.op==="toolkit"){
        if(dialog.open){
          downloadConfig(result.config);
          $("#registered-instance").innerHTML="请将 config.yaml 保存在该实例专属 Toolkit 目录，核对证书路径后运行 bin/up。"+uuidLine(data.instance);
          timer=setTimeout(render,350);
        }
        return;
      }
      if(reading){
        if(!dialog.open || round!==generation)return;
        manualStatus.textContent="";
        if(result.ip && result.secret)showRadius(result,catalog.items.find(x=>x.instance===data.instance));
        else{
          config.textContent=JSON.stringify(result,null,2);
          config.hidden=false;
        }
        secretTimer=setTimeout(conceal,120000);
        return;
      }
      if(data.op==="register"){
        $("#module-list-query").value="";
        $("#registered-instance").innerHTML="已登记"+uuidLine(result.instance);
        if(dialog.open && data.kind==="bmc")pendingDevice=result.instance;
        if(data.kind==="bmc")bmc.reset();
        else{form.reset();fields()}
      }
      submitted(result);monitor();
      timer=setTimeout(render,350);
    }catch(e){
      if(!reading)notice(e.message);
      else if(dialog.open && round===generation)manualStatus.textContent=e.message;
    }finally{
      writing=false;form.inert=bmc.inert=list.inert=false;
      if(!manual.hidden)$("#manual-close").focus({preventScroll:true});
      if(dialog.open&&!catalog)render();
    }
  }
  list.onclick=async e=>{
    const btn=e.target.closest("[data-act]");if(!btn)return;
    const {instance,act:op}=btn.dataset;
    const item=catalog.items.find(x=>x.instance===instance);
    if(op==="scope"){
      conceal();
      const editor=document.createElement("form");
      editor.innerHTML='<strong>'+esc(item.title)+' · 管理范围</strong>'+sourceFields(item)+
        '<div class="bar"><button>预览变更</button><button type="reset">取消</button></div>';
      list.querySelector("form")?.remove();
      btn.closest("section").append(editor);
      editor.scrollIntoView({block:"nearest"});
      editor.onreset=()=>{editor.remove();btn.focus()};
      editor.onsubmit=event=>{event.preventDefault();write({op,instance,...selection(editor)})};
    }else if(op==="rekey"){
      const msg=item.radiusIp?"请将新共享密钥手工填入设备，验证后再启用。":item.receiver&&item.phase!=="ready"?"将分发到已登记的实例，重建对应 Web 容器并验证接收端。":"请在接入配置中重新取用新密钥。";
      if(confirm(item.title+" · 原密钥将失效。"+msg))await write({op,instance});
    }else if(op==="bmcOrigin"){
      const origin=prompt("BMC 内网入口（HTTPS 域名）",item.origin);
      if(origin?.trim() && origin.trim()!==item.origin)await write({op,instance,origin:origin.trim()});
    }else if(op==="rename"){
      const title=prompt("应用名称",item.title);
      if(title)await write({op,instance,title});
    }else{
      const warning={cancel:"仅撤销 IAM 侧接入，不清理目标机。",detach:"仅解除 IAM 关联，不清理目标机。常规卸载请先停用再在目标机运行 bin/remove。",remove:"永久封存此 UUID，无法恢复。目标机文件需另行清理。",toolkit:"配置含一次性令牌，重新签发会使旧令牌失效。",enable:item.toolkit?.phase==="healthy"?"请确认本机 SSH 主机指纹与门户一致。":""};
      if(op==="credentials"||confirm(actions[op]+"「"+item.title+"」？"+(warning[op]||"")))await write({op,instance});
    }
  };
  function sourceFields(item={}){
    return '<label><input type="checkbox" name="allSources" '+(item.allSources?"checked":"")+'> 全部计算节点（含后续接入）</label>'+
      state.apps.filter(x=>x.host&&x.id!=="m"&&!x.retired).map(x=>'<label><input type="checkbox" name="sources" value="'+esc(x.id)+'" '+(item.sources?.includes(x.id)?"checked ":"")+(item.allSources?"disabled":"")+'> '+esc(x.title)+'</label>').join("");
  }
  dialog.addEventListener("change",e=>{
    if(e.target.name==="allSources")e.target.form.querySelectorAll('[name="sources"]').forEach(x=>x.disabled=e.target.checked);
  });
  function selection(f){
    const data=new FormData(f);
    return {allSources:data.has("allSources"),sources:data.has("allSources")?[]:data.getAll("sources")};
  }
  form.onsubmit=e=>{
    e.preventDefault();
    const data=new FormData(form);
    write({op:"register",...Object.fromEntries(data),...selection(form)});
  };
  resolvedForm(bmc,"origin",data=>write({op:"register",kind:"bmc",...data}));
  $("#module-open").onclick=()=>{
    if(!discard())return;
    $("#module-sources").innerHTML=sourceFields();
    form.querySelector("button").disabled=bmc.querySelector("button").disabled=true;
    // Discard actions from the previous catalog before fetching its current revision.
    catalog=null;
    list.replaceChildren();
    $("#module-list-query").value="";
    $("#registered-instance").replaceChildren();
    selectPanel($("#module-app"));
    dialog.showModal();dialog.querySelector(".dialog-body").scrollTop=0;fields();render();
  };
  $("#module-close").onclick=()=>dialog.close();
  dialog.onclose=()=>{
    nodeSession=null;
    clearTimeout(nodePoll);
    nodeActionError="";
    clearJoin();
    pendingDevice=null;
    conceal();
    clearTimeout(timer);

  };
})();

// Private material is never embedded in the listing, audit, URL or local storage.
(() => {
  const dialog = document.createElement("dialog");
  dialog.id = "cert-dialog";
  dialog.setAttribute("aria-label","证书管理");
  dialog.innerHTML = `<div class="dialog-head"><h2>内部证书与服务凭据</h2><div><button data-refresh>刷新</button><button data-close>关闭</button></div></div><div class="dialog-body">
    <div role="status"></div><details id="cert-receipts"><summary>验证与分发回执</summary><div></div></details><section></section><details><summary>操作记录</summary><div></div></details></div>`;
  document.body.append(dialog);
  const list=dialog.querySelector("section"), info=dialog.querySelector('[role="status"]');
  const stage={queued:"已提交",running:"正在签发",distributing:"正在分发",verifying:"正在验证",recovering:"正在回滚",done:"已完成",rolled_back:"已回滚",blocked:"等待恢复",failed:"未执行"};
  const actions={rotate:"轮换","view-cert":"查看证书","view-key":"查看私钥","download-key":"下载私钥","download-cert":"下载证书"};
  let timer, items=[], busy=false, generation=0;
  const api = body => request("certificates",body);
  const date = s => new Date(s).toLocaleDateString("zh-CN", { timeZone: "Asia/Shanghai" });
  const box=document.createElement("dialog");
  box.id="cert-preview";
  box.setAttribute("aria-labelledby","preview-label");
  box.innerHTML='<div class="dialog-head"><h3 id="preview-label"></h3><button>关闭</button></div><div class="dialog-body"><pre></pre></div>';
  document.body.append(box);
  box.querySelector("button").onclick=()=>box.close();
  box.onclose=()=>box.querySelector("pre").textContent="";
  window.addEventListener("pagehide",()=>{box.close();dialog.close()});
  async function load(){
    const round=++generation;
    clearTimeout(timer);
    try{
      const data=await api({op:"list"});
      if (round!==generation||!dialog.open)return;
      items=data.items; busy=data.busy;
      const targetLabel=id=>items.find(c=>c.id===id)?.label||id;
      const latest=data.events.find(e=>e.action==="rotate");
      info.textContent=latest ? "最近轮换 · "+targetLabel(latest.target)+" · "+stage[latest.phase] : "";
      $("#cert-receipts div").innerHTML=[
        ...(data.overlap||[]).map(x=>`<p>${esc(x.slug)} · 旧公钥保留至 ${esc(new Date(x.until_at).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai", hour12: false }))}</p>`),
        ...(data.checks||[]).map(x=>`<p>${esc(x.target)} · ${esc(({probe:"异机预检",stage:"双根信任",commit:"新根确认",restore:"旧根恢复"})[x.check_name]||x.check_name)} · ${esc(x.detail)}</p>`)
      ].join("")||"暂无回执";
      list.innerHTML=items.map((c,k)=>{
        const days=Math.ceil((Date.parse(c.end)-Date.now())/86400000);
        const where=c.instance?`<p>异机 · <code>${esc(c.instance)}</code></p>`:"";
        if (c.error) return `<article><h3>${esc(c.label)}</h3>${where}${esc(c.error)}</article>`;
        if(c.credential)return `<article data-index="${k}" data-credential="${esc(c.id)}"><h3>${esc(c.label)}</h3><p>${esc(c.issuer)}</p><details><summary>凭据指纹</summary><code>${esc(c.fp)}</code></details><div class="cert-actions">${Object.entries({rotate:"轮换","view-key":"查看凭据","download-key":"下载凭据"}).map(([name,label])=>`<button data-action="${name}" ${busy?'disabled':''}>${label}</button>`).join("")}</div></article>`;
        return `<article data-index="${k}"><h3>${esc(c.label)} <small class="${days<=180?'due':''}">${days<=0?'已过期':days+' 天'}</small></h3>
          ${where}<p>${date(c.start)} — ${date(c.end)}</p>
          <details><summary>签发者与指纹</summary><p>${esc(c.issuer)}</p><code>${esc(c.fp)}</code></details>
          <div class="cert-actions">${Object.entries(actions).map(([name,label])=>`<button data-action="${name}" ${busy?'disabled':''}>${label}</button>`).join("")}</div></article>`;
      }).join("");
      dialog.querySelector("details:last-child > div").innerHTML=data.events.map(e=>`<p>${esc(e.at.slice(0,19))} · ${esc(e.actor)} · ${esc(targetLabel(e.target))} · ${actions[e.action]} · ${stage[e.phase]}</p>`).join("");
      if (busy) timer=setTimeout(load,2200);
    }catch(e){info.textContent=e.message;if(busy&&dialog.open)timer=setTimeout(load,3500)}
  }
  $("#cert-open").onclick=()=>{
    if (!dialog.open){dialog.showModal();dialog.querySelector(".dialog-body").scrollTop=0;}
    info.textContent="正在读取证书…";load();
  };
  dialog.onclose=()=>{clearTimeout(timer);generation++;items=[];list.replaceChildren();if(location.hash==="#certificates")history.replaceState(null,"",location.pathname)};
  dialog.onclick=async ev=>{
    const b=ev.target.closest("button");
    if (!b)return;
    if (b.hasAttribute("data-close"))return dialog.close();
    if (b.hasAttribute("data-refresh"))return load();
    if (!b.dataset.action||busy)return;
    const c=items[b.closest("article").dataset.index];
    const [op,part]=b.dataset.action.split("-");
    const round=generation;
    if(op==="rotate"){
      const scope=c.credential?"将更新 "+c.issuer+" 并重新加载相关服务，连接可能短暂中断。":c.id==="ca"?"将更换内部 CA 和 TLS，并分发到所有计算节点。已登记的异机 Web 服务会同步更新，连接可能短暂中断。":
        c.id.startsWith("mysql")?(c.instance?"仅轮换台账实例 "+c.instance+" 的 MySQL CA、服务端和客户端证书。":"将一起更换本机 MySQL CA、服务端及客户端证书。"):
        c.id==="tls"?"将重载 Nginx 与 LDAPS。":c.id==="oidc"?"将预发布新公钥并保留旧公钥至过渡期结束。":"签名密钥将更换，已有令牌可能失效。";
      if(!confirm(c.label+"\n"+scope+"\n确认轮换？"))return;
      busy=true;
      list.querySelectorAll("button").forEach(v=>v.disabled=true);
    }
    if(part==="key"&&!confirm("确认"+b.textContent+"「"+c.label+"」？本次操作将记录在审计日志中。"))return;
    b.disabled=true;
    try{
      const r=await api({op,part,id:c.id,fp:c.fp});
      if(!dialog.open||round!==generation)return;
      if(op==="rotate")return load();
      if(op==="download"){
        const a=document.createElement("a");
        a.href=URL.createObjectURL(new Blob([r.pem],{type:"application/x-pem-file"}));
        a.download=c.id+(part==="key"?".key":".crt");a.click();
        setTimeout(()=>URL.revokeObjectURL(a.href),1000);
      }else{
        box.querySelector("h3").textContent=c.label+" · "+b.textContent;
        box.querySelector("pre").textContent=r.pem;box.showModal();box.querySelector(".dialog-body").scrollTop=0;
      }
    }catch(e){if(op==="rotate")await load();info.textContent=e.message}
    finally{b.disabled=false}
  };
})();

// A tab may have missed single sign-out while hidden or in the back/forward cache.
function watchCubeSession(check) {
  let timer, generation = 0;
  function schedule(event) {
    if (event.type === "pageshow" && !event.persisted) return;
    clearTimeout(timer);
    const current = ++generation;
    if (document.hidden) return;
    timer = setTimeout(async () => {
      try {
        const expired = await check();
        if (expired && current === generation && !document.hidden) location.reload();
      } catch {
        // A network failure is not proof of logout. Retry on the next activation.
      }
    }, 100);
  }
  window.addEventListener("focus", schedule);
  window.addEventListener("pageshow", schedule);
  document.addEventListener("visibilitychange", schedule);
}
watchCubeSession(async () => {
  const response = await fetch("/cube-sessions/api/session-check", {
    method: "POST", cache: "no-store", redirect: "manual",
    headers: {"X-Cube-Request": "console", "Content-Type": "application/json"},
    body: "{}",
  });
  window.cubeClockResponse?.(response);
  if (response.status === 401) return true;
  return response.ok && state?.actorId && (await response.json()).actorId !== state.actorId;
});
