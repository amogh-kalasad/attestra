/* Attestra UI: progressive enhancement for native <select> (Option M).
   The real <select> stays in the DOM (hidden, still submitted); this only adds a
   styled trigger + listbox and mirrors the choice back with a 'change' event. */
(function () {
  "use strict";
  var uid = 0, openInst = null;

  function txt(o) { return (o.label || o.textContent || "").trim(); }

  function Dropdown(sel) {
    this.sel = sel; this.id = "asel-" + (++uid); this.active = -1; this.query = ""; this.qt = 0;
    var w = this.wrap = document.createElement("div");
    w.className = "asel";
    var b = this.btn = document.createElement("button");
    b.type = "button"; b.className = "asel-trigger";
    b.setAttribute("role", "combobox"); b.setAttribute("aria-haspopup", "listbox");
    b.setAttribute("aria-expanded", "false"); b.setAttribute("aria-controls", this.id);
    if (sel.id) {
      var lab = document.querySelector('label[for="' + CSS.escape(sel.id) + '"]');
      if (lab) { if (!lab.id) lab.id = sel.id + "-label"; b.setAttribute("aria-labelledby", lab.id + " " + this.id + "-val"); }
    }
    b.innerHTML = '<span class="asel-value" id="' + this.id + '-val"></span><span class="asel-caret" aria-hidden="true"></span>';
    var pop = this.pop = document.createElement("div");
    pop.className = "asel-pop"; pop.hidden = true;
    if (sel.options.length > 8) {
      var s = this.search = document.createElement("input");
      s.type = "text"; s.className = "asel-search"; s.placeholder = "Search…"; s.setAttribute("aria-label", "Filter options");
      s.setAttribute("autocomplete", "off");
      pop.appendChild(s);
      var self0 = this;
      s.addEventListener("input", function () { self0.filter(s.value); });
      s.addEventListener("keydown", function (e) { self0.onKey(e, true); });
    }
    var ul = this.list = document.createElement("ul");
    ul.id = this.id; ul.className = "asel-list"; ul.setAttribute("role", "listbox"); ul.tabIndex = -1;
    pop.appendChild(ul);
    sel.parentNode.insertBefore(w, sel);
    w.appendChild(sel); w.appendChild(b); w.appendChild(pop);
    sel.classList.add("asel-native"); sel.tabIndex = -1; sel.setAttribute("aria-hidden", "true");
    sel.dataset.aselDone = "1";
    var self = this;
    b.addEventListener("click", function () { self.isOpen() ? self.close() : self.open(); });
    b.addEventListener("keydown", function (e) { self.onKey(e, false); });
    ul.addEventListener("mousedown", function (e) { e.preventDefault(); });
    ul.addEventListener("click", function (e) {
      var li = e.target.closest("li.asel-opt");
      if (li && !li.classList.contains("is-disabled")) { self.choose(+li.dataset.i); self.close(); self.btn.focus(); }
    });
    ul.addEventListener("mousemove", function (e) {
      var li = e.target.closest("li.asel-opt");
      if (li && !li.classList.contains("is-disabled")) self.setActive(+li.dataset.i, false);
    });
    sel.addEventListener("change", function () { self.sync(); });
    if (sel.form) sel.form.addEventListener("reset", function () { setTimeout(function () { self.sync(); }, 0); });
    new MutationObserver(function () { self.build(); self.sync(); })
      .observe(sel, { childList: true, subtree: true, attributes: true, attributeFilter: ["disabled", "selected", "label"] });
    this.build(); this.sync();
  }

  Dropdown.prototype.build = function () {
    var ul = this.list, sel = this.sel; ul.innerHTML = ""; this.items = [];
    var lastGroup = null;
    for (var i = 0; i < sel.options.length; i++) {
      var o = sel.options[i], g = o.parentNode.tagName === "OPTGROUP" ? o.parentNode : null;
      if (g && g !== lastGroup) {
        var gl = document.createElement("li"); gl.className = "asel-group"; gl.setAttribute("role", "presentation");
        gl.textContent = g.label; ul.appendChild(gl);
      }
      lastGroup = g;
      var li = document.createElement("li");
      li.className = "asel-opt"; li.id = this.id + "-o" + i; li.dataset.i = i;
      li.setAttribute("role", "option"); li.textContent = txt(o);
      if (o.disabled || (g && g.disabled)) { li.classList.add("is-disabled"); li.setAttribute("aria-disabled", "true"); }
      ul.appendChild(li); this.items.push(li);
    }
  };

  Dropdown.prototype.sync = function () {
    var sel = this.sel, i = sel.selectedIndex, o = sel.options[i];
    var v = this.btn.querySelector(".asel-value");
    v.textContent = o ? txt(o) : "";
    this.btn.classList.toggle("is-placeholder", !o || o.value === "");
    this.btn.disabled = sel.disabled;
    this.wrap.classList.toggle("is-disabled", sel.disabled);
    this.items.forEach(function (li, k) {
      li.setAttribute("aria-selected", k === i ? "true" : "false");
      li.classList.toggle("is-selected", k === i);
    });
  };

  Dropdown.prototype.isOpen = function () { return !this.pop.hidden; };

  Dropdown.prototype.open = function () {
    if (this.sel.disabled) return;
    if (openInst && openInst !== this) openInst.close();
    openInst = this;
    this.pop.hidden = false; this.wrap.classList.add("is-open");
    this.btn.setAttribute("aria-expanded", "true");
    if (this.search) { this.search.value = ""; this.filter(""); }
    this.place();
    this.setActive(this.sel.selectedIndex >= 0 ? this.sel.selectedIndex : this.next(-1, 1), true);
    if (this.search) this.search.focus();
  };

  Dropdown.prototype.close = function () {
    if (!this.isOpen()) return;
    this.pop.hidden = true; this.wrap.classList.remove("is-open", "flip-up");
    this.btn.setAttribute("aria-expanded", "false"); this.btn.removeAttribute("aria-activedescendant");
    if (openInst === this) openInst = null;
  };

  Dropdown.prototype.place = function () {
    this.wrap.classList.remove("flip-up");
    var r = this.btn.getBoundingClientRect(), h = Math.min(this.pop.scrollHeight, 320);
    var below = window.innerHeight - r.bottom, above = r.top;
    if (below < h + 16 && above > below) this.wrap.classList.add("flip-up");
  };

  Dropdown.prototype.visible = function (k) { var li = this.items[k]; return li && !li.hidden && !li.classList.contains("is-disabled"); };

  Dropdown.prototype.next = function (from, dir) {
    for (var k = from + dir; k >= 0 && k < this.items.length; k += dir) if (this.visible(k)) return k;
    return from;
  };

  Dropdown.prototype.setActive = function (k, scroll) {
    if (k < 0 || !this.items[k]) return;
    if (this.items[this.active]) this.items[this.active].classList.remove("is-active");
    this.active = k; var li = this.items[k]; li.classList.add("is-active");
    (this.search || this.btn).setAttribute("aria-activedescendant", li.id);
    if (scroll) li.scrollIntoView({ block: "nearest" });
  };

  Dropdown.prototype.choose = function (k) {
    if (!this.visible(k)) return;
    if (this.sel.selectedIndex !== k) {
      this.sel.selectedIndex = k;
      this.sel.dispatchEvent(new Event("input", { bubbles: true }));
      this.sel.dispatchEvent(new Event("change", { bubbles: true }));
    }
    this.sync();
  };

  Dropdown.prototype.filter = function (q) {
    q = q.trim().toLowerCase(); var first = -1, self = this;
    this.items.forEach(function (li, k) {
      li.hidden = q !== "" && li.textContent.toLowerCase().indexOf(q) < 0;
      if (first < 0 && self.visible(k)) first = k;
    });
    Array.prototype.forEach.call(this.list.querySelectorAll(".asel-group"), function (g) {
      var n = g.nextElementSibling, any = false;
      while (n && !n.classList.contains("asel-group")) { if (!n.hidden) any = true; n = n.nextElementSibling; }
      g.hidden = !any;
    });
    if (first >= 0) this.setActive(first, true);
  };

  Dropdown.prototype.typeahead = function (ch) {
    var self = this; clearTimeout(this.qt); this.query += ch.toLowerCase();
    this.qt = setTimeout(function () { self.query = ""; }, 600);
    for (var n = 0; n < this.items.length; n++) {
      var k = (this.active + (this.query.length === 1 ? 1 : 0) + n) % this.items.length;
      if (this.visible(k) && this.items[k].textContent.trim().toLowerCase().indexOf(this.query) === 0) return k;
    }
    return -1;
  };

  Dropdown.prototype.onKey = function (e, inSearch) {
    var open = this.isOpen(), k;
    switch (e.key) {
      case "ArrowDown": case "ArrowUp":
        e.preventDefault();
        if (!open) { this.open(); return; }
        this.setActive(this.next(this.active, e.key === "ArrowDown" ? 1 : -1), true); return;
      case "Home": case "End":
        if (!open || inSearch) return;
        e.preventDefault();
        this.setActive(e.key === "Home" ? this.next(-1, 1) : this.next(this.items.length, -1), true); return;
      case "Enter": case " ":
        if (e.key === " " && inSearch) return;
        e.preventDefault();
        if (!open) { this.open(); return; }
        this.choose(this.active); this.close(); this.btn.focus(); return;
      case "Escape":
        if (open) { e.preventDefault(); this.close(); this.btn.focus(); } return;
      case "Tab":
        if (open) { this.choose(this.active); this.close(); } return;
      default:
        if (!inSearch && e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
          k = this.typeahead(e.key);
          if (k >= 0) { if (open) this.setActive(k, true); else this.choose(k); }
        }
    }
  };

  function enhance(root) {
    var list = (root.querySelectorAll ? root : document).querySelectorAll("select:not([multiple]):not([data-native]):not([data-asel-done])");
    if (root.tagName === "SELECT" && !root.multiple && !root.dataset.aselDone && !root.hasAttribute("data-native")) new Dropdown(root);
    Array.prototype.forEach.call(list, function (s) { if (!s.dataset.aselDone && s.size <= 1) new Dropdown(s); });
  }

  document.addEventListener("mousedown", function (e) { if (openInst && !openInst.wrap.contains(e.target)) openInst.close(); });
  window.addEventListener("resize", function () { if (openInst) openInst.place(); });
  document.addEventListener("focusin", function (e) { if (openInst && !openInst.wrap.contains(e.target)) openInst.close(); });


  /* <details> used as menus (top nav "More", avatar menu, any details.topnav-more / [data-menu]):
     close on outside click and Esc (focus back to summary); opening one closes the others. */
  var MENU = "details.topnav-more, details.rail-menu, details[data-menu]";
  function menus() { return document.querySelectorAll(MENU); }
  document.addEventListener("toggle", function (e) {
    var d = e.target;
    if (!d.matches || !d.matches(MENU) || !d.open) return;
    Array.prototype.forEach.call(menus(), function (o) { if (o !== d && o.open && !o.contains(d)) o.open = false; });
  }, true);
  document.addEventListener("click", function (e) {
    Array.prototype.forEach.call(menus(), function (d) { if (d.open && !d.contains(e.target)) d.open = false; });
  });
  document.addEventListener("keydown", function (e) {
    if (e.key !== "Escape") return;
    Array.prototype.forEach.call(menus(), function (d) {
      if (d.open) { d.open = false; var s = d.querySelector("summary"); if (s && d.contains(document.activeElement)) s.focus(); }
    });
  });

  /* Login "Show/Hide" password toggle (the template's inline script is blocked by the CSP). */
  document.addEventListener("click", function (e) {
    var btn = e.target.closest && e.target.closest("#toggle-pw");
    if (!btn) return;
    var input = document.getElementById("password");
    if (!input) return;
    var show = input.type === "password";
    input.type = show ? "text" : "password";
    btn.textContent = show ? "Hide" : "Show";
    btn.setAttribute("aria-pressed", show ? "true" : "false");
  });

  /* New engagement: framework recommend / clear / add-more (inline template script is blocked by CSP). */
  function initNewEngagementFrameworks() {
    var form = document.getElementById("new_eng_form");
    if (!form) return;

    function fwBoxes() { return Array.from(document.querySelectorAll('input.fw[name="frameworks"]')); }
    function selectedKeys() {
      return fwBoxes().filter(function (cb) { return cb.checked; }).map(function (cb) { return cb.value; });
    }
    function showSelectedLabels() {
      fwBoxes().forEach(function (cb) {
        var lab = cb.closest("label");
        if (lab) lab.hidden = !cb.checked;
      });
    }
    function setChecked(keys) {
      var want = {};
      (keys || []).forEach(function (k) { want[k] = true; });
      fwBoxes().forEach(function (cb) { cb.checked = !!want[cb.value]; });
      document.querySelectorAll("input.fw-pick").forEach(function (cb) { cb.checked = !!want[cb.value]; });
      showSelectedLabels();
    }
    function scopes() {
      return Array.from(document.querySelectorAll("input.tscope:checked")).map(function (cb) { return cb.value; });
    }
    function formatDetail(detail) {
      if (!detail) return "";
      if (typeof detail === "string") return detail;
      if (Array.isArray(detail)) {
        return detail.map(function (d) {
          if (typeof d === "string") return d;
          if (d && d.msg) return d.msg;
          return JSON.stringify(d);
        }).join("; ");
      }
      if (typeof detail === "object" && detail.msg) return detail.msg;
      try { return JSON.stringify(detail); } catch (e) { return String(detail); }
    }

    var clearBtn = document.getElementById("fw_clear");
    if (clearBtn) {
      clearBtn.addEventListener("click", function () {
        setChecked([]);
        var recBox = document.getElementById("fw_recommendations");
        if (recBox) { recBox.hidden = true; recBox.innerHTML = ""; }
        showRecError("");
      });
    }
    document.querySelectorAll("input.fw-pick").forEach(function (pick) {
      pick.addEventListener("change", function () {
        var box = document.querySelector('input.fw[value="' + pick.value + '"]');
        if (box) box.checked = pick.checked;
        showSelectedLabels();
      });
    });
    fwBoxes().forEach(function (cb) {
      cb.addEventListener("change", function () {
        var pick = document.querySelector('input.fw-pick[value="' + cb.value + '"]');
        if (pick) pick.checked = cb.checked;
        showSelectedLabels();
      });
    });
    var addMore = document.getElementById("fw_add_more");
    var allPanel = document.getElementById("fw_all_panel");
    if (addMore && allPanel) {
      addMore.addEventListener("click", function () {
        allPanel.open = true;
        allPanel.scrollIntoView({ behavior: "smooth", block: "nearest" });
      });
    }

    var recBtn = document.getElementById("fw_recommend");
    var recErr = document.getElementById("fw_rec_error");
    var recBox = document.getElementById("fw_recommendations");
    var autoTimer = null;
    var recommendInFlight = null;

    function showRecError(msg) {
      if (!recErr) return;
      if (!msg) { recErr.hidden = true; recErr.textContent = ""; return; }
      recErr.hidden = false;
      recErr.textContent = msg;
    }

    async function recommend(opts) {
      opts = opts || {};
      var replace = opts.replace !== false;
      showRecError("");
      var industry = (document.getElementById("industry") || {}).value || "";
      var country = (document.getElementById("country") || {}).value || "";
      if (!industry || !country) {
        if (!opts.silent) showRecError("Select Industry and Country before generating recommendations.");
        return;
      }
      /* Profile-driven refresh (replace): drop prior ticks; merge mode keeps confirmed_frameworks. */
      if (replace && recBox) { recBox.hidden = true; recBox.innerHTML = ""; }
      var body = {
        industry: industry,
        country: country,
        regulatory_status: (document.getElementById("regulatory_status") || {}).value || "",
        technical_scope: scopes(),
        engagement_type: (document.getElementById("type") || {}).value || "",
        confirmed_frameworks: replace ? [] : selectedKeys(),
        excluded_frameworks: []
      };
      var run = fetch("/api/frameworks/recommend", {
        method: "POST",
        headers: { "Content-Type": "application/json", "Accept": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify(body)
      }).then(function (r) {
        return r.json().catch(function () { return {}; }).then(function (data) {
          return { ok: r.ok, status: r.status, data: data };
        });
      });
      recommendInFlight = run;
      var result = await run;
      if (recommendInFlight !== run) return;
      if (!result.ok) {
        showRecError(formatDetail(result.data && result.data.detail) || "Could not generate recommendations.");
        return;
      }
      var rows = (result.data && result.data.recommendations) || [];
      var html = ["<table><tr><th>Framework</th><th>Status</th><th>Why</th></tr>"];
      var auto = replace ? [] : selectedKeys().slice();
      rows.forEach(function (row) {
        if (row.status === "not_applicable" || row.status === "user_excluded") return;
        html.push(
          "<tr><td>" + (row.name || row.framework_id) +
          '<div class="meta">' + row.framework_id + " · " + (row.rule_id || "") + "</div></td>" +
          "<td>" + row.status + "</td><td>" + (row.reason || "") + "</td></tr>"
        );
        if ((row.status === "recommended" || row.status === "applicable") && auto.indexOf(row.framework_id) < 0) {
          auto.push(row.framework_id);
        }
      });
      html.push("</table>");
      if (recBox) {
        recBox.hidden = false;
        recBox.innerHTML = html.join("");
      }
      setChecked(auto);
    }

    function scheduleAutoRecommend() {
      if (autoTimer) clearTimeout(autoTimer);
      autoTimer = setTimeout(function () {
        recommend({ silent: true, replace: true }).catch(function (e) { showRecError(String(e)); });
      }, 250);
    }

    if (recBtn) {
      recBtn.addEventListener("click", function () {
        recommend({ replace: true }).catch(function (e) { showRecError(String(e)); });
      });
    }

    ["industry", "country", "type"].forEach(function (id) {
      var el = document.getElementById(id);
      if (el) el.addEventListener("change", scheduleAutoRecommend);
    });
    document.querySelectorAll("input.tscope").forEach(function (cb) {
      cb.addEventListener("change", scheduleAutoRecommend);
    });
    var reg = document.getElementById("regulatory_status");
    if (reg) reg.addEventListener("change", scheduleAutoRecommend);

    var ws = document.getElementById("window_start"), we = document.getElementById("window_end");
    if (ws && we) ws.addEventListener("change", function () { we.min = ws.value; });
    showSelectedLabels();
  }

  /* Open <details id="…"> when the URL hash points at it (e.g. Edit engagement → #edit). */
  function openDetailsFromHash() {
    var hash = (location.hash || "").replace(/^#/, "");
    if (!hash) return;
    var el = document.getElementById(hash);
    if (!el) return;
    var details = el.tagName === "DETAILS" ? el : (el.closest && el.closest("details"));
    if (details && details.tagName === "DETAILS") {
      details.open = true;
      try { details.scrollIntoView({ behavior: "smooth", block: "nearest" }); } catch (e) { details.scrollIntoView(true); }
    }
  }
  document.addEventListener("click", function (e) {
    var a = e.target.closest && e.target.closest('a[href^="#"]');
    if (!a) return;
    var href = a.getAttribute("href") || "";
    if (href.length < 2 || href.indexOf("#") !== 0) return;
    var id = href.slice(1);
    if (!id || id.indexOf("/") >= 0) return;
    var el = document.getElementById(id);
    if (!el) return;
    var details = el.tagName === "DETAILS" ? el : (el.closest && el.closest("details"));
    if (details && details.tagName === "DETAILS") {
      details.open = true;
    }
  });
  window.addEventListener("hashchange", openDetailsFromHash);

  /* Engagement detail page helpers (inline classic scripts are blocked by CSP). */
  function readJsonScript(id, fallback) {
    var el = document.getElementById(id);
    if (!el) return fallback;
    try { return JSON.parse(el.textContent || ""); } catch (e) { return fallback; }
  }
  function initEngagementPage() {
    if (!document.getElementById("engagement-default-tests") && !document.getElementById("edit")) return;
    var defaults = readJsonScript("engagement-default-tests", {}) || {};
    var authorized = readJsonScript("engagement-authorized-envs", []) || [];

    var kind = document.getElementById("kind");
    var ident = document.getElementById("identifier");
    var hints = {
      web_app: "https://staging.client.com",
      api: "https://api.staging.client.com/v1",
      host: "10.0.4.0/24 or app01.client.internal",
      repo: "github.com/client/payments-service",
      image: "registry.client.com/shop/api",
      cloud_account: "AWS 123456789012",
      mobile_app: "com.client.app (Android) / id123456 (iOS)"
    };
    if (kind) {
      kind.addEventListener("change", function () {
        var want = defaults[kind.value] || [];
        document.querySelectorAll("#test-types input[name=test_types]").forEach(function (cb) {
          cb.checked = want.indexOf(cb.value) >= 0;
        });
        if (ident) ident.placeholder = hints[kind.value] || "";
      });
    }

    var envSel = document.getElementById("environment");
    var envHint = document.getElementById("env_hint");
    function envCheck() {
      if (!envSel || !envHint) return;
      envHint.hidden = authorized.indexOf(envSel.value) >= 0;
    }
    if (envSel) { envSel.addEventListener("change", envCheck); envCheck(); }

    var authForm = document.getElementById("auth_form");
    if (authForm) {
      authForm.addEventListener("submit", function (ev) {
        var any = authForm.querySelectorAll("input[name=environments]:checked").length > 0;
        var err = document.getElementById("env_error");
        if (err) err.hidden = any;
        if (!any) ev.preventDefault();
      });
    }

    var scanAsset = document.getElementById("scan_asset");
    var scanProfile = document.getElementById("scan_profile");
    function profileCheck() {
      if (!scanAsset || !scanProfile) return;
      var opt = scanAsset.options[scanAsset.selectedIndex];
      var intrusive = opt && opt.dataset.intrusive === "1";
      var active = scanProfile.querySelector("option[value=active]");
      if (active) active.disabled = !intrusive;
      if (!intrusive && scanProfile.value === "active") scanProfile.value = "baseline";
      var ph = document.getElementById("profile_hint");
      if (ph) ph.hidden = !!intrusive;
    }
    if (scanAsset) { scanAsset.addEventListener("change", profileCheck); profileCheck(); }

    /* Multi-tool scan queue: show only tools that can scan the chosen target; need >= 1. */
    var scanTools = document.getElementById("scan_tools");
    function toolFilter() {
      if (!scanAsset || !scanTools) return;
      var opt = scanAsset.options[scanAsset.selectedIndex];
      var kind = opt ? (opt.dataset.kind || "") : "";
      var labels = scanTools.querySelectorAll("label[data-kinds]");
      for (var i = 0; i < labels.length; i++) {
        var kinds = (labels[i].dataset.kinds || "").split(" ").filter(Boolean);
        var ok = !kind || !kinds.length || kinds.indexOf(kind) !== -1;
        var box = labels[i].querySelector("input[type=checkbox]");
        labels[i].style.display = ok ? "" : "none";
        if (box) { box.disabled = !ok; if (!ok) box.checked = false; }
      }
    }
    if (scanAsset && scanTools) {
      scanAsset.addEventListener("change", toolFilter);
      toolFilter();
      var scanForm = scanTools.closest("form");
      if (scanForm) {
        scanForm.addEventListener("submit", function (ev) {
          var any = scanTools.querySelectorAll("input[name=tool]:checked").length > 0;
          var err = document.getElementById("scan_tools_error");
          if (err) err.hidden = any;
          if (!any) ev.preventDefault();
        });
      }
    }

    /* Elite automated tests: show only auth profiles for the selected target (or engagement-wide). */
    var eliteAsset = document.getElementById("elite_asset");
    var elitePrimary = document.getElementById("elite_auth_profile");
    var eliteSecondary = document.getElementById("elite_secondary_auth_profile");
    function filterEliteAuthProfiles() {
      if (!eliteAsset) return;
      var assetId = eliteAsset.value || "";
      [elitePrimary, eliteSecondary].forEach(function (sel) {
        if (!sel) return;
        var opts = sel.options;
        for (var i = 0; i < opts.length; i++) {
          var owned = opts[i].getAttribute("data-asset-id") || "";
          var ok = !opts[i].value || !owned || owned === assetId;
          opts[i].hidden = !ok;
          opts[i].disabled = !ok;
        }
        if (sel.selectedIndex >= 0 && sel.options[sel.selectedIndex].disabled) {
          sel.value = "";
        }
      });
    }
    function eliteAuthDistinct() {
      if (!elitePrimary || !eliteSecondary) return true;
      if (!elitePrimary.value || !eliteSecondary.value) return true;
      return elitePrimary.value !== eliteSecondary.value;
    }
    if (eliteAsset) {
      eliteAsset.addEventListener("change", filterEliteAuthProfiles);
      filterEliteAuthProfiles();
    }
    if (elitePrimary && eliteSecondary) {
      var eliteForm = elitePrimary.closest("form");
      if (eliteForm) {
        eliteForm.addEventListener("submit", function (ev) {
          if (!eliteAuthDistinct()) ev.preventDefault();
        });
      }
    }

    /* Keep edit window end min in sync with start. */
    var editWs = document.getElementById("edit_ws");
    var editWe = document.getElementById("edit_we");
    if (editWs && editWe) {
      editWs.addEventListener("change", function () { editWe.min = editWs.value; });
    }

    initEngagementLivePoll();
  }

  /* Poll scan + automated status while anything is queued/running (no full reload). */
  function initEngagementLivePoll() {
    var cfg = readJsonScript("engagement-live-poll", null);
    if (!cfg || !cfg.engagement_id) return;
    var eid = cfg.engagement_id;
    var pollMs = cfg.poll_ms || 4000;
    var timer = null;
    var terminalScan = { completed: 1, failed: 1, cancelled: 1, refused: 1, done: 1 };
    var terminalAuto = { COMPLETED: 1, FAILED: 1, CANCELLED: 1 };
    var sawActive = false;
    var reloadOnce = false;

    function labelStatus(s) {
      if (!s) return "";
      return String(s).replace(/_/g, " ");
    }

    function statusClass(s) {
      return "st st-" + String(s || "").toLowerCase();
    }

    function autoBadgeClass(s) {
      var u = String(s || "").toUpperCase();
      if (u === "COMPLETED") return "av-badge av-ok";
      if (u === "FAILED" || u === "CANCELLED") return "av-badge av-bad";
      if (u === "RUNNING") return "av-badge av-warn";
      return "av-badge av-muted";
    }

    function applyScans(scans) {
      if (!scans || !scans.length) return;
      scans.forEach(function (row) {
        var tr = document.querySelector('tr[data-scan-id="' + row.id + '"]');
        if (!tr) return;
        var prev = tr.getAttribute("data-scan-status") || "";
        tr.setAttribute("data-scan-status", row.status || "");
        var st = tr.querySelector('[data-role="scan-status"]');
        if (st) {
          st.className = statusClass(row.status);
          st.textContent = labelStatus(row.status);
        }
        var ref = tr.querySelector('[data-role="scan-refuse"]');
        if (ref) {
          if (row.refuse_reason) {
            ref.hidden = false;
            ref.textContent = row.refuse_reason;
          } else {
            ref.hidden = true;
            ref.textContent = "";
          }
        }
        var auth = tr.querySelector('[data-role="scan-auth"]');
        if (auth) {
          if (row.auth_note) {
            auth.hidden = false;
            auth.textContent = row.auth_note;
          } else {
            auth.hidden = true;
          }
        }
        var sha = tr.querySelector('[data-role="scan-sha"]');
        if (sha) {
          sha.textContent = row.raw_sha256 ? (row.raw_sha256 + "…") : "-";
        }
        var actions = tr.querySelector('[data-role="scan-actions"]');
        if (actions) {
          var active = row.status === "queued" || row.status === "running";
          if (!active) actions.innerHTML = "";
        }
        if (prev && prev !== row.status && terminalScan[row.status]) {
          /* status moved to terminal — keep row updated; no reload needed for scans */
        }
      });
    }

    function applyAutomated(rows) {
      if (!rows || !rows.length) return;
      rows.forEach(function (row) {
        var box = document.querySelector('[data-auto-id="' + row.id + '"]');
        if (!box) return;
        var prev = box.getAttribute("data-auto-status") || "";
        box.setAttribute("data-auto-status", row.status || "");
        var badge = box.querySelector('[data-role="auto-status"]');
        if (badge) {
          badge.className = autoBadgeClass(row.status);
          badge.textContent = row.status || "";
        }
        var wait = box.querySelector('[data-role="auto-wait"]');
        if (wait) {
          if (row.status === "RUNNING") wait.textContent = "Running on worker…";
          else if (row.status === "QUEUED") wait.textContent = "Waiting for the worker to pick this up (status updates automatically).";
          else wait.hidden = true;
        }
        var cancel = box.querySelector('[data-role="auto-cancel"]');
        if (cancel && row.status !== "QUEUED") cancel.remove();
        if (prev && prev !== row.status && terminalAuto[row.status] && !reloadOnce) {
          reloadOnce = true;
          /* One soft reload so case tables/evidence appear after completion. */
          window.setTimeout(function () {
            var hash = "#automated-testing";
            if (window.location.hash !== hash) window.location.hash = hash;
            window.location.reload();
          }, 400);
        }
      });
    }

    function applyWorker(w) {
      if (!w) return;
      var el = document.getElementById("worker_state");
      if (!el) return;
      if (w.running) {
        el.innerHTML = 'Worker: <b class="st st-running">Worker Running</b>' +
          (w.pid ? (" (PID " + w.pid + ")") : "") +
          (w.stop_requested ? " · stopping" : "");
      } else if (w.starting) {
        el.innerHTML = "Worker: <b>Worker Starting</b>" + (w.pid ? (" (PID " + w.pid + ")") : "");
      }
    }

    function tick() {
      fetch("/api/engagements/" + eid + "/live-status", {
        credentials: "same-origin",
        headers: { "Accept": "application/json" }
      }).then(function (r) {
        if (!r.ok) throw new Error("live-status " + r.status);
        return r.json();
      }).then(function (data) {
        applyScans(data.scans || []);
        applyAutomated(data.automated || []);
        applyWorker(data.worker || {});
        var active = data.active && data.active.any;
        if (active) sawActive = true;
        if (!active && sawActive) {
          /* Drain complete — one last paint already applied; stop timer. */
          if (timer) { window.clearInterval(timer); timer = null; }
        } else if (!active && !sawActive) {
          /* Nothing active on first poll — stop soon unless user queues later via navigation. */
          if (timer) { window.clearInterval(timer); timer = null; }
        }
      }).catch(function () {
        /* keep trying while page open; network blip */
      });
    }

    /* Always poll a few times after load; continue while active. */
    tick();
    timer = window.setInterval(tick, pollMs);
  }

  /* AI drafts: multi-select findings + per-finding/combined mode (CSP blocks inline classic scripts). */
  function initAiDraftsPage() {
    var form = document.getElementById("ai_create");
    var kindSel = document.getElementById("ai_kind");
    var wrap = document.getElementById("ai_finding_wrap");
    var picker = document.getElementById("ai_finding");
    if (!form || !kindSel || !wrap || !picker) return;
    var countEl = document.getElementById("ai_finding_count");
    var btnAll = document.getElementById("ai_findings_all");
    var btnNone = document.getElementById("ai_findings_none");
    var btnNeed = document.getElementById("ai_findings_need");
    var createBtn = document.getElementById("ai_create_btn");
    var createHint = document.getElementById("ai_create_hint");

    function boxes() {
      return picker.querySelectorAll('input[type="checkbox"][name="finding_ids"]');
    }

    function selectedCount() {
      var n = 0;
      Array.prototype.forEach.call(boxes(), function (cb) { if (cb.checked) n++; });
      return n;
    }

    function boxCount() {
      return boxes().length;
    }

    function modeValue() {
      var r = form.querySelector('input[name="mode"]:checked');
      return r ? r.value : "per_finding";
    }

    function refreshCount() {
      var n = selectedCount();
      if (countEl) countEl.textContent = n + " selected";
      if (createBtn && kindSel.value === "finding") {
        if (modeValue() === "combined") createBtn.textContent = n > 1 ? "Create combined writeup" : "Create draft";
        else createBtn.textContent = n > 1 ? "Create " + n + " drafts" : "Create draft";
      } else if (createBtn) {
        createBtn.textContent = "Create draft";
      }
      if (createHint && kindSel.value === "finding" && modeValue() === "combined" && n > 8) {
        createHint.textContent =
          "Combined writeups for many findings can take several minutes. Timeout and output size scale with the selection.";
      } else if (createHint && kindSel.value === "finding" && modeValue() === "per_finding" && n > 5) {
        createHint.textContent = "Creates one structured writeup per finding. Larger batches take longer.";
      } else if (createHint) {
        createHint.textContent = "Takes a few seconds. The draft waits below for review.";
      }
    }

    function setAll(on) {
      Array.prototype.forEach.call(boxes(), function (cb) { cb.checked = !!on; });
      refreshCount();
    }

    function setNeedingWriteup() {
      Array.prototype.forEach.call(boxes(), function (cb) {
        cb.checked = cb.getAttribute("data-approved") !== "1";
      });
      refreshCount();
    }

    function kindCheck() {
      var on = kindSel.value === "finding";
      wrap.hidden = !on;
      picker.setAttribute("aria-disabled", on ? "false" : "true");
      Array.prototype.forEach.call(boxes(), function (cb) { cb.disabled = !on; });
      var empty = boxCount() === 0;
      if (btnAll) btnAll.disabled = !on || empty;
      if (btnNone) btnNone.disabled = !on || empty;
      if (btnNeed) btnNeed.disabled = !on || empty;
      refreshCount();
    }

    kindSel.addEventListener("change", kindCheck);
    picker.addEventListener("change", refreshCount);
    Array.prototype.forEach.call(form.querySelectorAll('input[name="mode"]'), function (r) {
      r.addEventListener("change", refreshCount);
    });
    if (btnAll) btnAll.addEventListener("click", function () { setAll(true); });
    if (btnNone) btnNone.addEventListener("click", function () { setAll(false); });
    if (btnNeed) btnNeed.addEventListener("click", function () { setNeedingWriteup(); });
    kindCheck();

    form.addEventListener("submit", function (ev) {
      if (kindSel.value === "finding" && selectedCount() < 1) {
        ev.preventDefault();
        if (countEl) countEl.textContent = "Pick at least one finding";
        var first = boxes()[0];
        if (first) first.focus();
        return;
      }
      var b = createBtn;
      if (!b) return;
      setTimeout(function () {
        b.disabled = true;
        b.textContent = modeValue() === "combined" ? "Drafting combined writeup..." : "Drafting...";
      }, 0);
    });
  }

  function init() {
    document.documentElement.classList.add("js-asel");
    enhance(document);
    initNewEngagementFrameworks();
    initEngagementPage();
    initAiDraftsPage();
    openDetailsFromHash();
    new MutationObserver(function (muts) {
      muts.forEach(function (m) {
        Array.prototype.forEach.call(m.addedNodes, function (n) { if (n.nodeType === 1 && !n.closest(".asel")) enhance(n); });
      });
    }).observe(document.body, { childList: true, subtree: true });
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init); else init();
})();

/* Custom tooltips: replaces native title tooltips app-wide */
(function () {
  "use strict";
  var tip = null, cur = null, timer = null;
  function ensure() {
    if (!tip) { tip = document.createElement("div"); tip.className = "atip"; tip.setAttribute("role", "tooltip"); tip.id = "atip"; document.body.appendChild(tip); }
    return tip;
  }
  function find(el) {
    while (el && el !== document.body && el.nodeType === 1) {
      if (el.hasAttribute("title") && el.getAttribute("title").trim()) {
        el.setAttribute("data-tip", el.getAttribute("title")); el.removeAttribute("title");
      }
      if (el.hasAttribute("data-tip")) return el;
      el = el.parentElement;
    }
    return null;
  }
  function place(el) {
    var t = ensure(), r = el.getBoundingClientRect();
    t.textContent = el.getAttribute("data-tip");
    t.classList.remove("below"); t.style.left = "0px"; t.style.top = "0px"; t.classList.add("show");
    var w = t.offsetWidth, h = t.offsetHeight, vw = document.documentElement.clientWidth;
    var left = r.left + r.width / 2 - w / 2; left = Math.max(8, Math.min(left, vw - w - 8));
    var top = r.top - h - 10;
    if (top < 8) { top = r.bottom + 10; t.classList.add("below"); }
    t.style.left = (left + window.scrollX) + "px"; t.style.top = (top + window.scrollY) + "px";
    t.style.setProperty("--ax", (r.left + r.width / 2 - left) + "px");
    el.setAttribute("aria-describedby", "atip");
  }
  function show(el) { clearTimeout(timer); cur = el; timer = setTimeout(function () { if (cur === el) place(el); }, 250); }
  function hide() { clearTimeout(timer); if (cur) cur.removeAttribute("aria-describedby"); cur = null; if (tip) tip.classList.remove("show"); }
  document.addEventListener("mouseover", function (e) { var el = find(e.target); if (el !== cur) { hide(); if (el) show(el); } });
  document.addEventListener("mouseout", function (e) { if (cur && !cur.contains(e.relatedTarget)) hide(); });
  document.addEventListener("focusin", function (e) { var el = find(e.target); if (el) { hide(); cur = el; place(el); } });
  document.addEventListener("focusout", hide);
  document.addEventListener("keydown", function (e) { if (e.key === "Escape") hide(); });
  window.addEventListener("scroll", hide, true);
})();

/* Card header icons chosen from the heading text */
(function () {
  "use strict";
  var RULES = [
    [/signed authori|^authori/i, "pen"], [/target|scope|sites?\b|site grade/i, "target"],
    [/test plan|coverage|sampling/i, "clip"], [/automated scan|scan|asv|quarter/i, "radar"],
    [/import/i, "upload"], [/report|draft|writeup|statement of applic/i, "report"],
    [/severity|breakdown|by tool|score/i, "bars"], [/open findings by|findings|finding|nonconform|from findings/i, "bug"],
    [/passed|verified|integrity/i, "check"], [/calendar|scheduled/i, "cal"], [/history|events|audit log|pending/i, "clock"],
    [/share|link|token/i, "link"], [/people|users?\b|invite|recipient|client/i, "users"], [/comment/i, "chat"],
    [/badge|certificate|grade/i, "award"], [/how to fix|recommend|corrective/i, "wrench"], [/proof|evidence/i, "img"],
    [/risk/i, "warn"], [/setting|switch|layout|template/i, "gear"], [/segmentation|pci|frameworks?|compliance|iso/i, "layers"],
    [/library|description|details/i, "book"], [/engagement/i, "brief"], [/create|new|apply/i, "plus"]
  ];
  function pick(t) { for (var i = 0; i < RULES.length; i++) if (RULES[i][0].test(t)) return RULES[i][1]; return "doc"; }
  function run() {
    document.querySelectorAll(".card-head, .card > h2:first-child, .tile-head").forEach(function (el) {
      if (el.hasAttribute("data-ico")) return;
      var h = el.matches("h2") ? el : (el.querySelector("h2,h3") || el);
      el.setAttribute("data-ico", pick((h.textContent || "").trim()));
    });
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", run); else run();
})();

/* data-confirm: destructive buttons/forms ask first, using the shared dialog in _layout.html
   (falls back to window.confirm when the dialog markup is absent). */
(function () {
  var pending = null;
  function el() {
    return {
      backdrop: document.getElementById("confirm-backdrop"),
      message: document.getElementById("confirm-message"),
      ok: document.getElementById("confirm-ok"),
      cancel: document.getElementById("confirm-cancel")
    };
  }
  function open(message, onOk) {
    var d = el();
    if (!d.backdrop || !d.message) { if (window.confirm(message)) onOk(); return; }
    pending = onOk;
    d.message.textContent = message;
    d.backdrop.hidden = false;
    (d.cancel || d.ok).focus();
  }
  function close() { var d = el(); pending = null; if (d.backdrop) d.backdrop.hidden = true; }
  function bind() {
    var d = el();
    if (!d.backdrop) return;
    if (d.cancel) d.cancel.addEventListener("click", close);
    if (d.ok) d.ok.addEventListener("click", function () { var fn = pending; close(); if (fn) fn(); });
    d.backdrop.addEventListener("click", function (e) { if (e.target === d.backdrop) close(); });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && d.backdrop && !d.backdrop.hidden) { e.preventDefault(); close(); }
    });
  }
  document.addEventListener("submit", function (e) {
    var form = e.target;
    if (!form || !form.getAttribute) return;
    var msg = form.getAttribute("data-confirm");
    if (!msg) return;
    if (form.dataset.confirmProceed === "1") { delete form.dataset.confirmProceed; return; }
    e.preventDefault();
    open(msg, function () {
      form.dataset.confirmProceed = "1";
      if (typeof form.requestSubmit === "function") form.requestSubmit(); else form.submit();
    });
  }, true);
  document.addEventListener("click", function (e) {
    var btn = e.target && e.target.closest ? e.target.closest("[data-confirm]") : null;
    if (!btn || btn.tagName === "FORM") return;
    if (btn.tagName !== "BUTTON" && btn.tagName !== "INPUT") return;
    if (btn.form && btn.form.getAttribute("data-confirm")) return;
    var msg = btn.getAttribute("data-confirm");
    if (!msg) return;
    if (btn.dataset.confirmProceed === "1") { delete btn.dataset.confirmProceed; return; }
    e.preventDefault();
    e.stopPropagation();
    open(msg, function () { btn.dataset.confirmProceed = "1"; btn.click(); });
  }, true);
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", bind); else bind();
})();

/* Engagement findings filter: data-* attributes on #findings-table rows; state kept in the URL. */
(function () {
  function run() {
    var ids = ["ff-severity", "ff-status", "ff-tool", "ff-asset", "ff-assigned"];
    var sel = ids.map(function (id) { return document.getElementById(id); });
    if (sel.some(function (s) { return !s; })) return;
    var sev = sel[0], st = sel[1], tool = sel[2], asset = sel[3], assigned = sel[4];
    var count = document.getElementById("ff-count");
    var empty = document.getElementById("findings-empty-filter");
    function apply() {
      var rows = document.querySelectorAll("#findings-table tr.finding-row");
      var shown = 0;
      Array.prototype.forEach.call(rows, function (row) {
        var tools = (row.dataset.tools || "").split(",").filter(Boolean);
        var ok = (!sev.value || row.dataset.severity === sev.value) &&
          (!st.value || row.dataset.status === st.value) &&
          (!tool.value || tools.indexOf(tool.value) >= 0) &&
          (!asset.value || row.dataset.asset === asset.value);
        if (assigned.value === "me") ok = ok && row.dataset.assignedToMe === "1";
        else if (assigned.value === "none") ok = ok && !(row.dataset.assignee || "");
        row.hidden = !ok;
        if (ok) shown += 1;
      });
      if (count) count.textContent = rows.length ? shown + " shown" : "";
      if (empty) empty.hidden = !(rows.length && shown === 0);
      var params = new URLSearchParams(window.location.search);
      [["severity", sev], ["status", st], ["tool", tool], ["asset", asset], ["assigned", assigned]].forEach(function (p) {
        if (p[1].value) params.set(p[0], p[1].value); else params.delete(p[0]);
      });
      var qs = params.toString();
      if (history.replaceState) history.replaceState(null, "", window.location.pathname + (qs ? "?" + qs : "") + window.location.hash);
    }
    sel.forEach(function (s) { s.addEventListener("change", apply); });
    apply();
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", run); else run();
})();

/* Pricing: show a loading state while the hosted checkout session is created (no double submit). */
(function () {
  function run() {
    document.querySelectorAll("form.checkout-form").forEach(function (f) {
      f.addEventListener("submit", function () {
        var b = f.querySelector("button");
        if (!b) return;
        b.disabled = true;
        b.textContent = b.getAttribute("data-loading-text") || "Please wait…";
      });
    });
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", run); else run();
})();
