(function () {
  "use strict";
  var uid = 0, openInst = null;
  var HAS_POPOVER = typeof HTMLElement !== "undefined" && typeof HTMLElement.prototype.showPopover === "function";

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
    /* The open list lives in the top layer (popover) or is position:fixed, so no scroll/overflow ancestor can clip it. */
    if (HAS_POPOVER) pop.setAttribute("popover", "manual");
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
    if (HAS_POPOVER) { try { this.pop.showPopover(); } catch (e) { /* already open */ } }
    if (!clipRect(this.btn).visible && this.btn.scrollIntoView) this.btn.scrollIntoView({ block: "nearest", behavior: "instant" }); /* keyboard-opened while off screen */
    this.btn.setAttribute("aria-expanded", "true");
    if (this.search) { this.search.value = ""; this.filter(""); }
    this.place();
    this.setActive(this.sel.selectedIndex >= 0 ? this.sel.selectedIndex : this.next(-1, 1), true);
    if (this.search) this.search.focus();
  };

  Dropdown.prototype.close = function () {
    if (!this.isOpen()) return;
    if (HAS_POPOVER) { try { this.pop.hidePopover(); } catch (e) { /* not open */ } }
    this.pop.hidden = true; this.wrap.classList.remove("is-open", "flip-up");
    this.btn.setAttribute("aria-expanded", "false"); this.btn.removeAttribute("aria-activedescendant");
    if (openInst === this) openInst = null;
  };

  /* Visible part of an element: its rect cut by every clipping (overflow) ancestor. */
  function clipRect(el) {
    var r = el.getBoundingClientRect(), t = r.top, b = r.bottom, l = r.left, rt = r.right, a = el.parentElement;
    while (a && a !== document.body && a !== document.documentElement) {
      var cs = getComputedStyle(a);
      if (cs.overflowX !== "visible" || cs.overflowY !== "visible") {
        var q = a.getBoundingClientRect();
        t = Math.max(t, q.top); b = Math.min(b, q.bottom); l = Math.max(l, q.left); rt = Math.min(rt, q.right);
      }
      if (cs.position === "fixed") break;
      a = a.parentElement;
    }
    return { top: t, bottom: b, left: l, right: rt, visible: b - t > Math.min(r.height * 0.5, 20) && rt - l > 4 };
  }

  /* Position the open list against the viewport (fixed / top layer): below the trigger, or above it when there is
     more room there; max-height = the room available, the list scrolls inside. Nothing else scrolls or jumps. */
  Dropdown.prototype.place = function () {
    if (!this.isOpen()) return;
    var pop = this.pop, list = this.list, st = pop.style, GAP = 6, EDGE = 8;
    var r = this.btn.getBoundingClientRect(), vis = clipRect(this.btn);
    var dock = document.querySelector(".dock-slot"), cmd = document.querySelector(".cmd-slot");
    var vh = window.innerHeight, vw = document.documentElement.clientWidth || window.innerWidth;
    var topEdge = Math.max(EDGE, cmd ? cmd.getBoundingClientRect().bottom + EDGE : EDGE);
    var dockRect = dock ? dock.getBoundingClientRect() : null;
    var bottomEdge = Math.min(vh - EDGE, (dockRect && dockRect.height > 0) ? dockRect.top - EDGE : vh - EDGE);
    if (!vis.visible || r.bottom < topEdge || r.top > bottomEdge) { this.close(); return; } /* trigger scrolled out of sight */
    /* Very short viewports (landscape phone, <= ~400px tall): when neither side of the trigger has room for ~3 rows, use the whole viewport (QA dd-c P3). */
    if (Math.max(bottomEdge - (r.bottom + GAP), (r.top - GAP) - topEdge) < 150) { topEdge = EDGE; bottomEdge = vh - EDGE; }
    st.position = "fixed"; st.margin = "0"; st.inset = "auto"; /* was: right/bottom = "auto" then inset = "", which cleared them again */
    st.left = "0px"; st.top = "0px"; st.maxHeight = "none"; list.style.maxHeight = "";
    st.minWidth = Math.min(Math.round(r.width), vw - 2 * EDGE) + "px"; st.maxWidth = (vw - 2 * EDGE) + "px"; /* never wider than the viewport (QA-dd-a P2) */
    var natural = pop.offsetHeight, chrome = natural - list.offsetHeight;
    var below = bottomEdge - (r.bottom + GAP), above = (r.top - GAP) - topEdge;
    var up = natural > below && above > below;
    var room = Math.max(0, up ? above : below);
    var h = Math.min(natural, room);
    list.style.maxHeight = Math.max(0, Math.min(300, h - chrome)) + "px";
    h = pop.offsetHeight;
    var w = pop.offsetWidth, left = Math.min(Math.max(EDGE, r.left), Math.max(EDGE, vw - EDGE - w));
    st.left = Math.round(left) + "px";
    st.top = Math.round(up ? r.top - GAP - h : r.bottom + GAP) + "px";
    this.wrap.classList.toggle("flip-up", up);
  };

  /* Scroll only the option list (never the page or the wizard step body). */
  Dropdown.prototype.reveal = function (li) {
    var lr = this.list.getBoundingClientRect(), r = li.getBoundingClientRect();
    if (r.top < lr.top) this.list.scrollTop -= lr.top - r.top;
    else if (r.bottom > lr.bottom) this.list.scrollTop += r.bottom - lr.bottom;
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
    if (scroll) this.reveal(li);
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
    if (this.isOpen()) this.place();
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
  document.addEventListener("scroll", function (e) {
    if (openInst && !(e.target && e.target.nodeType === 1 && openInst.pop.contains(e.target))) openInst.place();
  }, true);
  document.addEventListener("focusin", function (e) { if (openInst && !openInst.wrap.contains(e.target)) openInst.close(); });


  /* <details> used as menus (dock/rail More + account, topnav, [data-menu]):
     close on outside click and Esc; opening one closes the others.
     Rail flyouts use position:fixed so .app-rail overflow:hidden cannot clip them. */
  var MENU = "details.dock-menu, details.topnav-more, details.rail-menu, details[data-menu]";
  function menus() { return document.querySelectorAll(MENU); }
  function clearRailPopPlace(pop) {
    if (!pop || !pop.hasAttribute("data-rail-placed")) return;
    ["position", "left", "right", "top", "bottom", "width", "max-height", "transform", "z-index"].forEach(function (p) {
      pop.style.removeProperty(p);
    });
    pop.removeAttribute("data-rail-placed");
  }
  function placeRailPop(details) {
    if (!details || !details.classList || !details.classList.contains("rail-menu")) return;
    var pop = details.querySelector(".menu-pop");
    var sum = details.querySelector("summary");
    if (!pop || !sum) return;
    if (!details.open) { clearRailPopPlace(pop); return; }
    var r = sum.getBoundingClientRect();
    var gap = 8;
    var vw = window.innerWidth || document.documentElement.clientWidth || 0;
    var vh = window.innerHeight || document.documentElement.clientHeight || 0;
    var maxW = Math.min(280, Math.max(200, vw - 16));
    pop.style.position = "fixed";
    pop.style.right = "auto";
    pop.style.transform = "none";
    pop.style.width = maxW + "px";
    pop.style.zIndex = "460";
    pop.setAttribute("data-rail-placed", "1");
    // Open beside the rail (not over it) so rail chrome cannot cut through the panel.
    var left = r.right + gap;
    if (left + maxW > vw - 8) left = Math.max(8, r.left - gap - maxW);
    pop.style.left = left + "px";
    if (details.classList.contains("rail-account")) {
      pop.style.top = "auto";
      pop.style.bottom = Math.max(8, vh - r.bottom) + "px";
      pop.style.maxHeight = Math.min(vh - 16, vh * 0.7) + "px";
    } else {
      var top = Math.max(8, Math.min(r.top, vh - 120));
      pop.style.top = top + "px";
      pop.style.bottom = "auto";
      pop.style.maxHeight = Math.min(vh - top - 12, vh * 0.7) + "px";
    }
  }
  function placeOpenRailMenus() {
    Array.prototype.forEach.call(menus(), function (d) {
      if (d.open && d.classList && d.classList.contains("rail-menu")) placeRailPop(d);
    });
  }
  document.addEventListener("toggle", function (e) {
    var d = e.target;
    if (!d.matches || !d.matches(MENU)) return;
    if (!d.open) {
      clearRailPopPlace(d.querySelector && d.querySelector(".menu-pop"));
      return;
    }
    Array.prototype.forEach.call(menus(), function (o) {
      if (o !== d && o.open && !o.contains(d)) {
        o.open = false;
        clearRailPopPlace(o.querySelector && o.querySelector(".menu-pop"));
      }
    });
    placeRailPop(d);
  }, true);
  document.addEventListener("click", function (e) {
    Array.prototype.forEach.call(menus(), function (d) {
      if (d.open && !d.contains(e.target)) {
        d.open = false;
        clearRailPopPlace(d.querySelector && d.querySelector(".menu-pop"));
      }
    });
  });
  document.addEventListener("keydown", function (e) {
    if (e.key !== "Escape") return;
    Array.prototype.forEach.call(menus(), function (d) {
      if (d.open) {
        d.open = false;
        clearRailPopPlace(d.querySelector && d.querySelector(".menu-pop"));
        var s = d.querySelector("summary");
        if (s && d.contains(document.activeElement)) s.focus();
      }
    });
  });
  window.addEventListener("resize", placeOpenRailMenus);
  document.addEventListener("scroll", function () { placeOpenRailMenus(); }, true);

  document.addEventListener("click", function (e) {
    var btn = e.target.closest && e.target.closest("#toggle-pw");
    if (!btn) return;
    var input = document.getElementById("password");
    if (!input) return;
    var show = input.type === "password";
    input.type = show ? "text" : "password";
    if (btn.hasAttribute("data-pw-icon")) {
      /* Icon mode (light login): the glyph is CSS-driven by .is-shown; only state + accessible name change. */
      btn.classList.toggle("is-shown", show);
      btn.setAttribute("aria-label", show ? "Hide password" : "Show password");
    } else {
      btn.textContent = show ? "Hide" : "Show";
    }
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
      host: "203.0.113.0/24 or app01.client.internal",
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

    var eliteAsset = document.getElementById("elite_asset");
    var elitePrimary = document.getElementById("elite_auth_profile");
    var eliteSecondary = document.getElementById("elite_secondary_auth_profile");
    var eliteCases = document.getElementById("elite_cases");
    var eliteForm =
      (eliteCases && eliteCases.closest("form")) ||
      (eliteAsset && eliteAsset.closest("form")) ||
      (elitePrimary && elitePrimary.closest("form"));
    var eliteErr = document.getElementById("elite_queue_error");
    var eliteCount = document.getElementById("elite_cases_count");
    var eliteAll = document.getElementById("elite_cases_all");
    var eliteNone = document.getElementById("elite_cases_none");

    function eliteCaseBoxes() {
      if (!eliteCases) return [];
      return eliteCases.querySelectorAll('input[type="checkbox"][name="test_case_id"]');
    }

    function eliteSelectedCount() {
      var n = 0;
      Array.prototype.forEach.call(eliteCaseBoxes(), function (cb) {
        if (cb.checked) n++;
      });
      return n;
    }

    function refreshEliteCaseCount() {
      if (!eliteCount) return;
      var n = eliteSelectedCount();
      var total = eliteCaseBoxes().length;
      eliteCount.textContent = n + " of " + total + " selected";
    }

    function setEliteQueueError(msg) {
      if (!eliteErr) return;
      if (msg) {
        eliteErr.textContent = msg;
        eliteErr.hidden = false;
      } else {
        eliteErr.textContent = "";
        eliteErr.hidden = true;
      }
    }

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

    if (eliteAll) {
      eliteAll.addEventListener("click", function () {
        Array.prototype.forEach.call(eliteCaseBoxes(), function (cb) {
          cb.checked = true;
        });
        refreshEliteCaseCount();
        setEliteQueueError("");
      });
    }
    if (eliteNone) {
      eliteNone.addEventListener("click", function () {
        Array.prototype.forEach.call(eliteCaseBoxes(), function (cb) {
          cb.checked = false;
        });
        refreshEliteCaseCount();
        setEliteQueueError("");
      });
    }
    Array.prototype.forEach.call(eliteCaseBoxes(), function (cb) {
      cb.addEventListener("change", function () {
        refreshEliteCaseCount();
        if (eliteSelectedCount() > 0) setEliteQueueError("");
      });
    });
    refreshEliteCaseCount();

    if (eliteForm) {
      eliteForm.addEventListener("submit", function (ev) {
        if (eliteAsset && !eliteAsset.value) {
          ev.preventDefault();
          setEliteQueueError("Choose a target in scope before queuing.");
          return;
        }
        if (eliteSelectedCount() < 1) {
          ev.preventDefault();
          setEliteQueueError("Choose at least one test case (use Select all to pick every case).");
          return;
        }
        if (!eliteAuthDistinct()) {
          ev.preventDefault();
          setEliteQueueError(
            "Primary and secondary auth profiles must be different. Clear secondary, or pick another role for ROLEDIFF / T20."
          );
          if (eliteSecondary) eliteSecondary.focus();
          return;
        }
        setEliteQueueError("");
      });
    }
    if (elitePrimary) {
      elitePrimary.addEventListener("change", function () {
        if (eliteAuthDistinct()) setEliteQueueError("");
      });
    }
    if (eliteSecondary) {
      eliteSecondary.addEventListener("change", function () {
        if (eliteAuthDistinct()) setEliteQueueError("");
      });
    }

    /* Keep edit window end min in sync with start. */
    var editWs = document.getElementById("edit_ws");
    var editWe = document.getElementById("edit_we");
    if (editWs && editWe) {
      editWs.addEventListener("change", function () { editWe.min = editWs.value; });
    }

    initEngagementLivePoll();
    initAutomatedLiveLogs();
  }

  /* Shared live worker log stream (SSE preferred; JSON poll fallback). */
  function bindLiveLogPanel(cfg) {
    if (!cfg || !cfg.engagement_id || !cfg.preId) return;
    var pre = document.getElementById(cfg.preId);
    var statusEl = cfg.statusId ? document.getElementById(cfg.statusId) : null;
    var autoEl = cfg.autoId ? document.getElementById(cfg.autoId) : null;
    if (!pre) return;
    var eid = cfg.engagement_id;
    var pollMs = cfg.poll_ms || 1000;
    var offset = 0;
    var timer = null;
    var es = null;
    var stopped = false;
    var terminal = cfg.terminal || { completed: 1, failed: 1, cancelled: 1, refused: 1, done: 1, quarantined: 1 };
    var sawText = false;
    var pollUrl = cfg.pollUrl;
    var streamUrl = cfg.streamUrl;

    function setStatus(text) {
      if (statusEl) statusEl.textContent = text || "";
    }

    function appendText(chunk) {
      if (!chunk) return;
      if (!sawText) {
        pre.textContent = "";
        sawText = true;
      }
      pre.textContent += chunk;
      if (autoEl && autoEl.checked) {
        pre.scrollTop = pre.scrollHeight;
      }
    }

    function stopAll() {
      stopped = true;
      if (timer) { clearInterval(timer); timer = null; }
      if (es) { try { es.close(); } catch (e) {} es = null; }
    }

    function onPayload(data) {
      if (!data) return;
      if (typeof data.offset === "number") offset = data.offset;
      appendText(data.text || "");
      var st = data.status || cfg.status || "";
      if (data.done || terminal[st]) {
        setStatus(sawText ? ("● Final worker log · status " + st) : ("No worker log captured · status " + st));
        stopAll();
        return true;
      }
      setStatus(sawText ? ("● Live worker stream · status " + st) : "Waiting for worker…");
      return false;
    }

    function startPoll() {
      if (stopped || timer) return;
      function tick() {
        if (stopped) return;
        var url = pollUrl + (pollUrl.indexOf("?") >= 0 ? "&" : "?") + "offset=" + offset;
        fetch(url, { credentials: "same-origin", headers: { Accept: "application/json" } })
          .then(function (res) {
            if (!res.ok) throw new Error("log poll " + res.status);
            return res.json();
          })
          .then(function (data) { onPayload(data); })
          .catch(function () { setStatus("Log poll failed - retrying…"); });
      }
      tick();
      if (!terminal[cfg.status]) timer = window.setInterval(tick, pollMs);
    }

    function startSSE() {
      if (!cfg.stream || typeof EventSource === "undefined" || terminal[cfg.status]) {
        startPoll();
        return;
      }
      var url = streamUrl + (streamUrl.indexOf("?") >= 0 ? "&" : "?") + "offset=" + offset;
      try {
        es = new EventSource(url, { withCredentials: true });
      } catch (e) {
        startPoll();
        return;
      }
      setStatus("● Live worker stream (SSE)…");
      es.onmessage = function (ev) {
        try {
          onPayload(JSON.parse(ev.data || "{}"));
        } catch (err) { /* ignore bad frames */ }
      };
      es.onerror = function () {
        if (stopped) return;
        if (es) { try { es.close(); } catch (e2) {} es = null; }
        setStatus("SSE interrupted - falling back to poll…");
        startPoll();
      };
    }

    if (terminal[cfg.status]) startPoll();
    else startSSE();
  }

  /* Live worker log stream for a scan page - mirrors docker compose logs. */
  function initScanLiveLog() {
    var cfg = readJsonScript("scan-live-log-poll", null);
    if (!cfg || !cfg.engagement_id || !cfg.scan_id) return;
    var eid = cfg.engagement_id;
    var sid = cfg.scan_id;
    bindLiveLogPanel({
      engagement_id: eid,
      status: cfg.status,
      poll_ms: cfg.poll_ms || 1000,
      stream: cfg.stream,
      preId: "scan-live-log",
      statusId: "scan-live-log-status",
      autoId: "scan-live-log-autoscroll",
      pollUrl: "/api/engagements/" + eid + "/scans/" + sid + "/logs",
      streamUrl: "/api/engagements/" + eid + "/scans/" + sid + "/logs/stream",
      terminal: { completed: 1, failed: 1, cancelled: 1, refused: 1, done: 1, quarantined: 1 }
    });
  }

  /* Elite automated execution live logs on the engagement page. */
  function initAutomatedLiveLogs() {
    var nodes = document.querySelectorAll("script.auto-live-log-poll");
    for (var i = 0; i < nodes.length; i++) {
      var raw = nodes[i].textContent || "";
      var cfg = null;
      try { cfg = JSON.parse(raw); } catch (e) { continue; }
      if (!cfg || !cfg.engagement_id || !cfg.execution_id) continue;
      var eid = cfg.engagement_id;
      var xid = cfg.execution_id;
      bindLiveLogPanel({
        engagement_id: eid,
        status: cfg.status,
        poll_ms: cfg.poll_ms || 1000,
        stream: cfg.stream,
        preId: "auto-live-log-" + xid,
        statusId: "auto-live-log-status-" + xid,
        autoId: "auto-live-log-autoscroll-" + xid,
        pollUrl: "/api/automated-vapt/engagements/" + eid + "/executions/" + xid + "/logs",
        streamUrl: "/api/automated-vapt/engagements/" + eid + "/executions/" + xid + "/logs/stream",
        terminal: { COMPLETED: 1, FAILED: 1, CANCELLED: 1 }
      });
    }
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
          /* status moved to terminal - keep row updated; no reload needed for scans */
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
          /* Drain complete - one last paint already applied; stop timer. */
          if (timer) { window.clearInterval(timer); timer = null; }
        } else if (!active && !sawActive) {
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

  function initAiDraftRunsPoll() {
    var card = document.getElementById("ai_run_card");
    if (!card) return;
    var eid = card.getAttribute("data-engagement-id");
    if (!eid) return;
    var doneEl = document.getElementById("ai_run_done");
    var totalEl = document.getElementById("ai_run_total");
    var currentEl = document.getElementById("ai_run_current");
    var timer = null;
    var terminal = { COMPLETED: 1, FAILED: 1, CANCELLED: 1 };

    function paint(run) {
      if (!run) return;
      var p = run.progress || {};
      if (doneEl) doneEl.textContent = String(p.done || 0);
      if (totalEl) totalEl.textContent = String(p.total || 0);
      if (currentEl) {
        currentEl.textContent = p.current_finding_id ? (" · writing F-" + p.current_finding_id) : "";
      }
      card.setAttribute("data-run-status", run.status || "");
      if (terminal[run.status]) {
        if (timer) clearInterval(timer);
        timer = null;
        window.setTimeout(function () { window.location.reload(); }, 800);
      }
    }

    function tick() {
      fetch("/api/engagements/" + eid + "/ai-draft-runs", { credentials: "same-origin" })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (data) {
          if (!data) return;
          paint(data.active || (data.runs && data.runs[0]) || null);
        })
        .catch(function () {});
    }

    timer = setInterval(tick, 2500);
    tick();
  }

  function initAiDraftsPage() {
    initAiDraftRunsPoll();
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
    var runActive = !!document.getElementById("ai_run_card");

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

    var MAX_PER_FINDING = 50;

    function overPerFindingCap(n) {
      return kindSel.value === "finding" && modeValue() === "per_finding" && n > MAX_PER_FINDING;
    }

    function refreshCount() {
      var n = selectedCount();
      if (countEl) {
        countEl.textContent = overPerFindingCap(n)
          ? n + " selected (max " + MAX_PER_FINDING + " per run)"
          : n + " selected";
        countEl.classList.toggle("ai-finding-over-cap", overPerFindingCap(n));
      }
      if (createBtn && kindSel.value === "finding") {
        if (modeValue() === "combined") createBtn.textContent = n > 1 ? "Queue combined writeup" : "Queue draft";
        else createBtn.textContent = n > 1 ? "Queue " + n + " drafts" : "Queue draft";
        if (!runActive) createBtn.disabled = overPerFindingCap(n) || (n < 1);
      } else if (createBtn) {
        createBtn.textContent = "Queue draft";
        if (!runActive) createBtn.disabled = false;
      }
      if (runActive && createHint) {
        createHint.textContent = "Wait for the run above to finish or cancel it before queuing another.";
      } else if (createHint && overPerFindingCap(n)) {
        createHint.textContent =
          "Per-finding mode allows at most " + MAX_PER_FINDING +
          " findings in one run. Clear some checkboxes, use Select needing writeup in batches, or switch to Combined.";
      } else if (createHint && kindSel.value === "finding" && modeValue() === "combined" && n > 8) {
        createHint.textContent =
          "Combined writeups for many findings can take several minutes on a worker. Progress shows on this page.";
      } else if (createHint && kindSel.value === "finding" && modeValue() === "per_finding" && n > 5) {
        createHint.textContent =
          "Queues one writeup per finding for a worker (max " + MAX_PER_FINDING +
          " per run). Progress updates below while it runs.";
      } else if (createHint) {
        createHint.textContent = "Queues work for a worker. Large Select-all batches stay off the HTTP request.";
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
      Array.prototype.forEach.call(boxes(), function (cb) { cb.disabled = !on || runActive; });
      var empty = boxCount() === 0;
      if (btnAll) btnAll.disabled = !on || empty || runActive;
      if (btnNone) btnNone.disabled = !on || empty || runActive;
      if (btnNeed) btnNeed.disabled = !on || empty || runActive;
      if (createBtn && runActive) createBtn.disabled = true;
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
      if (runActive) {
        ev.preventDefault();
        return;
      }
      var n = selectedCount();
      if (kindSel.value === "finding" && n < 1) {
        ev.preventDefault();
        if (countEl) countEl.textContent = "Pick at least one finding";
        var first = boxes()[0];
        if (first) first.focus();
        return;
      }
      if (overPerFindingCap(n)) {
        ev.preventDefault();
        refreshCount();
        if (countEl) countEl.focus();
        return;
      }
      var b = createBtn;
      if (!b) return;
      setTimeout(function () {
        b.disabled = true;
        b.textContent = "Queuing...";
      }, 0);
    });
  }

  function init() {
    document.documentElement.classList.add("js-asel");
    enhance(document);
    initNewEngagementFrameworks();
    initEngagementPage();
    initScanLiveLog();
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
    /* .atip is position:fixed (viewport coordinates), so no scroll offsets. */
    t.style.left = left + "px"; t.style.top = top + "px";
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
  var pending = null, restore = null;
  function el() {
    return {
      backdrop: document.getElementById("confirm-backdrop"),
      message: document.getElementById("confirm-message"),
      ok: document.getElementById("confirm-ok"),
      cancel: document.getElementById("confirm-cancel")
    };
  }
  function open(message, onOk, opts) {
    var d = el();
    if (!d.backdrop || !d.message) { if (window.confirm(message)) onOk(); return; }
    opts = opts || {};
    pending = onOk;
    restore = document.activeElement;
    d.message.textContent = message;
    var t = document.getElementById("confirm-title");
    if (t) t.textContent = opts.title || "Please confirm";
    if (d.ok) d.ok.textContent = opts.okLabel || "Confirm";
    if (d.cancel) d.cancel.textContent = opts.cancelLabel || "Cancel";
    d.backdrop.hidden = false;
    (d.cancel || d.ok).focus();
  }
  function close() {
    var d = el(); pending = null; if (d.backdrop) d.backdrop.hidden = true;
    var r = restore; restore = null;
    if (r && r.focus && document.contains(r)) r.focus();
  }
  function bind() {
    var d = el();
    if (!d.backdrop) return;
    if (d.cancel) d.cancel.addEventListener("click", close);
    if (d.ok) d.ok.addEventListener("click", function () { var fn = pending; close(); if (fn) fn(); });
    d.backdrop.addEventListener("click", function (e) { if (e.target === d.backdrop) close(); });
    document.addEventListener("keydown", function (e) {
      if (!d.backdrop || d.backdrop.hidden) return;
      if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); close(); }
      else if (e.key === "Tab") {
        /* focus trap: Cancel <-> Confirm */
        var stops = [d.cancel, d.ok].filter(Boolean), i = stops.indexOf(document.activeElement);
        e.preventDefault(); stops[(i + (e.shiftKey ? -1 : 1) + stops.length) % stops.length].focus();
      }
    }, true);
  }
  /* Public API for page scripts: AttestraConfirm.open(message, onOk, {title, okLabel, cancelLabel}). */
  window.AttestraConfirm = { open: open, close: close };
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

(function () {
  "use strict";
  var root, input, list, clearBtn, opener = null, items = [], active = -1, data = null, loading = null;
  function $(id) { return document.getElementById(id); }
  function esc(s) { return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); }
  function pages() { try { return JSON.parse(($("cmdk-pages") || {}).textContent || "[]"); } catch (e) { return []; } }
  function getJSON(url) {
    return fetch(url, { credentials: "same-origin", headers: { Accept: "application/json" } })
      .then(function (r) { return r.ok ? r.json() : []; }).catch(function () { return []; });
  }
  function load() {
    if (data) return Promise.resolve(data);
    if (loading) return loading;
    var base = root.getAttribute("data-eng-base") || "/engagements/";
    var wantFindings = root.getAttribute("data-findings") === "1";
    data = null;
    loading = getJSON("/api/engagements").then(function (engs) {
      engs = Array.isArray(engs) ? engs : [];
      var m = location.pathname.match(/\/engagements\/(\d+)/), cur = m ? +m[1] : null;
      var ids = engs.slice().sort(function (a, b) { return (b.id || 0) - (a.id || 0); }).slice(0, 5).map(function (e) { return e.id; });
      if (cur && ids.indexOf(cur) < 0) ids.unshift(cur);
      var engItems = engs.map(function (e) {
        return { group: "Engagements", label: e.name || ("Engagement " + e.id), hint: "ENG-" + e.id, href: base + e.id,
          q: [e.name, "eng-" + e.id, e.tenant, e.type].join(" ").toLowerCase() };
      });
      if (!wantFindings || !ids.length) return engItems;
      return Promise.all(ids.map(function (id) {
        return getJSON("/api/engagements/" + id + "/findings").then(function (fs) {
          return (Array.isArray(fs) ? fs : []).map(function (f) {
            return { group: "Findings", label: f.title || ("Finding " + f.id), hint: (f.severity || "") + " · F-" + f.id,
              href: base + id + "/findings/" + f.id, q: [f.title, "f-" + f.id, f.severity, f.status, f.cwe].join(" ").toLowerCase(), cur: id === cur };
          });
        });
      })).then(function (lists) {
        var fs = [].concat.apply([], lists);
        fs.sort(function (a, b) { return (b.cur ? 1 : 0) - (a.cur ? 1 : 0); });
        return engItems.concat(fs);
      });
    }).then(function (dyn) {
      data = dyn.concat(pages().map(function (p) { return { group: "Pages", label: p.label, hint: p.hint || "", href: p.href, q: (p.label + " " + (p.hint || "") + " " + p.href).toLowerCase() }; }));
      loading = null; return data;
    });
    return loading;
  }
  function render() {
    var q = (input.value || "").trim().toLowerCase();
    if (clearBtn) clearBtn.hidden = !q;
    var src = data || pages().map(function (p) { return { group: "Pages", label: p.label, hint: p.hint || "", href: p.href, q: (p.label + " " + p.href).toLowerCase() }; });
    var groups = { Engagements: [], Findings: [], Pages: [] }, limit = q ? 8 : 5;
    src.forEach(function (it) {
      if (q && it.q.indexOf(q) < 0) return;
      var g = groups[it.group] || (groups[it.group] = []);
      if (g.length < (it.group === "Pages" && !q ? 12 : limit)) g.push(it);
    });
    var html = "", n = 0; items = [];
    Object.keys(groups).forEach(function (g) {
      if (!groups[g].length) return;
      html += '<div class="cmdk-group" role="presentation">' + esc(g) + "</div>";
      groups[g].forEach(function (it) {
        html += '<a class="cmdk-item" role="option" id="cmdk-o' + n + '" aria-selected="false" tabindex="-1" href="' + esc(it.href) + '"><span class="cmdk-label">' +
          esc(it.label) + '</span><span class="cmdk-hint">' + esc(it.hint) + "</span></a>";
        items.push(it); n++;
      });
    });
    if (!n) html = '<div class="cmdk-empty">' + (loading && !data ? "Loading…" : "No matches") + "</div>";
    list.innerHTML = html;
    setActive(n ? 0 : -1);
  }
  function setActive(k) {
    var els = list.querySelectorAll(".cmdk-item");
    if (els[active]) { els[active].classList.remove("is-active"); els[active].setAttribute("aria-selected", "false"); }
    active = k;
    if (els[k]) { els[k].classList.add("is-active"); els[k].setAttribute("aria-selected", "true"); els[k].scrollIntoView({ block: "nearest" }); input.setAttribute("aria-activedescendant", els[k].id); }
    else input.removeAttribute("aria-activedescendant");
  }
  function isOpen() { return root && !root.hidden; }
  function open() {
    if (!root || isOpen()) return;
    opener = document.activeElement;
    root.hidden = false; document.body.classList.add("cmdk-open");
    document.querySelectorAll(".p-cmd").forEach(function (b) { b.setAttribute("aria-expanded", "true"); });
    input.value = ""; render(); input.focus();
    load().then(function () { if (isOpen()) render(); });
  }
  function close() {
    if (!isOpen()) return;
    root.hidden = true; document.body.classList.remove("cmdk-open");
    document.querySelectorAll(".p-cmd").forEach(function (b) { b.setAttribute("aria-expanded", "false"); });
    if (opener && opener.focus) opener.focus(); opener = null;
  }
  function go(k) { var els = list.querySelectorAll(".cmdk-item"); if (els[k]) window.location.href = els[k].getAttribute("href"); }
  function init() {
    root = $("cmdk"); if (!root) return;
    input = $("cmdk-input"); list = $("cmdk-list"); clearBtn = root.querySelector(".cmdk-clear");
    document.querySelectorAll(".p-cmd").forEach(function (b) { b.addEventListener("click", open); });
    root.addEventListener("click", function (e) {
      if (e.target.closest("[data-cmdk-close]")) close();
    });
    if (clearBtn) clearBtn.addEventListener("click", function () { input.value = ""; render(); input.focus(); });
    input.addEventListener("input", render);
    list.addEventListener("mousemove", function (e) {
      var a = e.target.closest(".cmdk-item"); if (!a) return;
      var els = Array.prototype.indexOf.call(list.querySelectorAll(".cmdk-item"), a); if (els !== active) setActive(els);
    });
    root.addEventListener("keydown", function (e) {
      var n = list.querySelectorAll(".cmdk-item").length;
      if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); close(); }
      else if (e.key === "ArrowDown") { e.preventDefault(); if (n) setActive((active + 1) % n); }
      else if (e.key === "ArrowUp") { e.preventDefault(); if (n) setActive((active - 1 + n) % n); }
      else if (e.key === "Enter" && e.target === input) { e.preventDefault(); go(active); }
      else if (e.key === "Tab") {
        /* focus trap: the input and the clear button are the only tab stops */
        var stops = [input].concat(clearBtn && !clearBtn.hidden ? [clearBtn] : []);
        var i = stops.indexOf(document.activeElement);
        e.preventDefault(); stops[(i + (e.shiftKey ? -1 : 1) + stops.length) % stops.length].focus();
      }
    });
    document.addEventListener("keydown", function (e) {
      if ((e.ctrlKey || e.metaKey) && !e.altKey && (e.key === "k" || e.key === "K")) {
        e.preventDefault(); isOpen() ? close() : open();
      }
    });
  }
  window.AttestraPalette = { open: function () { open(); }, close: function () { close(); } };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init); else init();
})();

/* ===== Ports of template inline scripts blocked by the CSP (Phase 4) =====
   Keyed on the templates' existing ids/attributes. The dead inline <script> blocks are removed by the
   owning page workers in Phase 5 (W-A _password_check, W-C _discovery_candidates, W-D asset,
   W-E ai_settings / domain_ownership / users_link). */
(function () {
  "use strict";
  function ready(fn) { if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", fn); else fn(); }

  ready(function () {
    var form = document.getElementById("pwform"), pw = document.getElementById("password"), cf = document.getElementById("confirm");
    var st = document.getElementById("pw_strength"), mt = document.getElementById("pw_match");
    if (!form || !pw || !cf || !st || !mt || form.dataset.pwBound) return;
    form.dataset.pwBound = "1";
    function check() {
      var v = pw.value;
      var kinds = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter(function (r) { return r.test(v); }).length;
      if (v.length < 12) st.textContent = "At least 12 characters (" + v.length + " so far).";
      else st.textContent = kinds >= 3 ? "Strong password." : "OK. Mixing upper and lower case, digits and symbols makes it stronger.";
      var mismatch = cf.value && cf.value !== v;
      mt.textContent = cf.value ? (mismatch ? "Passwords do not match." : "Passwords match.") : "";
      if (mismatch) cf.setAttribute("aria-invalid", "true"); else cf.removeAttribute("aria-invalid");
    }
    pw.addEventListener("input", check); cf.addEventListener("input", check);
    form.addEventListener("submit", function (ev) { if (pw.value !== cf.value) { ev.preventDefault(); check(); cf.focus(); } });
  });

  ready(function () {
    var box = document.getElementById("discovery-candidates");
    if (!box || box.dataset.dcBound) return;
    box.dataset.dcBound = "1";
    var eid = box.getAttribute("data-eid");
    var base = "/api/engagements/" + encodeURIComponent(eid) + "/discovery/candidates";
    var tbody = box.querySelector("tbody");
    var msg = document.getElementById("discovery-candidates-msg") || { textContent: "" };
    if (!tbody) return;
    function cell(text) { var td = document.createElement("td"); td.textContent = text == null ? "" : String(text); return td; }
    function act(cid, what) {
      msg.textContent = "Working…";
      fetch(base + "/" + encodeURIComponent(cid) + "/" + what, {
        method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: "{}"
      }).then(function (r) { return r.json().then(function (j) { return [r.status, j]; }); })
        .then(function (res) {
          msg.textContent = res[0] < 300 ? (what === "approve" ? "Added as a target (intrusive testing off)." : "Rejected.") : (res[1].detail || "Failed");
          load();
        }).catch(function () { msg.textContent = "Request failed"; });
    }
    function load() {
      fetch(base, { credentials: "same-origin" }).then(function (r) { return r.ok ? r.json() : { candidates: [] }; })
        .then(function (j) {
          tbody.innerHTML = "";
          var rows = j.candidates || [];
          if (!rows.length) { var tr = document.createElement("tr"); var td = cell("No candidates yet."); td.colSpan = 7; td.className = "empty"; tr.appendChild(td); tbody.appendChild(tr); return; }
          rows.forEach(function (c) {
            var tr = document.createElement("tr");
            tr.appendChild(cell(c.name));
            tr.appendChild(cell((c.sources || []).join(", ")));
            tr.appendChild(cell(Math.round((c.confidence || 0) * 100) + "%"));
            tr.appendChild(cell(c.resolution));
            tr.appendChild(cell((c.takeover && c.takeover.status === "suspected") ? "suspected (" + (c.takeover.provider || "?") + ")" : ""));
            tr.appendChild(cell(c.status));
            var td = document.createElement("td");
            if (c.status === "pending") {
              ["approve", "reject"].forEach(function (what) {
                var b = document.createElement("button"); b.type = "button";
                b.className = "btn small" + (what === "reject" ? " secondary" : "");
                b.textContent = what === "approve" ? "Approve" : "Reject";
                b.addEventListener("click", function () { act(c.id, what); });
                td.appendChild(b);
              });
            }
            tr.appendChild(td);
            tbody.appendChild(tr);
          });
        }).catch(function () { msg.textContent = "Could not load candidates"; });
    }
    load();
  });

  /* ai_settings.html: #provider options carry data-base / data-model defaults for #base_url / #model. */
  ready(function () {
    var sel = document.getElementById("provider"), base = document.getElementById("base_url"), model = document.getElementById("model");
    if (!sel || !base || !model || sel.tagName !== "SELECT" || sel.dataset.aiBound) return;
    sel.dataset.aiBound = "1";
    sel.addEventListener("change", function () {
      var opt = sel.options[sel.selectedIndex];
      if (!opt) return;
      var defBase = opt.getAttribute("data-base") || "", defModel = opt.getAttribute("data-model") || "";
      if (!base.value.trim()) base.placeholder = defBase || "Leave blank to use the provider default";
      if (!model.value.trim() && defModel) model.value = defModel;
    });
  });

  /* Clipboard helpers. [data-copy="text"] (asset.html, domain_ownership.html, any page): copies the value and
     briefly shows "Copied" when the button has a text label. users_link.html: #copy copies #link into #copied. */
  function copyText(text, fallbackEl) {
    if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text);
    return new Promise(function (resolve, reject) {
      var ta = fallbackEl;
      if (!ta) { ta = document.createElement("textarea"); ta.value = text; ta.setAttribute("readonly", ""); ta.style.position = "fixed"; ta.style.opacity = "0"; document.body.appendChild(ta); }
      ta.select();
      var ok = false; try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
      if (!fallbackEl) document.body.removeChild(ta);
      ok ? resolve() : reject(new Error("copy failed"));
    });
  }
  window.AttestraCopy = copyText;
  document.addEventListener("click", function (ev) {
    var btn = ev.target.closest && ev.target.closest("[data-copy]");
    if (!btn) return;
    var text = btn.getAttribute("data-copy") || "";
    if (!text) return;
    var label = btn.dataset.copyLabel || btn.textContent;
    btn.dataset.copyLabel = label;
    copyText(text).then(function () {
      if (label.trim() && !btn.querySelector("svg")) btn.textContent = "Copied";
      btn.classList.add("is-copied");
      setTimeout(function () { if (label.trim() && !btn.querySelector("svg")) btn.textContent = label; btn.classList.remove("is-copied"); }, 1500);
    }).catch(function () {});
  });
  ready(function () {
    var b = document.getElementById("copy"), el = document.getElementById("link"), out = document.getElementById("copied");
    if (!b || !el || b.dataset.copyBound || b.hasAttribute("data-copy")) return;
    b.dataset.copyBound = "1";
    b.addEventListener("click", function () {
      copyText(el.value, el).then(function () { if (out) out.textContent = "Copied."; })
        .catch(function () { el.select(); if (out) out.textContent = "Select the link and copy it manually."; });
    });
  });
})();

(function () {
  "use strict";
  function ready(fn) { if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", fn); else fn(); }

  ready(function () {
    var form = document.getElementById("register-form");
    if (!form || form.dataset.waPwBound) return;
    var pw = document.getElementById("password"), cf = document.getElementById("confirm"), out = document.getElementById("reg_pw_match");
    if (!pw || !cf || !out) return;
    form.dataset.waPwBound = "1";
    function check() {
      var mismatch = !!cf.value && cf.value !== pw.value;
      out.textContent = cf.value ? (mismatch ? "Passwords do not match." : "Passwords match.") : "";
      out.classList.toggle("field-error", mismatch);
      if (mismatch) cf.setAttribute("aria-invalid", "true"); else cf.removeAttribute("aria-invalid");
    }
    pw.addEventListener("input", check);
    cf.addEventListener("input", check);
    form.addEventListener("submit", function (ev) {
      if (pw.value !== cf.value) { ev.preventDefault(); check(); cf.focus(); }
    });
  });
})();


(function () {
  "use strict";

  var LAST = 7;
  var NONE_TARGETS = "None in this wizard - you can add targets after create.";
  var NONE_AUTH = "None in this wizard - you can record it after create.";

  function $(sel, root) { return (root || document).querySelector(sel); }
  function $$(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }
  function val(el) { return el ? String(el.value || "").trim() : ""; }
  function optionText(sel) {
    if (!sel || sel.selectedIndex < 0) return "";
    var o = sel.options[sel.selectedIndex];
    return o && o.value !== "" ? o.text.trim() : "";
  }
  function readJson(id) {
    var el = document.getElementById(id);
    if (!el) return null;
    try { return JSON.parse(el.textContent || "null"); } catch (e) { return null; }
  }
  function addDays(isoDate, days) {
    var m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(isoDate || "");
    var d = m ? new Date(Date.UTC(+m[1], +m[2] - 1, +m[3])) : new Date();
    d.setUTCDate(d.getUTCDate() + days);
    return d.toISOString().slice(0, 10);
  }

  function init() {
    var form = document.getElementById("new_eng_form");
    if (!form || !form.hasAttribute("data-wiz") || form.classList.contains("wiz-js")) return;

    var data = readJson("wiz-data") || { allowed: {}, defaults: {} };
    var errBox = document.getElementById("wiz_err");
    var backBtn = document.getElementById("wiz_back");
    var nextBtn = document.getElementById("wiz_next");
    var createBtn = document.getElementById("wiz_create");
    var targetsBox = document.getElementById("wiz_targets");
    var tpl = document.getElementById("wiz_target_tpl");
    var typeSel = document.getElementById("type");
    var progress = document.getElementById("wiz_progress");
    var sections = $$("section.wstep[data-step]", form);
    var links = $$(".wrail .wstep-link[data-goto]", form);
    var current = 1, reached = 1, busy = false, targetSeq = 0;

    form.classList.add("wiz-js");
    $$("[data-wiz-off]", form).forEach(function (el) { el.disabled = false; });
    form.noValidate = true; /* the wizard validates per step; the server still validates everything */
    backBtn.hidden = false;
    nextBtn.hidden = false;

    function section(n) { return form.querySelector('section.wstep[data-step="' + n + '"]'); }

    /* ------------------------------------------------------------ errors */
    function focusField(el) {
      if (!el) return;
      var wrap = el.closest ? el.closest(".asel") : null;
      var trigger = wrap ? wrap.querySelector(".asel-trigger") : null;
      var target = trigger || el;
      try { target.focus({ preventScroll: true }); } catch (e) { target.focus(); }
      if (target.scrollIntoView) target.scrollIntoView({ block: "nearest" });
    }
    function clearErrors() {
      $$('[aria-invalid="true"]', form).forEach(function (el) {
        el.removeAttribute("aria-invalid");
        var ids = (el.getAttribute("aria-describedby") || "").split(/\s+/).filter(function (x) { return x && x !== "wiz_err"; });
        if (ids.length) el.setAttribute("aria-describedby", ids.join(" ")); else el.removeAttribute("aria-describedby");
      });
      errBox.hidden = true;
      errBox.textContent = "";
    }
    function showError(el, msg) {
      clearErrors();
      var body = $(".wbody", section(current));
      if (body && errBox.parentNode !== body) body.insertBefore(errBox, body.firstChild);
      errBox.textContent = msg;
      errBox.hidden = false;
      if (body) body.scrollTop = 0;
      /* Short/narrow viewports: .wbody does not scroll on its own (the workspace does), so make sure the banner is on screen. */
      if (body && getComputedStyle(body).overflowY === "visible" && errBox.scrollIntoView) errBox.scrollIntoView({ block: "nearest" });
      if (el) {
        el.setAttribute("aria-invalid", "true");
        var ids = (el.getAttribute("aria-describedby") || "").split(/\s+/).filter(Boolean);
        if (ids.indexOf("wiz_err") < 0) ids.push("wiz_err");
        el.setAttribute("aria-describedby", ids.join(" "));
        focusField(el);
      } else {
        errBox.focus();
      }
    }
    /* Fixing a field clears its error; the banner hides once nothing in the step is invalid. */
    function onEdit(ev) {
      var el = ev.target;
      if (!el || el.getAttribute("aria-invalid") !== "true") return;
      el.removeAttribute("aria-invalid");
      if (!form.querySelector('[aria-invalid="true"]')) { errBox.hidden = true; errBox.textContent = ""; }
    }
    form.addEventListener("input", onEdit);
    form.addEventListener("change", onEdit);

    /* ------------------------------------------------------------ targets (step 3) */
    function allowedTests() {
      var t = typeSel ? typeSel.value : "";
      return (data.allowed && data.allowed[t]) || null;
    }
    function applyTestFilter(card) {
      var allowed = allowedTests();
      $$(".wtests label[data-test]", card).forEach(function (lab) {
        var cb = lab.querySelector("input");
        var ok = !allowed || allowed.indexOf(cb.value) >= 0;
        lab.hidden = !ok;
        cb.disabled = !ok;
        if (!ok) cb.checked = false;
      });
    }
    function applyDefaults(card) {
      var kind = $("[data-wiz-kind]", card);
      var t = typeSel ? typeSel.value : "";
      var want = (data.defaults && data.defaults[t] && data.defaults[t][kind ? kind.value : ""]) || [];
      $$(".wtests label[data-test] input", card).forEach(function (cb) {
        cb.checked = !cb.disabled && want.indexOf(cb.value) >= 0;
      });
    }
    var identHints = {
      web_app: "https://staging.client.com", api: "https://api.staging.client.com/v1",
      host: "203.0.113.0/24 or app01.client.internal", repo: "github.com/client/payments-service",
      image: "registry.client.com/shop/api", cloud_account: "AWS 123456789012",
      mobile_app: "com.client.app (Android) / id123456 (iOS)"
    };
    function renumber() {
      var cards = $$(".wtarget", targetsBox);
      cards.forEach(function (card) {
        var rm = $("[data-wiz-remove]", card);
        if (rm) rm.hidden = cards.length < 2;
      });
    }
    function addTarget(focus) {
      if (!tpl || !targetsBox) return null;
      targetSeq += 1;
      var holder = document.createElement("div");
      holder.innerHTML = tpl.innerHTML.replace(/__N__/g, String(targetSeq));
      var card = holder.firstElementChild;
      targetsBox.appendChild(card);
      applyTestFilter(card);
      applyDefaults(card);
      var kind = $("[data-wiz-kind]", card), ident = $("[data-wiz-ident]", card);
      if (kind) kind.addEventListener("change", function () {
        applyDefaults(card);
        if (ident) ident.placeholder = identHints[kind.value] || "";
      });
      var rm = $("[data-wiz-remove]", card);
      if (rm) rm.addEventListener("click", function () {
        var prev = card.previousElementSibling;
        card.parentNode.removeChild(card);
        renumber();
        var f = prev ? $("[data-wiz-ident]", prev) : $("#wiz_add_target");
        if (f) f.focus();
      });
      renumber();
      if (focus && ident) ident.focus();
      return card;
    }
    function filledTargets() {
      return $$(".wtarget", targetsBox).filter(function (card) { return val($("[data-wiz-ident]", card)) !== ""; });
    }
    if (typeSel) typeSel.addEventListener("change", function () {
      $$(".wtarget", targetsBox).forEach(function (card) { applyTestFilter(card); applyDefaults(card); });
    });
    var addBtn = document.getElementById("wiz_add_target");
    if (addBtn) addBtn.addEventListener("click", function () { addTarget(true); });
    addTarget(false);

    /* ------------------------------------------------------------ authorization (step 4) */
    var authDoc = document.getElementById("wiz_document");
    var authSigner = document.getElementById("wiz_signer");
    var authSigned = document.getElementById("wiz_signed_on");
    var authExpires = document.getElementById("wiz_expires_on");
    var authRoe = document.getElementById("wiz_roe");
    if (authExpires && !authExpires.value) {
      authExpires.value = addDays(authExpires.min, parseInt(authExpires.getAttribute("data-default-days") || "90", 10));
    }
    function authEnvs() { return $$('#wiz_envs input[type=checkbox]:checked').map(function (cb) { return cb.value; }); }
    function authFile() { return authDoc && authDoc.files && authDoc.files.length ? authDoc.files[0] : null; }
    /* Defaults (dates, staging + uat) don't count as "filled"; a file, signer or rules text does. */
    function authFilled() { return !!authFile() || val(authSigner) !== "" || val(authRoe) !== ""; }

    /* ------------------------------------------------------------ validation */
    function badDate(el) { return el && el.validity && el.validity.badInput; }
    function validate(n) {
      if (n === 1) {
        var tenant = document.getElementById("tenant");
        if (tenant && !tenant.readOnly && !val(tenant)) return [tenant, "Client / company name is required."];
        var ind = document.getElementById("industry");
        if (ind && !val(ind)) return [ind, "Industry is required."];
        var ctry = document.getElementById("country");
        if (ctry && !val(ctry)) return [ctry, "Country is required."];
        var mail = document.getElementById("contact_email");
        if (mail && val(mail) && mail.validity && !mail.validity.valid) return [mail, "Enter a valid contact email, for example security@client.com."];
      } else if (n === 2) {
        var nm = document.getElementById("name");
        if (nm && !val(nm)) return [nm, "Engagement name is required."];
        if (typeSel && !val(typeSel)) return [typeSel, "Type of test is required."];
      } else if (n === 3) {
        var cards = filledTargets();
        for (var i = 0; i < cards.length; i++) {
          var env = $('[data-post="environment"]', cards[i]);
          if (env && !val(env)) return [env, "Choose an environment for target " + val($("[data-wiz-ident]", cards[i])) + "."];
        }
      } else if (n === 4) {
        if (!authFilled()) return null;
        if (!authFile()) return [authDoc, "Choose the signed authorization document, or clear the other authorization fields to skip this step."];
        if (!val(authSigner)) return [authSigner, "Signed by is required when you record an authorization."];
        if (!val(authSigned) || badDate(authSigned)) return [authSigned, "Signed on needs a valid date."];
        if (!val(authExpires) || badDate(authExpires)) return [authExpires, "Valid until needs a valid date."];
        if (authExpires.min && val(authExpires) < authExpires.min) return [authExpires, "Valid until can't be in the past."];
        if (!authEnvs().length) return [$('#wiz_envs input[type=checkbox]'), "Tick at least one environment the client authorizes for testing."];
      } else if (n === 6) {
        var ws = document.getElementById("window_start"), we = document.getElementById("window_end");
        if (badDate(ws)) return [ws, "The test window start isn't a valid date. Pick it with the date picker."];
        if (badDate(we)) return [we, "The test window end isn't a valid date. Pick it with the date picker."];
        if (val(ws) && val(we) && val(we) < val(ws)) return [we, "The test window end must be on or after the start date."];
      }
      return null;
    }
    function check(n) {
      var bad = validate(n);
      if (bad) { showError(bad[0], bad[1]); return false; }
      return true;
    }

    /* ------------------------------------------------------------ review (step 7) */
    function setRev(key, text) {
      var dd = form.querySelector('[data-rev="' + key + '"]');
      if (dd) dd.textContent = text || "-";
    }
    function fillReview() {
      var tenant = document.getElementById("tenant");
      setRev("client", val(tenant));
      setRev("industry_country", [optionText(document.getElementById("industry")), optionText(document.getElementById("country"))].filter(Boolean).join(" / "));
      setRev("engagement", val(document.getElementById("name")));
      setRev("type", optionText(typeSel)); /* D31: the selected option's label as written */
      var fws = $$('input.fw[name="frameworks"]:checked', form).map(function (cb) {
        var lab = cb.closest("label");
        return lab ? lab.textContent.trim() : cb.value;
      });
      setRev("frameworks", fws.length ? fws.join(", ") : "None selected");
      var ws = val(document.getElementById("window_start")), we = val(document.getElementById("window_end"));
      setRev("window", (ws || "-") + " → " + (we || "-"));
      var n = filledTargets().length;
      setRev("targets", n ? n + (n === 1 ? " target will" : " targets will") + " be added after create." : NONE_TARGETS);
      if (authFilled()) {
        var f = authFile();
        setRev("authorization", "Signed by " + (val(authSigner) || "-") + ", valid until " + (val(authExpires) || "-") +
          " (" + authEnvs().join(", ") + ")" + (f ? " · " + f.name : ""));
      } else {
        setRev("authorization", NONE_AUTH);
      }
    }

    /* ------------------------------------------------------------ navigation */
    function render(focusHeading) {
      sections.forEach(function (s) {
        var on = +s.getAttribute("data-step") === current;
        s.classList.toggle("is-current", on);
      });
      links.forEach(function (a) {
        var n = +a.getAttribute("data-goto");
        a.classList.toggle("on", n === current);
        a.classList.toggle("done", n < reached && n !== current || (n < current));
        var doneCue = a.querySelector(".wiz-done-sr"); /* screen readers hear "(completed)"; the tick is the visual cue */
        if (a.classList.contains("done") && !doneCue) { doneCue = document.createElement("em"); doneCue.className = "sr-only wiz-done-sr"; doneCue.textContent = " (completed)"; a.appendChild(doneCue); }
        else if (!a.classList.contains("done") && doneCue) doneCue.parentNode.removeChild(doneCue);
        if (n === current) a.setAttribute("aria-current", "step"); else a.removeAttribute("aria-current");
        if (n > reached) { a.setAttribute("aria-disabled", "true"); a.setAttribute("tabindex", "-1"); }
        else { a.removeAttribute("aria-disabled"); a.removeAttribute("tabindex"); }
      });
      backBtn.hidden = current === 1;
      nextBtn.hidden = current === LAST;
      createBtn.hidden = current !== LAST;
      if (current === LAST) fillReview();
      var sec = section(current);
      var body = sec ? $(".wbody", sec) : null;
      if (body) body.scrollTop = 0;
      /* Short/narrow viewports: .wbody does not scroll on its own (the workspace does), so bring the new step's heading into view. */
      if (body && focusHeading && getComputedStyle(body).overflowY === "visible") {
        var wh = $(".whead", sec); if (wh && wh.scrollIntoView) wh.scrollIntoView({ block: "nearest" });
      }
      var link = links[current - 1];
      if (link && link.scrollIntoView && window.matchMedia && window.matchMedia("(max-width: 900px)").matches) {
        link.scrollIntoView({ block: "nearest", inline: "nearest" });
      }
      if (focusHeading && sec) {
        var h = $("h2", sec);
        if (h) { try { h.focus({ preventScroll: true }); } catch (e) { h.focus(); } }
      }
    }
    function go(n) {
      if (n < 1 || n > LAST || n === current) return;
      if (n > current) {
        /* Forward: every step up to the target must be valid (only steps already reached are jumpable). */
        for (var s = current; s < n; s++) {
          if (s !== current) { current = s; render(false); }
          if (!check(s)) return;
        }
      }
      clearErrors();
      current = n;
      if (current > reached) reached = current;
      render(true);
    }
    nextBtn.addEventListener("click", function () { go(current + 1); });
    backBtn.addEventListener("click", function () { go(current - 1); });
    links.forEach(function (a) {
      a.addEventListener("click", function (ev) {
        ev.preventDefault();
        var n = +a.getAttribute("data-goto");
        if (n <= reached) go(n);
      });
    });
    /* Enter in a text field moves to the next step instead of submitting early. */
    form.addEventListener("keydown", function (ev) {
      if (ev.key !== "Enter" || ev.defaultPrevented) return;
      var t = ev.target;
      if (!t || t.tagName !== "INPUT" || /^(checkbox|radio|file|submit|button)$/i.test(t.type)) return;
      if (current < LAST) { ev.preventDefault(); go(current + 1); }
    });


    /* ------------------------------------------------------------ submit */
    function finalUrl(resp) { try { return new URL(resp.url, location.href); } catch (e) { return null; } }
    function serverError(resp) {
      var u = finalUrl(resp);
      if (u && u.searchParams.get("error")) return u.searchParams.get("error").trim().replace(/\.+$/, "");
      if (!resp.ok) return "the server answered " + resp.status;
      if (u && /^\/login/.test(u.pathname)) return "your session expired";
      return "";
    }
    function targetBody(card, planNotes) {
      var body = new URLSearchParams();
      $$("[data-post]", card).forEach(function (el) {
        var key = el.getAttribute("data-post");
        if (el.type === "checkbox") { if (el.checked && !el.disabled) body.append(key, el.value); return; }
        var v = String(el.value || "");
        if (key === "identifier") v = v.trim();
        if (key === "notes" && planNotes) v = v.trim() ? v.trim() + "\n\nPlan notes: " + planNotes : "Plan notes: " + planNotes;
        body.append(key, v);
      });
      return body;
    }
    function authBody() {
      var fd = new FormData();
      fd.append("document", authFile());
      fd.append("signer", val(authSigner));
      fd.append("signed_on", val(authSigned));
      fd.append("expires_on", val(authExpires));
      authEnvs().forEach(function (e) { fd.append("environments", e); });
      fd.append("rules_of_engagement", authRoe ? authRoe.value : "");
      return fd;
    }
    function setBusy(on, note) {
      busy = on;
      createBtn.disabled = on;
      backBtn.disabled = on;
      if (on) createBtn.setAttribute("aria-busy", "true"); else createBtn.removeAttribute("aria-busy");
      if (progress) progress.textContent = note || "";
    }

    form.addEventListener("submit", async function (ev) {
      ev.preventDefault();
      if (busy) return;
      for (var s = 1; s < LAST; s++) {
        if (validate(s)) { current = s; if (s > reached) reached = s; render(false); check(s); return; }
      }
      if (current !== LAST) { go(LAST); return; }
      clearErrors();
      setBusy(true, "Creating the engagement…");

      var core = new URLSearchParams();
      new FormData(form).forEach(function (v, k) {
        if (k.indexOf("wiz_") !== 0 && typeof v === "string") core.append(k, v);
      });
      var resp;
      try {
        resp = await fetch(form.action, {
          method: "POST", body: core, credentials: "same-origin", redirect: "follow",
          headers: { "Accept": "text/html" }
        });
      } catch (e) {
        setBusy(false);
        showError(null, "Could not reach Attestra to create the engagement. Check your connection and try again.");
        return;
      }
      var u = finalUrl(resp);
      var m = u ? /^\/engagements\/(\d+)\/?$/.exec(u.pathname) : null;
      if (!m) {
        /* Validation error (?error= on /engagements/new), subscription page or login: show the server's page. */
        if (resp.redirected && u) { location.href = u.pathname + u.search + (u.hash || ""); return; }
        setBusy(false);
        showError(null, "The engagement was not created (the server answered " + resp.status + "). Try again.");
        return;
      }
      var eid = m[1];
      var msg = (u.searchParams.get("msg")) || "Engagement created.";
      var errors = [];
      var planNotes = val(document.getElementById("wiz_plan_notes"));

      var cards = filledTargets();
      for (var i = 0; i < cards.length; i++) {
        var ident = val($("[data-wiz-ident]", cards[i]));
        setBusy(true, "Adding target " + (i + 1) + " of " + cards.length + "…");
        try {
          var tr = await fetch("/engagements/" + eid + "/targets", {
            method: "POST", body: targetBody(cards[i], planNotes), credentials: "same-origin", redirect: "follow",
            headers: { "Accept": "text/html" }
          });
          var te = serverError(tr);
          if (te) errors.push("Target " + ident + " was not added: " + te + ".");
        } catch (e) {
          errors.push("Target " + ident + " was not added: the request failed.");
        }
      }
      if (authFilled()) {
        setBusy(true, "Recording the signed authorization…");
        try {
          var ar = await fetch("/engagements/" + eid + "/authorizations", {
            method: "POST", body: authBody(), credentials: "same-origin", redirect: "follow",
            headers: { "Accept": "text/html" }
          });
          var ae = serverError(ar);
          if (ae) errors.push("The signed authorization was not recorded: " + ae + ".");
        } catch (e) {
          errors.push("The signed authorization was not recorded: the request failed.");
        }
      }
      var dest = "/engagements/" + eid + "?msg=" + encodeURIComponent(msg);
      if (errors.length) dest += "&error=" + encodeURIComponent(errors.join(" ") + " Add them from this page.");
      location.href = dest + "#scope";
    });

    render(false);
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();

(function () {
  "use strict";
  /* Engagement workspace (engagement.html, main.pg-eng): mirror the CSS :target tab switching into
     aria-current on the tab links (#eng-tabs) and keep the current tab visible in the horizontal tab scroller. */
  function initEngTabs() {
    var nav = document.getElementById("eng-tabs");
    if (!nav || nav.dataset.wcBound) return;
    nav.dataset.wcBound = "1";
    var links = Array.prototype.slice.call(nav.querySelectorAll('a[href^="#p-"]'));
    if (!links.length) return;
    var DEFAULT = "p-findings";
    function currentPanel() {
      var id = (location.hash || "").replace(/^#/, "");
      if (id) {
        var el = null;
        try { el = document.getElementById(decodeURIComponent(id)); } catch (e) { el = document.getElementById(id); }
        var tp = el && el.closest ? el.closest(".tab-panels > .tp") : null;
        if (tp && tp.id) return tp.id;
      }
      return DEFAULT;
    }
    function reveal(a) {
      var nr = nav.getBoundingClientRect(), ar = a.getBoundingClientRect();
      if (ar.left < nr.left) nav.scrollLeft -= (nr.left - ar.left) + 16;
      else if (ar.right > nr.right) nav.scrollLeft += (ar.right - nr.right) + 16;
    }
    function sync() {
      var pid = currentPanel(), cur = null;
      links.forEach(function (a) {
        if (a.getAttribute("href") === "#" + pid) { a.setAttribute("aria-current", "page"); cur = a; }
        else a.removeAttribute("aria-current");
      });
      if (cur) reveal(cur);
    }
    window.addEventListener("hashchange", sync);
    sync();
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", initEngTabs);
  else initEngTabs();
})();

(function () {
  "use strict";

  function ready(fn) {
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", fn);
    else fn();
  }
  function $(sel, root) { return (root || document).querySelector(sel); }
  function $all(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }
  function workspace() { return document.getElementById("workspace"); }
  function reduceMotion() { return window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches; }

  /* Scroll a card into view inside the workspace (the only scroll container) and focus a control without a second jump. */
  function reveal(card, focusEl) {
    if (!card) return;
    try { card.scrollIntoView({ behavior: reduceMotion() ? "auto" : "smooth", block: "start" }); }
    catch (e) { card.scrollIntoView(true); }
    if (focusEl) {
      setTimeout(function () {
        try { focusEl.focus({ preventScroll: true }); } catch (e) { focusEl.focus(); }
      }, reduceMotion() ? 0 : 320);
    }
  }

  function syncSelect(sel) {
    if (!sel) return;
    var ev;
    try { ev = new Event("change", { bubbles: true }); } catch (e) { ev = document.createEvent("Event"); ev.initEvent("change", true, false); }
    sel.dispatchEvent(ev);
  }
  function setSelectValue(sel, value) {
    if (!sel || sel.value === value) return;
    sel.value = value;
    syncSelect(sel);
  }

  function controlFor(sel) {
    var wrap = sel && sel.closest ? sel.closest(".asel") : null;
    var trig = wrap ? wrap.querySelector(".asel-trigger") : null;
    return trig || sel;
  }

  /* ---------------- Finding detail: status routing, FP reason, risk acceptance ---------------- */
  function initFinding(main) {
    var form = $("#status-form", main);
    var to = $("#to", main);
    var note = $("#note", main);
    var noteErr = $("#note-error", main);
    var risk = $("#accept-risk", main);
    var expires = $("#expires_on", main);
    var rationale = $("#rationale", main);

    function clearNoteError() {
      if (!note) return;
      note.removeAttribute("aria-invalid");
      if (noteErr) noteErr.hidden = true;
      var d = (note.getAttribute("aria-describedby") || "").replace(/\bnote-error\b/, "").trim();
      if (d) note.setAttribute("aria-describedby", d); else note.removeAttribute("aria-describedby");
    }
    function showNoteError() {
      if (!note) return;
      note.setAttribute("aria-invalid", "true");
      if (noteErr) noteErr.hidden = false;
      var d = note.getAttribute("aria-describedby") || "";
      if (!/\bnote-error\b/.test(d)) note.setAttribute("aria-describedby", (d + " note-error").trim());
      try { note.focus({ preventScroll: false }); } catch (e) { note.focus(); }
    }

    if (form && to) {
      syncSelect(to);
      to.addEventListener("change", function () {
        if (to.value !== "false_positive") clearNoteError();
        note && (note.required = to.value === "false_positive");
      });
      if (note) {
        note.required = to.value === "false_positive";
        note.addEventListener("input", function () { if (note.value.trim()) clearNoteError(); });
      }
      form.addEventListener("submit", function (ev) {
        var v = to.value;
        if (v === "risk_accepted" && risk) {
          // Spec P34: choosing Risk accepted routes to the risk-acceptance form instead of a bare status change.
          // (Without JS the server does the same by redirecting to ?accept_risk=1.)
          ev.preventDefault();
          if (rationale && note && !rationale.value.trim() && note.value.trim()) rationale.value = note.value.trim();
          reveal(risk, expires || rationale);
          return;
        }
        if (v === "false_positive" && note && !note.value.trim()) {
          // Spec P35: a reason is required for a false positive (the server enforces it too).
          ev.preventDefault();
          showNoteError();
        }
      });
    }

    var assignee = $("#assignee", main);
    if (assignee) syncSelect(assignee);

    // Header anchors (Accept risk / Change status): scroll inside the workspace and move focus to the form.
    $all('.page-head .actions a[href="#status"], .page-head .actions a[href="#accept-risk"]', main).forEach(function (a) {
      a.addEventListener("click", function (ev) {
        var id = a.getAttribute("href").slice(1);
        var card = document.getElementById(id);
        if (!card) return;
        ev.preventDefault();
        if (history.replaceState) history.replaceState(null, "", "#" + id);
        var first = id === "status" ? (to ? controlFor(to) : null) : (expires || rationale);
        reveal(card, first);
      });
    });

    var params = new URLSearchParams(window.location.search);
    if (risk && (params.get("accept_risk") === "1" || window.location.hash === "#accept-risk")) {
      setTimeout(function () { reveal(risk, expires || rationale); }, 60);
    } else if (window.location.hash === "#status" && $("#status", main)) {
      setTimeout(function () { reveal($("#status", main), to ? controlFor(to) : null); }, 60);
    }

    initSnippetTabs(main);
    initStickySide(main);
  }

  /* Config snippet tabs (How to fix): real tabs with arrow keys; CSS :target fallback stays for no-JS. */
  function initSnippetTabs(main) {
    var nav = $("#snippet-tabs", main);
    if (!nav) return;
    var panelsWrap = nav.parentNode.querySelector(".snips");
    var tabs = $all("a[data-snip]", nav);
    if (!panelsWrap || !tabs.length) return;
    nav.setAttribute("role", "tablist");
    panelsWrap.classList.add("is-js");
    function panelOf(t) { return document.getElementById("snip-" + t.getAttribute("data-snip")); }
    function select(t, focus) {
      tabs.forEach(function (x) {
        var on = x === t, p = panelOf(x);
        x.setAttribute("aria-selected", on ? "true" : "false");
        x.tabIndex = on ? 0 : -1;
        if (on) x.setAttribute("aria-current", "page"); else x.removeAttribute("aria-current");
        if (p) p.hidden = !on;
      });
      if (focus) t.focus();
    }
    tabs.forEach(function (t, i) {
      var p = panelOf(t);
      var tid = "snip-tab-" + (t.getAttribute("data-snip") || i);
      t.id = t.id || tid;
      t.setAttribute("role", "tab");
      if (p) { t.setAttribute("aria-controls", p.id); p.setAttribute("role", "tabpanel"); p.setAttribute("aria-labelledby", t.id); p.tabIndex = 0; }
      t.addEventListener("click", function (ev) { ev.preventDefault(); select(t, false); });
      t.addEventListener("keydown", function (ev) {
        var k = ev.key, n = tabs.length, j = -1;
        if (k === "ArrowRight") j = (i + 1) % n;
        else if (k === "ArrowLeft") j = (i - 1 + n) % n;
        else if (k === "Home") j = 0;
        else if (k === "End") j = n - 1;
        if (j >= 0) { ev.preventDefault(); select(tabs[j], true); }
      });
    });
    var start = tabs[0];
    var h = window.location.hash;
    tabs.forEach(function (t) { if (h === "#snip-" + t.getAttribute("data-snip")) start = t; });
    select(start, false);
  }

  /* Side column is sticky on wide screens (spec: top 20, static ≤1000). If it is taller than the workspace,
     sticking would hide its lower cards, so fall back to static. */
  function initStickySide(main) {
    var side = $(".split > .side", main);
    var ws = workspace();
    if (!side || !ws) return;
    function check() {
      var tall = side.scrollHeight > ws.clientHeight - 40;
      side.classList.toggle("is-tall", tall);
    }
    check();
    if (window.ResizeObserver) {
      var ro = new ResizeObserver(check);
      ro.observe(side); ro.observe(ws);
    } else {
      window.addEventListener("resize", check);
    }
  }

  /* ---------------- Submit loading state for W-D pages (button disabled while submitting, label unchanged) ---------------- */
  function initBusy(main) {
    main.addEventListener("submit", function (ev) {
      var form = ev.target;
      if (!form || form.tagName !== "FORM" || form.hasAttribute("data-no-busy") || form.id === "ai_create") return;
      var btn = ev.submitter || form.querySelector('button[type=submit], button:not([type])');
      // Let other handlers (confirm dialog, validation above) decide first.
      setTimeout(function () {
        if (ev.defaultPrevented || !btn) return;
        btn.setAttribute("aria-busy", "true");
        btn.setAttribute("data-wd-busy", "1");
        btn.disabled = true;
      }, 0);
    });
    window.addEventListener("pageshow", function (ev) {
      $all('[data-wd-busy="1"]', main).forEach(function (b) {
        b.disabled = false; b.removeAttribute("aria-busy"); b.removeAttribute("data-wd-busy");
      });
      if (ev.persisted) $all("select:not([multiple]):not([data-native])", main).forEach(syncSelect);
    });
  }

  function initAuthProfileForm(main) {
    var method = document.getElementById("ap_method");
    var secret = document.getElementById("ap_secret");
    if (!method || !secret || !main.contains(method)) return;
    var label = document.getElementById("ap_secret_label");
    var hint = document.getElementById("ap_secret_hint");
    var labels = {
      form: "Account Password *",
      header: "Session Token / Header Value *",
      cookie: "Session Cookie Value *",
      otp: "Account Password *",
      none: "Secret (not used for None)"
    };
    var hints = {
      form: "Account password. Stored encrypted; never shown again.",
      header: "Full header value (e.g. Bearer eyJ…). Stored encrypted; never shown again.",
      cookie: "Cookie value, or name=value; name2=value2. Stored encrypted; never shown again.",
      otp: "Account password used before OTP. IMAP app password is in the Email OTP section.",
      none: "Leave empty. Method None does not store a secret."
    };
    function syncSecretRequired() {
      var m = (method.value || "").toLowerCase();
      var needs = m !== "none";
      if (needs) secret.setAttribute("required", "");
      else secret.removeAttribute("required");
      if (label) label.textContent = labels[m] || "Password / Token / Cookie *";
      if (hint) hint.textContent = hints[m] || "Stored encrypted; never shown again.";
    }
    method.addEventListener("change", syncSecretRequired);
    syncSecretRequired();
  }

  ready(function () {
    var main = document.getElementById("main");
    if (!main) return;
    var isFind = main.classList.contains("pg-find");
    var isMine = isFind || main.classList.contains("pg-asset") || main.classList.contains("pg-sub");
    if (!isMine) return;
    initBusy(main);
    initAuthProfileForm(main);
    if (isFind) initFinding(main);
  });

  window.AttestraPagesD = { syncSelect: syncSelect, setSelectValue: setSelectValue };
})();

(function () {
  "use strict";
  function ready(fn) { if (document.readyState !== "loading") fn(); else document.addEventListener("DOMContentLoaded", fn); }

  document.addEventListener("change", function (ev) {
    var el = ev.target;
    if (!el || el.tagName !== "SELECT") return;
    if (el.hasAttribute("data-autosubmit") && el.form) {
      if (typeof el.form.requestSubmit === "function") el.form.requestSubmit(); else el.form.submit();
      return;
    }
    var base = el.getAttribute("data-nav");
    if (base && /^\/[A-Za-z0-9/_-]*$/.test(base)) {
      var sep = base.indexOf("?") === -1 ? "?" : "&";
      window.location.href = base + sep + encodeURIComponent(el.name || "value") + "=" + encodeURIComponent(el.value);
    }
  });

  ready(function () {
    /* Share links: Kind switches the relevant id field (no-JS: both fields stay visible). */
    var kind = document.getElementById("kind");
    var groups = document.querySelectorAll("[data-share-kind]");
    if (kind && kind.tagName === "SELECT" && groups.length) {
      var sync = function () {
        for (var i = 0; i < groups.length; i++) {
          var g = groups[i], on = g.getAttribute("data-share-kind") === kind.value;
          g.hidden = !on;
          var inp = g.querySelector("input");
          if (inp) { inp.disabled = !on; if (on) inp.setAttribute("required", ""); else inp.removeAttribute("required"); }
        }
      };
      kind.addEventListener("change", sync);
      sync();
    }

    var link = document.getElementById("link");
    if (link && link.tagName === "INPUT" && link.readOnly) {
      link.addEventListener("focus", function () { link.select(); });
    }
  });
})();

(function () {
  "use strict";
  function applyBarWidths() {
    var nodes = document.querySelectorAll("[data-w]");
    for (var i = 0; i < nodes.length; i++) {
      var w = parseFloat(nodes[i].getAttribute("data-w"));
      if (isFinite(w)) nodes[i].style.width = w + "%";
    }
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", applyBarWidths);
  else applyBarWidths();
})();

/* Attested Navy: SoundManager + layout switcher + mobile rail */
(function () {
  "use strict";

  function actorKey(base) {
    var actor = (document.body && document.body.getAttribute("data-actor")) || "anon";
    return base + "." + encodeURIComponent(actor);
  }
  function readStore(key, fallback) {
    try {
      var v = window.localStorage.getItem(key);
      return v == null ? fallback : v;
    } catch (e) { return fallback; }
  }
  function writeStore(key, value) {
    try { window.localStorage.setItem(key, value); } catch (e) { /* ignore quota / private mode */ }
  }

  /* Portal sound model (SaaS / enterprise UX): no hover audio.
     Click = short quiet bandpass tick (~40ms). Confirm = soft success cue.
     Mute always wins; AudioContext unlocks after first gesture. */
  var SoundManager = {
    _ctx: null,
    _enabled: true,
    _ready: false,
    _lastClick: 0,
    _lastConfirm: 0,
    init: function () {
      if (this._ready) return;
      this._ready = true;
      var stored = readStore(actorKey("attestra.sound.enabled"), "true");
      this.setEnabled(stored !== "false" && stored !== "0");
      var self = this;
      function unlock() {
        self._ensureCtx();
        document.removeEventListener("pointerdown", unlock, true);
        document.removeEventListener("keydown", unlock, true);
      }
      document.addEventListener("pointerdown", unlock, true);
      document.addEventListener("keydown", unlock, true);
      document.addEventListener("click", function (e) {
        if (!self.getEnabled()) return;
        var t = e.target && e.target.closest && e.target.closest(
          "a,button,.rail-link,.topnav-link,.chrome-btn,.dock-btn,.btn,button.primary,.btn.primary,[data-sound='click']"
        );
        if (!t || t.disabled || t.getAttribute("aria-disabled") === "true") return;
        if (t.classList && (t.classList.contains("layout-switcher") || t.getAttribute("data-sound") === "confirm")) {
          self.playConfirm();
          return;
        }
        self.playClick();
      }, true);
    },
    _ensureCtx: function () {
      if (this._ctx) {
        if (this._ctx.state === "suspended") this._ctx.resume().catch(function () {});
        return this._ctx;
      }
      var AC = window.AudioContext || window.webkitAudioContext;
      if (!AC) return null;
      try { this._ctx = new AC(); } catch (e) { return null; }
      return this._ctx;
    },
    _tone: function (freq, dur, type, gain) {
      var ctx = this._ensureCtx();
      if (!ctx || !this._enabled) return;
      try {
        var o = ctx.createOscillator();
        var g = ctx.createGain();
        o.type = type || "sine";
        o.frequency.value = freq;
        g.gain.value = 0.0001;
        o.connect(g); g.connect(ctx.destination);
        var now = ctx.currentTime;
        g.gain.exponentialRampToValueAtTime(gain || 0.02, now + 0.008);
        g.gain.exponentialRampToValueAtTime(0.0001, now + dur);
        o.start(now); o.stop(now + dur + 0.015);
      } catch (e) { /* unsupported */ }
    },
    _tick: function (peakGain) {
      var ctx = this._ensureCtx();
      if (!ctx || !this._enabled) return;
      try {
        var dur = 0.038;
        var n = Math.max(1, Math.floor(ctx.sampleRate * dur));
        var buf = ctx.createBuffer(1, n, ctx.sampleRate);
        var data = buf.getChannelData(0);
        for (var i = 0; i < n; i++) data[i] = (Math.random() * 2 - 1) * (1 - i / n);
        var src = ctx.createBufferSource();
        src.buffer = buf;
        var bp = ctx.createBiquadFilter();
        bp.type = "bandpass";
        bp.frequency.value = 1650;
        bp.Q.value = 1.4;
        var g = ctx.createGain();
        g.gain.value = 0.0001;
        src.connect(bp); bp.connect(g); g.connect(ctx.destination);
        var now = ctx.currentTime;
        g.gain.exponentialRampToValueAtTime(peakGain || 0.04, now + 0.002);
        g.gain.exponentialRampToValueAtTime(0.0001, now + dur);
        src.start(now); src.stop(now + dur + 0.01);
      } catch (e) { /* unsupported */ }
    },
    /* Kept as no-op: hover audio is intentionally omitted for portal UX. */
    playHover: function () {},
    playClick: function () {
      var now = Date.now();
      if (now - this._lastClick < 70) return;
      this._lastClick = now;
      this._tick(0.038);
    },
    playConfirm: function () {
      var now = Date.now();
      if (now - this._lastConfirm < 120) return;
      this._lastConfirm = now;
      this._tone(620, 0.04, "sine", 0.014);
      var self = this;
      setTimeout(function () { self._tone(880, 0.035, "sine", 0.01); }, 28);
    },
    setEnabled: function (on) {
      this._enabled = !!on;
      writeStore(actorKey("attestra.sound.enabled"), this._enabled ? "true" : "false");
      if (document.body) document.body.setAttribute("data-sound", this._enabled ? "on" : "off");
      document.querySelectorAll(".sound-toggle").forEach(function (btn) {
        btn.setAttribute("aria-pressed", SoundManager._enabled ? "true" : "false");
        btn.setAttribute("aria-label", SoundManager._enabled ? "Mute interface sounds" : "Unmute interface sounds");
        btn.title = SoundManager._enabled ? "Mute interface sounds" : "Unmute interface sounds";
        var lab = btn.querySelector("[data-sound-label]");
        if (lab) lab.textContent = SoundManager._enabled ? "Sound on" : "Sound off";
      });
    },
    getEnabled: function () { return !!this._enabled; }
  };
  window.SoundManager = SoundManager;

  function applyLayout(mode) {
    mode = mode === "horizontal" ? "horizontal" : "vertical";
    document.body.setAttribute("data-layout", mode);
    writeStore(actorKey("attestra.layout.mode"), mode);
    document.body.classList.remove("is-rail-open");
    var scrim = document.getElementById("nav-scrim");
    if (scrim) scrim.hidden = true;
    var openBtn = document.getElementById("nav-open");
    if (openBtn) openBtn.setAttribute("aria-expanded", "false");
    document.querySelectorAll(".layout-switcher").forEach(function (btn) {
      var next = mode === "vertical" ? "horizontal" : "vertical";
      var nextLabel = next === "horizontal" ? "bottom dock" : "vertical sidebar";
      var curLabel = mode === "horizontal" ? "bottom dock" : "vertical sidebar";
      btn.setAttribute("aria-pressed", mode === "horizontal" ? "true" : "false");
      btn.setAttribute("aria-label", "Switch to " + nextLabel + " navigation");
      btn.title = "Current layout: " + curLabel + ". Click to switch to " + nextLabel + ".";
      var lab = btn.querySelector("[data-layout-label]");
      if (lab) lab.textContent = mode === "vertical" ? "Vertical" : "Bottom dock";
    });
  }

  function setRailOpen(open) {
    document.body.classList.toggle("is-rail-open", !!open);
    var scrim = document.getElementById("nav-scrim");
    if (scrim) scrim.hidden = !open;
    var openBtn = document.getElementById("nav-open");
    if (openBtn) openBtn.setAttribute("aria-expanded", open ? "true" : "false");
  }

  function initChrome() {
    if (!document.body || !document.body.classList.contains("is-app")) return;
    SoundManager.init();
    var storedLayout = readStore(actorKey("attestra.layout.mode"), "vertical");
    if (storedLayout !== "vertical" && storedLayout !== "horizontal") storedLayout = "vertical";
    applyLayout(storedLayout);

    document.querySelectorAll(".layout-switcher").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var cur = document.body.getAttribute("data-layout") || "vertical";
        applyLayout(cur === "vertical" ? "horizontal" : "vertical");
      });
    });
    document.querySelectorAll(".sound-toggle").forEach(function (btn) {
      btn.addEventListener("click", function () {
        SoundManager.setEnabled(!SoundManager.getEnabled());
      });
    });

    var openBtn = document.getElementById("nav-open");
    var closeBtn = document.getElementById("rail-close");
    var scrim = document.getElementById("nav-scrim");
    if (openBtn) openBtn.addEventListener("click", function () { setRailOpen(true); });
    if (closeBtn) closeBtn.addEventListener("click", function () { setRailOpen(false); });
    if (scrim) scrim.addEventListener("click", function () { setRailOpen(false); });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && document.body.classList.contains("is-rail-open")) setRailOpen(false);
    });
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", initChrome);
  else initChrome();
})();
