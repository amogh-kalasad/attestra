/* VAPT F-2: send the anti-CSRF token with every state-changing same-origin request.
   Token comes from <meta name="csrf-token"> (rendered server-side, bound to the session).
   - fetch() / XMLHttpRequest with POST/PUT/PATCH/DELETE get an X-CSRF-Token header.
   - forms posting to this site get a hidden csrf_token input if the server did not render one. */
(function () {
  "use strict";
  var meta = document.querySelector('meta[name="csrf-token"]');
  function token() { return meta ? meta.getAttribute("content") || "" : ""; }
  function unsafe(m) { return !/^(GET|HEAD|OPTIONS|TRACE)$/i.test(m || "GET"); }
  function sameOrigin(url) {
    try { return new URL(url, window.location.href).origin === window.location.origin; } catch (e) { return false; }
  }

  if (window.fetch) {
    var origFetch = window.fetch;
    window.fetch = function (input, init) {
      try {
        var isReq = typeof Request !== "undefined" && input instanceof Request;
        var method = (init && init.method) || (isReq ? input.method : "GET");
        var url = isReq ? input.url : String(input);
        if (token() && unsafe(method) && sameOrigin(url)) {
          init = init || {};
          var h = new Headers(init.headers || (isReq ? input.headers : undefined));
          if (!h.has("X-CSRF-Token")) h.set("X-CSRF-Token", token());
          init.headers = h;
        }
      } catch (e) { /* never block the request */ }
      return origFetch.call(this, input, init);
    };
  }

  if (window.XMLHttpRequest) {
    var open = XMLHttpRequest.prototype.open, send = XMLHttpRequest.prototype.send;
    XMLHttpRequest.prototype.open = function (method, url) {
      this._csrfUnsafe = unsafe(method) && sameOrigin(url);
      return open.apply(this, arguments);
    };
    XMLHttpRequest.prototype.send = function () {
      if (this._csrfUnsafe && token()) { try { this.setRequestHeader("X-CSRF-Token", token()); } catch (e) { /* ignore */ } }
      return send.apply(this, arguments);
    };
  }

  function ensureInput(form) {
    if (!token() || !form || (form.method || "").toLowerCase() !== "post") return;
    if (!sameOrigin(form.getAttribute("action") || window.location.href)) return;
    if (form.querySelector('input[name="csrf_token"]')) return;
    var i = document.createElement("input");
    i.type = "hidden"; i.name = "csrf_token"; i.value = token();
    form.appendChild(i);
  }
  document.addEventListener("submit", function (e) { ensureInput(e.target); }, true);
  document.addEventListener("formdata", function (e) {
    if (token() && !e.formData.has("csrf_token") && e.target && (e.target.method || "").toLowerCase() === "post") {
      e.formData.append("csrf_token", token());
    }
  });
})();