// RMMZit console: small progressive enhancements (the console works
// without JavaScript). No inline scripts: the CSP allows only this file.
(function () {
  "use strict";
  var root = document.documentElement;

  function storedTheme() {
    try { return localStorage.getItem("cz-theme"); } catch (e) { return null; }
  }
  var t = storedTheme();
  if (t === "light" || t === "dark") root.setAttribute("data-theme", t);

  // The sidebar as icons only (data-side="mini"), kept in this browser.
  function storedSide() {
    try { return localStorage.getItem("cz-side"); } catch (e) { return null; }
  }
  function setSide(mini) {
    if (mini) root.setAttribute("data-side", "mini"); else root.removeAttribute("data-side");
    Array.prototype.forEach.call(document.querySelectorAll(".side nav a, .side-foot a, .side .brand"), function (a) {
      if (!a.hasAttribute("data-title")) a.setAttribute("data-title", a.getAttribute("title") || "");
      var name = a.textContent.replace(/\s+/g, " ").trim();
      var t = mini ? name : a.getAttribute("data-title");
      if (t) a.setAttribute("title", t); else a.removeAttribute("title");
    });
    Array.prototype.forEach.call(document.querySelectorAll("[data-side-toggle]"), function (b) {
      b.setAttribute("aria-expanded", mini ? "false" : "true");
    });
  }
  setSide(storedSide() === "mini");

  // A low window: the menu scrolls; the page shown now must be in sight.
  (function () {
    var side = document.querySelector(".side"), on = side && side.querySelector("nav a.on");
    if (!on) return;
    var a = on.getBoundingClientRect(), b = side.getBoundingClientRect();
    if (a.bottom > b.bottom) side.scrollTop += a.bottom - b.bottom + 16;
  })();

  function currentTheme() {
    var a = root.getAttribute("data-theme");
    if (a) return a;
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }

  // Rows of a form: data-add-row clones a template into its rows (__KEY__
  // becomes a new key), data-remove-row removes the row it is in.
  var rowSeq = 0;
  document.addEventListener("click", function (ev) {
    var add = ev.target.closest("[data-add-row]");
    if (add) {
      var tpl = document.getElementById(add.getAttribute("data-add-row"));
      var rows = document.getElementById(add.getAttribute("data-rows"));
      if (!tpl || !rows) return;
      var node = tpl.content.cloneNode(true);
      var key = "n" + Date.now().toString(36) + (rowSeq++);
      Array.prototype.forEach.call(node.querySelectorAll("[name],[value]"), function (el) {
        if (el.value && el.value.indexOf("__KEY__") >= 0) el.value = el.value.replace("__KEY__", key);
      });
      rows.appendChild(node);
      return;
    }
    var rm = ev.target.closest("[data-remove-row]");
    if (rm) {
      var row = rm.closest("[data-row]");
      if (row) row.remove();
    }
  });

  // A checkbox with data-part shows the part of a form it switches on.
  Array.prototype.forEach.call(document.querySelectorAll("input[data-part]"), function (cb) {
    var part = document.getElementById(cb.getAttribute("data-part"));
    function sync() { if (part) part.hidden = !cb.checked; }
    cb.addEventListener("change", sync);
    sync();
  });

  document.addEventListener("click", function (ev) {
    var el = ev.target.closest("[data-theme-toggle],[data-side-toggle],[data-toggle],[data-close],[data-copy]");
    if (!el) return;
    if (el.hasAttribute("data-theme-toggle")) {
      var next = currentTheme() === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try { localStorage.setItem("cz-theme", next); } catch (e) { /* private mode */ }
    } else if (el.hasAttribute("data-side-toggle")) {
      var mini = root.getAttribute("data-side") !== "mini";
      setSide(mini);
      try { localStorage.setItem("cz-side", mini ? "mini" : "full"); } catch (e) { /* private mode */ }
      placePops();
    } else if (el.hasAttribute("data-toggle")) {
      var target = document.querySelector(el.getAttribute("data-toggle"));
      if (target) target.classList.toggle("open");
    } else if (el.hasAttribute("data-close")) {
      var c = document.querySelector(el.getAttribute("data-close"));
      if (c) c.classList.remove("open");
    } else if (el.hasAttribute("data-copy")) {
      var src = document.querySelector(el.getAttribute("data-copy"));
      if (!src || !navigator.clipboard) return;
      var text = src.tagName === "UL"
        ? Array.prototype.map.call(src.querySelectorAll("li"), function (li) { return li.textContent.trim(); }).join("\n")
        : src.textContent.trim();
      navigator.clipboard.writeText(text).then(function () {
        el.classList.add("done");
        setTimeout(function () { el.classList.remove("done"); }, 1500);
      });
    }
  });

  document.addEventListener("change", function (ev) {
    if (ev.target.matches("select[data-autosubmit]")) ev.target.form.submit();
    if (ev.target.matches("select[data-custom]")) syncCustom(ev.target);
  });

  // A select with data-custom shows its form's [data-custom-field] only
  // for the choice "custom" (without JavaScript the field stays visible).
  function syncCustom(sel) {
    var f = sel.form && sel.form.querySelector("[data-custom-field]");
    if (!f) return;
    f.hidden = sel.value !== "custom";
    // A hidden field is neither checked nor sent (a bad value left there
    // would silently stop the form).
    Array.prototype.forEach.call(f.querySelectorAll("input"), function (i) { i.disabled = f.hidden; });
  }
  Array.prototype.forEach.call(document.querySelectorAll("select[data-custom]"), syncCustom);

  document.addEventListener("submit", function (ev) {
    var b = ev.submitter;
    var msg = (b && b.getAttribute("data-confirm")) || ev.target.getAttribute("data-confirm");
    if (msg && !window.confirm(msg)) ev.preventDefault();
  });
})();

// Sidebar clock: the server's time, ticking every second from the value at
// page load (data-ms: Unix ms, data-off: zone offset in seconds).
document.addEventListener("DOMContentLoaded", function () {
  "use strict";
  var el = document.getElementById("clock");
  if (!el) return;
  var delta = Number(el.getAttribute("data-ms")) - Date.now();
  var off = Number(el.getAttribute("data-off")) * 1000;
  var pad = function (n) { return (n < 10 ? "0" : "") + n; };
  setInterval(function () {
    var d = new Date(Date.now() + delta + off); // read in UTC = server zone
    el.textContent = d.getUTCFullYear() + "-" + pad(d.getUTCMonth() + 1) + "-" + pad(d.getUTCDate()) + " " +
      pad(d.getUTCHours()) + ":" + pad(d.getUTCMinutes()) + ":" + pad(d.getUTCSeconds());
  }, 1000);
});

// An open popup stays inside the content: not under the sidebar and not
// past the edge of the window, wherever its button is (issue #40).
function placePops() {
  "use strict";
  var main = document.querySelector(".shell");
  var left = (main ? main.getBoundingClientRect().left : 0) + 8;
  var right = document.documentElement.clientWidth - 8;
  document.querySelectorAll("details.pop[open] > .pop-body, details.pop[open] > form").forEach(function (b) {
    b.style.transform = "";
    if (getComputedStyle(b).position !== "absolute") return; // opens inside its table row
    var r = b.getBoundingClientRect();
    var move = 0;
    if (r.right > right) move = right - r.right;
    if (r.left + move < left) move = left - r.left;
    if (move) b.style.transform = "translateX(" + Math.round(move) + "px)";
  });
}
window.addEventListener("resize", placePops);

// Only one action menu open at a time.
document.addEventListener("toggle", function (ev) {
  "use strict";
  var d = ev.target;
  if (!(d instanceof HTMLDetailsElement) || !d.open || !d.classList.contains("pop")) return;
  document.querySelectorAll("details.pop[open]").forEach(function (o) { if (o !== d) o.open = false; });
  placePops();
}, true);

// Settings on a narrow screen: the side tabs scroll sideways; show the current one.
document.addEventListener("DOMContentLoaded", function () {
  "use strict";
  var on = document.querySelector(".sidetabs a.on");
  if (on && on.parentElement.scrollWidth > on.parentElement.clientWidth) {
    on.parentElement.scrollLeft = on.offsetLeft - 10;
  }
});

// Forms that wait for a long answer (scripts): show that the page is working.
document.addEventListener("submit", function (ev) {
  "use strict";
  var f = ev.target;
  if (ev.defaultPrevented || !f.hasAttribute("data-busy") || f.classList.contains("busy")) return;
  f.classList.add("busy");
  var p = document.createElement("p");
  p.className = "muted small busy-note";
  p.setAttribute("role", "status");
  p.textContent = f.getAttribute("data-busy");
  f.appendChild(p);
});

// "Select all" checkboxes (data-check-all="field name"), the number of
// chosen boxes (data-count-of="field name", text "%d chosen") and pages that
// wait for an agent (data-autorefresh: reload every 15 s while it is shown).
function countChosen() {
  "use strict";
  document.querySelectorAll("[data-count-of]").forEach(function (el) {
    var f = el.closest("form"), n = 0;
    document.querySelectorAll('input[type=checkbox][name="' + el.getAttribute("data-count-of") + '"]').forEach(function (c) { if (c.form === f && c.checked) n++; });
    el.textContent = n ? el.getAttribute("data-count-text").replace("%d", n) : "";
  });
}
document.addEventListener("change", function (ev) {
  "use strict";
  var name = ev.target.getAttribute && ev.target.getAttribute("data-check-all");
  if (name) {
    document.querySelectorAll('input[type=checkbox][name="' + name + '"]').forEach(function (c) { if (c.form === ev.target.form) c.checked = ev.target.checked; });
  }
  if (ev.target.type === "checkbox") countChosen();
});
document.addEventListener("DOMContentLoaded", function () {
  "use strict";
  countChosen(); // the browser may keep the boxes ticked after "back"
  if (document.querySelector("[data-autorefresh]")) {
    setTimeout(function () { window.location.reload(); }, 15000);
  }
});

// Report page: print (the browser can save it as PDF).
document.addEventListener("click", function (ev) {
  "use strict";
  if (ev.target.closest && ev.target.closest("[data-print]")) window.print();
});

// Remote desktop in its own window (only the remote screen, like a desktop
// app); if the browser blocks the window, the link opens in this page.
document.addEventListener("click", function (ev) {
  "use strict";
  var a = ev.target.closest && ev.target.closest("a[data-rdwin]");
  if (a) {
    var w = Math.min(screen.availWidth, 1600), h = Math.min(screen.availHeight, 960);
    // Keep the link's parameters (view=1: view only) and add w=1.
    var href = a.getAttribute("href");
    var url = /[?&]w=1(&|$)/.test(href) ? href : href + (href.indexOf("?") >= 0 ? "&" : "?") + "w=1";
    var name = (a.getAttribute("data-winname") || "czrd") + a.getAttribute("data-rdwin");
    var win = window.open(url, name, "popup=yes,width=" + w + ",height=" + h);
    if (win) {
      ev.preventDefault();
      win.focus();
      // A viewer in this page would be a second session: go back to the device.
      if (document.getElementById("rd") || document.getElementById("term")) window.location.href = url.split("?")[0].replace(/\/(rd|terminal)$/, "");
    }
    return;
  }
  if (ev.target.closest && ev.target.closest("[data-closewin]")) window.close();
});

// Ctrl+K (or "/" outside a text field) jumps to the search of the header.
document.addEventListener("keydown", function (ev) {
  "use strict";
  var box = document.querySelector("[data-hotkey]");
  if (!box) return;
  var typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement && document.activeElement.tagName);
  if ((ev.key === "k" && (ev.ctrlKey || ev.metaKey)) || (ev.key === "/" && !typing)) {
    ev.preventDefault();
    box.focus();
    box.select();
  }
});

// A field with data-fill puts its value into the template of another element
// (data-template, the place marked by data-token), quoted for PowerShell.
document.addEventListener("input", function (ev) {
  "use strict";
  var el = ev.target.closest && ev.target.closest("[data-fill]");
  if (!el) return;
  var target = document.querySelector(el.getAttribute("data-fill"));
  if (!target || !target.hasAttribute("data-template")) return;
  var value = el.value.replace(/['‘’‚‛]/g, function (q) { return q + q; }); // PowerShell takes the typographic quotes as quotes too
  target.textContent = target.getAttribute("data-template").split(el.getAttribute("data-token")).join(value);
});

// Security keys and passkeys (WebAuthn) as a second factor. The browser
// talks to the key and the form carries its answer to the server:
// data-key-ask (where the challenge comes from) signs in or confirms,
// data-key-create (the options themselves) registers a new key.
(function () {
  "use strict";
  var able = !!(window.PublicKeyCredential && window.isSecureContext && navigator.credentials);

  function bytes(s) {
    var b = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
    var out = new Uint8Array(b.length);
    for (var i = 0; i < b.length; i++) out[i] = b.charCodeAt(i);
    return out;
  }
  function text(buf) {
    var s = "", b = new Uint8Array(buf);
    for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function refs(list) {
    return (list || []).map(function (k) { return { type: k.type, id: bytes(k.id) }; });
  }
  function ask(o) {
    return navigator.credentials.get({ publicKey: { challenge: bytes(o.challenge), rpId: o.rp_id, allowCredentials: refs(o.keys),
      userVerification: "preferred", timeout: 120000 } }).then(function (c) {
      return { id: text(c.rawId), client_data: text(c.response.clientDataJSON),
        authenticator_data: text(c.response.authenticatorData), signature: text(c.response.signature) };
    });
  }
  function create(o) {
    return navigator.credentials.create({ publicKey: { challenge: bytes(o.challenge), rp: { id: o.rp_id, name: "RMMZit" },
      user: { id: bytes(o.user_id), name: o.user_name, displayName: o.user_name },
      pubKeyCredParams: o.algs.map(function (a) { return { type: "public-key", alg: a }; }),
      excludeCredentials: refs(o.keys), attestation: "none", timeout: 120000,
      authenticatorSelection: { userVerification: "preferred", residentKey: "discouraged" } } }).then(function (c) {
      return { id: text(c.rawId), client_data: text(c.response.clientDataJSON), attestation: text(c.response.attestationObject) };
    });
  }

  function run(b, form, answer) {
    var note = form.querySelector(".err-note[role=alert]");
    note.hidden = true;
    b.disabled = true;
    answer.then(function (a) {
      form.elements.key.value = JSON.stringify(a);
      HTMLFormElement.prototype.submit.call(form); // the code stays empty
    }).catch(function () {
      note.textContent = b.getAttribute("data-key-fail");
      note.hidden = false;
      b.disabled = false;
    });
  }

  Array.prototype.forEach.call(document.querySelectorAll("[data-key-ask]"), function (b) {
    if (!able) return;
    b.hidden = false;
    b.addEventListener("click", function () {
      var pw = b.form.elements.password;
      if (pw && !pw.reportValidity()) return;
      run(b, b.form, fetch(b.getAttribute("data-key-ask"), { method: "POST", credentials: "same-origin" }).then(function (r) {
        if (!r.ok) throw new Error("refused");
        return r.json();
      }).then(ask));
    });
  });
  Array.prototype.forEach.call(document.querySelectorAll("[data-key-create]"), function (b) {
    if (!able) {
      var note = b.form.querySelector(".err-note[role=alert]");
      note.textContent = b.getAttribute("data-key-none");
      note.hidden = false;
      b.disabled = true;
      return;
    }
    b.addEventListener("click", function () { run(b, b.form, create(JSON.parse(b.getAttribute("data-key-create")))); });
  });
  // Enter in the name of a new key does what the button does.
  Array.prototype.forEach.call(document.querySelectorAll("form[data-key-form]"), function (f) {
    f.addEventListener("submit", function (ev) {
      ev.preventDefault();
      var b = f.querySelector("[data-key-create]");
      if (b && !b.disabled) b.click();
    });
  });
})();
