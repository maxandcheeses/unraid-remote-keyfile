/* Unraid plugin page helpers: the behaviour that goes with css/unraid-plugin.css.
 *
 * Plain ES5-style JavaScript (no build step, no framework: Unraid ships jQuery and SweetAlert 1, nothing else to rely on).
 * Copied unchanged from the Unraid plugin style guide (2026-12-04, with confirmBox's Y / N keys opt-in), with its
 * placeholders renamed: #my-plugin -> #remote-keyfile, mp- -> rk-, MyPluginUI -> RemoteKeyfileUI.
 * Don't edit it here: change the guide's copy and copy it again (plugin-specific rules go in RemoteKeyfile.page).
 *
 *   var ui = RemoteKeyfileUI(document.getElementById('remote-keyfile'), { url: '/plugins/remote-keyfile/include/exec.php', csrf: CSRF, title: 'Remote Keyfile' });
 *   ui.api('status', null, true).then(...)
 *
 * Each helper is documented in docs/ next to the component it drives.
 */
window.RemoteKeyfileUI = function (root, cfg) {
  'use strict';
  var $ = function (s) { return root.querySelector(s); };
  var ui = { $: $, root: root };

  // ---------------------------------------------------------------- text
  // Escape everything that goes into innerHTML. Text that needs no markup goes in with textContent instead.
  ui.esc = function (s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; });
  };
  // Sizes in decimal units, as Unraid shows disks: 1.4 TB, 812 MB.
  ui.size = function (b) {
    b = +b || 0;
    var u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'], i = 0;
    while (b >= 1000 && i < u.length - 1) { b /= 1000; i++; }
    return (i && b < 100 ? b.toFixed(1) : Math.round(b)) + ' ' + u[i];
  };
  // "12 min ago (12/4/2026, 3:10:00 PM)" from a Unix time; returns HTML.
  ui.when = function (t) {
    if (!t) return 'never';
    var d = new Date(t * 1000), s = Math.round(Date.now() / 1000 - t), ago;
    if (s < 90) ago = 'just now';
    else if (s < 5400) ago = Math.round(s / 60) + ' min ago';
    else if (s < 129600) ago = Math.round(s / 3600) + ' h ago';
    else ago = Math.round(s / 86400) + ' days ago';
    return ui.esc(ago) + ' <span class="rk-sub">(' + ui.esc(d.toLocaleString()) + ')</span>';
  };
  ui.plural = function (n, one, many) { return n.toLocaleString() + ' ' + (n === 1 ? one : (many || one + 's')); };

  // ---------------------------------------------------------------- backend
  // api(action, data, get): one JSON endpoint. POSTs carry csrf_token (Unraid rejects a POST without it before your
  // PHP runs). Rejects with Error(message) when the reply is {error: "..."} or isn't JSON.
  ui.api = function (action, data, get) {
    var opts = { method: get ? 'GET' : 'POST', credentials: 'same-origin' }, q = new URLSearchParams(data || {});
    q.set('action', action);
    var parse = function (r) {
      return r.json().catch(function () { return { error: 'bad response (' + r.status + ')' }; })
        .then(function (j) { if (j.error) throw new Error(j.error); return j; });
    };
    if (!get) { q.set('csrf_token', cfg.csrf); opts.body = q; return fetch(cfg.url, opts).then(parse); }
    return fetch(cfg.url + '?' + q.toString(), opts).then(parse);
  };

  // ---------------------------------------------------------------- alerts and yes/no questions (SweetAlert 1, built into Unraid)
  ui.alertBox = function (msg) {
    if (window.swal) swal({ title: cfg.title || '', text: msg, type: 'error' }); else window.alert(msg);
  };
  // go() runs on yes. The buttons say the verb and Cancel: "Delete", "Cancel".
  // keys: true only for an action on items in a browse list (files in a browse dialog), where people work through many
  // items from the keyboard: Y or Enter says yes, N or Esc says no, and the buttons say so ("Delete (Y)", "Cancel (N)").
  var confirmOpen = false;
  ui.confirmBox = function (title, msg, okLabel, go, keys) {
    if (!window.swal) { if (window.confirm(msg)) go(); return; }
    confirmOpen = !!keys;
    swal({ title: title, text: msg, type: 'warning', showCancelButton: true,
      confirmButtonText: keys ? okLabel + ' (Y)' : okLabel, cancelButtonText: keys ? 'Cancel (N)' : 'Cancel' },
      function (ok) { confirmOpen = false; if (ok) go(); });
  };
  document.addEventListener('keydown', function (ev) {
    if (!confirmOpen || ev.ctrlKey || ev.metaKey || ev.altKey) return;
    var box = document.querySelector('.sweet-alert.visible, .sweet-alert.showSweetAlert');
    if (!box) { confirmOpen = false; return; }
    var k = ev.key, btn = k === 'y' || k === 'Y' || k === 'Enter' ? box.querySelector('button.confirm')
      : k === 'n' || k === 'N' || k === 'Escape' ? box.querySelector('button.cancel') : null;
    if (k === 'Enter' && document.activeElement && document.activeElement.matches('.sweet-alert button.cancel')) btn = document.activeElement;
    if (!btn) return;
    ev.preventDefault(); ev.stopPropagation(); btn.click();
  }, true);

  // ---------------------------------------------------------------- tooltips
  // Any element with data-tip="text" (or el._tip set in code) gets the page's own tooltip after 150 ms; moving
  // straight to the next one shows it at once. Needs <div class="rk-tipbox" role="tooltip"></div> inside root.
  var tipbox = root.querySelector('.rk-tipbox'), tipTimer = null, tipEl = null, tipRecent = 0;
  function tipText(el) { return el._tip || el.getAttribute('data-tip') || ''; }
  function showTip(el) {
    tipbox.textContent = tipText(el); tipbox.style.display = 'block';
    var r = el.getBoundingClientRect(), w = tipbox.offsetWidth, h = tipbox.offsetHeight;
    tipbox.style.left = Math.min(window.innerWidth - w - 8, Math.max(8, r.left)) + 'px';
    tipbox.style.top = Math.max(8, r.bottom + 6 + h > window.innerHeight ? r.top - h - 6 : r.bottom + 6) + 'px';
  }
  ui.hideTip = function () { clearTimeout(tipTimer); tipTimer = null; tipEl = null; if (tipbox) tipbox.style.display = 'none'; };
  ui.tip = function (el, text) { el._tip = text; el.setAttribute('data-tip', ''); };
  if (tipbox) {
    root.addEventListener('mouseover', function (ev) {
      var el = ev.target.closest && ev.target.closest('[data-tip]');
      if (el === tipEl) return;
      ui.hideTip();
      if (!el || !tipText(el)) return;
      tipEl = el;
      tipTimer = setTimeout(function () { if (tipEl === el) showTip(el); }, Date.now() - tipRecent < 400 ? 0 : 150);
    });
    root.addEventListener('mouseout', function (ev) {
      if (tipEl && !tipEl.contains(ev.relatedTarget)) { if (tipbox.style.display === 'block') tipRecent = Date.now(); ui.hideTip(); }
    });
    window.addEventListener('scroll', ui.hideTip, true);
  }

  // ---------------------------------------------------------------- menus (kebab and right-click)
  // ui.menu(el) wraps a <div class="rk-menu" role="menu"> inside root:
  //   m.item(act, icon, label, off, why, cls)  -> HTML for one item (off: greyed out, with `why` as its tooltip)
  //   m.openAt(anchorEl, html, onPick)          -> under the anchor, right-aligned (a kebab)
  //   m.openPoint(x, y, html, onPick)           -> at the pointer (a right-click)
  // Arrow keys move, Esc or Tab closes, a click outside, a scroll or a resize closes. onPick(act) after it closes.
  ui.menu = function (el) {
    var pick = null, m = { el: el, onClose: null };
    m.item = function (act, icon, label, off, why, cls) {
      var c = ((cls || '') + (off ? ' rk-off' : '')).trim();
      return '<button type="button" role="menuitem" data-act="' + ui.esc(act) + '"' + (c ? ' class="' + c + '"' : '') +
        (off ? ' aria-disabled="true"' : '') + (why ? ' data-tip="' + ui.esc(why) + '"' : '') + '><i class="fa ' + ui.esc(icon) + '"></i>' + ui.esc(label) + '</button>';
    };
    m.isOpen = function () { return el.classList.contains('open'); };
    m.close = function () {
      if (!m.isOpen()) return;
      ui.hideTip(); el.classList.remove('open'); pick = null;
      if (m.onClose) { var f = m.onClose; m.onClose = null; f(); }
    };
    function place(x, y, alignRight) {
      el.classList.add('open');
      var w = el.offsetWidth, h = el.offsetHeight;
      el.style.left = Math.max(4, Math.min(alignRight ? x - w : x, window.innerWidth - w - 4)) + 'px';
      el.style.top = Math.max(4, y + h > window.innerHeight - 4 ? y - h : y) + 'px';
      var first = el.querySelector('button:not(.rk-off):not([disabled])'); if (first) first.focus({ preventScroll: true });
    }
    m.openAt = function (anchor, html, onPick) {
      m.close(); el.innerHTML = html; pick = onPick;
      var r = anchor.getBoundingClientRect(); place(r.right, r.bottom + 2, true);
      if (parseFloat(el.style.top) < r.bottom) el.style.top = Math.max(4, r.top - el.offsetHeight - 2) + 'px';
    };
    m.openPoint = function (x, y, html, onPick) { m.close(); el.innerHTML = html; pick = onPick; place(x, y, false); };
    el.addEventListener('click', function (ev) {
      var b = ev.target.closest('button[data-act]'); if (!b || b.disabled || b.classList.contains('rk-off')) return;
      var f = pick; m.close(); if (f) f(b.getAttribute('data-act'));
    });
    el.addEventListener('contextmenu', function (ev) { ev.preventDefault(); });
    el.addEventListener('keydown', function (ev) {
      var items = Array.prototype.slice.call(el.querySelectorAll('button:not(.rk-off):not([disabled])')), i = items.indexOf(document.activeElement);
      if (ev.key === 'ArrowDown' || ev.key === 'ArrowUp') {
        ev.preventDefault();
        if (items.length) items[(i + (ev.key === 'ArrowDown' ? 1 : items.length - 1)) % items.length].focus();
      } else if (ev.key === 'Escape' || ev.key === 'Tab') { ev.preventDefault(); ev.stopPropagation(); m.close(); }
    });
    // pointerdown, not mousedown: lifting a finger after a long press can send a mousedown that would close it again.
    document.addEventListener('pointerdown', function (ev) { if (!el.contains(ev.target) && !(ev.target.closest && ev.target.closest('.rk-kebab'))) m.close(); }, true);
    window.addEventListener('resize', m.close);
    window.addEventListener('scroll', function (ev) { if (!el.contains(ev.target)) m.close(); }, true);
    window.addEventListener('blur', m.close);
    return m;
  };
  // Touch: press and hold opens a row's menu (iOS sends no contextmenu event). The click that follows is swallowed.
  ui.longPress = function (container, rowSelector, open) {
    var t = null, fired = false, x = 0, y = 0;
    function cancel() { clearTimeout(t); t = null; }
    container.addEventListener('pointerdown', function (ev) {
      if (ev.pointerType !== 'touch') return;
      var row = ev.target.closest(rowSelector); if (!row || ev.target.closest('button, input')) return;
      cancel(); fired = false; x = ev.clientX; y = ev.clientY;
      t = setTimeout(function () { t = null; fired = true; open(row, x, y); }, 550);
    });
    container.addEventListener('pointermove', function (ev) { if (t && Math.abs(ev.clientX - x) + Math.abs(ev.clientY - y) > 12) cancel(); });
    ['pointerup', 'pointercancel'].forEach(function (e) { container.addEventListener(e, cancel); });
    container.addEventListener('click', function (ev) { if (fired) { fired = false; ev.preventDefault(); ev.stopPropagation(); } }, true);
    container.addEventListener('contextmenu', function (ev) { if (t || fired) { cancel(); ev.preventDefault(); ev.stopImmediatePropagation(); } }, true);
  };

  // ---------------------------------------------------------------- settings sections: Apply / Reset
  // A section's fields are [selector, KEY, saved(settings) -> string]. Apply and Reset (#<id>-apply / #<id>-reset)
  // are enabled only while some field differs from what is saved, so undoing a change disables them again.
  // A custom widget writes its value into a hidden input listed here and dispatches 'change' on it.
  //   var s = ui.section({ id: 'rk-log', fields: [['#rk-log-level', 'LOG_LEVEL', function (g) { return g.LOG_LEVEL; }]],
  //                        settings: function () { return state.settings; }, save: function (data) { return ui.api('save-settings', data); },
  //                        draw: function () {...optional: redraw custom widgets from the hidden inputs...}, saved: refresh });
  //   on every status refresh: if (!s.dirty) s.load();   (a refresh never overwrites what someone is changing)
  ui.section = function (o) {
    var s = { dirty: false }, apply = $('#' + o.id + '-apply'), reset = $('#' + o.id + '-reset');
    function differs() { var g = o.settings() || {}; return o.fields.some(function (x) { return $(x[0]).value !== x[2](g); }); }
    s.buttons = function () { s.dirty = differs(); apply.disabled = reset.disabled = !s.dirty; };
    s.load = function () {
      var g = o.settings() || {};
      o.fields.forEach(function (x) { $(x[0]).value = x[2](g); });
      if (o.draw) o.draw();
      s.buttons();
    };
    o.fields.forEach(function (x) {
      var el = $(x[0]);
      el.addEventListener('change', s.buttons);
      if (el.tagName === 'INPUT' && el.type !== 'hidden') el.addEventListener('input', s.buttons);
    });
    reset.onclick = s.load;
    apply.onclick = function () {
      var data = {}; o.fields.forEach(function (x) { data[x[1]] = $(x[0]).value; });
      apply.disabled = true;
      o.save(data).then(function () {
        var g = o.settings(); if (g) o.fields.forEach(function (x) { g[x[1]] = data[x[1]]; });   // the fields match what is saved now
        s.buttons(); if (o.saved) return o.saved();
      }).catch(function (e) { s.buttons(); ui.alertBox(e.message); });
    };
    return s;
  };

  // ---------------------------------------------------------------- editor forms
  // Save is disabled until something differs from how the form opened (undoing a change disables it again).
  //   var d = ui.dirtyForm(form, saveBtn, function () { return JSON.stringify(collect()); });
  //   after filling the form: d.reset();   a new item: d.always(true) (its Save is always on)
  ui.dirtyForm = function (form, saveBtn, key) {
    var start = '', always = false, d = {};
    d.check = function () { var same = !always && key() === start; saveBtn.disabled = same; saveBtn.title = same ? 'No changes to save' : ''; };
    d.reset = function () { start = key(); d.check(); };
    d.always = function (on) { always = on; d.check(); };
    form.addEventListener('input', d.check);
    form.addEventListener('change', d.check);
    if (window.jQuery) jQuery(form).on('change', 'input', d.check);   // Unraid's folder picker fires jQuery change only
    return d;
  };
  // Errors go in red under the field (inside its <dd>, above the help text); changing the field clears them.
  ui.clearFieldErrs = function (scope) {
    (scope || root).querySelectorAll('.rk-ferr').forEach(function (x) { x.remove(); });
    (scope || root).querySelectorAll('.rk-invalid').forEach(function (x) { x.classList.remove('rk-invalid'); });
  };
  ui.fieldErr = function (el, msg) {
    var dd = el.closest('dd'), adv = el.closest('details');
    if (adv) adv.open = true;
    ui.clearFieldErrs(dd);
    el.classList.add('rk-invalid');
    var s = document.createElement('span'); s.className = 'rk-ferr'; s.setAttribute('role', 'alert'); s.textContent = msg;
    dd.insertBefore(s, dd.querySelector(':scope > .rk-help'));
    el.scrollIntoView({ behavior: 'smooth', block: 'center' }); el.focus({ preventScroll: true });
  };
  ui.watchFieldErrs = function (form) {
    ['input', 'change'].forEach(function (t) {
      form.addEventListener(t, function (ev) { var dd = ev.target.closest && ev.target.closest('dd'); if (dd) ui.clearFieldErrs(dd); });
    });
    // An empty number box means 0: filled in when the cursor leaves it.
    form.addEventListener('focusout', function (ev) {
      var el = ev.target;
      if (el.matches && el.matches('input[type=number]') && el.value.trim() === '' && !el.disabled) { el.value = '0'; el.dispatchEvent(new Event('input', { bubbles: true })); }
    });
  };
  // "Use the global ..." checkbox: while ticked, the fields show the global value, greyed out (disabled).
  ui.useGlobal = function (checkbox, fields, showGlobal) {
    function sync() {
      var on = checkbox.checked;
      if (on && showGlobal) showGlobal();
      fields().forEach(function (f) { f.disabled = on; });
    }
    checkbox.addEventListener('change', sync);
    return sync;
  };

  // ---------------------------------------------------------------- a heading that folds a block away
  ui.collapsible = function (head, body, storageKey, openByDefault) {
    function show(on) {
      body.hidden = !on; head.setAttribute('aria-expanded', on ? 'true' : 'false');
      try { localStorage.setItem(storageKey, on ? '1' : '0'); } catch (e) {}
    }
    head.onclick = function () { show(body.hidden); };
    head.onkeydown = function (ev) { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); show(body.hidden); } };
    var v = null; try { v = localStorage.getItem(storageKey); } catch (e) {}
    show(v === null ? !!openByDefault : v === '1');
    return show;
  };

  // ---------------------------------------------------------------- drag to reorder cards
  // Cards (.rk-card[data-id]) in `list` move by their .rk-grip, with a mouse or a finger, or focus the grip and press
  // Up or Down. Always move the NEIGHBOUR in the DOM, never the dragged card: taking the card out of the page ends the
  // pointer capture (the drag stops) and loses keyboard focus. save(ids) gets the new order.
  ui.reorder = function (list, save, enabled) {
    function cards() { return Array.prototype.slice.call(list.querySelectorAll(':scope > .rk-card')); }
    function ids() { return cards().map(function (c) { return c.getAttribute('data-id'); }); }
    list.addEventListener('pointerdown', function (ev) {
      var grip = ev.target.closest('.rk-grip'); if (!grip || ev.button > 0 || (enabled && !enabled())) return;
      ev.preventDefault();
      var card = grip.closest('.rk-card'), before = ids(), startY = ev.clientY, id = ev.pointerId;
      var gap = parseFloat(getComputedStyle(card).marginBottom) || 0;
      grip.setPointerCapture(id); card.classList.add('rk-dragging');
      function move(e) {
        if (e.pointerId !== id) return;
        card.style.transform = 'translateY(' + (e.clientY - startY) + 'px)';
        var r = card.getBoundingClientRect(), mid = r.top + r.height / 2, next = card.nextElementSibling, prev = card.previousElementSibling;
        if (next && next.classList.contains('rk-card')) {
          var nr = next.getBoundingClientRect();
          if (mid > nr.top + nr.height / 2) { list.insertBefore(next, card); startY += nr.height + gap; }
        }
        if (prev && prev.classList.contains('rk-card')) {
          var pr = prev.getBoundingClientRect();
          if (mid < pr.top + pr.height / 2) { list.insertBefore(prev, card.nextSibling); startY -= pr.height + gap; }
        }
        card.style.transform = 'translateY(' + (e.clientY - startY) + 'px)';
      }
      function up(e) {
        if (e.pointerId !== id) return;
        grip.removeEventListener('pointermove', move); grip.removeEventListener('pointerup', up); grip.removeEventListener('pointercancel', up);
        card.classList.remove('rk-dragging'); card.style.transform = '';
        if (ids().join() !== before.join()) save(ids());
      }
      grip.addEventListener('pointermove', move); grip.addEventListener('pointerup', up); grip.addEventListener('pointercancel', up);
    });
    list.addEventListener('keydown', function (ev) {
      var grip = ev.target.closest('.rk-grip'); if (!grip || (ev.key !== 'ArrowUp' && ev.key !== 'ArrowDown') || (enabled && !enabled())) return;
      ev.preventDefault();
      var card = grip.closest('.rk-card'), other = ev.key === 'ArrowUp' ? card.previousElementSibling : card.nextElementSibling;
      if (!other || !other.classList.contains('rk-card')) return;
      if (ev.key === 'ArrowUp') list.insertBefore(other, card.nextSibling); else list.insertBefore(other, card);
      grip.scrollIntoView({ block: 'nearest' }); save(ids());
    });
  };

  // ---------------------------------------------------------------- status bar (HTML)
  // pct 0-100; mark: a threshold line at that percent; cls: '' | 'rk-near' | 'rk-over'.
  ui.bar = function (pct, mark, cls) {
    pct = Math.max(0, Math.min(100, pct));
    return '<div class="rk-bar"><div class="' + (cls || '') + '" style="width:' + pct.toFixed(1) + '%"></div>' +
      (mark != null ? '<span style="left:calc(' + Math.min(100, mark).toFixed(1) + '% - 1px)"></span>' : '') + '</div>';
  };

  return ui;
};
