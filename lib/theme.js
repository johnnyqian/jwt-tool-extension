/* JWT Studio - theme handling (load in <head> to avoid flash) */
(function () {
  'use strict';
  var KEY = 'jwt-theme';
  var root = document.documentElement;

  function current() {
    return root.getAttribute('data-theme') || 'dark';
  }

  function themeLabel(theme) {
    var key = theme === 'light' ? 'theme.switchToDark' : 'theme.switchToLight';
    if (window.I18N && window.I18N.t) return window.I18N.t(key);
    return theme === 'light' ? 'Switch to dark theme' : 'Switch to light theme';
  }

  function apply(theme) {
    root.setAttribute('data-theme', theme);
    var btns = document.querySelectorAll('[data-theme-toggle]');
    for (var i = 0; i < btns.length; i++) {
      var label = themeLabel(theme);
      btns[i].setAttribute('aria-label', label);
      btns[i].setAttribute('title', label);
    }
  }

  function toggle() {
    var next = current() === 'light' ? 'dark' : 'light';
    apply(next);
    try { localStorage.setItem(KEY, next); } catch (e) { /* ignore */ }
    return next;
  }

  // Resolve initial theme: saved value -> OS preference -> dark.
  var saved = null;
  try { saved = localStorage.getItem(KEY); } catch (e) { /* ignore */ }
  var initial = saved;
  if (initial !== 'light' && initial !== 'dark') {
    initial = (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) ? 'light' : 'dark';
  }
  apply(initial);

  window.JWTTheme = { toggle: toggle, current: current, apply: apply };

  document.addEventListener('DOMContentLoaded', function () {
    apply(current());
    var btns = document.querySelectorAll('[data-theme-toggle]');
    for (var i = 0; i < btns.length; i++) {
      btns[i].addEventListener('click', toggle);
    }
  });

  document.addEventListener('jwt-lang-change', function () {
    apply(current());
  });
})();