/* JWT Studio - theme handling (load in <head> to avoid flash) */
(function () {
  'use strict';
  var KEY = 'jwt-theme';
  var root = document.documentElement;

  function current() {
    return root.getAttribute('data-theme') || 'dark';
  }

  function apply(theme) {
    root.setAttribute('data-theme', theme);
    var btns = document.querySelectorAll('[data-theme-toggle]');
    for (var i = 0; i < btns.length; i++) {
      btns[i].setAttribute('aria-label', theme === 'light' ? 'Switch to dark theme' : 'Switch to light theme');
      btns[i].setAttribute('title', theme === 'light' ? 'Switch to dark theme' : 'Switch to light theme');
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
})();