// A hint under a new password: how much longer it needs to be, and how easy
// it would be to guess. Only a hint: the site decides what it takes.
(function () {
  'use strict';
  var COMMON = /^(?:passw(?:o|0)rd|qwerty|qwertz|azerty|letmein|welcome|iloveyou|admin|login|abc123|monkey|dragon|football|baseball|sunshine|princess|starwars|trustno1|whatever|chatroom|wchat)/;
  function kinds(p) {
    var n = 0;
    if (/[a-z]/.test(p)) n += 1;
    if (/[A-Z]/.test(p)) n += 1;
    if (/[0-9]/.test(p)) n += 1;
    if (/[^a-zA-Z0-9]/.test(p)) n += 1;
    return n;
  }
  // Runs of the same character, or of the keyboard's or the alphabet's
  // order (`aaaa`, `1234`, `abcd`), take little guessing.
  function plain(p) {
    var lower = p.toLowerCase();
    if (new Set(lower).size <= 3) return true;
    if (COMMON.test(lower.replace(/[^a-z0-9]/g, ''))) return true;
    var steps = 0;
    for (var i = 1; i < lower.length; i += 1) {
      var d = lower.charCodeAt(i) - lower.charCodeAt(i - 1);
      if (d === 1 || d === -1 || d === 0) steps += 1;
    }
    return steps >= lower.length - 2;
  }
  function judge(p, min) {
    var n = Array.from(p).length;
    if (n === 0) return ['', 'At least ' + min + ' characters. A few words in a row are easy to remember and hard to guess.'];
    if (n < min) {
      var left = min - n;
      return ['weak', left === 1 ? '1 more character to go.' : left + ' more characters to go.'];
    }
    if (plain(p)) return ['weak', 'Easy to guess. Try a longer one, or a few words.'];
    var k = kinds(p);
    if (n >= 16 || (n >= 12 && k >= 2) || (n >= 10 && k >= 3)) return ['strong', 'Strong.'];
    return ['fair', 'Fair. A few more characters make it much harder to guess.'];
  }
  var inputs = document.querySelectorAll('input[data-strength]');
  for (var i = 0; i < inputs.length; i += 1) {
    (function (input) {
      var out = document.getElementById(input.getAttribute('data-strength'));
      if (!out) return;
      var min = Number(input.getAttribute('minlength')) || 8;
      function draw() {
        var j = judge(input.value, min);
        out.className = 'strength' + (j[0] ? ' ' + j[0] : '');
        out.textContent = j[1];
      }
      input.addEventListener('input', draw);
      draw();
    })(inputs[i]);
  }
})();
