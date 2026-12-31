// validate.js - FRONT-END validation using the SAME regex the server uses.
//
// It fetches the canonical rules from /rules (exported by PHP's Validator::rules()), so the browser
// and the server can never drift apart. This is for fast feedback only - the server re-checks every
// field and is the real authority, because anyone can bypass this with curl or Postman.
(async function () {
  let rules = {};
  try {
    rules = await (await fetch("/rules")).json();
  } catch (e) {
    return; // server unreachable: let the server-side validation do its job
  }
  function fieldError(input) {
    const name = input.getAttribute("data-rule");
    const rule = rules[name];
    if (!rule) return "";
    // same anchored pattern string as the back end
    return new RegExp(rule.pattern).test(input.value) ? "" : rule.message;
  }
  document.querySelectorAll("form").forEach(function (form) {
    form.addEventListener("submit", function (ev) {
      let bad = false;
      form.querySelectorAll("input[data-rule]").forEach(function (input) {
        const msg = fieldError(input);
        let span = input.parentElement.querySelector(".js-err");
        if (msg) {
          bad = true;
          if (!span) {
            span = document.createElement("span");
            span.className = "err js-err";
            input.parentElement.appendChild(span);
          }
          span.textContent = msg;
        } else if (span) {
          span.remove();
        }
      });
      if (bad) ev.preventDefault(); // block the obviously-bad submit; server still re-checks the rest
    });
  });
})();
