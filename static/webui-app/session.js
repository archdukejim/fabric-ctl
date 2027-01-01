/* fabric-ctl's console sends this one script (decision 2.1.8.71, manual 1.8.2.2): the session's end on the page.
   Without it every page works the same by a meta refresh and a timed stylesheet, inside <noscript>.
   With it: the warning shows a minute before the end and counts down; "Stay signed in" asks the server without
   loading the page again, so what is typed in a form stays; at the end the browser leaves the page.
   It reads only the banner's data attributes, and talks only to this console (POST /session/keep). */
(function () {
  "use strict";
  var box = document.querySelector(".session-warn[data-left]");
  if (!box) { return; }
  function num(name) { return Math.max(0, parseInt(box.getAttribute(name), 10) || 0); }
  var idle = num("data-idle"), warn = num("data-warn-for"), ended = box.getAttribute("data-ended") || "/login";
  var drawn = Date.now();
  var hard = drawn + num("data-to-max") * 1000;          /* the longest life: nothing puts it off */
  var end = drawn + num("data-left") * 1000;
  var texts = box.querySelectorAll("[data-by]"), counts = box.querySelectorAll(".session-count");
  var bar = box.querySelector(".session-left"), form = box.querySelector("form"), asking = false;

  function show(left) {
    var by = end >= hard ? "max" : "idle", i;
    for (i = 0; i < texts.length; i++) { texts[i].hidden = texts[i].getAttribute("data-by") !== by; }
    for (i = 0; i < counts.length; i++) { counts[i].textContent = left === 1 ? "1 second" : left + " seconds"; }
    if (bar) { bar.style.transform = "scaleX(" + Math.min(1, left / Math.max(1, warn)) + ")"; }
  }
  function tick() {
    var left = Math.ceil((end - Date.now()) / 1000);
    if (left <= 0) { window.location.assign(ended); return; }
    if (left <= warn) { box.classList.add("session-on"); show(left); } else { box.classList.remove("session-on"); }
  }
  function keep(event) {
    event.preventDefault();
    if (asking) { return; }
    asking = true;
    var body = new URLSearchParams(new FormData(form));
    body.set("quiet", "1");
    fetch(form.action, { method: "POST", body: body, credentials: "same-origin", redirect: "manual",
                         headers: { "Content-Type": "application/x-www-form-urlencoded" } })
      .then(function (res) {
        asking = false;
        if (res.status !== 204) { window.location.assign(ended); return; }   /* the session has ended already */
        end = Math.min(Date.now() + idle * 1000, hard);
        tick();
      })
      .catch(function () { asking = false; form.submit(); });                 /* no answer: the plain form */
  }
  box.classList.add("session-scripted");
  if (form) { form.addEventListener("submit", keep); }
  window.setInterval(tick, 1000);
  document.addEventListener("visibilitychange", tick);
  tick();
})();
