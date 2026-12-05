// HardlineOS sign-in: passkeys (decisions 540-549). The page's form carries
// the options in data-options; this asks the browser for the passkey and
// posts its answer in the hidden "credential" field. Nothing is fetched.
(function () {
  "use strict";
  var form = document.getElementById("passkey-form");
  if (!form) return;
  var out = document.getElementById("passkey-credential");
  var errBox = document.getElementById("passkey-error");

  function b64ToBuf(s) {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    var bin = atob(s);
    var buf = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
    return buf.buffer;
  }
  function bufToB64(buf) {
    var bytes = new Uint8Array(buf);
    var bin = "";
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function show(msg) {
    errBox.textContent = msg;
    errBox.hidden = false;
  }

  // auto: opened without a tap (after the passkey button's page load).
  // Browsers that want a tap (Safari) refuse that with NotAllowedError:
  // then the button just waits, with no error shown.
  function start(ev, auto) {
    if (out.value) return; // the answer is in: post it
    if (ev) ev.preventDefault();
    if (!window.PublicKeyCredential || !navigator.credentials) {
      show("This browser can't use passkeys here.");
      return;
    }
    var opts;
    try {
      opts = JSON.parse(form.getAttribute("data-options"));
    } catch (e) {
      show("Reload the page and try again.");
      return;
    }
    var create = form.getAttribute("data-mode") === "create";
    opts.challenge = b64ToBuf(opts.challenge);
    if (create) {
      opts.user.id = b64ToBuf(opts.user.id);
      (opts.excludeCredentials || []).forEach(function (c) { c.id = b64ToBuf(c.id); });
    } else {
      (opts.allowCredentials || []).forEach(function (c) { c.id = b64ToBuf(c.id); });
    }
    var p = create ? navigator.credentials.create({ publicKey: opts }) : navigator.credentials.get({ publicKey: opts });
    p.then(function (cred) {
      var r = cred.response;
      var resp = { clientDataJSON: bufToB64(r.clientDataJSON) };
      if (create) {
        resp.attestationObject = bufToB64(r.attestationObject);
        resp.transports = r.getTransports ? r.getTransports() : [];
      } else {
        resp.authenticatorData = bufToB64(r.authenticatorData);
        resp.signature = bufToB64(r.signature);
        if (r.userHandle) resp.userHandle = bufToB64(r.userHandle);
      }
      out.value = JSON.stringify({
        id: cred.id,
        rawId: bufToB64(cred.rawId),
        type: cred.type,
        authenticatorAttachment: cred.authenticatorAttachment || undefined,
        clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
        response: resp,
      });
      form.submit();
    }, function (e) {
      if (auto && e && e.name === "NotAllowedError") return;
      if (e && e.name === "InvalidStateError") show("This passkey is already registered.");
      else if (e && e.name === "NotAllowedError") show("The passkey request was cancelled or timed out. Try again.");
      else show("The passkey didn't work here. Try again, or use another way to sign in.");
    });
  }
  form.addEventListener("submit", function (ev) { start(ev, false); });
  // Started with the passkey button: open the prompt at once (the button
  // stays for browsers that want another tap).
  if (form.getAttribute("data-autostart") === "1") start(null, true);
})();
