// Runs in the page's own world, only while the opt-in page guard is on. It
// notices when the page itself puts text on the clipboard and tells
// clickfix-guard.js in the extension's world. Every call goes through to the
// browser unchanged: this never blocks, changes or reads back the clipboard.

(() => {
  const EVENT = "catphish-clickfix-copy";
  const MARK = "__catphishClickFixHook";
  const LIMIT = 4000;
  const doc = document;

  const report = text => {
    if (typeof text !== "string" || !text) return;
    try {
      doc.dispatchEvent(new CustomEvent(EVENT, { detail: text.slice(0, LIMIT) }));
    } catch {
      // Never get in the page's way.
    }
  };

  // Calls `before` with the call's target and arguments, then the original.
  const wrap = (owner, name, before) => {
    try {
      const original = owner?.[name];
      if (typeof original !== "function") return;
      owner[name] = new Proxy(original, {
        apply(target, self, args) {
          try { before(self, args); } catch { /* the page's call still runs */ }
          return Reflect.apply(target, self, args);
        },
      });
    } catch {
      // A frozen or odd object: leave it alone.
    }
  };

  function install(win) {
    try {
      if (!win || Object.prototype.hasOwnProperty.call(win, MARK)) return;
      Object.defineProperty(win, MARK, { value: true });
    } catch {
      return;   // Another site's frame: its own copy of this script covers it.
    }

    if (win.Clipboard) {
      wrap(win.Clipboard.prototype, "writeText", (self, [text]) => report(String(text ?? "")));
      wrap(win.Clipboard.prototype, "write", (self, [items]) => {
        const item = items?.[0];
        if (!item?.types?.includes?.("text/plain")) return;
        Promise.resolve(item.getType("text/plain")).then(blob => blob.text()).then(report, () => {});
      });
    }

    wrap(win.Document?.prototype, "execCommand", (self, [command]) => {
      if (String(command).toLowerCase() !== "copy") return;
      const field = self.activeElement;
      if (field && typeof field.value === "string" && typeof field.selectionStart === "number") {
        report(field.value.slice(field.selectionStart, field.selectionEnd) || field.value);
      } else {
        report(String(self.getSelection?.() ?? ""));
      }
    });

    // "copy" and "cut" handlers that call clipboardData.setData.
    const clipboards = new WeakSet();
    const remember = event => {
      if (event.clipboardData) clipboards.add(event.clipboardData);
    };
    try {
      win.addEventListener("copy", remember, true);
      win.addEventListener("cut", remember, true);
    } catch {
      // No events on this window.
    }
    wrap(win.DataTransfer?.prototype, "setData", (self, [format, text]) => {
      if (clipboards.has(self) && /^text(\/plain)?$/i.test(String(format))) report(String(text ?? ""));
    });

    // A frame made by the page can be used before the browser adds this script
    // to it, so cover it the first time the page reaches into it.
    for (const name of ["HTMLIFrameElement", "HTMLFrameElement", "HTMLObjectElement"]) {
      const proto = win[name]?.prototype;
      for (const prop of ["contentWindow", "contentDocument"]) {
        try {
          const desc = Object.getOwnPropertyDescriptor(proto, prop);
          if (!desc?.get || !desc.configurable) continue;
          const get = desc.get;
          Object.defineProperty(proto, prop, {
            ...desc,
            get: new Proxy(get, {
              apply(target, self, args) {
                const value = Reflect.apply(target, self, args);
                try { install(prop === "contentWindow" ? value : value?.defaultView); } catch { /* cross-site */ }
                return value;
              },
            }),
          });
        } catch {
          // Leave this one alone.
        }
      }
    }
  }

  install(window);
})();
