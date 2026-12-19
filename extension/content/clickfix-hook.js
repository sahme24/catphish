// Runs in the page's own world, only while the opt-in page guard is on. It
// notices when the page itself puts text on the clipboard and tells
// clickfix-guard.js over a private MessagePort. Every call goes through to the
// browser unchanged: this never blocks, changes or reads back the clipboard.
//
// Both scripts start before any of the page's own code, so the page never sees
// the port being handed over and has nothing it can listen to afterwards. The
// wrappers print like the browser's own functions, and nothing is left on
// `window`.

(() => {
  const OFFER = "catphish-guard-port", ASK = "catphish-guard-ask";
  const LIMIT = 4000;
  // Kept now, so a page that replaces them later can't reach the channel.
  const { apply } = Reflect;
  const { defineProperty, getOwnPropertyDescriptor } = Object;
  const post = MessagePort.prototype.postMessage;
  const dispatch = EventTarget.prototype.dispatchEvent;
  const listen = EventTarget.prototype.addEventListener;
  const unlisten = EventTarget.prototype.removeEventListener;
  const Channel = MessageChannel, Message = MessageEvent, Box = Proxy;
  const doc = document;
  let port = null;

  // Hands a port to clickfix-guard.js. It takes it by cancelling the event, so
  // a port it didn't take is never used.
  const offer = () => {
    const channel = new Channel();
    const event = new Message(OFFER, { ports: [channel.port2], cancelable: true });
    if (apply(dispatch, doc, [event])) return false;
    port = channel.port1;
    return true;
  };
  const asked = () => {
    if (offer()) apply(unlisten, doc, [ASK, asked, true]);
  };
  // If the guard script started first, it is already waiting. If not, it asks
  // when it starts, still before the page's code.
  if (!offer()) apply(listen, doc, [ASK, asked, true]);

  const report = text => {
    if (typeof text !== "string" || !text || !port) return;
    try {
      apply(post, port, [text.slice(0, LIMIT)]);
    } catch {
      // Never get in the page's way.
    }
  };

  // Our wrappers print as the functions they wrap.
  const sources = new WeakMap();
  const disguise = (win) => {
    try {
      const proto = win.Function.prototype;
      const original = proto.toString;
      if (sources.has(original)) return;
      const toString = new Box(original, {
        apply: (target, self, args) => apply(target, sources.has(self) ? sources.get(self) : self, args),
      });
      sources.set(toString, original);
      proto.toString = toString;
    } catch {
      // Leave it alone.
    }
  };

  // Calls `before` with the call's target and arguments, then the original.
  const wrap = (owner, name, before) => {
    try {
      const original = owner?.[name];
      if (typeof original !== "function") return;
      const wrapper = new Box(original, {
        apply(target, self, args) {
          try { before(self, args); } catch { /* the page's call still runs */ }
          return apply(target, self, args);
        },
      });
      sources.set(wrapper, original);
      owner[name] = wrapper;
    } catch {
      // A frozen or odd object: leave it alone.
    }
  };

  const installed = new WeakSet();
  function install(win) {
    try {
      if (!win || installed.has(win)) return;
      installed.add(win);
      void win.document;   // throws for another site's frame, which has its own copy
    } catch {
      return;
    }
    disguise(win);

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
      apply(listen, win, ["copy", remember, true]);
      apply(listen, win, ["cut", remember, true]);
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
          const desc = getOwnPropertyDescriptor(proto, prop);
          if (!desc?.get || !desc.configurable) continue;
          const get = new Box(desc.get, {
            apply(target, self, args) {
              const value = apply(target, self, args);
              try { install(prop === "contentWindow" ? value : value?.defaultView); } catch { /* cross-site */ }
              return value;
            },
          });
          sources.set(get, desc.get);
          defineProperty(proto, prop, { ...desc, get });
        } catch {
          // Leave this one alone.
        }
      }
    }
  }

  install(window);
})();
