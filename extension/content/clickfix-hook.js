// Runs in the page's own world, only while the opt-in page guard is on. It
// notices when the page itself puts text on the clipboard and tells
// clickfix-guard.js over a private MessagePort. Every call goes through to the
// browser unchanged: this never blocks, changes or reads back the clipboard.
//
// Both scripts start before any of the page's own code, so the page never sees
// the port being handed over and has nothing it can listen to afterwards. The
// wrappers print like the browser's own functions, and nothing is left on
// `window`. Every built-in used after start is saved first and called with
// Reflect.apply, so a page can't switch off the hook by replacing String,
// String.prototype.slice and the like.

(() => {
  const OFFER = "catphish-guard-port", ASK = "catphish-guard-ask";
  const LIMIT = 4000;
  const { apply } = Reflect;
  const { defineProperty, getOwnPropertyDescriptor } = Object;
  const getter = (proto, name) => getOwnPropertyDescriptor(proto, name)?.get;
  const call = (fn, self, ...args) => apply(fn, self, args);
  const Str = String, Box = Proxy, Channel = MessageChannel, Message = MessageEvent;
  const slice = String.prototype.slice, lower = String.prototype.toLowerCase;
  const post = MessagePort.prototype.postMessage;
  const dispatch = EventTarget.prototype.dispatchEvent;
  const listen = EventTarget.prototype.addEventListener;
  const unlisten = EventTarget.prototype.removeEventListener;
  const Prom = Promise, resolve = Promise.resolve, then = Promise.prototype.then;
  const includes = Array.prototype.includes;
  const blobText = Blob.prototype.text;
  const getType = globalThis.ClipboardItem?.prototype.getType;
  const itemTypes = globalThis.ClipboardItem && getter(ClipboardItem.prototype, "types");
  const getSelection = Document.prototype.getSelection;
  const selectionText = Selection.prototype.toString;
  const activeElement = getter(Document.prototype, "activeElement");
  const fields = [HTMLTextAreaElement.prototype, HTMLInputElement.prototype].map(proto => ({
    proto, value: getter(proto, "value"), start: getter(proto, "selectionStart"), end: getter(proto, "selectionEnd"),
  }));
  const isProto = Object.prototype.isPrototypeOf;
  const mapHas = WeakMap.prototype.has, mapGet = WeakMap.prototype.get, mapSet = WeakMap.prototype.set;
  const setHas = WeakSet.prototype.has, setAdd = WeakSet.prototype.add;
  const doc = document;
  let port = null;

  // Hands a port to clickfix-guard.js. It takes it by cancelling the event, so
  // a port it didn't take is never used.
  const offer = () => {
    const channel = new Channel();
    const event = new Message(OFFER, { ports: [channel.port2], cancelable: true });
    if (call(dispatch, doc, event)) return false;
    port = channel.port1;
    return true;
  };
  const asked = () => {
    if (offer()) call(unlisten, doc, ASK, asked, true);
  };
  // If the guard script started first, it is already waiting. If not, it asks
  // when it starts, still before the page's code.
  if (!offer()) call(listen, doc, ASK, asked, true);

  const text = value => {
    try {
      return typeof value === "string" ? value : Str(value ?? "");
    } catch {
      return "";
    }
  };
  const report = value => {
    const copied = text(value);
    if (!copied || !port) return;
    try {
      call(post, port, call(slice, copied, 0, LIMIT));
    } catch {
      // Never get in the page's way.
    }
  };

  // What a copy in a text field or a selection copies.
  const selected = self => {
    const field = activeElement && call(activeElement, self);
    // A plain loop: a page can replace the array iterator.
    for (let i = 0; i < fields.length; i++) {
      const { proto, value, start, end } = fields[i];
      if (!field || !call(isProto, proto, field)) continue;
      try {
        const all = call(value, field);
        const from = call(start, field), to = call(end, field);
        return (typeof from === "number" && call(slice, all, from, to)) || all;
      } catch {
        return "";   // an input type without a selection
      }
    }
    return text(call(selectionText, call(getSelection, self)));
  };

  // Our wrappers print as the functions they wrap.
  const sources = new WeakMap();
  const disguise = win => {
    try {
      const proto = win.Function.prototype;
      const original = proto.toString;
      if (call(mapHas, sources, original)) return;
      const toString = new Box(original, {
        apply: (target, self, args) =>
          apply(target, call(mapHas, sources, self) ? call(mapGet, sources, self) : self, args),
      });
      call(mapSet, sources, toString, original);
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
      call(mapSet, sources, wrapper, original);
      owner[name] = wrapper;
    } catch {
      // A frozen or odd object: leave it alone.
    }
  };

  const installed = new WeakSet();
  function install(win) {
    try {
      if (!win || call(setHas, installed, win)) return;
      call(setAdd, installed, win);
      void win.document;   // throws for another site's frame, which has its own copy
    } catch {
      return;
    }
    disguise(win);

    if (win.Clipboard) {
      wrap(win.Clipboard.prototype, "writeText", (self, args) => report(args[0]));
      wrap(win.Clipboard.prototype, "write", (self, args) => {
        const item = args[0]?.[0];
        if (!item || !getType || !call(includes, call(itemTypes, item), "text/plain")) return;
        const blob = call(then, call(resolve, Prom, call(getType, item, "text/plain")), b => call(blobText, b));
        call(then, blob, report, () => {});
      });
    }

    wrap(win.Document?.prototype, "execCommand", (self, args) => {
      if (call(lower, text(args[0])) === "copy") report(selected(self));
    });

    // Text put on a DataTransfer. Copy handlers do this; so does dragging,
    // which the guard's own checks keep apart. Any frame's DataTransfer
    // counts, so a hidden frame's copy of setData is no way around it.
    wrap(win.DataTransfer?.prototype, "setData", (self, args) => {
      const format = call(lower, text(args[0]));
      if (format === "text" || format === "text/plain") report(args[1]);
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
          call(mapSet, sources, get, desc.get);
          defineProperty(proto, prop, { ...desc, get });
        } catch {
          // Leave this one alone.
        }
      }
    }
  }

  install(window);
})();
