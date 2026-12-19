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
  // Enough to see past padding; the guard treats anything longer as hiding.
  const LIMIT = 200001;
  const { apply } = Reflect;
  const { defineProperty, getOwnPropertyDescriptor } = Object;
  const getter = (proto, name) => getOwnPropertyDescriptor(proto, name)?.get;
  const call = (fn, self, ...args) => apply(fn, self, args);
  const Str = String, Box = Proxy, Channel = MessageChannel, Message = MessageEvent;
  const ITERATOR = Symbol.iterator;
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
  const clipboardData = getter(ClipboardEvent.prototype, "clipboardData");
  // A window's own "length" (a page may replace it), and its frames by index,
  // which a page can't.
  const lengthOf = getter(window, "length");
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
  // The browser's own string conversion, done once. null when it throws, so
  // the original call throws as it would have.
  const once = value => {
    if (typeof value === "string") return value;
    try {
      return Str(value);
    } catch {
      return null;
    }
  };

  // A list read once through the page's iterator, handed on with an iterator
  // of our own so the browser can't be shown a different list.
  const listOnce = value => {
    const out = [];
    try {
      for (const item of value) {
        if (out.length >= 100) break;
        defineProperty(out, out.length, { value: item, writable: true, enumerable: true, configurable: true });
      }
    } catch {
      return null;   // the original then fails as it would have
    }
    defineProperty(out, ITERATOR, { value: () => {
      let i = 0;
      return { next: () => (i < out.length ? { value: out[i++], done: false } : { value: undefined, done: true }) };
    } });
    return out;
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
  // `before` may change the arguments (to pass on what it read, so the page
  // can't hand the browser something else) and may return a function to call
  // after the original.
  const wrap = (owner, name, before) => {
    try {
      const original = owner?.[name];
      if (typeof original !== "function") return;
      const wrapper = new Box(original, {
        apply(target, self, args) {
          let after;
          try { after = before(self, args); } catch { /* the page's call still runs */ }
          const result = apply(target, self, args);
          if (typeof after === "function") {
            try { after(result); } catch { /* nothing to undo */ }
          }
          return result;
        },
      });
      call(mapSet, sources, wrapper, original);
      owner[name] = wrapper;
    } catch {
      // A frozen or odd object: leave it alone.
    }
  };

  const installed = new WeakSet();
  const live = new WeakSet();   // the DataTransfers of real copies, and their item lists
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
      // Read once and hand the browser that same string: an object whose
      // toString answers differently the second time gets nowhere.
      wrap(win.Clipboard.prototype, "writeText", (self, args) => {
        if (args.length < 1) return;
        const copied = once(args[0]);
        if (copied === null) return;
        args[0] = copied;
        report(copied);
      });
      wrap(win.Clipboard.prototype, "write", (self, args) => {
        if (args.length < 1) return;
        const items = listOnce(args[0]);
        args[0] = items;   // the browser reads this list, not the page's
        for (let i = 0; items && i < items.length; i++) {
          const item = items[i];
          try {
            if (!getType || !call(includes, call(itemTypes, item), "text/plain")) continue;
          } catch {
            continue;
          }
          const blob = call(then, call(resolve, Prom, call(getType, item, "text/plain")), b => call(blobText, b));
          call(then, blob, report, () => {});
        }
      });
    }

    // A window the page opens (a blank popup, say) gets the hook too, and
    // reports here, so copying from it is no way around it.
    wrap(win, "open", () => opened => {
      try { install(opened); } catch { /* another site */ }
    });

    // Before and after: the page's own copy handler can change the selection.
    wrap(win.Document?.prototype, "execCommand", (self, args) => {
      if (args.length < 1) return;
      const command = once(args[0]);
      if (command === null) return;
      args[0] = command;
      if (call(lower, command) !== "copy") return;
      report(selected(self));
      return () => report(selected(self));
    });

    // Text put on the clipboard by a copy handler. Only the DataTransfer of a
    // real copy or cut (one the browser fired) counts, so a page can't flood
    // the guard with made-up ones on load. This listener is added before any
    // of the page's code, so it runs first. Any frame's setData or items.add
    // counts, so a hidden frame's copy of them is no way around it.
    const real = event => {
      try {
        if (!event.isTrusted) return;
        const data = call(clipboardData, event);
        if (!data) return;
        call(setAdd, live, data);
        // The page's copy handler may use another frame's setData; cover
        // every same-site frame before it runs.
        installFrames(win, 0);
      } catch {
        // Never get in the page's way.
      }
    };
    call(listen, win, "copy", real, true);
    call(listen, win, "cut", real, true);
    const plainText = (self, format, copied) => {
      const kind = call(lower, format);
      if (call(setHas, live, self) && (kind === "text" || kind === "text/plain")) report(copied);
    };
    wrap(win.DataTransfer?.prototype, "setData", (self, args) => {
      if (args.length < 2) return;
      const format = once(args[0]), copied = once(args[1]);
      if (format === null || copied === null) return;
      args[0] = format;
      args[1] = copied;
      plainText(self, format, copied);
    });
    // Chrome hands out a new item list each time `items` is read, so mark
    // the lists a real copy's DataTransfer hands out.
    const items = getOwnPropertyDescriptor(win.DataTransfer?.prototype ?? {}, "items");
    if (items?.get && items.configurable) {
      try {
        const get = new Box(items.get, {
          apply(target, self, args) {
            const list = apply(target, self, args);
            try {
              if (call(setHas, live, self) && list) call(setAdd, live, list);
            } catch { /* not ours */ }
            return list;
          },
        });
        call(mapSet, sources, get, items.get);
        defineProperty(win.DataTransfer.prototype, "items", { ...items, get });
      } catch {
        // Leave it alone.
      }
    }
    // items.add(text, type). With one argument it takes a File, not text.
    wrap(win.DataTransferItemList?.prototype, "add", (self, args) => {
      if (args.length < 2) return;
      const copied = once(args[0]), format = once(args[1]);
      if (format === null || copied === null) return;
      args[0] = copied;
      args[1] = format;
      plainText(self, format, copied);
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

  // Same-site frames, and theirs, up to a few levels and a few hundred frames.
  function installFrames(win, depth) {
    if (depth > 4) return;
    let count = 0;
    try {
      count = lengthOf ? call(lengthOf, win) : 0;
    } catch {
      return;
    }
    for (let i = 0; i < count && i < 200; i++) {
      try {
        const child = win[i];
        install(child);
        installFrames(child, depth + 1);
      } catch {
        // Another site's frame has its own copy of this script.
      }
    }
  }

  install(window);
})();
