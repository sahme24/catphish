/* Times from the server are in UTC. These helpers show them in the viewer's
   own time zone, so a case opened at 3:45 PM in Toronto reads 3:45 PM. */
(function () {
  const ZONED = /(?:Z|[+-]\d{2}:?\d{2})$/i;

  /* A Date from a server timestamp. One without a zone is UTC. */
  function parse(value) {
    if (!value) return null;
    let text = String(value).trim().replace(" ", "T");
    if (/^\d{4}-\d{2}-\d{2}$/.test(text)) text += "T00:00:00Z";
    else if (!ZONED.test(text)) text += "Z";
    const date = new Date(text);
    return isNaN(date.getTime()) ? null : date;
  }

  const sameDay = (a, b) => a.getFullYear() === b.getFullYear()
    && a.getMonth() === b.getMonth() && a.getDate() === b.getDate();

  /* "Dec 19, 2026, 3:45 PM" in the viewer's zone. */
  function dateTime(value) {
    const date = parse(value);
    if (!date) return "";
    return date.toLocaleString([], {
      year: "numeric", month: "short", day: "numeric", hour: "numeric", minute: "2-digit",
    });
  }

  /* "Dec 19, 2026" in the viewer's zone. */
  function day(value) {
    const date = parse(value);
    return date ? date.toLocaleDateString([], { year: "numeric", month: "short", day: "numeric" }) : "";
  }

  /* "3:45 PM" today, "3:45 PM tomorrow", otherwise "Dec 21, 3:45 PM". */
  function clock(value, now = new Date()) {
    const date = parse(value);
    if (!date) return "";
    const time = date.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
    if (sameDay(date, now)) return time;
    const tomorrow = new Date(now.getFullYear(), now.getMonth(), now.getDate() + 1);
    if (sameDay(date, tomorrow)) return `${time} tomorrow`;
    return date.toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
  }

  /* The viewer's zone name, such as "America/Toronto", for a tooltip. */
  function zone() {
    try { return Intl.DateTimeFormat().resolvedOptions().timeZone || ""; } catch { return ""; }
  }

  window.CatPhishTime = { parse, dateTime, day, clock, zone };
})();
