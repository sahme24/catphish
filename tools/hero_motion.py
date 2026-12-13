"""Generate the landing-page catch animation (static/index.html).

One 6-second catch, written as continuous functions of time and sampled
densely, so nothing stops and starts between hand-set poses:

  wait      the bobber rides the water
  nibble    two small dips, the rod tip twitches
  strike    the cat sets the hook; the rod snaps back and bends
  fight     the fish thrashes at the surface, the bent rod pulses with it
  reel      the fish is lifted out and reeled in toward the window
  hang      it swings under the rod tip like a pendulum, flapping
  land      the cat swings it in through the window
  cast      rod back, flick forward, the line sails out and lands

Everything that has to stay in step (rod, head, bend, line, fish, splash
rings, verdict chip) is SMIL on the one SVG clock. A CSS animation runs on
a separate clock, and mobile Safari let the two drift apart, leaving the
fish in the air while the line lay in the water. Only the fish's flap, which
needs no sync, is CSS. All of it comes from the functions below, so the line
always starts at the bent rod's tip and ends at the fish's mouth.

Run from the repo root to rewrite the animation in place:

    python tools/hero_motion.py
"""

from __future__ import annotations

import math
import re
from pathlib import Path

CYCLE = 6.0          # seconds per catch (rod, head, line)
FISH_CYCLE = 18.0    # the fish CSS cycle: three staggered catches
STEP = 0.04          # sample spacing in seconds

ROD_PIVOT = (398.0, 656.0)
ROD_BUTT = (402.0, 666.0)
ROD_TIP = (512.0, 598.0)
HEAD_PIVOT = (394.0, 646.0)
MOUTH = (1205.0, 802.0)       # fish transform-origin: the line is tied here
BOBBER = (1235.0, 824.0)      # where the line meets the water at rest
SURFACE_Y = 824.0             # the fish is clipped below y=825
WINDOW = (452.0, 650.0)       # where the cat takes the fish in
HANG_LEN = 150.0              # line length once reeled in
REST_LINE = [(512, 598), (625, 760), (740, 822), (900, 788),
             (1050, 756), (1165, 750), (1235, 824)]

# Phase boundaries (seconds)
NIBBLE = 0.60
STRIKE = 0.95
FIGHT = 1.15
REEL = 2.05
HANG = 3.15
LAND = 4.05
GONE = 4.55
CAST_OUT = 4.80
SPLASHDOWN = 5.40
FISH_END = 4.70


# ----------------------------------------------------------------- easing

def clamp(x: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return max(lo, min(hi, x))


def smoother(x: float) -> float:
    """Smootherstep: zero velocity and acceleration at both ends."""
    x = clamp(x)
    return x * x * x * (x * (6 * x - 15) + 10)


def smooth(x: float) -> float:
    x = clamp(x)
    return x * x * (3 - 2 * x)


def ramp(t: float, a: float, dur: float) -> float:
    return smoother((t - a) / dur)


def bump(t: float, a: float, b: float) -> float:
    """0 -> 1 -> 0 between a and b, smooth at both ends."""
    if t <= a or t >= b:
        return 0.0
    return math.sin(math.pi * (t - a) / (b - a)) ** 2


def lerp(a, b, f):
    return (a[0] + (b[0] - a[0]) * f, a[1] + (b[1] - a[1]) * f)


def quad(p0, p1, p2, u):
    return lerp(lerp(p0, p1, u), lerp(p1, p2, u), u)


def rotate(pt, deg, pivot):
    a = math.radians(deg)
    x, y = pt[0] - pivot[0], pt[1] - pivot[1]
    return (pivot[0] + x * math.cos(a) - y * math.sin(a),
            pivot[1] + x * math.sin(a) + y * math.cos(a))


def softmin(a: float, b: float, k: float = 4.0) -> float:
    m = min(a, b)
    return m - k * math.log(math.exp(-(a - m) / k) + math.exp(-(b - m) / k))


# ------------------------------------------------------------------- the rod

def fight_env(t: float) -> float:
    return bump(t, STRIKE + 0.1, REEL + 0.08)


def pendulum(t: float) -> float:
    """Swing angle (degrees from vertical, + is away from the cat) of the
    fish hanging under the rod tip. Starts at rest at the far end of the
    swing, where the reel-in leaves it, and dies away."""
    if t < HANG:
        return 30.0
    tau = t - HANG
    return 30.0 * math.exp(-0.95 * tau) * math.cos(2 * math.pi * tau / 1.05)


def rod(t: float) -> float:
    """Rod angle in degrees; negative is raised back toward the cat."""
    idle = 0.8 * math.sin(2 * math.pi * t / 3.0)
    nibble = 2.5 * (bump(t, 0.62, 0.74) + bump(t, 0.80, 0.92))
    pose = (-18.0 * ramp(t, STRIKE, 0.2)          # strike
            - 12.0 * ramp(t, REEL, HANG - REEL)   # lift while reeling
            + 22.0 * ramp(t, LAND, GONE - LAND)   # swing it in
            - 25.0 * ramp(t, GONE, 0.22)          # back cast
            + 43.0 * ramp(t, GONE + 0.22, 0.33)   # forward flick
            - 10.0 * ramp(t, GONE + 0.55, 0.6))   # settle
    fight = 3.0 * math.sin(2 * math.pi * 1.8 * (t - FIGHT)) * fight_env(t)
    hang = 1.6 * (pendulum(t) / 30.0) * bump(t, HANG - 0.2, LAND + 0.3)
    return idle + nibble + pose + fight + hang


def bend(t: float) -> float:
    """How far the rod tip curls (degrees, + toward the fish) under load."""
    loaded = ramp(t, STRIKE, 0.15) * (1.0 - ramp(t, LAND, 0.45))
    load = 24.0 - 8.0 * ramp(t, REEL, HANG - REEL)      # lighter out of water
    pulse = 6.5 * math.sin(2 * math.pi * 1.8 * (t - FIGHT) - 0.6) * fight_env(t)
    swing = 3.0 * (pendulum(t) / 30.0) * bump(t, HANG - 0.2, LAND + 0.3)
    # The tip lags behind the rod on a cast: curls one way on the back
    # cast, the other way on the flick, then shivers.
    whip = (6.0 * bump(t, GONE, GONE + 0.25) - 8.0 * bump(t, GONE + 0.22, GONE + 0.55)
            + 2.0 * bump(t, GONE + 0.5, GONE + 0.8))
    return loaded * load + pulse + swing + whip


def rod_local(t: float):
    """The rod in its own (unrotated) frame: butt, control, tip."""
    tip = rotate(ROD_TIP, bend(t), ROD_BUTT)
    ctrl = lerp(ROD_BUTT, ROD_TIP, 0.5)
    return ROD_BUTT, ctrl, tip


def rod_tip(t: float):
    return rotate(rod_local(t)[2], rod(t), ROD_PIVOT)


def head(t: float) -> float:
    """The head follows the rod a touch later and less far."""
    return 0.4 * rod((t - 0.1) % CYCLE)


# ------------------------------------------------------------------ the fish

def _hang_point(t: float):
    tip = rod_tip(t)
    a = math.radians(pendulum(t))
    return (tip[0] + HANG_LEN * math.sin(a), tip[1] + HANG_LEN * math.cos(a))


def fish(t: float) -> tuple[float, float, float, float, float]:
    """(mouth_x, mouth_y, rotation, scale, opacity)."""
    surface = (MOUTH[0], MOUTH[1] + 14.0)
    if t < STRIKE:
        return MOUTH[0], MOUTH[1] + 58.0, 0.0, 1.0, 0.0
    if t < REEL:
        up = ramp(t, STRIKE, 0.3)
        env = fight_env(t)
        tau = t - FIGHT
        x = surface[0] + 14.0 * math.sin(2 * math.pi * 1.6 * tau) * env
        y = MOUTH[1] + 58.0 + (surface[1] - MOUTH[1] - 58.0) * up \
            + 5.0 * math.sin(2 * math.pi * 3.1 * tau) * env
        rot = 14.0 * math.sin(2 * math.pi * 2.2 * tau + 1.0) * env
        return x, y, rot, 1.0, smooth((t - STRIKE) / 0.15)
    if t < HANG:
        u = smoother((t - REEL) / (HANG - REEL))
        end = _hang_point(HANG)
        ctrl = (surface[0] - 120.0, surface[1] - 300.0)
        x, y = quad(surface, ctrl, end, u)
        return x, y, (90.0 - 30.0) * u, 1.0, 1.0
    if t < LAND:
        x, y = _hang_point(t)
        return x, y, 90.0 - pendulum(t), 1.0, 1.0
    start = _hang_point(LAND)
    v = smoother((t - LAND) / (GONE - LAND))
    ctrl = (start[0] - 60.0, start[1] - 90.0)
    x, y = quad(start, ctrl, WINDOW, v)
    rot0 = 90.0 - pendulum(LAND)
    return (x, y, rot0 + (150.0 - rot0) * v, 1.0 - 0.35 * v,
            1.0 - smooth((v - 0.55) / 0.45))


# ------------------------------------------------------------------ the line

def line_end(t: float):
    if t < STRIKE:
        drift = smooth((t - NIBBLE) / (STRIKE - NIBBLE))
        calm = 1.0 - drift
        return (BOBBER[0] + (MOUTH[0] - BOBBER[0]) * drift,
                SURFACE_Y + 1.5 * math.sin(2 * math.pi * t / 1.5) * calm
                + 6.0 * (bump(t, 0.62, 0.74) + bump(t, 0.80, 0.92)))
    if t < GONE:
        x, y, *_ = fish(t)
        return x, softmin(y, SURFACE_Y)
    dangle = lambda tt: (rod_tip(tt)[0] + 8.0, rod_tip(tt)[1] + 60.0)  # noqa: E731
    if t < CAST_OUT:
        return lerp(WINDOW, dangle(t), smooth((t - GONE) / (CAST_OUT - GONE)))
    if t < SPLASHDOWN:
        x = (t - CAST_OUT) / (SPLASHDOWN - CAST_OUT)
        u = 1.0 - (1.0 - x) ** 2.2
        p = lerp(dangle(CAST_OUT), BOBBER, u)
        return p[0], p[1] - 230.0 * 4 * u * (1 - u)
    return BOBBER[0], SURFACE_Y + 1.5 * math.sin(2 * math.pi * t / 1.5) * ramp(t, SPLASHDOWN, 0.4)


def tension(t: float) -> float:
    """0 is the slack resting curve, 1 a taut line with a little sag."""
    held = smooth((t - STRIKE) / 0.1) * (1.0 - 0.4 * smooth((t - (GONE - 0.1)) / 0.25))
    flying = 0.6 * (1.0 - smooth((t - (SPLASHDOWN - 0.15)) / 0.5)) if t >= GONE else 0.0
    return max(held if t < CAST_OUT else 0.0, flying)


def line_points(t: float):
    tip = rod_tip(t)
    end = line_end(t)
    d_tip = (tip[0] - REST_LINE[0][0], tip[1] - REST_LINE[0][1])
    d_end = (end[0] - REST_LINE[-1][0], end[1] - REST_LINE[-1][1])
    slack = []
    for x, y in REST_LINE:
        u = (x - REST_LINE[0][0]) / (REST_LINE[-1][0] - REST_LINE[0][0])
        slack.append((x + d_tip[0] * (1 - u) + d_end[0] * u,
                      y + d_tip[1] * (1 - u) + d_end[1] * u))
    # Taut: a shallow parabola (one quadratic) split into two cubics, so it
    # has the same M C C shape as the slack curve and the two can blend.
    length = math.dist(tip, end)
    mid = lerp(tip, end, 0.5)
    q1 = (mid[0], mid[1] + 2 * 0.04 * length)
    m = ((tip[0] + 2 * q1[0] + end[0]) / 4, (tip[1] + 2 * q1[1] + end[1]) / 4)
    l1, r1 = lerp(tip, q1, 0.5), lerp(q1, end, 0.5)
    taut = [tip, lerp(tip, l1, 2 / 3), lerp(m, l1, 2 / 3), m,
            lerp(m, r1, 2 / 3), lerp(end, r1, 2 / 3), end]
    f = tension(t)
    return [lerp(s, k, f) for s, k in zip(slack, taut)]


# ------------------------------------------------------------------- output

def _n(v: float, places: int = 1) -> str:
    s = f"{v:.{places}f}".rstrip("0").rstrip(".")
    return "0" if s in ("-0", "") else s


def _pt(p) -> str:
    return f"{_n(p[0])} {_n(p[1])}"


def line_d(t: float) -> str:
    p = [_pt(q) for q in line_points(t)]
    return f"M{p[0]} C{p[1]} {p[2]} {p[3]} C{p[4]} {p[5]} {p[6]}"


def rod_d(t: float) -> str:
    butt, ctrl, tip = rod_local(t)
    return f"M{_pt(butt)} Q{_pt(ctrl)} {_pt(tip)}"


def samples(end: float = CYCLE) -> list[float]:
    n = round(end / STEP)
    return [i * STEP for i in range(n + 1)]


def smil(values: list[str]) -> str:
    key_times = ";".join(_n(t / CYCLE, 4) for t in samples())
    return (f'dur="{CYCLE:g}s" repeatCount="indefinite" '
            f'keyTimes="{key_times}" values="{";".join(values)}"')


GROUPS = (("s1", "0s"), ("s2", "-12s"), ("s3", "-6s"))


def smil_at(key_times: list[float], values: list[str], dur: float, begin: str,
            spline: str | None = None) -> str:
    kt = ";".join(_n(k, 4) for k in key_times)
    extra = ""
    if spline:
        extra = (' calcMode="spline" keySplines="'
                 + ";".join([spline] * (len(key_times) - 1)) + '"')
    return (f'dur="{dur:g}s" begin="{begin}" repeatCount="indefinite" '
            f'keyTimes="{kt}" values="{";".join(values)}"{extra}')


def fish_tracks():
    """(keyTimes, translate, rotate, opacity) over the 18s fish cycle."""
    ts = samples(FISH_END)
    kts, move, turn, fade = [], [], [], []
    for t in ts:
        x, y, rot, _scale, op = fish(t)
        kts.append(t / FISH_CYCLE)
        move.append(f"{_n(x - MOUTH[0])} {_n(y - MOUTH[1])}")
        turn.append(f"{_n(rot)} {MOUTH[0]:g} {MOUTH[1]:g}")
        fade.append(_n(op, 2))
    for k in ((FISH_END + STEP) / FISH_CYCLE, 1.0):
        kts.append(k)
        move.append("0 58")
        turn.append(f"0 {MOUTH[0]:g} {MOUTH[1]:g}")
        fade.append("0")
    return kts, move, turn, fade


# Splash rings and the verdict chip, as fractions of the 18s cycle.
EASE_OUT = "0 0 0.58 1"
RING = {
    "catch-ring-a": ((0, .05, .10, .24, 1), (.38, .38, .86, 1.45, 1.45), (0, 0, .8, 0, 0), (58, 12)),
    "catch-ring-b": ((0, .08, .13, .27, 1), (.32, .32, .75, 1.75, 1.75), (0, 0, .55, 0, 0), (78, 16)),
}
CHIP = ((0, .07, .12, .21, .26, 1), (0, 0, .92, .92, 0, 0), (6, 6, 0, 0, -3, -3))


def _group_end(html: str, start: int) -> int:
    """End of the <g class="sN"> group that opens at start."""
    depth = 0
    for m in re.finditer(r"<g\b|</g>", html[start:]):
        depth += 1 if m.group(0) == "<g" else -1
        if depth == 0:
            return start + m.end()
    raise SystemExit("unbalanced group")


def main() -> None:
    page = Path("static/index.html")
    html = page.read_text()
    ts = [t % CYCLE for t in samples()]

    def swap(pattern: str, attrs: str, count: int) -> None:
        nonlocal html
        html, n = re.subn(pattern, lambda m: m.group(1) + attrs + m.group(2), html)
        if n != count:
            raise SystemExit(f"expected {count} match(es) for {pattern!r}, found {n}")

    rot_attrs = '(<g class="{}">\\s*<animateTransform attributeName="transform" type="rotate" )[^/]*?(/>)'
    swap(rot_attrs.format("cat-head"),
         smil([f"{_n(head(t), 2)} {HEAD_PIVOT[0]:g} {HEAD_PIVOT[1]:g}" for t in ts]), 1)
    swap(rot_attrs.format("cat-rod"),
         smil([f"{_n(rod(t), 2)} {ROD_PIVOT[0]:g} {ROD_PIVOT[1]:g}" for t in ts]), 1)
    swap(r'(<path class="rod-blank"[^>]*><animate attributeName="d" )[^>]*?(/>)',
         smil([rod_d(t) for t in ts]), 1)
    swap(r'(<path class="line-[a-z]+"[^>]*><animate attributeName="d" )[^>]*?(/>)',
         smil([line_d(t) for t in ts]), 2)

    kts, move, turn, fade = fish_tracks()
    for group, begin in GROUPS:
        a = html.index(f'<g class="{group}">')
        b = _group_end(html, a)
        part = html[a:b]

        def put(cls: str, attrs: str) -> None:
            nonlocal part
            part, n = re.subn(rf'(class="{cls}" )[^>]*?(/>)',
                              lambda m: m.group(1) + attrs + " " + m.group(2), part)
            if n != 1:
                raise SystemExit(f"{group}: expected one {cls}, found {n}")

        put("fish-move", smil_at(kts, move, FISH_CYCLE, begin))
        put("fish-turn", smil_at(kts, turn, FISH_CYCLE, begin))
        put("fish-fade", smil_at(kts, fade, FISH_CYCLE, begin))
        for ring, (rk, scale, op, (rx, ry)) in RING.items():
            put(f"{ring}-rx", smil_at(list(rk), [_n(rx * v) for v in scale], FISH_CYCLE, begin, EASE_OUT))
            put(f"{ring}-ry", smil_at(list(rk), [_n(ry * v) for v in scale], FISH_CYCLE, begin, EASE_OUT))
            put(f"{ring}-op", smil_at(list(rk), [_n(v, 2) for v in op], FISH_CYCLE, begin, EASE_OUT))
        ck, cop, cy = CHIP
        put("chip-op", smil_at(list(ck), [_n(v, 2) for v in cop], FISH_CYCLE, begin, EASE_OUT))
        put("chip-move", smil_at(list(ck), [f"0 {_n(v)}" for v in cy], FISH_CYCLE, begin, EASE_OUT))
        html = html[:a] + part + html[b:]
    page.write_text(html)
    print(f"{len(ts)} samples; page is {len(html) // 1024} KiB")


if __name__ == "__main__":
    main()
