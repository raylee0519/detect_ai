"""Group extracted events into test items (one item = one autostart entry).

Item kinds:
  run_key        one value under Run / RunOnce / RunOnceEx / Policies\\Explorer\\Run
  service        one service whose ImagePath or ServiceDll was written
  scheduled_task one task (TaskCache\\Tree key or System32\\Tasks file)
Each item carries its events (deduplicated, time-ordered, capped) and linked process context:
  writer        the process that wrote the event (from Sysmon event 1 via ProcessGuid)
  creator_cmd   a process whose command line names this item (schtasks /create, sc create, reg add ...)
Usage: python build_items.py <extracted_dir> <out.jsonl>
"""
import glob
import json
import re
import sys
from collections import defaultdict

RUN_VAL = re.compile(r"\\currentversion\\((?:run|runonce|runonceex|policies\\explorer\\run)(?:\\.+)?)\\([^\\]+)$", re.I)
SVC = re.compile(r"\\services\\([^\\]+)(?:\\(.+))?$", re.I)
TREE = re.compile(r"\\taskcache\\tree\\(.+?)(?:\\(?:id|index|sd))?$", re.I)
TFILE = re.compile(r"\\system32\\tasks\\(.+)$", re.I)
MAX_EVENTS = 8
# command lines that remove an entry (test cleanup) are not the creator of the item
CLEANUP_RX = re.compile(r"remove-|unregister-|\bdelete\b|/delete", re.I)


def hive(target):
    t = target.upper()
    return "HKLM" if t.startswith("HKLM") else "HKU" if t.startswith("HKU") else "HKCU" if t.startswith("HKCU") else "?"


def item_key(e):
    t = e.get("TargetObject") or e.get("TargetFilename") or ""
    m = e["mechanism"]
    if m == "run_key":
        if t.endswith("\\") and e["event_id"] == 13:
            # value with an empty / NUL-prefixed name: a known trick to hide a Run entry
            k = re.search(r"\\currentversion\\(.+?)\\$", t, re.I)
            return ("run_key", f"{hive(t)}\\{k.group(1).lower() if k else 'run'}\\(empty name)")
        r = RUN_VAL.search(t)
        if not r:
            return None  # the Run key itself was created/opened, not a value
        return ("run_key", f"{hive(t)}\\{r.group(1).lower()}\\{r.group(2).lower()}")
    if m == "service":
        r = SVC.search(t)
        return ("service", r.group(1).lower()) if r else None
    if m == "scheduled_task":
        r = TREE.search(t) or TFILE.search(t)
        return ("scheduled_task", r.group(1).lower().rstrip("\\")) if r else None
    return None


def is_registration(kind, evs):
    """Does the item actually register something (not only delete / touch)?"""
    if kind == "run_key":
        return any(e["event_id"] == 13 for e in evs)
    if kind == "service":
        return any(e["event_id"] == 13 and re.search(r"\\(imagepath|servicedll)$", e.get("TargetObject", ""), re.I)
                   for e in evs)
    if kind == "scheduled_task":
        return any(e["event_id"] == 11 or (e["event_id"] == 12 and e.get("EventType") == "CreateKey") for e in evs)
    return False


def short(p):
    return (p or "").rsplit("\\", 1)[-1]


WINDOW_S = 5.0
LINK_LOOKBACK_S = 300.0  # a creating command may start up to 5 minutes before its change shows up
PRIORITY = [  # most informative first; used only when a change window has more than MAX_EVENTS events
    r"\\(imagepath|servicedll)$",                    # what a service runs
    r"\\currentversion\\(run|runonce|runonceex)",   # Run value (its Details is the command)
    r"\\system32\\tasks\\",                          # task file created
    r"\\taskcache\\tree\\[^\\]+$",                   # task key created
    r"\\(start|objectname)$",                        # start type, account
    r"\\(type|displayname|description|failurecommand)$",
]


def ts(s):
    from datetime import datetime
    try:
        return datetime.strptime((s or "")[:23], "%Y-%m-%d %H:%M:%S.%f").timestamp()
    except ValueError:
        return datetime.strptime((s or "1970-01-01 00:00:00")[:19], "%Y-%m-%d %H:%M:%S").timestamp()


def is_reg_event(kind, e):
    return is_registration(kind, [e])


SYSTEM_WRITERS = {"services.exe", "svchost.exe", "trustedinstaller.exe", "system", "registry"}
KEY_VALUE_RX = re.compile(r"\\(imagepath|servicedll)$|\\currentversion\\(run|runonce|runonceex)\\", re.I)


def clusters_of(evs):
    """Split time-ordered events into change bursts, each at most WINDOW_S seconds from its first event."""
    evs = sorted(evs, key=lambda e: ts(e.get("UtcTime")))
    out, cur, start = [], [], None
    for e in evs:
        t = ts(e.get("UtcTime"))
        if start is None or t - start > WINDOW_S:
            if cur:
                out.append(cur)
            cur, start = [], t
        cur.append(e)
    if cur:
        out.append(cur)
    return out


def is_meaningful_change(kind, cluster):
    """A later burst becomes its own 'modify' case if someone other than the Windows service managers
    touched the entry, or (for Run values / services) the value that decides what runs was rewritten."""
    writers = {short(e.get("Image")).lower() for e in cluster}
    if writers - SYSTEM_WRITERS:
        return True
    return kind != "scheduled_task" and any(
        e["event_id"] in (12, 13) and KEY_VALUE_RX.search(e.get("TargetObject") or "") for e in cluster)


def change_window(kind, evs):
    """Events of the first change burst that registers the item, as a real-time collector would see them:
    cluster time-ordered events so each cluster spans at most WINDOW_S seconds from its first event,
    and return the cluster that contains the first registering event."""
    evs = sorted(evs, key=lambda e: ts(e.get("UtcTime")))
    clusters, cur, start = [], [], None
    for e in evs:
        t = ts(e.get("UtcTime"))
        if start is None or t - start > WINDOW_S:
            if cur:
                clusters.append(cur)
            cur, start = [], t
        cur.append(e)
    if cur:
        clusters.append(cur)
    for c in clusters:
        if any(is_reg_event(kind, e) for e in c):
            return c, len(clusters)
    return clusters[0], len(clusters)


def select_events(evs):
    if len(evs) <= MAX_EVENTS:
        return evs

    def rank(e):
        t = e.get("TargetObject") or e.get("TargetFilename") or ""
        for i, rx in enumerate(PRIORITY):
            if re.search(rx, t, re.I):
                return i
        return len(PRIORITY)
    keep = sorted(evs, key=lambda e: (rank(e), ts(e.get("UtcTime"))))[:MAX_EVENTS]
    return sorted(keep, key=lambda e: ts(e.get("UtcTime")))


def main():
    src_dir, out_path = sys.argv[1], sys.argv[2]
    items = []
    for ev_path in sorted(glob.glob(f"{src_dir}/*.events.jsonl")):
        tag = ev_path.rsplit("/", 1)[-1].replace(".events.jsonl", "")
        procs = [json.loads(l) for l in open(ev_path.replace(".events.", ".procs."))]
        by_guid = {p.get("ProcessGuid"): p for p in procs}
        groups = defaultdict(list)
        kind_of_source = None
        for line in open(ev_path):
            e = json.loads(line)
            kind_of_source = e["source_kind"]
            k = item_key(e)
            if k:
                groups[k].append(e)
        names = {k[1] for k in groups if k[0] == "scheduled_task"}
        for (kind, name), evs in groups.items():
            if kind == "scheduled_task" and any(n.startswith(name + "\\") for n in names):
                continue  # this is a task folder, not a task
            if not is_registration(kind, evs):
                continue
            bursts = clusters_of(evs)
            reg_i = next(i for i, c in enumerate(bursts) if any(is_reg_event(kind, e) for e in c))
            chosen = [("register", bursts[reg_i])]
            seen_mod = set()
            for c in bursts[reg_i + 1:]:
                if not is_meaningful_change(kind, c):
                    continue
                sig = (tuple(sorted({short(e.get("Image")).lower() for e in c})),
                       tuple(sorted({(e["event_id"], e.get("EventType"), (e.get("TargetObject") or e.get("TargetFilename") or "").lower(),
                                      e.get("Details")) for e in c})))
                if sig in seen_mod:
                    continue  # same change repeated (e.g. an updater rewriting the same value again)
                seen_mod.add(sig)
                chosen.append(("modify", c))
            leaf = name.rsplit("\\", 1)[-1]
            n_mod = 0
            for case_type, window in chosen:
                seen, uniq = set(), []
                for e in sorted(window, key=lambda x: ts(x.get("UtcTime"))):
                    sig = (e["event_id"], e.get("EventType"), e.get("TargetObject") or e.get("TargetFilename"), e.get("Details"))
                    if sig not in seen:
                        seen.add(sig)
                        uniq.append(e)
                win_end = ts(uniq[-1].get("UtcTime"))
                writer = next((by_guid[e["ProcessGuid"]] for e in uniq if e.get("ProcessGuid") in by_guid), None)
                # the most recent process naming this entry that started shortly before or during the
                # window: no look-ahead, and no stale link to a process from much earlier in the log
                win_start = ts(uniq[0].get("UtcTime"))
                cands = [p for p in procs if leaf and len(leaf) > 2
                         and leaf in (p.get("CommandLine") or "").lower()
                         and not CLEANUP_RX.search(p.get("CommandLine") or "")
                         and win_start - LINK_LOOKBACK_S <= ts(p.get("UtcTime")) <= win_end
                         and p is not writer]
                creator = max(cands, key=lambda p: ts(p.get("UtcTime"))) if cands else None
                uniq = select_events(uniq)
                if case_type == "modify":
                    n_mod += 1
                items.append({
                    "source": tag,
                    "source_kind": kind_of_source,
                    "mechanism": kind,
                    "item": name,
                    "case_type": case_type,
                    "case_no": n_mod,  # 0 = registration, 1.. = later meaningful changes
                    "n_events_raw": len(evs),
                    "n_events_window": len(seen),
                    "n_bursts": len(bursts),
                    "events": [{k: v for k, v in e.items() if k not in ("source", "source_kind", "mechanism", "ProcessGuid")}
                               for e in uniq],
                    "writer": writer and {k: writer.get(k) for k in ("Image", "CommandLine", "ParentImage", "User", "IntegrityLevel")},
                    "creator": creator and {k: creator.get(k) for k in ("UtcTime", "Image", "CommandLine", "ParentImage", "User", "IntegrityLevel")},
                })
    with open(out_path, "w") as fh:
        for it in items:
            fh.write(json.dumps(it) + "\n")
    from collections import Counter
    c = Counter((i["source_kind"], i["mechanism"], i["case_type"]) for i in items)
    for k in sorted(c):
        print(k, c[k])


if __name__ == "__main__":
    main()
