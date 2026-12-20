"""Extract in-scope autostart events (Run keys, services, scheduled tasks) from every source
into one normalized JSONL, plus the process-creation events needed to give them context.

Output per source file:
  <out>/<tag>.events.jsonl   in-scope registry/file events
  <out>/<tag>.procs.jsonl    process creations (event 1) that are linked to them or that
                             create services/tasks/Run values from the command line
Usage: python extract.py <out_dir>
"""
import glob
import json
import os
import re
import sys

from evtx import PyEvtxParser

HOME = "/home/claude"
RUN_RX = re.compile(r"\\currentversion\\(run|runonce|runonceex|policies\\explorer\\run)(\\|$)", re.I)
SVC_RX = re.compile(r"\\system\\(currentcontrolset|controlset\d+)\\services\\[^\\]+(\\|$)", re.I)
TASKREG_RX = re.compile(r"\\schedule\\taskcache\\tree\\", re.I)
TASKFILE_RX = re.compile(r"^c:\\windows\\system32\\tasks\\", re.I)
CREATOR_RX = re.compile(r"(schtasks(\.exe)?\"?\s.*/create|register-scheduledtask|new-scheduledtask"
                        r"|\bsc(\.exe)?\"?\s+(\\\\\S+\s+)?(create|config)\b|new-service"
                        r"|\breg(\.exe)?\"?\s+add\b.*\\run|set-itemproperty.*\\run|new-itemproperty.*\\run)", re.I)

KEEP = ("UtcTime", "Image", "TargetObject", "TargetFilename", "Details", "EventType",
        "User", "ProcessGuid", "ProcessId", "NewName")
PKEEP = ("UtcTime", "Image", "CommandLine", "ParentImage", "ParentCommandLine",
         "ProcessGuid", "ParentProcessGuid", "User", "IntegrityLevel")


def mechanism(eid, d):
    t = d.get("TargetObject") or d.get("TargetFilename") or ""
    if eid in (12, 13, 14) and RUN_RX.search(t):
        return "run_key"
    if eid in (12, 13, 14) and SVC_RX.search(t):
        return "service"
    if eid in (12, 13, 14) and TASKREG_RX.search(t):
        return "scheduled_task"
    if eid == 11 and TASKFILE_RX.search(t):
        return "scheduled_task"
    return None


# ---------- readers: each yields (event_id, data dict) ----------
def read_evtx(path):
    it = PyEvtxParser(path).records_json()
    while True:
        try:
            rec = next(it)
        except StopIteration:
            return
        except RuntimeError:
            continue  # corrupt record in a donated log
        ev = json.loads(rec["data"])["Event"]
        sysd = ev["System"]
        if "Sysmon" not in str(sysd.get("Provider", "")):
            continue
        eid = sysd["EventID"]
        eid = int(eid.get("#text") if isinstance(eid, dict) else eid)
        yield eid, (ev.get("EventData") or {})


EVENT_RX = re.compile(r"<Event[ >].*?</Event>", re.S)
EID_RX = re.compile(r"<EventID[^>]*>(\d+)</EventID>")
DATA_RX = re.compile(r"<Data Name='([^']+)'>(.*?)</Data>", re.S)


def read_splunk(path):
    text = open(path, errors="replace").read()
    if text.lstrip().startswith("{"):
        for line in text.splitlines():
            try:
                o = json.loads(line)
            except ValueError:
                continue
            ev = o.get("Event", o)
            eid = ev.get("System", {}).get("EventID", o.get("EventCode"))
            if isinstance(eid, dict):
                eid = eid.get("#text")
            yield int(eid or 0), ev.get("EventData", o)
        return
    for m in EVENT_RX.finditer(text):
        b = m.group(0)
        e = EID_RX.search(b)
        if e:
            data = {k: v.replace("&amp;", "&").replace("&quot;", '"').replace("&lt;", "<").replace("&gt;", ">")
                    for k, v in DATA_RX.findall(b)}
            yield int(e.group(1)), data


def read_otrf(path):
    for line in open(path, errors="replace"):
        try:
            o = json.loads(line)
        except ValueError:
            continue
        if o.get("Channel") != "Microsoft-Windows-Sysmon/Operational":
            continue
        yield int(o.get("EventID", 0)), o


def sources():
    b = f"{HOME}/data/evtxb"
    yield "baseline_win10", "normal", read_evtx, f"{b}/Logs_Client/Microsoft-Windows-Sysmon%4Operational.evtx"
    yield "baseline_win11", "normal", read_evtx, f"{b}/win11-client/Logs_Win11/Microsoft-Windows-Sysmon%4Operational.evtx"
    yield "baseline_win11_2023", "normal", read_evtx, f"{b}/win11-client-2023/Logs_Win11_2023/Microsoft-Windows-Sysmon%4Operational.evtx"
    for p in sorted(glob.glob(f"{HOME}/data/splunk/T1*.log")):
        name = os.path.basename(p)
        if name.split("__")[0] in ("T1547.001", "T1543.003", "T1053.005"):
            yield "splunk__" + name.replace(".log", ""), "attack_log", read_splunk, p
    for p in sorted(glob.glob(f"{HOME}/data/otrf_raw/*/*.json")):
        yield "otrf__" + os.path.basename(os.path.dirname(p)), "attack_log", read_otrf, p
    yield ("evtxattack__hidden_run_keyvalue", "attack_log", read_evtx,
           f"{HOME}/sbousseaden/evtx-attack-samples/Persistence/evasion_persis_hidden_run_keyvalue_sysmon_13.evtx")


def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    for tag, kind, reader, path in sources():
        procs, events, n = {}, [], 0
        for eid, d in reader(path):
            n += 1
            if eid == 1:
                procs[d.get("ProcessGuid")] = {k: d.get(k) for k in PKEEP if d.get(k) is not None}
                continue
            if eid not in (11, 12, 13, 14):
                continue
            mech = mechanism(eid, d)
            if mech:
                ev = {k: d.get(k) for k in KEEP if d.get(k) is not None}
                ev.update(event_id=eid, mechanism=mech)
                events.append(ev)
        # keep only process creations that wrote an in-scope event, plus creator command lines
        writers = {e.get("ProcessGuid") for e in events}
        keep = [p for g, p in procs.items()
                if g in writers or CREATOR_RX.search(p.get("CommandLine") or "")]
        with open(f"{out}/{tag}.events.jsonl", "w") as fh:
            for e in events:
                fh.write(json.dumps({"source": tag, "source_kind": kind, **e}) + "\n")
        with open(f"{out}/{tag}.procs.jsonl", "w") as fh:
            for p in keep:
                fh.write(json.dumps({"source": tag, **p}) + "\n")
        print(f"{tag:70s} parsed={n:8d} in_scope={len(events):6d} procs_kept={len(keep):5d}")


if __name__ == "__main__":
    main()
