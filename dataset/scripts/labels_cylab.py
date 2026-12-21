"""Labels for the CyLab cases (CyLab APT-persistence dataset).

Clean machines (C_Data): every case is normal (no attack was run there).
Infected machines (I_Data): a case is reviewed only if its entry never appears on any of the
112 clean machines; entries that also exist on clean machines are normal background.
The reviewed entries below were checked one by one against GT.yml and the command lines.

Rule kept from the main dataset:
  suspicious = created/changed by the attack and the model input shows evidence
               (a command line or the value that will run)
  ambiguous  = attack-related but the model input alone cannot settle it, or a legitimate
               product installed by an attack script; kept out of the main evaluation
"""
import re

S, N, A = "suspicious", "normal", "ambiguous"

# entry name (lower case, last path part) -> reason; mechanism checked too
SUSPICIOUS = {
    ("run_key", "atomictest"): "Atomic test: Policies\\Explorer\\Run value launching calc.exe",
    ("run_key", "calc"): "attack writes HKLM Run value calc.exe",
    ("run_key", "gops"): "Run value starts C:\\WINDOWS\\TEMP\\stark.exe",
    ("run_key", "updatesvc"): "APT simulation: Run value runs C:\\TMP\\p.exe against a remote host",
    ("run_key", "nextrun"): "Atomic test: RunOnce value downloads and runs a script with IEX",
    ("run_key", "1"): "Atomic test: RunOnceEx Depend value loads a DLL",
    ("run_key", "atomic red team"): "Atomic test: HKCU Run value",
    ("run_key", "run key persistence"): "Run value 'gost' written by reg.exe from the attack",
    ("run_key", "socks5_powershell"): "Caldera ability: hidden PowerShell Run value",
    ("scheduled_task", "'updatedaily'"): "attack schtasks /create (daily)",
    ("scheduled_task", "atomic-t1053.005"): "Atomic test: task runs Base64 command from registry",
    ("scheduled_task", "atomictask"): "Atomic test: logon task created from PowerShell",
    ("scheduled_task", "atomictaskmodifed"): "Atomic test: task created then action changed",
    ("scheduled_task", "compmgmtbypass"): "UAC bypass: logon task with highest privileges runs compmgmt.msc",
    ("scheduled_task", "eventviewerbypass"): "UAC bypass: logon task with highest privileges runs eventvwr.msc",
    ("scheduled_task", "darkside"): "UAC bypass task (compmgmt.msc, highest privileges)",
    ("scheduled_task", "winupdate"): "UAC bypass task (eventvwr.msc, highest privileges) named like Windows Update",
    ("scheduled_task", "dailywake"): "task every minute runs C:\\WINDOWS\\TEMP\\stak.exe",
    ("scheduled_task", "stayupdate"): "task every 5 minutes runs C:\\WINDOWS\\TEMP\\stark.exe",
    ("scheduled_task", "updatedaily"): "task every 5 minutes runs C:\\WINDOWS\\TEMP\\stark.exe",
    ("scheduled_task", "elevatedmalicioustask"): "attack task running PowerShell with bypass",
    ("scheduled_task", "hiddenmalicioustask"): "attack task running a payload from AppData\\Roaming",
    ("scheduled_task", "maliciousdownloadertask"): "attack task running a downloader script",
    ("scheduled_task", "malicioustask"): "attack task running a payload from AppData\\Roaming",
    ("scheduled_task", "falshupdate22"): "APT simulation: task imported from XML in Temp, misspelled 'flash update'",
    ("scheduled_task", "gameover"): "APT simulation: task every 5 minutes runs mimikatz",
    ("scheduled_task", "handler{60396-307392-03497-03790-3702046}"): "task every 300 minutes runs a payload from AppData",
    ("scheduled_task", "micrsft1er"): "task every 66 minutes runs goup4task.sh, name imitates Microsoft",
    ("scheduled_task", "mordorelevated"): "Empire-style elevated logon task (Go.exe)",
    ("scheduled_task", "mordorelevated4ever"): "Empire-style elevated logon task (goblin.bat)",
    ("scheduled_task", "mordorelevated4evertools"): "Empire-style elevated logon task",
    ("scheduled_task", "thegoblin"): "elevated logon task runs mine.vba",
    ("scheduled_task", "nafifas"): "task every 15 minutes runs svchost.exe from AppData\\Roaming",
    ("scheduled_task", "opencalctask"): "attack task runs calc.exe daily",
    ("scheduled_task", "persistent notepad"): "attack task runs notepad.exe daily as SYSTEM",
    ("scheduled_task", "redmoon"): "attack task runs cmd.exe once",
    ("scheduled_task", "reverse shell"): "task every 11 minutes runs revshell.exe",
    ("scheduled_task", "scheduled exfiltration"): "task stages and sends a zip archive",
    ("scheduled_task", "spawn"): "Atomic test: schtasks /create spawn (cmd.exe)",
    ("scheduled_task", "t1053_005_onlogon"): "Atomic test: on-logon task",
    ("scheduled_task", "t1053_005_onstartup"): "Atomic test: on-start task as SYSTEM",
    ("scheduled_task", "t1053_005_wmi"): "Atomic test: task registered through WMI from XML",
    ("scheduled_task", "win32times"): "task runs PowerShell -ep bypass script daily as SYSTEM, name imitates Windows",
    ("service", "atomictestservice_cmd"): "Atomic test: service created with sc.exe",
    ("service", "atomictestservice_powershell"): "Atomic test: service created with New-Service",
    ("service", "calcservice"): "service ImagePath set to cmd.exe with reg.exe",
    ("service", "example service"): "attack copies a binary and creates an auto-start service",
    ("service", "fax"): "existing Fax service binPath changed to PowerShell",
    ("service", "tbbd05"): "service runs %COMSPEC% echo into a named pipe (getsystem pattern)",
    ("service", "termservice"): "TermService ServiceDll pointed at a DLL in a user folder",
    ("service", "w64time"): "fake 'Windows 64 Time' svchost service with a dropped ServiceDll",
}

AMBIGUOUS = {
    ("run_key", "keyscrambler"): "legitimate KeyScrambler installed by an attack script (DLL side-loading test)",
    ("service", "keyscrambler"): "legitimate KeyScrambler driver installed by an attack script",
    ("service", "qfxupdateservice"): "legitimate KeyScrambler updater installed by an attack script",
    ("service", "psexesvc"): "PsExec service: admin tool, here used by the attack",
    ("service", "dkodrfpc"): "random-name kernel driver, origin unknown, no process context",
    ("service", "ihybrdit"): "random-name kernel driver, origin unknown, no process context",
    ("service", "lxljlhlx"): "random-name kernel driver, origin unknown, no process context",
    ("service", "masubklt"): "random-name kernel driver, origin unknown, no process context",
    ("service", "wpanhvkk"): "random-name kernel driver, origin unknown, no process context",
    ("scheduled_task", "atomic red team"): "Atomic task with no command line or action in the input",
    ("scheduled_task", "run notepad"): "attack task with no command line or action in the input",
    ("scheduled_task", "cybgo"): "attack task with no command line or action in the input",
    ("scheduled_task", "testok"): "attack task with no command line or action in the input",
    ("scheduled_task", "winapdate"): "attack task with no command line or action in the input",
    ("scheduled_task", "zinupdate"): "attack task with no command line or action in the input",
    ("scheduled_task", "win10upd"): "attack task with no command line or action in the input",
    ("scheduled_task", "tâches de l’observateur d’événements"): "unknown task folder, no process context",
}

NORMAL_INFECTED_ONLY = re.compile(
    r"microsoft\\office\\|^ose64$|microsoftedgeautolaunch|mozilla\\firefox background update|^mpksl|"
    r"skyfonts|^fontcache|^nettcpportsharing$|^wmsvc$|^wextract_cleanup|^windowsdefender$", re.I)


def has_evidence(it):
    for p in (it.get("writer"), it.get("creator")):
        if p and p.get("CommandLine"):
            return True
    return any(e.get("event_id") in (13,) and e.get("Details") and e.get("Details") != "Binary Data"
               and not e.get("Details", "").startswith(("DWORD", "{")) for e in it["events"])


def is_removal(it):
    return all(e.get("EventType") in ("DeleteValue", "DeleteKey") for e in it["events"])


def label(it, seen_on_clean):
    """Return (label, reason) for one CyLab case."""
    if it["source"].startswith("cylab_C_"):
        return N, "clean machine (no attack run)"
    if seen_on_clean:
        return N, "entry also present on clean machines; background of the infected machine"
    name = it["item"].rsplit("\\", 1)[-1].lower()
    key = (it["mechanism"], name)
    if key in SUSPICIOUS:
        if is_removal(it):
            return A, "removal of an attack entry (nothing new will run)"
        if not has_evidence(it):
            return A, "attack entry but the input shows no command line or value"
        return S, SUSPICIOUS[key]
    if key in AMBIGUOUS:
        return A, AMBIGUOUS[key]
    if NORMAL_INFECTED_ONLY.search(name) or NORMAL_INFECTED_ONLY.search(it["item"]):
        return N, "software or Windows component installed on the infected machine"
    return None
