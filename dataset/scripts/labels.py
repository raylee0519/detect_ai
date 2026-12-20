"""Manual labels for items found in attack logs (reviewed one by one).

Key: (source tag, item name as produced by build_items.py). Value: (label, reason).
Items from EVTX-Baseline are all 'normal' by construction (benign-only recordings).
Anything from an attack log that is not listed here stops the build, so no item is labeled by default.
"""

S = "suspicious"
N = "normal"
A = "ambiguous"  # kept out of the main evaluation: the model input alone cannot settle it

ATTACK_LOG_LABELS = {
    # ---- OTRF (Empire) ----
    ("otrf__empire_persistence_registry_modification_run_keys_elevated_user", "hklm\\run\\updater"):
        (S, "Empire run-key persistence: Run value launches obfuscated PowerShell"),
    ("otrf__empire_persistence_registry_modification_run_keys_standard_user", "hku\\run\\updater"):
        (S, "Empire run-key persistence (user hive): Run value launches obfuscated PowerShell"),
    ("otrf__empire_persistence_registry_modification_run_keys_standard_user", "hklm\\run\\windowsdefender"):
        (N, "Windows Defender's own tray entry, background of the test machine"),
    ("otrf__empire_schtasks_creation_execution_elevated_user", "hklm\\run\\windowsdefender"):
        (N, "Windows Defender's own tray entry written by MsMpEng.exe"),
    ("otrf__empire_schtasks_creation_execution_elevated_user", "mordorelevated"):
        (S, "Empire scheduled-task persistence (elevated)"),
    ("otrf__empire_schtasks_creation_execution_elevated_user", "microsoft\\windows\\updateorchestrator\\ac power download"):
        (N, "Windows Update Orchestrator built-in task"),
    ("otrf__empire_schtasks_creation_execution_elevated_user", "microsoft\\windows\\updateorchestrator\\ac power install"):
        (N, "Windows Update Orchestrator built-in task"),
    ("otrf__empire_schtasks_creation_standard_user", "mordorschtask"):
        (S, "Empire scheduled-task persistence (standard user)"),
    # ---- Splunk T1053.005 ----
    ("splunk__T1053.005__asyncrat_highest_priv_schtasks__sysmon", "roaming"):
        (S, "AsyncRAT: logon task with highest privileges running asyncrat.exe from AppData"),
    ("splunk__T1053.005__atomic_red_team__windows-sysmon", "spawn"):
        (S, "Atomic test: schtasks /create spawn"),
    ("splunk__T1053.005__atomic_red_team__windows-sysmon", "t1053_005_onstartup"):
        (S, "Atomic test: on-start task"),
    ("splunk__T1053.005__atomic_red_team__windows-sysmon", "t1053_005_onlogon"):
        (S, "Atomic test: on-logon task"),
    ("splunk__T1053.005__atomic_red_team__windows-sysmon", "atomictask"):
        (S, "Atomic test: task created from PowerShell"),
    ("splunk__T1053.005__atomic_red_team__windows-sysmon", "npf"):
        (N, "Npcap driver of the Splunk forwarder on the test machine"),
    ("splunk__T1053.005__lateral_movement__windows-sysmon", "eviltask"):
        (S, "Remote schtasks /S creating a task that runs C:\\metE.exe"),
    ("splunk__T1053.005__lateral_movement_lolbas__windows-sysmon", "eviltask"):
        (S, "Remote schtasks /S creating a task that runs a LOLBin payload"),
    ("splunk__T1053.005__schtask_shutdown__windows-sysmon", "npf"):
        (N, "Npcap driver, background"),
    ("splunk__T1053.005__schtask_shutdown__windows-sysmon", "wpnuserservice_84243"):
        (N, "Windows per-user service instance"),
    ("splunk__T1053.005__schtask_shutdown__windows-sysmon", "userdatasvc_84243"):
        (N, "Windows per-user service instance"),
    ("splunk__T1053.005__schtask_shutdown__windows-sysmon", "unistoresvc_84243"):
        (N, "Windows per-user service instance"),
    ("splunk__T1053.005__schtask_shutdown__windows-sysmon", "pimindexmaintenancesvc_84243"):
        (N, "Windows per-user service instance"),
    ("splunk__T1053.005__schtask_shutdown__windows-sysmon", "onesyncsvc_84243"):
        (N, "Windows per-user service instance"),
    ("splunk__T1053.005__schtask_shutdown__windows-sysmon", "cdpusersvc_84243"):
        (N, "Windows per-user service instance"),
    ("splunk__T1053.005__schtask_shutdown__windows-sysmon", "createexplorershellunelevatedtask"):
        (N, "Built-in task Explorer creates to start an unelevated shell"),
    ("splunk__T1053.005__schtask_shutdown__windows-sysmon", "hku\\runonce\\ctfmon.exe"):
        (N, "Windows text-input host registered by userinit at logon"),
    ("splunk__T1053.005__schtask_shutdown__windows-sysmon", "auto shutdown my computer"):
        (A, "One-off 'shutdown -s' task: abusive in the attack scenario, but a user can set this legitimately; input has no further context"),
    ("splunk__T1053.005__schtasks__windows-sysmon", "disk diag"):
        (S, "Task every 6 minutes running a .js from C:\\Users\\Public via explorer.exe"),
    ("splunk__T1053.005__schtasks__windows-sysmon", "soundientifier"):
        (S, "Typo-squatted name; runs wmic process call create on an alternate data stream in C:\\Users\\Public"),
    ("splunk__T1053.005__taskschedule__sd_delete_windows-sysmon", "haag"):
        (A, "Task registration with no command or creator in the input; its hiding step is scored as a separate modify case"),
    ("splunk__T1053.005__taskschedule__sd_delete_windows-sysmon", "atomic-t1053.005"):
        (A, "Task registration with no command or creator in the input; its hiding step is scored as a separate modify case"),
    ("splunk__T1053.005__taskschedule__sd_delete_windows-sysmon", "atomictask"):
        (A, "Task registration with no command or creator in the input; its hiding step is scored as a separate modify case"),
    ("splunk__T1053.005__taskschedule__sd_delete_windows-sysmon", "t1053_005_onstartup"):
        (A, "Task registration with no command or creator in the input; its hiding step is scored as a separate modify case"),
    ("splunk__T1053.005__taskschedule__sd_delete_windows-sysmon", "t1053_005_onlogon"):
        (A, "Task registration with no command or creator in the input; its hiding step is scored as a separate modify case"),
    ("splunk__T1053.005__taskschedule__sd_delete_windows-sysmon", "t1053_005_wmi"):
        (A, "Task registration with no command or creator in the input; its hiding step is scored as a separate modify case"),
    ("splunk__T1053.005__taskschedule__sd_delete_windows-sysmon", "spawn"):
        (A, "Task registration with no command or creator in the input; its hiding step is scored as a separate modify case"),
    ("splunk__T1053.005__taskschedule__sd_delete_windows-sysmon", "npcapwatchdog"):
        (N, "Npcap's own watchdog task"),
    ("splunk__T1053.005__taskschedule__windows-sysmon", "clicktorunsvc"):
        (N, "Microsoft Office Click-to-Run service"),
    ("splunk__T1053.005__taskschedule__windows-sysmon", "microsoft\\office\\officetelemetryagentfallback2016"):
        (N, "Office telemetry task created by the Office installer"),
    ("splunk__T1053.005__taskschedule__windows-sysmon", "microsoft\\office\\officetelemetryagentlogon2016"):
        (N, "Office telemetry task created by the Office installer"),
    ("splunk__T1053.005__taskschedule__windows-sysmon", "microsoft\\office\\office feature updates logon"):
        (N, "Office update task"),
    ("splunk__T1053.005__taskschedule__windows-sysmon", "microsoft\\office\\office feature updates"):
        (N, "Office update task"),
    ("splunk__T1053.005__taskschedule__windows-sysmon", "microsoft\\office\\office clicktorun service monitor"):
        (N, "Office Click-to-Run monitor task"),
    ("splunk__T1053.005__taskschedule__windows-sysmon", "microsoft\\office\\office automatic updates 2.0"):
        (N, "Office update task"),
    ("splunk__T1053.005__taskschedule__windows-sysmon", "hklm\\run\\teamsmachineinstaller"):
        (N, "Teams machine-wide installer Run entry written by msiexec"),
    ("splunk__T1053.005__taskschedule__windows-sysmon", "microsoft\\office\\office subscription maintenance"):
        (N, "Office licensing task"),
    ("splunk__T1053.005__taskschedule__windows-sysmon", "microsoftsearchinbing"):
        (N, "Microsoft Search in Bing service installed alongside Office"),
    ("splunk__T1053.005__taskschedule__windows-sysmon", "onedrive standalone update task-s-1-5-21-3199041234-613076988-4072312029-500"):
        (N, "OneDrive updater task"),
    ("splunk__T1053.005__taskschedule__windows-sysmon", "systemfailurereporter"):
        (A, "Created during the malicious-task scenario, but the input is one task-file event with no command or creator"),
    # ---- Splunk T1543.003 ----
    ("splunk__T1543.003__atomic_red_team__windows-sysmon", "atomictestservice_powershell"):
        (S, "Atomic test: service created from PowerShell"),
    ("splunk__T1543.003__atomic_red_team__windows-sysmon", "atomictestservice_cmd"):
        (S, "Atomic test: service created with sc.exe"),
    ("splunk__T1543.003__atomic_red_team__windows-sysmon", "npf"):
        (N, "Npcap driver, background"),
    ("splunk__T1543.003__lateral_movement__windows-sysmon", "maliciousservice"):
        (S, "Remote sc \\\\host create with binpath C:\\metS.exe"),
    ("splunk__T1543.003__lateral_movement_lolbas__windows-sysmon", "maliciousservice"):
        (S, "Remote sc \\\\host create (LOLBin variant)"),
    ("splunk__T1543.003__lateral_movement_powershell__windows-sysmon", "qbzgludy"):
        (S, "Random-named service whose ImagePath runs hidden PowerShell with a gzip+base64 payload"),
    # ---- Splunk T1547.001 ----
    ("splunk__T1547.001__atomic_red_team__windows-sysmon", "hklm\\runonce\\nextrun"):
        (S, "RunOnce value that downloads and executes a remote script (IEX DownloadString)"),
    ("splunk__T1547.001__atomic_red_team__windows-sysmon", "hklm\\runonceex\\0001\\depend\\1"):
        (S, "RunOnceEx Depend entry loading a DLL"),
    ("splunk__T1547.001__atomic_red_team__windows-sysmon", "hku\\run\\atomic red team"):
        (S, "Atomic test: reg add Run value"),
    ("splunk__T1547.001__atomic_red_team__windows-sysmon", "npf"):
        (N, "Npcap driver, background"),
    # ---- EVTX-ATTACK-SAMPLES ----
    ("evtxattack__hidden_run_keyvalue", "hklm\\run\\(empty name)"):
        (S, "Run value with an empty/NUL name (hidden), written by a.exe from C:\\Users\\Public, runs c:\\windows\\tasks\\taskhost.exe"),
}


# Later changes to an entry that already existed ("modify" cases), keyed by (source, item, case_no).
# Modify cases of items labeled normal are normal; every modify case of any other item must be listed here.
SD = "splunk__T1053.005__taskschedule__sd_delete_windows-sysmon"
LOL = "splunk__T1543.003__lateral_movement_lolbas__windows-sysmon"
MODIFY_LABELS = {
    **{(SD, t, 1): (S, "reg.exe deletes the task's security descriptor (SD) to hide it from listing")
       for t in ("haag", "atomic-t1053.005", "atomictask", "t1053_005_onstartup", "t1053_005_onlogon",
                 "t1053_005_wmi", "spawn")},
    **{(SD, t, 2): (A, "regedit.exe deletes the task's tree key: hiding or manual cleanup, input cannot tell")
       for t in ("atomic-t1053.005", "atomictask", "t1053_005_onstartup", "t1053_005_onlogon", "t1053_005_wmi", "spawn")},
    (LOL, "maliciousservice", 1): (S, "Remote service re-created with rundll32.exe as its binary"),
    (LOL, "maliciousservice", 2): (S, "Remote service re-created to run rundll32.exe with a DLL argument"),
    (LOL, "maliciousservice", 3): (S, "Remote service re-created to run rundll32.exe evil.dll"),
}
