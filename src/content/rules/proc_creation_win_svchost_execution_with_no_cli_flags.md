---
title: Svchost Execution Without CLI Flags
summary: |-
  Detects svchost.exe execution where the CommandLine contains no flags after the executable name.
  Legitimate svchost instances always include service group flags (e.g. "-k NetworkService"), so a
  CommandLine ending at the executable path is abnormal and may indicate a malicious process spawning
  svchost for code injection or other malicious activity.
sigma_id: 16c37b52-b141-42a5-a3ea-bbe098444397
status: test
level: high
platform: windows
logsource: windows / process_creation
tactics:
  - TA0004
  - TA0005
techniques:
  - T1055
author: David Burkett, @signalblur
date: '2019-12-28'
modified: '2026-12-01'
falsepositives:
  - Unknown
references:
  - https://web.archive.org/web/20180718061628/https://securitybytes.io/blue-team-fundamentals-part-two-windows-processes-759fe15965e2
source:
  name: SigmaHQ
  url: https://github.com/SigmaHQ/sigma/blob/76e3698604b4a183c12c8f358bd106b099cc4fda/rules/windows/process_creation/proc_creation_win_svchost_execution_with_no_cli_flags.yml
  license: DRL-1.1
  license_url: https://github.com/SigmaHQ/Detection-Rule-License
format: Sigma
---

```yaml
title: Svchost Execution Without CLI Flags
id: 16c37b52-b141-42a5-a3ea-bbe098444397
status: test
description: |
    Detects svchost.exe execution where the CommandLine contains no flags after the executable name.
    Legitimate svchost instances always include service group flags (e.g. "-k NetworkService"), so a
    CommandLine ending at the executable path is abnormal and may indicate a malicious process spawning
    svchost for code injection or other malicious activity.
references:
    - https://web.archive.org/web/20180718061628/https://securitybytes.io/blue-team-fundamentals-part-two-windows-processes-759fe15965e2
author: David Burkett, @signalblur
date: 2019-12-28
modified: 2026-12-01
tags:
    - attack.privilege-escalation
    - attack.stealth
    - attack.t1055
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|endswith:
            - 'svchost.exe'
            - 'svchost.exe '
            - 'svchost.exe"'
            - 'svchost.exe" '
        Image|endswith: '\svchost.exe'
    filter_main_msmpeng:
        ParentImage|startswith:
            - 'C:\ProgramData\Microsoft\Windows Defender\Platform\'
            - 'C:\Program Files\Windows Defender\'
            - 'C:\Program Files (x86)\Windows Defender\'
        ParentImage|endswith: '\MsMpEng.exe'
    filter_main_rpcnet:
        ParentImage|startswith:
            - 'C:\Windows\System32\'
            - 'C:\Windows\SysWOW64\'
        ParentImage|endswith:
            - '\rpcnet.exe'
            - '\rpcnetp.exe'
    condition: selection and not 1 of filter_main_*
falsepositives:
    - Unknown
level: high
```
