---
title: Tasks Folder Evasion
summary: |-
  The Tasks folder in system32 and syswow64 are globally writable paths.
  Adversaries can take advantage of this and load or influence any script hosts or ANY .NET Application
  in Tasks to load and execute a custom assembly into cscript, wscript, regsvr32, mshta, eventvwr
sigma_id: cc4e02ba-9c06-48e2-b09e-2500cace9ae0
status: test
level: high
platform: windows
logsource: windows / process_creation
tactics:
  - TA0004
  - TA0003
  - TA0002
  - TA0005
techniques:
  - T1574.001
author: Sreeman
date: '2020-01-13'
modified: '2022-12-25'
falsepositives:
  - Unknown
references:
  - https://web.archive.org/web/20200116124158/https://twitter.com/subTee/status/1216465628946563073
  - https://web.archive.org/web/20201030210421/https://gist.github.com/am0nsec/8378da08f848424e4ab0cc5b317fdd26
source:
  name: SigmaHQ
  url: https://github.com/SigmaHQ/sigma/blob/76e3698604b4a183c12c8f358bd106b099cc4fda/rules/windows/process_creation/proc_creation_win_susp_task_folder_evasion.yml
  license: DRL-1.1
  license_url: https://github.com/SigmaHQ/Detection-Rule-License
format: Sigma
---

```yaml
title: Tasks Folder Evasion
id: cc4e02ba-9c06-48e2-b09e-2500cace9ae0
status: test
description: |
    The Tasks folder in system32 and syswow64 are globally writable paths.
    Adversaries can take advantage of this and load or influence any script hosts or ANY .NET Application
    in Tasks to load and execute a custom assembly into cscript, wscript, regsvr32, mshta, eventvwr
references:
    - https://web.archive.org/web/20200116124158/https://twitter.com/subTee/status/1216465628946563073
    - https://web.archive.org/web/20201030210421/https://gist.github.com/am0nsec/8378da08f848424e4ab0cc5b317fdd26
author: Sreeman
date: 2020-01-13
modified: 2022-12-25
tags:
    - attack.privilege-escalation
    - attack.persistence
    - attack.execution
    - attack.stealth
    - attack.t1574.001
logsource:
    product: windows
    category: process_creation
detection:
    selection1:
        CommandLine|contains:
            - 'echo '
            - 'copy '
            - 'type '
            - 'file createnew'
    selection2:
        CommandLine|contains:
            - ' C:\Windows\System32\Tasks\'
            - ' C:\Windows\SysWow64\Tasks\'
    condition: all of selection*
falsepositives:
    - Unknown
level: high
```
