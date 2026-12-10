## Credential Attack

### Introduction

###  1. SMB Lateral Movement

#### Detect & Investigation
```
index=win EventCode=5140 Share_Name IN ("*\\ADMIN$\*", "*\\C$\*")
| stats dc(host) AS targets values(host) AS target_hosts by Source_Address, user
| where targets >= 2
| join type=inner Source_Address
    [ search index=win EventCode=4624 user=*$ 
      | eval src_host=replace(user,"\$","") 
      | stats values(src_host) AS src_host by Source_Network_Address 
      | rename Source_Network_Address AS Source_Address ]
| join type=inner src_host
    [ search index=win EventCode=1 CommandLine="*ADMIN$*" 
      | stats values(Image) AS Image values(CommandLine) AS CommandLine 
              values(User) AS proc_user by host 
      | rename host AS src_host ]
| table Source_Address, src_host, user, proc_user, Image, CommandLine, targets, target_hosts
```

###  2. PsExec Lateral Movement

#### Detect & Investigation
```
index=win [
    search index=win (
        (EventCode=7045 AND Service_Name="*PSEXESVC*")
        OR
        (EventCode=17 AND Image="*PSEXESVC*")
        OR
        (EventCode=1 AND Image="*PsExec*")
    )
    | dedup host
    | fields host
]
| search (
    (EventCode=1 AND (ParentImage="*PSEXESVC*" OR Image="*PsExec*"))
    OR
    (EventCode=5145 AND Relative_Target_Name="*PSEXE*")
)
| bin _time span=1m
| stats 
        values(EventCode)               as EventCodes
        values(User)                    as Users
        values(ParentImage)             as ParentImages
        values(Image)                   as Images
        values(CommandLine)             as CommandLines
        values(Relative_Target_Name)    as Relative_Target_Names
        values(Share_Name)              as Share_Names
        by _time, host
| sort 0 _time
```
#### MITRE ATT&CK Summary

###  3. RDP Lateral Movement

#### Detect & Investigation
