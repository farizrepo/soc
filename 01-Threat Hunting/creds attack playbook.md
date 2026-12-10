## Credential Attack

### Introduction

###  1. Detect Kerberoasting

#### Detect & Investigation
**1. Potential Kerberoasting – Multiple Unique SPN Requests Within 1 Minute **

Detection Logic Summary:

- **Kerberos Service Ticket Requests (EventCode 4769):** Monitors TGS requests and excludes computer accounts (names ending in `$`) and `krbtgt` to reduce normal authentication noise.
- **SPN Aggregation:** Groups requests by `Account_Name` within 1-minute windows and counts the number of unique SPNs requested, total requests, targeted services, source IPs, and Domain Controllers.
- **Detection Condition:** Flags accounts requesting Service Tickets for more than two unique SPNs (`unique_spns > 2`) within one minute.
- **Interpretation:** Multiple TGS requests targeting different service accounts within a short period may indicate Kerberoasting activity. The source IP and targeted services help identify the originating machine and potentially targeted accounts. However, legitimate service activity may produce similar patterns and should be investigated.
```
index=* EventCode=4769 Service_Name!="*$" Service_Name!="krbtgt"
| eval src_ip = replace(Client_Address, "^::ffff:", "")
| bin _time span=1m
| stats dc(Service_Name)         as unique_spns
        count                    as request_count 
        values(Service_Name)    as targeted_services
        values(src_ip)           as source_ips
        values(host)            as dc_hosts
        by Account_Name, _time
| where unique_spns > 2
| table _time, Account_Name, source_ips, dc_hosts, request_count, unique_spns, targeted_services sort - _time
```
![image alt](https://github.com/farizrepo/soc/blob/bb5acba2df07aa12d0bc2df0b270f55233148267/source/kerberoasting-creds-attack-walkthrough.png)


### 2. Detect AS-REP 
#### Detection & Investigation
**1. Detect Potential AS-REP Roasting Attempts in Active Directory**

Detection Logic Summary:
-  **Initial Signal:** Per-1-minute count of Kerberos Event ID `4768` (TGT requests) with `Pre_Authentication_Type=0`, indicating authentication requests without Kerberos pre-authentication.
- **Targeted Accounts:** Counts distinct `Account_Name` values and identifies accounts targeted by these requests.
- **Follow-up Activity:** Correlates Kerberos Event ID `4769` (TGS requests) and Event ID `4624` (successful logons) within the same one-minute window and source IP.
- **Interpretation:** Multiple TGT requests without pre-authentication from the same source IP may indicate AS-REP Roasting activity. The `targeted_accounts` field identifies potentially targeted accounts, while `encryption_types` provides additional context about the Kerberos ticket encryption. The presence of TGS requests or successful logons may provide additional authentication context for investigation. Sorting by the latest timestamp helps prioritize recent activity.

```
index=* (EventCode=4768 OR EventCode=4769 OR EventCode=4624)
| eval event_type = case(EventCode=4768, "TGT", EventCode=4769, "TGS", EventCode=4624, "LOGON", true(), "OTHER")
| eval src_ip = replace(Client_Address, "^::ffff:", "")
| eval is_no_preauth = if(EventCode=4768 AND Pre_Authentication_Type="0", 1, 0)
| bin _time span=1m
| stats dc(eval(if(is_no_preauth=1, Account_Name, null())))     as unique_no_preauth_accounts
        count(eval(event_type="TGT" AND is_no_preauth=1))      as no_preauth_tgt
        count(eval(event_type="TGS"))                          as tgs_requests
        count(eval(event_type="LOGON"))                        as logon_events
        values(eval(if(is_no_preauth=1, Account_Name, null()))) as targeted_accounts
        values(Ticket_Encryption_Type)                          as encryption_types
        values(host)                                           as dc_hosts
        by src_ip, _time
| eval follow_up_present = if(tgs_requests > 0 OR logon_events > 0, "yes", "no")
| where no_preauth_tgt > 0
| table _time, src_ip, dc_hosts, targeted_accounts, no_preauth_tgt, unique_no_preauth_accounts,
        tgs_requests, logon_events, rc4_count, encryption_types, follow_up_present
| sort - _time
```
![image alt](https://github.com/farizrepo/soc/blob/b1670c829e04fb163f40384364b0b2d2377e5b46/source/asrep-creds-attack-walkthrough.png)


### 3. LSASS Dump
```
index=* EventCode=10 TargetImage="*\\lsass.exe"
| rex field=CallTrace max_match=0 "(?i)(?<CallTrace_Module>[^|\r\n]+?\.(?:exe|dll))(?:\+[0-9a-f]+|$)"
| eval CallTrace_Module=mvmap(CallTrace_Module, trim(CallTrace_Module))
| where NOT (
    (SourceImage="C:\\Windows\\System32\\csrss.exe"   AND GrantedAccess IN ("0x1000","0x1400")) OR
    (SourceImage="C:\\Windows\\System32\\WerFault.exe" AND GrantedAccess="0x1000") OR
    (SourceImage="C:\\Windows\\System32\\svchost.exe"  AND GrantedAccess="0x1010")
  )
| where GrantedAccess IN ("0x1010","0x1FFFFF")
   OR CallTrace="*UNKNOWN(*"
   OR CallTrace="*dbgcore.dll*"
   OR CallTrace="*dbghelp.dll*"
| stats values(CallTrace_Module) AS CallTrace_Module
        BY _time, SourceImage, SourceUser, GrantedAccess
| sort - _time
```


### 4. Detecting DCSync
#### Detection & Investigation
```
index=* EventCode=4662 Access_Mask=0x100 ("1131f6ad" OR "1131f6aa" OR "89e95b76")
| eval event_type = "dcsync"
| eval is_machine = if(like(user,"%$"),1,0)
| eval repl_guid = case(
      like(_raw,"%1131f6ad%"), "1131f6ad(Get-Changes-All)",
      like(_raw,"%1131f6aa%"), "1131f6aa(Get-Changes)",
      like(_raw,"%89e95b76%"), "89e95b76(Get-Changes-In-Filtered-Set)",
      true(), null())
| append [
    search index=* EventCode=4624
    | eval event_type = "logon"
    | eval src_ip = if(Source_Network_Address="-" OR isnull(Source_Network_Address), null(),
                       replace(Source_Network_Address, "^::ffff:", ""))
  ]
| stats count(eval(event_type="dcsync")) as dcsync_events
        count(eval(event_type="dcsync" AND is_machine=0)) as non_machine_events
        count(eval(event_type="dcsync" AND is_machine=1)) as machine_events
        values(eval(if(event_type="dcsync", repl_guid, null()))) as replication_guids
        values(eval(if(event_type="dcsync", host, null()))) as event_hosts
        values(eval(if(event_type="dcsync", user, null()))) as dcsync_users
        values(eval(if(event_type="logon", src_ip, null()))) as source_ips
        values(eval(if(event_type="logon", Logon_Type, null()))) as logon_types
        values(eval(if(event_type="dcsync", _time, null()))) as dcsync_times
        by Logon_ID
| where dcsync_events > 0

| table dcsync_times, dcsync_users, Logon_ID, event_hosts, source_ips, logon_types,
        replication_guids, dcsync_events, non_machine_events
| sort - dcsync_times
```


### 5. Detecting NTDS.dit Extraction
#### Detection & Investigation
```
index=* (EventCode=1 OR EventCode=11)
| eval is_proc = if(EventCode=1, 1, 0)
| eval is_file = if(EventCode=11, 1, 0)
| eval img_lc = lower(Image)
| eval cmd_lc = lower(CommandLine)
| eval tf_lc  = lower(TargetFilename)
| eval is_ntdsutil = if(is_proc=1 AND like(img_lc, "%ntdsutil.exe"), 1, 0)
| eval is_vssadmin = if(is_proc=1 AND like(img_lc, "%vssadmin.exe"), 1, 0)
| eval is_copy     = if(is_proc=1 AND (
      like(img_lc, "%copy.exe")
      OR (like(img_lc, "%cmd.exe") AND like(cmd_lc, "%copy %"))
      OR (like(img_lc, "%powershell.exe") AND like(cmd_lc, "%copy-item%"))
  ), 1, 0)
| eval sig_ntdsutil_ifm     = if(is_ntdsutil=1 AND isnotnull(cmd_lc) AND like(cmd_lc, "%ifm%") AND like(cmd_lc, "%create%"), 1, 0)
| eval sig_vssadmin_create  = if(is_vssadmin=1 AND isnotnull(cmd_lc) AND like(cmd_lc, "%create shadow%"), 1, 0)
| eval sig_vssadmin_delete  = if(is_vssadmin=1 AND isnotnull(cmd_lc) AND like(cmd_lc, "%delete shadow%"), 1, 0)
| eval sig_copy_from_shadow = if(is_copy=1 AND isnotnull(cmd_lc) AND like(cmd_lc, "%harddiskvolumeshadowcopy%") AND (like(cmd_lc, "%ntds%") OR like(cmd_lc, "%system%")), 1, 0)
| eval sig_file_ntds = if(is_file=1 AND like(tf_lc, "%ntds.dit"), 1, 0)
| eval sig_file_hive = if(is_file=1 AND like(tf_lc, "%system") AND NOT like(tf_lc, "%system32%"), 1, 0)
| eval suspicious_cmd = if(
      sig_ntdsutil_ifm=1 OR sig_vssadmin_create=1 OR sig_vssadmin_delete=1 OR sig_copy_from_shadow=1,
      CommandLine, null())
| eval suspicious_file = if(sig_file_ntds=1 OR sig_file_hive=1, TargetFilename, null())
| bin _time span=5m
| stats sum(sig_ntdsutil_ifm)     as ntdsutil_ifm_count
        sum(sig_vssadmin_create)  as vss_create_count
        sum(sig_vssadmin_delete)  as vss_delete_count
        sum(sig_copy_from_shadow) as copy_shadow_count
        sum(sig_file_ntds)        as file_ntds_count
        sum(sig_file_hive)        as file_hive_count
        values(suspicious_cmd)    as command_lines
        values(suspicious_file)   as written_files
        values(eval(if(is_proc=1, ParentImage, null()))) as parent_images
        values(eval(if(is_proc=1, User, null())))        as users
        by host, _time
| where ntdsutil_ifm_count>0 OR vss_create_count>0 OR copy_shadow_count>0 OR file_ntds_count>0
| eval confidence =
    if(vss_create_count>0 AND copy_shadow_count>0 AND vss_delete_count>0, "HIGH",
    if(ntdsutil_ifm_count>0 AND file_ntds_count>0,                       "HIGH",
    if(copy_shadow_count>0 OR ntdsutil_ifm_count>0,                     "MEDIUM",
    if(file_ntds_count>0,                                               "MEDIUM",
                                                                         "LOW"))))
| table _time, host, users, confidence,
        ntdsutil_ifm_count, vss_create_count, vss_delete_count, copy_shadow_count, file_ntds_count, file_hive_count,
        command_lines, written_files, parent_images
| sort - _time
```
