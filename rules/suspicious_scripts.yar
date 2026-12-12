// Conservative script rules: each one needs several indicators together to limit false alarms.

rule Script_PowerShell_Hidden_Downloader
{
    meta:
        description = "PowerShell that hides its window, bypasses policy and downloads then runs code"
    strings:
        $hidden = /-w(indowstyle)?\s+hidden/ nocase
        $bypass = /-ep\s+bypass|-executionpolicy\s+bypass/ nocase
        $dl1 = "DownloadString" nocase
        $dl2 = "DownloadFile" nocase
        $dl3 = "Invoke-WebRequest" nocase
        $iex = /\biex\b|Invoke-Expression/ nocase
    condition:
        filesize < 2MB and $hidden and $bypass and ($dl1 or $dl2 or $dl3) and $iex
}

rule Script_PowerShell_EncodedCommand_Hidden
{
    meta:
        description = "Hidden PowerShell launching a Base64 encoded command"
    strings:
        $ps = "powershell" nocase
        $enc = /-e(nc|ncodedcommand)?\s+[A-Za-z0-9+\/=]{80,}/ nocase
        $hidden = /-w(indowstyle)?\s+hidden/ nocase
    condition:
        filesize < 2MB and $ps and $enc and $hidden
}

rule Tool_Mimikatz_Strings
{
    meta:
        description = "Strings of the Mimikatz credential dumper"
    strings:
        $a = "sekurlsa::logonpasswords" nocase
        $b = "gentilkiwi" nocase
        $c = "mimikatz" nocase
        $d = "lsadump::sam" nocase
    condition:
        2 of them
}
