# 1. Symulacja 5 technik MITRE ATT&CK za pomocą Atomic Red Team (z czyszczeniem środowiska)
$tests = @(
    @{ Technique = "T1547.001"; Number = 1 },
    @{ Technique = "T1059.001"; Number = 1 },
    @{ Technique = "T1562.001"; Number = 1 },
    @{ Technique = "T1053.005"; Number = 1 },
    @{ Technique = "T1003.001"; Number = 2 }
)

foreach ($t in $tests) {
    Invoke-AtomicTest $t.Technique -TestNumbers $t.Number
    Start-Sleep -Seconds 5
    Invoke-AtomicTest $t.Technique -TestNumbers $t.Number -Cleanup
}

# 2. Test generowania False Positive dla T1053.005 (weryfikacja wyjątków reguły)
schtasks /create /tn "Admin_Daily_Backup" /tr "powershell.exe -File C:\AdminScripts\backup.ps1" /sc daily /st 02:00 /f
schtasks /delete /tn "Admin_Daily_Backup" /f

# 3. Pomiar zużycia pamięci RAM (Working Set) oraz czasu CPU przez Sysmon64 i winlogbeat
Get-Process Sysmon64, winlogbeat | Select-Object Name, Id,
    @{Name="RAM_MB";Expression={[math]::Round($_.WorkingSet64 / 1MB, 2)}},
    @{Name="CPU_Seconds";Expression={[math]::Round($_.CPU, 2)}} |
    Format-Table -AutoSize