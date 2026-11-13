' Benign VBScript - legitimate Windows automation using multiple COM objects
' Demonstrates normal administrative scripting without malicious behavior

' File system operations
Dim fso, folder, files, file
Set fso = CreateObject("Scripting.FileSystemObject")
Set folder = fso.GetFolder("C:\Users\Public\Documents")
For Each file In folder.Files
    WScript.Echo file.Name & " - " & file.Size & " bytes"
Next

' Dictionary for data processing
Dim dict
Set dict = CreateObject("Scripting.Dictionary")
dict.Add "server1", "192.168.1.10"
dict.Add "server2", "192.168.1.11"
For Each key In dict.Keys
    WScript.Echo key & " -> " & dict(key)
Next

' Network drive mapping
Dim net
Set net = CreateObject("WScript.Network")
' net.MapNetworkDrive "Z:", "\\server\share"  ' Commented out for safety

' ADODB.Stream for local file processing (not downloading payloads)
Dim stream
Set stream = CreateObject("ADODB.Stream")
stream.Type = 2 ' adTypeText
stream.Charset = "UTF-8"
stream.Open
stream.WriteText "Local configuration data"
stream.SaveToFile "C:\Temp\config.txt", 2
stream.Close

' Shell.Application for system operations
Dim shellApp
Set shellApp = CreateObject("Shell.Application")
' shellApp.ShellExecute "notepad.exe", "", "", "open", 1  ' Commented out for safety

WScript.Echo "Administrative tasks completed successfully."