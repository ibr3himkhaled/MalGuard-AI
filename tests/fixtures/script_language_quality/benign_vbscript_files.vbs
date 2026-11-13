' Benign VBScript - file system reporting
Dim fso, folder, files
Set fso = CreateObject("Scripting.FileSystemObject")
Set folder = fso.GetFolder("C:\Users\Public\Documents")
For Each file In folder.Files
    WScript.Echo file.Name & " - " & file.Size & " bytes"
Next
WScript.Echo "Document scan complete."
