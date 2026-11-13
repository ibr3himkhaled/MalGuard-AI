' Suspicious VBScript - encoded payload reconstruction and execution
' Encoded payload reconstruction -> dynamic execution (HIGH severity through correlation)

Dim shell, encoded, decoded
Set shell = CreateObject("WScript.Shell")

' Base64 encoded: "cmd.exe /c calc.exe"
encoded = "Y21kLmV4ZSAvYyBjYWxjLmV4ZQ=="

' Decode using custom function (simulating atob)
Function Base64Decode(str)
    Dim xml, node
    Set xml = CreateObject("MSXML2.DOMDocument.6.0")
    Set node = xml.CreateElement("base64")
    node.DataType = "bin.base64"
    node.Text = str
    Base64Decode = node.NodeTypedValue
End Function

decoded = Base64Decode(encoded)

' Obfuscation: character reconstruction using Chr()
Dim obfuscated
obfuscated = Chr(99) & Chr(97) & Chr(108) & Chr(99) & Chr(46) & Chr(101) & Chr(120) & Chr(101)
obfuscated = obfuscated & Chr(32) & Chr(47) & Chr(99) & Chr(32) & Chr(99) & Chr(97) & Chr(108) & Chr(99) & Chr(46) & Chr(101) & Chr(120) & Chr(101)

' Dynamic execution via Eval
Eval "shell.Run " & Chr(34) & decoded & Chr(34) & ", 0, False"