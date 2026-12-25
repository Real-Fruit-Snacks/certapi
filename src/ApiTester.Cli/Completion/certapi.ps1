# certapi tab completion for Windows PowerShell 5.1 and PowerShell 7.
# Load with: certapi completion powershell | Out-String | Invoke-Expression
Register-ArgumentCompleter -Native -CommandName 'certapi', 'certapi.exe' -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $words = New-Object System.Collections.Generic.List[string]
    foreach ($e in ($commandAst.CommandElements | Select-Object -Skip 1)) {
        if ($e.Extent.StartOffset -ge $cursorPosition) { break }
        if ($e.Extent.EndOffset -le $cursorPosition -and $e -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
            $words.Add($e.Value)
        } else {
            $t = $e.Extent.Text
            if ($e.Extent.EndOffset -gt $cursorPosition) { $t = $t.Substring(0, $cursorPosition - $e.Extent.StartOffset) }
            $words.Add($t.Trim('"', "'"))
        }
    }
    $exe = $commandAst.CommandElements[0].Extent.Text.Trim('"', "'")
    # Windows PowerShell drops an empty argument on its way to a program, so an empty word
    # under the cursor is said with --empty instead.
    $flag = if ($wordToComplete -eq '') { '--empty' } else { '--word' }
    # certapi writes UTF-8, and PowerShell reads a program's output in the console's encoding.
    $encoding = [Console]::OutputEncoding
    try {
        try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch { }
        $found = & $exe __complete $flag -- @words 2>$null
    } finally {
        try { [Console]::OutputEncoding = $encoding } catch { }
    }
    foreach ($line in $found) {
        if ([string]::IsNullOrEmpty($line)) { continue }
        # A line may carry a description after a tab: shown as the tooltip.
        $r, $tip = $line -split "`t", 2
        if (-not $tip) { $tip = $r }
        # PowerShell takes the curly quotes for quotes as well.
        $text = if ($r -match '[\s''"`$;,(){}@&|<>#\u2018-\u201e]') { "'" + ($r -replace "(['\u2018-\u201b])", '$1$1') + "'" } else { $r }
        $kind = if ($r.StartsWith('-')) { 'ParameterName' } else { 'ParameterValue' }
        [System.Management.Automation.CompletionResult]::new($text, $r, $kind, $tip)
    }
}
