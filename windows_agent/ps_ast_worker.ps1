<#
SpectreKernel Read-Only PowerShell AST Parser Worker (Phase 2).
Reads newline-delimited JSON objects on stdin: {"id": "...", "b64": "<utf8 base64 source>"}
Parses source strictly as untrusted data via System.Management.Automation.Language.Parser::ParseInput.
NEVER executes, evaluates, imports, or invokes inspected script content.
#>
[Console]::InputEncoding = [System.Text.Encoding]::UTF8
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = "Stop"

$MAX_NODES = 12000

function Get-SafeText([object]$val, [int]$maxLen = 220) {
    if ($null -eq $val) { return "" }
    $s = [string]$val
    if ($s.Length -gt $maxLen) { return $s.Substring(0, $maxLen) }
    return $s
}

function Fold-PureAstValue {
    param(
        [System.Management.Automation.Language.Ast]$node,
        [int]$depth = 0
    )
    if ($null -eq $node -or $depth -gt 8) { return $null }

    if ($node -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
        return $node.Value
    }
    if ($node -is [System.Management.Automation.Language.ConstantExpressionAst]) {
        return $node.Value
    }
    if ($node -is [System.Management.Automation.Language.ParenExpressionAst]) {
        if ($null -ne $node.Pipeline -and $node.Pipeline.PipelineElements.Count -eq 1) {
            $el = $node.Pipeline.PipelineElements[0]
            if ($el -is [System.Management.Automation.Language.CommandExpressionAst]) {
                return (Fold-PureAstValue -node $el.Expression -depth ($depth + 1))
            }
        }
        return $null
    }
    if ($node -is [System.Management.Automation.Language.CommandExpressionAst]) {
        return (Fold-PureAstValue -node $node.Expression -depth ($depth + 1))
    }
    if ($node -is [System.Management.Automation.Language.ConvertExpressionAst]) {
        $tName = $node.Type.TypeName.FullName
        if ($tName -match '(?i)^(?:System\.)?Char$') {
            $inner = Fold-PureAstValue -node $node.Child -depth ($depth + 1)
            if ($inner -is [int] -or $inner -is [long] -or $inner -is [byte]) {
                $num = [int]$inner
                if ($num -ge 0 -and $num -le 65535) {
                    return [string]([char]$num)
                }
            }
        }
        return $null
    }
    if ($node -is [System.Management.Automation.Language.BinaryExpressionAst]) {
        if ($node.Operator -eq [System.Management.Automation.Language.TokenKind]::Plus) {
            $lhs = Fold-PureAstValue -node $node.Left -depth ($depth + 1)
            $rhs = Fold-PureAstValue -node $node.Right -depth ($depth + 1)
            if ($lhs -is [string] -and $rhs -is [string]) {
                $combined = $lhs + $rhs
                if ($combined.Length -le 2048) { return $combined }
            }
        }
        elseif ($node.Operator -eq [System.Management.Automation.Language.TokenKind]::Format) {
            $fmt = Fold-PureAstValue -node $node.Left -depth ($depth + 1)
            if ($fmt -is [string]) {
                $rhsVals = @()
                if ($node.Right -is [System.Management.Automation.Language.ArrayLiteralAst]) {
                    foreach ($elem in $node.Right.Elements) {
                        $fv = Fold-PureAstValue -node $elem -depth ($depth + 1)
                        if ($null -eq $fv) { return $null }
                        $rhsVals += $fv
                    }
                }
                else {
                    $fv = Fold-PureAstValue -node $node.Right -depth ($depth + 1)
                    if ($null -eq $fv) { return $null }
                    $rhsVals += $fv
                }
                try {
                    $outFmt = [string]::Format($fmt, [object[]]$rhsVals)
                    if ($outFmt.Length -le 2048) { return $outFmt }
                }
                catch {
                    return $null
                }
            }
        }
    }
    return $null
}

function Analyze-PsAstJson {
    param([string]$id, [string]$b64)

    $source = ""
    try {
        $bytes = [System.Convert]::FromBase64String($b64)
        $source = [System.Text.Encoding]::UTF8.GetString($bytes)
    }
    catch {
        return @{
            id = $id
            ok = $false
            error = "base64_decode_error"
        }
    }

    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($source, [ref]$tokens, [ref]$errors)

    $parseErrors = New-Object System.Collections.ArrayList
    if ($null -ne $errors) {
        foreach ($err in $errors) {
            if ($parseErrors.Count -ge 25) { break }
            $lineNo = 0
            $colNo = 0
            if ($null -ne $err.Extent) {
                $lineNo = [int]$err.Extent.StartLineNumber
                $colNo = [int]$err.Extent.StartColumnNumber
            }
            [void]$parseErrors.Add(@{
                message = (Get-SafeText $err.Message 160)
                line = $lineNo
                column = $colNo
            })
        }
    }

    $commentCount = 0
    if ($null -ne $tokens) {
        foreach ($tok in $tokens) {
            if ($tok.Kind -eq [System.Management.Automation.Language.TokenKind]::Comment) {
                $commentCount++
            }
        }
    }

    $allNodes = $ast.FindAll({ $true }, $true)
    $nodeCount = 0
    $truncated = $false

    $commands = New-Object System.Collections.ArrayList
    $memberCalls = New-Object System.Collections.ArrayList
    $memberReads = New-Object System.Collections.ArrayList
    $typeRefs = New-Object System.Collections.ArrayList
    $assignments = New-Object System.Collections.ArrayList
    $stringLiterals = New-Object System.Collections.ArrayList
    $foldedStrings = New-Object System.Collections.ArrayList
    $loops = New-Object System.Collections.ArrayList
    $functions = New-Object System.Collections.ArrayList
    $seenStrings = New-Object 'System.Collections.Generic.HashSet[string]'
    $seenFolded = New-Object 'System.Collections.Generic.HashSet[string]'

    foreach ($node in $allNodes) {
        $nodeCount++
        if ($nodeCount -gt $MAX_NODES) {
            $truncated = $true
            break
        }

        $sLine = if ($null -ne $node.Extent) { [int]$node.Extent.StartLineNumber } else { 0 }
        $eLine = if ($null -ne $node.Extent) { [int]$node.Extent.EndLineNumber } else { $sLine }

        if ($node -is [System.Management.Automation.Language.FunctionDefinitionAst]) {
            [void]$functions.Add(@{
                name = (Get-SafeText $node.Name 80)
                start_line = $sLine
                end_line = $eLine
            })
        }
        elseif ($node -is [System.Management.Automation.Language.LoopStatementAst]) {
            [void]$loops.Add(@{
                kind = $node.GetType().Name
                start_line = $sLine
                end_line = $eLine
            })
        }
        elseif ($node -is [System.Management.Automation.Language.CommandAst]) {
            $cmdName = $node.GetCommandName()
            $invOp = if ($null -ne $node.InvocationOperator) { $node.InvocationOperator.ToString() } else { "Unknown" }
            $foldedHead = $null
            if ($node.CommandElements.Count -gt 0) {
                $headEl = $node.CommandElements[0]
                if ([string]::IsNullOrEmpty($cmdName)) {
                    $foldedHead = Fold-PureAstValue -node $headEl
                }
            }
            $argItems = New-Object System.Collections.ArrayList
            for ($i = 1; $i -lt $node.CommandElements.Count; $i++) {
                if ($argItems.Count -ge 20) { break }
                $el = $node.CommandElements[$i]
                if ($el -is [System.Management.Automation.Language.CommandParameterAst]) {
                    [void]$argItems.Add(@{
                        kind = "param"
                        name = (Get-SafeText $el.ParameterName 64)
                        value = (Get-SafeText (Fold-PureAstValue -node $el.Argument) 180)
                    })
                }
                else {
                    $fv = Fold-PureAstValue -node $el
                    $kindTag = if ($el -is [System.Management.Automation.Language.VariableExpressionAst]) { "var" } elseif ($null -ne $fv) { "const" } else { "expr" }
                    $txtVal = if ($null -ne $fv) { (Get-SafeText $fv 180) } elseif ($el -is [System.Management.Automation.Language.VariableExpressionAst]) { "$" + $el.VariablePath.UserPath } else { (Get-SafeText $el.Extent.Text 140) }
                    [void]$argItems.Add(@{
                        kind = $kindTag
                        value = $txtVal
                    })
                }
            }
            $headVar = ""
            if ($node.CommandElements.Count -gt 0 -and $node.CommandElements[0] -is [System.Management.Automation.Language.VariableExpressionAst]) {
                $headVar = "$" + $node.CommandElements[0].VariablePath.UserPath
            }
            [void]$commands.Add(@{
                name = (Get-SafeText $cmdName 120)
                folded_name = (Get-SafeText $foldedHead 120)
                head_var = (Get-SafeText $headVar 80)
                invocation_op = $invOp
                args = $argItems
                line = $sLine
            })
        }
        elseif ($node -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) {
            $mName = ""
            $mFolded = Fold-PureAstValue -node $node.Member
            if ($mFolded -is [string] -and $mFolded.Length -gt 0) {
                $mName = $mFolded
            }
            elseif ($node.Member -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
                $mName = $node.Member.Value
            }
            else {
                $mName = $node.Member.Extent.Text
            }
            $argTexts = New-Object System.Collections.ArrayList
            if ($null -ne $node.Arguments) {
                foreach ($a in $node.Arguments) {
                    if ($argTexts.Count -ge 10) { break }
                    $fa = Fold-PureAstValue -node $a
                    [void]$argTexts.Add((Get-SafeText $(if ($null -ne $fa) { $fa } else { $a.Extent.Text }) 160))
                }
            }
            $targetTxt = ""
            $targetVar = ""
            $targetType = ""
            if ($node.Expression -is [System.Management.Automation.Language.TypeExpressionAst]) {
                $targetType = $node.Expression.TypeName.FullName
            }
            elseif ($node.Expression -is [System.Management.Automation.Language.VariableExpressionAst]) {
                $targetVar = "$" + $node.Expression.VariablePath.UserPath
            }
            $targetTxt = Get-SafeText $node.Expression.Extent.Text 120
            [void]$memberCalls.Add(@{
                member = (Get-SafeText $mName 100)
                target_type = (Get-SafeText $targetType 120)
                target_var = (Get-SafeText $targetVar 80)
                target_text = $targetTxt
                static = [bool]$node.Static
                args = $argTexts
                line = $sLine
            })
        }
        elseif ($node -is [System.Management.Automation.Language.MemberExpressionAst]) {
            $mRead = Fold-PureAstValue -node $node.Member
            if ([string]::IsNullOrEmpty($mRead)) { $mRead = $node.Member.Extent.Text }
            [void]$memberReads.Add(@{
                member = (Get-SafeText $mRead 100)
                target = (Get-SafeText $node.Expression.Extent.Text 120)
                line = $sLine
            })
        }
        elseif ($node -is [System.Management.Automation.Language.TypeExpressionAst]) {
            [void]$typeRefs.Add(@{
                name = (Get-SafeText $node.TypeName.FullName 140)
                line = $sLine
            })
        }
        elseif ($node -is [System.Management.Automation.Language.AssignmentStatementAst]) {
            $lhsName = ""
            if ($node.Left -is [System.Management.Automation.Language.VariableExpressionAst]) {
                $lhsName = "$" + $node.Left.VariablePath.UserPath
            }
            elseif ($node.Left -is [System.Management.Automation.Language.ConvertExpressionAst] -and $node.Left.Child -is [System.Management.Automation.Language.VariableExpressionAst]) {
                $lhsName = "$" + $node.Left.Child.VariablePath.UserPath
            }
            elseif ($node.Left -is [System.Management.Automation.Language.MemberExpressionAst]) {
                $lhsName = Get-SafeText $node.Left.Extent.Text 140
            }
            if ($lhsName) {
                $rhsFold = Fold-PureAstValue -node $node.Right
                $rhsRaw = if ($null -ne $rhsFold) { [string]$rhsFold } else { $node.Right.Extent.Text }
                [void]$assignments.Add(@{
                    var = (Get-SafeText $lhsName 80)
                    folded = $(if ($null -ne $rhsFold) { (Get-SafeText $rhsFold 220) } else { $null })
                    raw = (Get-SafeText $rhsRaw 180)
                    line = $sLine
                })
            }
        }
        elseif ($node -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
            $sv = Get-SafeText $node.Value 220
            if ($sv.Length -gt 0 -and $seenStrings.Count -lt 250 -and $seenStrings.Add($sv)) {
                [void]$stringLiterals.Add($sv)
            }
        }
        elseif ($node -is [System.Management.Automation.Language.BinaryExpressionAst]) {
            $fv = Fold-PureAstValue -node $node
            if ($fv -is [string] -and $fv.Length -ge 3 -and $seenFolded.Count -lt 150) {
                $fSafe = Get-SafeText $fv 240
                if ($seenFolded.Add($fSafe)) {
                    [void]$foldedStrings.Add($fSafe)
                }
            }
        }
    }

    return @{
        id = $id
        ok = $true
        truncated = $truncated
        node_count = $nodeCount
        comment_count = $commentCount
        parse_errors = $parseErrors
        functions = $functions
        loops = $loops
        commands = $commands
        member_calls = $memberCalls
        member_reads = $memberReads
        type_refs = $typeRefs
        assignments = $assignments
        string_literals = $stringLiterals
        folded_strings = $foldedStrings
    }
}

while ($true) {
    $line = [Console]::In.ReadLine()
    if ($null -eq $line) { break }
    if ([string]::IsNullOrWhiteSpace($line)) { continue }
    try {
        $req = $line | ConvertFrom-Json
        if ($req.op -eq "ping") {
            [Console]::Out.WriteLine((@{ id = $req.id; ok = $true; pong = $true } | ConvertTo-Json -Compress))
            [Console]::Out.Flush()
            continue
        }
        $out = Analyze-PsAstJson -id ([string]$req.id) -b64 ([string]$req.b64)
        [Console]::Out.WriteLine(($out | ConvertTo-Json -Depth 7 -Compress))
        [Console]::Out.Flush()
    }
    catch {
        [Console]::Out.WriteLine((@{ id = ""; ok = $false; error = (Get-SafeText $_.Exception.Message 160) } | ConvertTo-Json -Compress))
        [Console]::Out.Flush()
    }
}
