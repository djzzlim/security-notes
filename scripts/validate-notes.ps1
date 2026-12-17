$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $repoRoot

$errors = @()

# 1. Validate SUMMARY.md links exist and are unique
$summaryPath = Join-Path $repoRoot 'SUMMARY.md'
$summaryContent = Get-Content $summaryPath -Raw
$summaryLinks = [regex]::Matches($summaryContent, '\[[^\]]+\]\(([^)#]+\.md)(?:#[^)]*)?\)') |
    ForEach-Object { $_.Groups[1].Value }

$duplicates = $summaryLinks | Group-Object | Where-Object { $_.Count -gt 1 }
foreach ($dup in $duplicates) {
    $errors += "SUMMARY.md duplicate link target: $($dup.Name) ($($dup.Count)x)"
}

foreach ($link in $summaryLinks) {
    $resolved = Join-Path $repoRoot $link
    if (-not (Test-Path $resolved)) {
        $errors += "SUMMARY.md missing target: $link"
    }
}

# 2. Validate all Markdown files for relative links, balanced fences, and Obsidian wiki links
$mdFiles = Get-ChildItem -Path $repoRoot -Filter '*.md' -Recurse | Where-Object {
    $_.FullName -notmatch '\\\.git\\' -and $_.Name -ne 'AGENTS.md'
}

foreach ($file in $mdFiles) {
    $content = Get-Content $file.FullName -Raw
    $relPath = $file.FullName.Substring($repoRoot.Length + 1).Replace('\', '/')

    # Balanced fenced code blocks
    $fenceCount = ([regex]::Matches($content, '(?m)^```')).Count
    if ($fenceCount % 2 -ne 0) {
        $errors += "${relPath}: unbalanced code fences ($fenceCount)"
    }

    # Obsidian wiki links (check outside fenced and inline code)
    $withoutCode = [regex]::Replace($content, '(?s)```.*?```', '')
    $withoutInlineCode = [regex]::Replace($withoutCode, '`[^`\r\n]+`', '')
    if ($withoutInlineCode -match '\[\[[^\]]+\]\]') {
        $errors += "${relPath}: Obsidian [[...]] wiki link detected"
    }

    # Relative .md and image links resolve
    [regex]::Matches($withoutInlineCode, '!?\[[^\]]*\]\(([^)#\s]+(?:\.md|\.png|\.jpe?g|\.gif|\.svg|\.webp))(?:#[^)]*)?\)') | ForEach-Object {
        $target = $_.Groups[1].Value
        if ($target -notmatch '^(?:https?|mailto|file)://') {
            $resolved = Join-Path $file.DirectoryName $target
            if (-not (Test-Path $resolved)) {
                $errors += "${relPath}: broken relative link -> $target"
            }
        }
    }
}

if ($errors.Count -gt 0) {
    Write-Host "Validation FAILED with $($errors.Count) error(s):" -ForegroundColor Red
    $errors | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
    exit 1
}

Write-Host "Validation PASSED ($($summaryLinks.Count) SUMMARY links, $($mdFiles.Count) markdown files)." -ForegroundColor Green
exit 0
