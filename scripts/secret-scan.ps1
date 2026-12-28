$ErrorActionPreference = "Stop"
$patterns = @(
    'BEGIN (RSA|EC|OPENSSH|PRIVATE) KEY',
    'refresh[_-]?credential["'']?\s*[:=]\s*["''][^"'']{8,}',
    'access[_-]?token["'']?\s*[:=]\s*["''][^"'']{8,}',
    'session[_-]?key["'']?\s*[:=]\s*["''][^"'']{8,}'
)

# Deliberate public test vectors whose shape matches a credential pattern.
# Each entry is one file and one exact line (surrounding whitespace ignored).
# Any other matching line in that file, including the same field with a
# different value, still fails the scan.
$allowedVectors = @{
    # Frozen duplex conformance vector: the authenticate and reauthenticate
    # frames carry the literal input of the published access_token_sha256.
    'conformance/fixtures/relay.duplex.v1.vectors.json' = @('"access_token": "test-token",')
}
$root = (Get-Location).Path

$files = Get-ChildItem -Recurse -File |
    Where-Object {
        $_.FullName -notmatch "\\.git\\" -and
        $_.FullName -notmatch "\\go\.sum$" -and
        $_.FullName -notmatch "\\conformance\\report\.json$" -and
        $_.FullName -notmatch "\\scripts\\secret-scan\.ps1$" -and
        $_.FullName -notmatch "\\scripts\\secret-scan\.sh$" -and
        $_.FullName -notmatch "\\pkg\\iscp\\logging\\redact\.go$"
    }

$hits = @()
foreach ($file in $files) {
    $text = Get-Content -Raw -ErrorAction SilentlyContinue -LiteralPath $file.FullName
    $relative = $file.FullName.Substring($root.Length).TrimStart('\', '/').Replace('\', '/')
    if ($text -and $allowedVectors.ContainsKey($relative)) {
        $allowed = $allowedVectors[$relative]
        $text = (($text -split "`r?`n") | Where-Object { $allowed -cnotcontains $_.Trim() }) -join "`n"
    }
    foreach ($pattern in $patterns) {
        if ($text -match $pattern) {
            $hits += "$($file.FullName): $pattern"
        }
    }
}

if ($hits.Count -gt 0) {
    $hits | ForEach-Object { Write-Error $_ }
    throw "secret scan failed"
}

Write-Host "secret scan passed"
