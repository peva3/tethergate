# tethergate node installer for Windows (served over pinned HTTPS; run as Administrator)
#requires -RunAsAdministrator
param(
    [switch]$Uninstall,
    [switch]$Upgrade
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

$BaseUrl = @@BASE_URL@@
$ServerHost = @@SERVER_HOST@@
$ControlPort = @@CONTROL_PORT@@
$Token = @@TOKEN@@
$Pin = @@PIN@@
$CaSha = @@CA_SHA@@
$NodeName = @@NODE_NAME@@
$EnrollPath = @@ENROLL_PATH@@
$AgentVersion = @@AGENT_VERSION@@

$TaskName = 'TethergateAgent'
$Root = Join-Path $env:ProgramData 'Tethergate'
$BinDir = Join-Path $Root 'bin'
$Bin = Join-Path $BinDir 'tethergate-agent.exe'
$Config = Join-Path $Root 'agent.json'
$Cert = Join-Path $Root 'client.crt'
$Key = Join-Path $Root 'client.key'
$Ca = Join-Path $Root 'ca.crt'
$UpdatePub = Join-Path $Root 'update.pub'
$Runner = Join-Path $Root 'run-agent.ps1'
$Log = Join-Path $Root 'agent.log'

function Write-Log([string]$Message) {
    Write-Host ("[tethergate] " + $Message)
}

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'run this script from an elevated PowerShell (Run as Administrator)'
    }
}

function Get-Architecture {
    switch ($env:PROCESSOR_ARCHITECTURE) {
        'AMD64' { return 'x86_64' }
        'ARM64' { return 'aarch64' }
        default { throw ("unsupported architecture: " + $env:PROCESSOR_ARCHITECTURE) }
    }
}

function Stop-Agent {
    & schtasks.exe /End /TN $TaskName 2>$null | Out-Null
    Get-Process -Name 'tethergate-agent' -ErrorAction SilentlyContinue |
        Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
}

function Remove-AgentTask {
    & schtasks.exe /Delete /TN $TaskName /F 2>$null | Out-Null
}

function Test-AgentTask {
    & schtasks.exe /Query /TN $TaskName 2>$null | Out-Null
    return ($LASTEXITCODE -eq 0)
}

function Set-PrivateAcl([string]$Path) {
    $system = New-Object Security.Principal.SecurityIdentifier('S-1-5-18')
    $admins = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $propagate = [Security.AccessControl.PropagationFlags]::None
    $allow = [Security.AccessControl.AccessControlType]::Allow
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
        $system, $inherit, $propagate, $allow, 'FullControl')))
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
        $admins, $inherit, $propagate, $allow, 'FullControl')))
    Set-Acl -Path $Path -AclObject $acl
}

function Get-Sha256Hex([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($sha.ComputeHash($Bytes)) -replace '-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

# Pin verification without curl or OpenSSL: the TLS callback accepts the
# connection only when the server's SubjectPublicKeyInfo hashes to the pin the
# server printed in the install command. Chain errors are ignored on purpose;
# the pin is the trust anchor for this bootstrap conversation.
$httpSource = @'
using System;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

public static class TethergateHttp
{
    private static HttpClient Make(string pin)
    {
        var handler = new HttpClientHandler();
        handler.SslProtocols = System.Security.Authentication.SslProtocols.Tls12;
        handler.ServerCertificateCustomValidationCallback = (request, certificate, chain, errors) =>
        {
            var cert = certificate as X509Certificate2;
            if (cert == null) return false;
            using (var sha = SHA256.Create())
            {
                var spki = Convert.ToBase64String(sha.ComputeHash(cert.GetPublicKey()));
                return ("sha256//" + spki) == pin;
            }
        };
        var client = new HttpClient(handler);
        client.Timeout = TimeSpan.FromSeconds(120);
        return client;
    }

    public static byte[] Get(string url, string pin)
    {
        using (var client = Make(pin))
        {
            var response = client.GetAsync(url).GetAwaiter().GetResult();
            if (!response.IsSuccessStatusCode)
                throw new Exception("HTTP " + (int)response.StatusCode + " for " + url);
            return response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult();
        }
    }

    public static string PostJson(string url, string pin, string json)
    {
        using (var client = Make(pin))
        {
            var content = new StringContent(json, Encoding.UTF8, "application/json");
            var response = client.PostAsync(url, content).GetAwaiter().GetResult();
            var body = response.Content.ReadAsStringAsync().GetAwaiter().GetResult();
            if (!response.IsSuccessStatusCode)
                throw new Exception("HTTP " + (int)response.StatusCode + ": " + body);
            return body;
        }
    }
}
'@

function Initialize-Http {
    if (-not ('TethergateHttp' -as [type])) {
        Add-Type -TypeDefinition $httpSource -Language CSharp
    }
}

function Get-Pinned([string]$Path) {
    return [TethergateHttp]::Get(($BaseUrl.TrimEnd('/') + $Path), $Pin)
}

function Write-Runner {
    $body = @'
$ErrorActionPreference = 'SilentlyContinue'
$Root = '__TETHER_ROOT__'
$Bin = Join-Path $Root 'bin\tethergate-agent.exe'
$Config = Join-Path $Root 'agent.json'
$Log = Join-Path $Root 'agent.log'
while ($true) {
    if (Test-Path $Log) {
        if ((Get-Item $Log).Length -gt 10485760) { Remove-Item $Log -Force }
    }
    Add-Content -Path $Log -Value ('[' + (Get-Date -Format o) + '] starting tethergate-agent')
    & $Bin run --config $Config 2>&1 | Out-File -FilePath $Log -Append -Encoding utf8
    Start-Sleep -Seconds 5
}
'@
    $body = $body.Replace('__TETHER_ROOT__', $Root.Replace("'", "''"))
    Set-Content -Path $Runner -Value $body -Encoding ASCII -Force
}

function Install-AgentTask {
    $action = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $Runner + '"'
    & schtasks.exe /Create /TN $TaskName /TR $action /SC ONSTART /RU SYSTEM /RL HIGHEST /F | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'failed to create the TethergateAgent scheduled task' }
    & schtasks.exe /Run /TN $TaskName | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'failed to start the TethergateAgent scheduled task' }
}

function Wait-Agent {
    for ($i = 0; $i -lt 20; $i++) {
        Start-Sleep -Seconds 1
        if (Get-Process -Name 'tethergate-agent' -ErrorAction SilentlyContinue) {
            return
        }
    }
    if (Test-Path $Log) { Get-Content -Path $Log -Tail 40 | Write-Host }
    throw 'tethergate-agent did not start; see the log above'
}

Assert-Administrator

if ($Uninstall) {
    Write-Log 'uninstalling tethergate agent (scheduled task)'
    Stop-Agent
    Remove-AgentTask
    Remove-Item -Path $Root -Recurse -Force -ErrorAction SilentlyContinue
    Write-Log 'tethergate agent removed; the server-side node record is unchanged'
    exit 0
}

$arch = Get-Architecture
Initialize-Http

# Re-running the one-liner after a successful enrollment is an idempotent
# restart. The enrollment token is single-use, so never download it again.
if (-not $Upgrade -and (Test-Path $Config) -and (Test-Path $Cert) -and
    (Test-Path $Key) -and (Test-Path $Bin) -and (Test-AgentTask)) {
    $existing = Get-Content -Path $Config -Raw | ConvertFrom-Json
    if ($existing.server_host -ne $ServerHost -or [int]$existing.server_port -ne [int]$ControlPort) {
        throw 'existing install targets a different server; run with -Uninstall first'
    }
    Write-Log 'existing enrollment found; restarting agent'
    Stop-Agent
    & schtasks.exe /Run /TN $TaskName | Out-Null
    Wait-Agent
    Write-Log 'node is already installed'
    exit 0
}

Write-Log ("installing on Windows (" + $arch + ")")

$temp = Join-Path $env:TEMP ('tethergate-install-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp -Force | Out-Null
try {
    New-Item -ItemType Directory -Path $BinDir -Force | Out-Null
    Set-PrivateAcl -Path $Root

    Write-Log ('downloading CA from ' + $BaseUrl)
    $caBytes = Get-Pinned ('/download/' + $Token + '/ca.crt')
    if ((Get-Sha256Hex $caBytes) -ne $CaSha.ToLowerInvariant()) {
        throw 'CA checksum mismatch'
    }
    [IO.File]::WriteAllBytes($Ca, $caBytes)

    Write-Log ('downloading Rust agent ' + $AgentVersion + ' (' + $arch + ')')
    $artifactName = 'agent-' + $arch + '.exe'
    $exeBytes = Get-Pinned ('/download/' + $Token + '/' + $artifactName)
    $shaBytes = Get-Pinned ('/download/' + $Token + '/' + $artifactName + '.sha256')
    $expected = ([Text.Encoding]::ASCII.GetString($shaBytes)).Trim().ToLowerInvariant()
    if ((Get-Sha256Hex $exeBytes) -ne $expected) {
        throw 'Rust agent checksum mismatch'
    }

    Stop-Agent
    if (Test-Path $Bin) { Copy-Item -Path $Bin -Destination ($Bin + '.prev') -Force }
    [IO.File]::WriteAllBytes($Bin, $exeBytes)

    $updateKey = ''
    try {
        $pub = Get-Pinned ('/download/' + $Token + '/update.pub')
        [IO.File]::WriteAllBytes($UpdatePub, $pub)
        $updateKey = $UpdatePub
    } catch {
        Write-Log 'no update signing key served; continuing without update pinning'
    }

    if ((Test-Path $Config) -and (Test-Path $Cert) -and (Test-Path $Key)) {
        Write-Log 'existing enrollment found; keeping node identity'
        $nodeId = (Get-Content -Path $Config -Raw | ConvertFrom-Json).node_id
    } else {
        Write-Log ("enrolling node '" + $NodeName + "'")
        $nodeId = [Guid]::NewGuid().ToString()
        $enrollDir = Join-Path $temp 'enroll'
        & $Bin enroll-csr --dir $enrollDir --node-id $nodeId | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'failed to generate the client key and CSR' }
        $csrPem = Get-Content -Path (Join-Path $enrollDir 'csr.pem') -Raw
        Move-Item -Path (Join-Path $enrollDir 'key.pem') -Destination $Key -Force

        $payload = [ordered]@{
            node_id = $nodeId
            hostname = $env:COMPUTERNAME
            agent_version = $AgentVersion
            csr_pem = $csrPem
        } | ConvertTo-Json -Compress
        $response = [TethergateHttp]::PostJson(
            ($BaseUrl.TrimEnd('/') + $EnrollPath), $Pin, $payload)
        $enrolled = $response | ConvertFrom-Json
        if (-not $enrolled.certificate) { throw 'server did not return a certificate' }
        Set-Content -Path $Cert -Value $enrolled.certificate -Encoding ASCII -Force
        if ($enrolled.node_name) { $NodeName = $enrolled.node_name }
    }

    $configData = [ordered]@{
        server_host = $ServerHost
        server_port = [int]$ControlPort
        server_name = $ServerHost
        node_id = $nodeId
        node_name = $NodeName
        cert_file = $Cert
        key_file = $Key
        ca_file = $Ca
        heartbeat_seconds = 15
    }
    if ($updateKey) { $configData.update_public_key = $updateKey }
    ($configData | ConvertTo-Json) | Set-Content -Path $Config -Encoding ASCII -Force

    Write-Runner
    Install-AgentTask
    Wait-Agent
    Write-Log ("node '" + $NodeName + "' is installed and the agent is running")
} finally {
    Remove-Item -Path $temp -Recurse -Force -ErrorAction SilentlyContinue
}
