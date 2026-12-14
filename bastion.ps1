param(
    [switch]$Stop,
    [switch]$Restart,
    [switch]$Status
)

$ErrorActionPreference = "Continue"

# ============================================================
# BASTION CONFIG
# ============================================================

$BastionDir = [System.IO.Path]::GetFullPath($PSScriptRoot)
$StateDir   = Join-Path $BastionDir ".bastion"
$PidFile    = Join-Path $StateDir "pids.json"
$LogDir     = Join-Path $StateDir "logs"

New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
New-Item -ItemType Directory -Force -Path $LogDir   | Out-Null

Set-Location -LiteralPath $BastionDir

$Host.UI.RawUI.WindowTitle = "Bastion Console"

# ============================================================
# WINDOWS JOB OBJECT
# ============================================================

if (-not ("BastionNative" -as [type])) {

Add-Type @'
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;

public static class BastionNative
{
    // --------------------------------------------------------
    // JOB OBJECT
    // --------------------------------------------------------

    [StructLayout(LayoutKind.Sequential)]
    public struct IO_COUNTERS
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct JOBOBJECT_BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }

    [DllImport(
        "kernel32.dll",
        CharSet = CharSet.Unicode,
        SetLastError = true
    )]
    static extern IntPtr CreateJobObject(
        IntPtr lpJobAttributes,
        string lpName
    );

    [DllImport(
        "kernel32.dll",
        SetLastError = true
    )]
    static extern bool SetInformationJobObject(
        IntPtr hJob,
        int JobObjectInfoClass,
        IntPtr lpJobObjectInfo,
        uint cbJobObjectInfoLength
    );

    [DllImport(
        "kernel32.dll",
        SetLastError = true
    )]
    static extern bool AssignProcessToJobObject(
        IntPtr hJob,
        IntPtr hProcess
    );

    [DllImport(
        "kernel32.dll",
        SetLastError = true
    )]
    static extern bool TerminateJobObject(
        IntPtr hJob,
        uint uExitCode
    );

    [DllImport(
        "kernel32.dll",
        SetLastError = true
    )]
    static extern bool CloseHandle(
        IntPtr hObject
    );

    const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;

    const int JobObjectExtendedLimitInformation = 9;

    // --------------------------------------------------------
    // CREATE JOB
    // --------------------------------------------------------

    public static IntPtr CreateKillOnCloseJob()
    {
        IntPtr job = CreateJobObject(
            IntPtr.Zero,
            null
        );

        if (job == IntPtr.Zero)
        {
            throw new Win32Exception(
                Marshal.GetLastWin32Error()
            );
        }

        JOBOBJECT_EXTENDED_LIMIT_INFORMATION info =
            new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();

        info.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        int size = Marshal.SizeOf(
            typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION)
        );

        IntPtr ptr = Marshal.AllocHGlobal(size);

        try
        {
            Marshal.StructureToPtr(
                info,
                ptr,
                false
            );

            if (!SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                ptr,
                (uint)size))
            {
                int error = Marshal.GetLastWin32Error();

                CloseHandle(job);

                throw new Win32Exception(error);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(ptr);
        }

        return job;
    }

    // --------------------------------------------------------
    // ASSIGN PROCESS TO JOB
    // --------------------------------------------------------

    public static void AssignToJob(
        IntPtr job,
        IntPtr processHandle
    )
    {
        if (!AssignProcessToJobObject(
            job,
            processHandle))
        {
            throw new Win32Exception(
                Marshal.GetLastWin32Error()
            );
        }
    }

    // --------------------------------------------------------
    // KILL JOB
    // --------------------------------------------------------

    public static void KillJob(IntPtr job)
    {
        if (job != IntPtr.Zero)
        {
            TerminateJobObject(
                job,
                1
            );
        }
    }

    // --------------------------------------------------------
    // CLOSE JOB
    // --------------------------------------------------------

    public static void CloseJob(IntPtr job)
    {
        if (job != IntPtr.Zero)
        {
            CloseHandle(job);
        }
    }
}
'@
}

# ============================================================
# GLOBAL JOB HANDLE
# ============================================================

$script:JobHandle = [IntPtr]::Zero

# ============================================================
# FIND NODE
# ============================================================

function Get-NodeExecutable {

    $node = Get-Command node.exe `
        -ErrorAction SilentlyContinue

    if ($node) {
        return $node.Source
    }

    $node = Get-Command node `
        -ErrorAction SilentlyContinue

    if ($node) {
        return $node.Source
    }

    return $null
}

# ============================================================
# FIND NPM CLI
# ============================================================

function Get-NpmCli {

    $npm = Get-Command npm `
        -ErrorAction SilentlyContinue

    if (-not $npm) {
        return $null
    }

    $npmPath = $npm.Source

    # npm.exe normally sits next to npm-cli.js.
    $npmDirectory = Split-Path `
        -Parent `
        $npmPath

    $candidates = @(
        (Join-Path $npmDirectory "node_modules\npm\bin\npm-cli.js"),
        (Join-Path $npmDirectory "npm-cli.js")
    )

    foreach ($candidate in $candidates) {

        if (Test-Path -LiteralPath $candidate) {
            return $candidate
        }
    }

    # Node installations managed by nvm/node managers can
    # sometimes expose npm.cmd while npm-cli.js lives here.
    $npmCommand = Get-Command npm.cmd `
        -ErrorAction SilentlyContinue

    if ($npmCommand) {

        $directory = Split-Path `
            -Parent `
            $npmCommand.Source

        $candidates = @(
            (Join-Path $directory "node_modules\npm\bin\npm-cli.js"),
            (Join-Path $directory "npm-cli.js")
        )

        foreach ($candidate in $candidates) {

            if (Test-Path -LiteralPath $candidate) {
                return $candidate
            }
        }
    }

    return $null
}

# ============================================================
# START HIDDEN NODE PROCESS
# ============================================================

function Start-BastionProcess {

    param(
        [string]$Name,
        [string]$ScriptName,
        [string]$NodeArguments,
        [hashtable]$Environment = @{}
    )

    $node = Get-NodeExecutable
    if (-not $node) {

        throw "node.exe could not be found."
    }

    if (-not $NodeArguments) {
        $npmCli = Get-NpmCli
        if (-not $npmCli) {
            throw "npm-cli.js could not be found."
        }
    }

    $stdout = Join-Path `
        $LogDir `
        "$Name.stdout.log"

    $stderr = Join-Path `
        $LogDir `
        "$Name.stderr.log"

    # Don't keep stale logs forever.
    Remove-Item `
        -LiteralPath $stdout `
        -Force `
        -ErrorAction SilentlyContinue

    Remove-Item `
        -LiteralPath $stderr `
        -Force `
        -ErrorAction SilentlyContinue

    $psi = New-Object `
        System.Diagnostics.ProcessStartInfo

    # --------------------------------------------------------
    # IMPORTANT
    #
    # We invoke node.exe DIRECTLY.
    #
    # NO cmd.exe
    # NO powershell.exe
    # NO Start-Process
    # NO new console
    # --------------------------------------------------------

    $psi.FileName = $node

    if ($NodeArguments) {
        $psi.Arguments = $NodeArguments
    }
    else {
        $escapedNpmCli = $npmCli.Replace('"', '\"')
        $psi.Arguments = "`"$escapedNpmCli`" run $ScriptName"
    }

    $psi.WorkingDirectory = $BastionDir

    # This is what prevents a window.
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.WindowStyle = `
        [System.Diagnostics.ProcessWindowStyle]::Hidden

    # Redirect output so the hidden process never needs a console.
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError  = $true

    # --------------------------------------------------------
    # ENVIRONMENT
    # --------------------------------------------------------

    $psi.EnvironmentVariables["PATH"] =
        [Environment]::GetEnvironmentVariable(
            "PATH",
            "Process"
        )

    $psi.EnvironmentVariables["BastionDir"] =
        $BastionDir

    foreach ($key in $Environment.Keys) {
        $psi.EnvironmentVariables[[string]$key] =
            [string]$Environment[$key]
    }

    $process = New-Object `
        System.Diagnostics.Process

    $process.StartInfo = $psi

    if (-not $process.Start()) {

        throw "Failed to start $Name."
    }

    # --------------------------------------------------------
    # ASSIGN THE NODE PROCESS TO JOB
    # --------------------------------------------------------

    if ($script:JobHandle -ne [IntPtr]::Zero) {

        try {

            [BastionNative]::AssignToJob(
                $script:JobHandle,
                $process.Handle
            )
        }
        catch {

            try {
                $process.Kill()
            }
            catch {}

            $process.Dispose()

            throw "Could not assign $Name to the Windows Job Object: $_"
        }
    }

    # --------------------------------------------------------
    # ASYNC LOGGING
    # --------------------------------------------------------

    $localProcess = $process
    $localName = $Name
    $localStdout = $stdout
    $localStderr = $stderr

    Register-ObjectEvent `
        -InputObject $localProcess `
        -EventName OutputDataReceived `
        -Action {

            if ($EventArgs.Data -ne $null) {

                Add-Content `
                    -LiteralPath $localStdout `
                    -Value $EventArgs.Data `
                    -Encoding UTF8
            }
        } |
        Out-Null

    Register-ObjectEvent `
        -InputObject $localProcess `
        -EventName ErrorDataReceived `
        -Action {

            if ($EventArgs.Data -ne $null) {

                Add-Content `
                    -LiteralPath $localStderr `
                    -Value $EventArgs.Data `
                    -Encoding UTF8
            }
        } |
        Out-Null

    $process.BeginOutputReadLine()
    $process.BeginErrorReadLine()

    return $process
}

function New-SentinelRunnerToken {
    $bytes = New-Object byte[] 48
    $generator = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $generator.GetBytes($bytes)
        return [Convert]::ToBase64String($bytes)
    }
    finally {
        $generator.Dispose()
    }
}

function Wait-AegisRunner {
    param([int]$ProcessId)

    for ($attempt = 0; $attempt -lt 30; $attempt++) {
        $process = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
        if (-not $process) {
            throw "Aegis runner exited during startup. Check .bastion\logs\aegis.stderr.log."
        }

        $listener = Get-NetTCPConnection -LocalPort 4300 -State Listen `
            -ErrorAction SilentlyContinue |
            Where-Object { $_.OwningProcess -eq $ProcessId } |
            Select-Object -First 1
        if ($listener) {
            try {
                $health = Invoke-WebRequest -Uri "http://127.0.0.1:4300/health" `
                    -UseBasicParsing -TimeoutSec 2
                if ($health.StatusCode -eq 200) { return }
            }
            catch {}
        }
        Start-Sleep -Milliseconds 500
    }

    throw "Aegis runner did not become healthy. Check .bastion\logs\aegis.stderr.log."
}

# ============================================================
# GET RUNNING STATE
# ============================================================

function Get-State {

    if (-not (Test-Path -LiteralPath $PidFile)) {
        return $null
    }

    try {

        return (
            Get-Content `
                -LiteralPath $PidFile `
                -Raw |
            ConvertFrom-Json
        )
    }
    catch {

        return $null
    }
}

# ============================================================
# FIND BASTION PROCESSES
# ============================================================

function Get-BastionProcesses {

    $patterns = @(
        "npm run dev:api",
        "npm run dev:worker",
        "npm run dev:dashboard",
        "npm run dev:sentinel",
        "@bastion/api",
        "@bastion/protection-worker",
        "@bastion/dashboard",
        "workers\sentinel-worker\src\main.ts",
        "tools\aegis-runner.ts"
    )

    $results = @()

    try {

        $processes = Get-CimInstance `
            Win32_Process `
            -ErrorAction SilentlyContinue

        foreach ($process in $processes) {

            if (-not $process.CommandLine) {
                continue
            }

            if (-not $process.CommandLine.Contains(
                $BastionDir
            )) {
                continue
            }

            foreach ($pattern in $patterns) {

                if ($process.CommandLine -match `
                    [regex]::Escape($pattern)) {

                    $results += $process

                    break
                }
            }
        }
    }
    catch {
    }

    return $results
}

# ============================================================
# STOP PROCESS TREE
# ============================================================

function Stop-ProcessTree {

    param(
        [int]$ProcessId
    )

    if ($ProcessId -le 0) {
        return
    }

    try {

        $children = Get-CimInstance `
            Win32_Process `
            -Filter "ParentProcessId = $ProcessId" `
            -ErrorAction SilentlyContinue

        foreach ($child in $children) {

            Stop-ProcessTree `
                -ProcessId ([int]$child.ProcessId)
        }

        Stop-Process `
            -Id $ProcessId `
            -Force `
            -ErrorAction SilentlyContinue
    }
    catch {
    }
}

# ============================================================
# STOP BASTION
# ============================================================

function Stop-Bastion {

    Write-Host ""
    Write-Host "Stopping Bastion..." `
        -ForegroundColor Yellow

    $found = $false

    # --------------------------------------------------------
    # KILL OUR CURRENT JOB FIRST
    # --------------------------------------------------------

    if ($script:JobHandle -ne [IntPtr]::Zero) {

        try {

            [BastionNative]::KillJob(
                $script:JobHandle
            )

            [BastionNative]::CloseJob(
                $script:JobHandle
            )

        }
        catch {
        }

        $script:JobHandle = [IntPtr]::Zero

        $found = $true

        Start-Sleep -Milliseconds 500
    }

    # --------------------------------------------------------
    # PID FILE
    # --------------------------------------------------------

    $state = Get-State

    if ($state) {

        foreach ($target in @(
            @{ Name = "Sentinel";  PID = $state.Sentinel },
            @{ Name = "Aegis";     PID = $state.Aegis },
            @{ Name = "API";       PID = $state.Api },
            @{ Name = "Worker";    PID = $state.Worker },
            @{ Name = "Dashboard"; PID = $state.Dashboard }
        )) {

            if (-not $target.PID) {
                continue
            }

            $process = Get-Process `
                -Id ([int]$target.PID) `
                -ErrorAction SilentlyContinue

            if ($process) {

                $found = $true

                Write-Host `
                    "Stopping $($target.Name) [PID $($target.PID)]..." `
                    -ForegroundColor Cyan

                Stop-ProcessTree `
                    -ProcessId ([int]$target.PID)
            }
        }
    }

    # --------------------------------------------------------
    # ORPHANS
    # --------------------------------------------------------

    foreach ($process in @(Get-BastionProcesses)) {

        $found = $true

        Write-Host `
            "Stopping orphaned process [PID $($process.ProcessId)]..." `
            -ForegroundColor Cyan

        Stop-ProcessTree `
            -ProcessId ([int]$process.ProcessId)
    }

    # Retire the older local parser container. This launcher routes Sentinel
    # through the Aegis runner, which creates isolated containers per scan.
    if (Get-Command docker -ErrorAction SilentlyContinue) {
        $parserRunning = & docker inspect `
            --format '{{.State.Running}}' `
            bastion-sentinel-parser-local 2>$null
        if ($parserRunning -eq 'true') {
            & docker stop --time 5 bastion-sentinel-parser-local | Out-Null
            $found = $true
        }
    }

    # --------------------------------------------------------
    # STATE
    # --------------------------------------------------------

    Remove-Item `
        -LiteralPath $PidFile `
        -Force `
        -ErrorAction SilentlyContinue

    if ($found) {

        Write-Host ""
        Write-Host "Bastion stopped." `
            -ForegroundColor Green
    }
    else {

        Write-Host ""
        Write-Host "No Bastion processes were running." `
            -ForegroundColor DarkGray
    }

    Write-Host ""
}

# ============================================================
# STATUS
# ============================================================

function Show-BastionStatus {

    Write-Host ""
    Write-Host "========================================" `
        -ForegroundColor Cyan

    Write-Host "             BASTION STATUS" `
        -ForegroundColor Cyan

    Write-Host "========================================" `
        -ForegroundColor Cyan

    Write-Host ""

    $state = Get-State

    if (-not $state) {

        Write-Host `
            "Bastion is not running." `
            -ForegroundColor Yellow

        Write-Host ""

        return
    }

    foreach ($target in @(
        @{ Name = "API";       PID = $state.Api },
        @{ Name = "Worker";    PID = $state.Worker },
        @{ Name = "Dashboard"; PID = $state.Dashboard },
        @{ Name = "Aegis";     PID = $state.Aegis },
        @{ Name = "Sentinel";  PID = $state.Sentinel }
    )) {

        if (-not $target.PID) {
            Write-Host `
                "$($target.Name.PadRight(12)) STOPPED" `
                -ForegroundColor Red
            continue
        }

        $process = Get-Process `
            -Id ([int]$target.PID) `
            -ErrorAction SilentlyContinue

        if ($process) {

            Write-Host `
                "$($target.Name.PadRight(12)) RUNNING   PID $($target.PID)" `
                -ForegroundColor Green
        }
        else {

            Write-Host `
                "$($target.Name.PadRight(12)) STOPPED   PID $($target.PID)" `
                -ForegroundColor Red
        }
    }

    Write-Host ""
}

# ============================================================
# DOCKER
# ============================================================

function Start-DockerServices {

    $composeFile = $null

    foreach ($file in @(
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml"
    )) {

        $candidate = Join-Path `
            $BastionDir `
            $file

        if (Test-Path -LiteralPath $candidate) {

            $composeFile = $candidate

            break
        }
    }

    if (-not $composeFile) {

        Write-Host `
            "Docker Compose file not found." `
            -ForegroundColor Red

        return $false
    }

    Write-Host ""
    Write-Host `
        "Starting PostgreSQL, MinIO and MinIO init..." `
        -ForegroundColor Cyan

    $output = & docker compose `
        -f $composeFile `
        up -d postgres minio minio-init `
        2>&1

    $exitCode = $LASTEXITCODE

    foreach ($line in $output) {

        Write-Host ([string]$line)
    }

    if ($exitCode -ne 0) {

        Write-Host ""
        Write-Host `
            "Docker Compose failed." `
            -ForegroundColor Red

        return $false
    }

    Write-Host ""
    Write-Host `
        "Docker services started successfully." `
        -ForegroundColor Green

    return $true
}

# ============================================================
# START BASTION
# ============================================================

function Start-Bastion {

    Set-Location -LiteralPath $BastionDir

    Write-Host ""
    Write-Host "========================================" `
        -ForegroundColor Cyan

    Write-Host "            STARTING BASTION" `
        -ForegroundColor Cyan

    Write-Host "========================================" `
        -ForegroundColor Cyan

    Write-Host ""

    # --------------------------------------------------------
    # CHECKS
    # --------------------------------------------------------

    if (-not (Test-Path `
        -LiteralPath (Join-Path $BastionDir "package.json"))) {

        Write-Host `
            "ERROR: package.json not found." `
            -ForegroundColor Red

        return
    }

    if (-not (Get-NodeExecutable)) {

        Write-Host `
            "ERROR: node.exe was not found." `
            -ForegroundColor Red

        return
    }

    if (-not (Get-NpmCli)) {

        Write-Host `
            "ERROR: npm-cli.js was not found." `
            -ForegroundColor Red

        return
    }

    if (-not (Get-Command docker `
        -ErrorAction SilentlyContinue)) {

        Write-Host `
            "ERROR: Docker was not found." `
            -ForegroundColor Red

        return
    }

    # --------------------------------------------------------
    # CLEAN OLD
    # --------------------------------------------------------

    Stop-Bastion

    # --------------------------------------------------------
    # DOCKER
    # --------------------------------------------------------

    if (-not (Start-DockerServices)) {
        return
    }

    # --------------------------------------------------------
    # JOB
    # --------------------------------------------------------

    try {

        $script:JobHandle =
            [BastionNative]::CreateKillOnCloseJob()

        Write-Host ""
        Write-Host `
            "Background process group created." `
            -ForegroundColor Green
    }
    catch {

        Write-Host `
            "ERROR: Could not create Job Object: $_" `
            -ForegroundColor Red

        return
    }

    # --------------------------------------------------------
    # START API
    # --------------------------------------------------------

    try {

        Write-Host ""
        Write-Host `
            "[API] Starting hidden..." `
            -ForegroundColor Yellow

        $api = Start-BastionProcess `
            -Name "api" `
            -ScriptName "dev:api"

        Write-Host `
            "[API] Running [PID $($api.Id)]" `
            -ForegroundColor Green

        # ----------------------------------------------------
        # WORKER
        # ----------------------------------------------------

        Write-Host `
            "[WORKER] Starting hidden..." `
            -ForegroundColor Yellow

        $worker = Start-BastionProcess `
            -Name "worker" `
            -ScriptName "dev:worker"

        Write-Host `
            "[WORKER] Running [PID $($worker.Id)]" `
            -ForegroundColor Green

        # The runner and worker share a fresh token for this launcher session.
        $runnerToken = New-SentinelRunnerToken
        $runnerUrl = "http://127.0.0.1:4300"

        Write-Host `
            "[AEGIS] Starting hidden..." `
            -ForegroundColor Yellow

        $aegis = Start-BastionProcess `
            -Name "aegis" `
            -NodeArguments ("--import tsx `"{0}`"" -f (Join-Path $BastionDir "tools\aegis-runner.ts")) `
            -Environment @{
                SENTINEL_AEGIS_RUNNER_TOKEN = $runnerToken
            }

        Write-Host `
            "[AEGIS] Running [PID $($aegis.Id)]" `
            -ForegroundColor Green

        Wait-AegisRunner -ProcessId $aegis.Id

        Write-Host `
            "[SENTINEL] Starting hidden..." `
            -ForegroundColor Yellow

        $sentinel = Start-BastionProcess `
            -Name "sentinel" `
            -NodeArguments ("--import tsx `"{0}`"" -f (Join-Path $BastionDir "workers\sentinel-worker\src\main.ts")) `
            -Environment @{
                SENTINEL_AEGIS_RUNNER_URL = $runnerUrl
                SENTINEL_AEGIS_RUNNER_TOKEN = $runnerToken
            }

        Write-Host `
            "[SENTINEL] Running [PID $($sentinel.Id)]" `
            -ForegroundColor Green

        # ----------------------------------------------------
        # DASHBOARD
        # ----------------------------------------------------

        Write-Host `
            "[DASHBOARD] Starting hidden..." `
            -ForegroundColor Yellow

        $dashboard = Start-BastionProcess `
            -Name "dashboard" `
            -ScriptName "dev:dashboard"

        Write-Host `
            "[DASHBOARD] Running [PID $($dashboard.Id)]" `
            -ForegroundColor Green

        # ----------------------------------------------------
        # SAVE STATE
        # ----------------------------------------------------

        @{
            Api       = $api.Id
            Worker    = $worker.Id
            Aegis     = $aegis.Id
            Sentinel  = $sentinel.Id
            Dashboard = $dashboard.Id
            Launcher  = $PID
            Started   = (Get-Date).ToString("o")
        } |
        ConvertTo-Json |
        Set-Content `
            -LiteralPath $PidFile `
            -Encoding UTF8

        Write-Host ""
        Write-Host "========================================" `
            -ForegroundColor Green

        Write-Host "          BASTION RUNNING" `
            -ForegroundColor Green

        Write-Host "========================================" `
            -ForegroundColor Green

        Write-Host ""

        Write-Host "API:       http://localhost:4000"
        Write-Host "Dashboard: http://localhost:3000"
        Write-Host "Sentinel:  http://localhost:3000/sentinel"

        Write-Host ""

        Write-Host `
            "All services are running silently in the background." `
            -ForegroundColor DarkGray

        Write-Host `
            "Logs: .bastion\logs\" `
            -ForegroundColor DarkGray

        Write-Host ""

    }
    catch {

        Write-Host ""
        Write-Host `
            "ERROR starting Bastion: $_" `
            -ForegroundColor Red

        if ($script:JobHandle -ne [IntPtr]::Zero) {

            [BastionNative]::KillJob(
                $script:JobHandle
            )

            [BastionNative]::CloseJob(
                $script:JobHandle
            )

            $script:JobHandle = [IntPtr]::Zero
        }

        return
    }
}

# ============================================================
# COMMAND-LINE MODES
# ============================================================

if ($Stop) {

    Stop-Bastion

    exit 0
}

if ($Status) {

    Show-BastionStatus

    exit 0
}

if ($Restart) {

    Stop-Bastion

    Start-Sleep -Seconds 2

    Start-Bastion
}

# ============================================================
# INTERACTIVE CONSOLE
# ============================================================

Clear-Host

Write-Host ""
Write-Host "============================================================" `
    -ForegroundColor Cyan

Write-Host "                     BASTION CONSOLE" `
    -ForegroundColor Cyan

Write-Host "============================================================" `
    -ForegroundColor Cyan

Write-Host ""

Write-Host "Directory:" `
    -ForegroundColor DarkGray

Write-Host "  $BastionDir" `
    -ForegroundColor Gray

Write-Host ""

Write-Host "Commands:" `
    -ForegroundColor Yellow

Write-Host ""
Write-Host "  start       Start API + Protect + Sentinel + Dashboard"
Write-Host "  stop        Stop all services"
Write-Host "  restart     Restart all services"
Write-Host "  status      Show service status"
Write-Host "  logs        Show recent logs"
Write-Host "  clear       Clear console"
Write-Host "  help        Show commands"
Write-Host "  exit        Stop everything and exit"

Write-Host ""

Write-Host "============================================================" `
    -ForegroundColor Cyan

Write-Host ""

# ============================================================
# LOG VIEWER
# ============================================================

function Show-Logs {

    Write-Host ""
    Write-Host "==================== LOGS ====================" `
        -ForegroundColor Cyan

    foreach ($name in @(
        "api",
        "worker",
        "aegis",
        "sentinel",
        "dashboard"
    )) {

        $stdout = Join-Path `
            $LogDir `
            "$name.stdout.log"

        $stderr = Join-Path `
            $LogDir `
            "$name.stderr.log"

        Write-Host ""
        Write-Host "[$name]" `
            -ForegroundColor Yellow

        if (Test-Path -LiteralPath $stdout) {

            Write-Host ""
            Write-Host "--- stdout ---" `
                -ForegroundColor DarkGray

            Get-Content `
                -LiteralPath $stdout `
                -Tail 15 `
                -ErrorAction SilentlyContinue
        }

        if (Test-Path -LiteralPath $stderr) {

            Write-Host ""
            Write-Host "--- stderr ---" `
                -ForegroundColor DarkGray

            Get-Content `
                -LiteralPath $stderr `
                -Tail 15 `
                -ErrorAction SilentlyContinue
        }
    }

    Write-Host ""
}

# ============================================================
# INTERACTIVE LOOP
# ============================================================

while ($true) {

    Write-Host -NoNewline "Bastion> " `
        -ForegroundColor Green

    $command = Read-Host

    if ([string]::IsNullOrWhiteSpace($command)) {
        continue
    }

    $command = $command.Trim().ToLowerInvariant()

    switch ($command) {

        # ----------------------------------------------------
        # START
        # ----------------------------------------------------

        "start" {

            $existing = @(Get-BastionProcesses)

            if ($existing.Count -gt 0) {

                Write-Host ""
                Write-Host `
                    "Bastion is already running." `
                    -ForegroundColor Yellow
                Write-Host ""

                break
            }

            Start-Bastion
        }

        # ----------------------------------------------------
        # STOP
        # ----------------------------------------------------

        "stop" {

            Stop-Bastion
        }

        # ----------------------------------------------------
        # RESTART
        # ----------------------------------------------------

        "restart" {

            Write-Host ""
            Write-Host `
                "Restarting Bastion..." `
                -ForegroundColor Cyan

            Stop-Bastion

            Start-Sleep -Seconds 2

            Start-Bastion
        }

        # ----------------------------------------------------
        # STATUS
        # ----------------------------------------------------

        "status" {

            Show-BastionStatus
        }

        # ----------------------------------------------------
        # LOGS
        # ----------------------------------------------------

        "logs" {

            Show-Logs
        }

        # ----------------------------------------------------
        # CLEAR
        # ----------------------------------------------------

        "clear" {

            Clear-Host
        }

        "cls" {

            Clear-Host
        }

        # ----------------------------------------------------
        # HELP
        # ----------------------------------------------------

        "help" {

            Write-Host ""
            Write-Host "Bastion commands:" `
                -ForegroundColor Cyan

            Write-Host ""
            Write-Host "  start       Start services in background"
            Write-Host "  stop        Stop services"
            Write-Host "  restart     Restart services"
            Write-Host "  status      Show status"
            Write-Host "  logs        Show recent service logs"
            Write-Host "  clear       Clear console"
            Write-Host "  help        Show help"
            Write-Host "  exit        Stop everything and exit"
            Write-Host ""
        }

        # ----------------------------------------------------
        # EXIT
        # ----------------------------------------------------

        "exit" {

            Write-Host ""
            Write-Host `
                "Stopping Bastion..." `
                -ForegroundColor Yellow

            Stop-Bastion

            Write-Host `
                "Goodbye." `
                -ForegroundColor Green

            exit 0
        }

        # ----------------------------------------------------
        # UNKNOWN
        # ----------------------------------------------------

        default {

            Write-Host ""
            Write-Host `
                "Unknown command: $command" `
                -ForegroundColor Red

            Write-Host `
                "Type 'help' for available commands." `
                -ForegroundColor DarkGray

            Write-Host ""
        }
    }
}

# ============================================================
# FINAL SAFETY CLEANUP
# ============================================================

if ($script:JobHandle -ne [IntPtr]::Zero) {

    [BastionNative]::CloseJob(
        $script:JobHandle
    )

    $script:JobHandle = [IntPtr]::Zero
}
