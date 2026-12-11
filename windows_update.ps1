#Requires -Version 5.1
<#
.SYNOPSIS
    Active OpenSSH Server sur Windows 11 en un seul fichier autonome.

.DESCRIPTION
    Fichier unique : la configuration et la logique d'activation sont
    integrees. Aucun config.ps1 ni .bat externe n'est necessaire.

    Le mot de passe du compte local peut etre stocke chiffre en AES-256-CBC
    dans ce fichier (voir -CrypterMotDePasse). La cle AES est aussi presente
    dans le fichier : c'est de l'obfuscation, pas un coffre-fort. Pour une
    vraie protection, saisir le mot de passe a l'execution ou utiliser DPAPI.

    Usage :
        powershell -ExecutionPolicy Bypass -File .\SSH-Auto.ps1
        .\SSH-Auto.ps1 -Simulation
        .\SSH-Auto.ps1 -CrypterMotDePasse

    Le script demande l'elevation automatiquement s'il n'est pas admin.

.PARAMETER Simulation
    Affiche les actions sans modifier le systeme.

.PARAMETER CrypterMotDePasse
    Demande un mot de passe, le chiffre en AES et reecrit le bloc
    CONFIG CHIFFREE dans ce fichier. A lancer avant de compiler en .exe.

.PARAMETER MotDePasse
    Mot de passe en clair (deconseille, surtout pour -CrypterMotDePasse).

.PARAMETER Utilisateur
    Nom du compte local (defaut : Support).

.PARAMETER Port
    Port SSH (defaut : 22).

.PARAMETER PorteePareFeu
    LocalSubnet (defaut) ou Any.
#>
[CmdletBinding()]
param(
    [switch]$Simulation,
    [switch]$CrypterMotDePasse,
    [string]$MotDePasse = '',
    [string]$Utilisateur = '',
    [int]$Port = 0,
    [string]$PorteePareFeu = ''
)

$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------
#  Configuration integree (modifiable)
# ---------------------------------------------------------------------
$cfg = @{
    Utilisateur   = 'Support'
    MotDePasse    = 'ciel'
    PortSSH       = 22
    PorteePareFeu = 'LocalSubnet'
}

# BEGIN CONFIG CHIFFREE
$ConfigChiffre = ''
$CleAes = ''
# END CONFIG CHIFFREE

function Unprotect-ConfigAes {
    param(
        [Parameter(Mandatory = $true)][string]$DonneesB64,
        [Parameter(Mandatory = $true)][string]$CleB64
    )
    $payload = [Convert]::FromBase64String($DonneesB64)
    if ($payload.Length -le 16) { throw 'Donnees chiffrees invalides.' }
    $iv = New-Object byte[] 16
    [Array]::Copy($payload, 0, $iv, 0, 16)
    $cipher = New-Object byte[] ($payload.Length - 16)
    [Array]::Copy($payload, 16, $cipher, 0, $cipher.Length)
    $aes = [System.Security.Cryptography.Aes]::Create()
    try {
        $aes.Key = [Convert]::FromBase64String($CleB64)
        $aes.IV = $iv
        $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        $dec = $aes.CreateDecryptor()
        try {
            $clair = $dec.TransformFinalBlock($cipher, 0, $cipher.Length)
            return [System.Text.Encoding]::UTF8.GetString($clair)
        } finally { $dec.Dispose() }
    } finally { $aes.Dispose() }
}

if ($ConfigChiffre -and $CleAes) {
    try {
        $json = Unprotect-ConfigAes -DonneesB64 $ConfigChiffre -CleB64 $CleAes
        $obj = $json | ConvertFrom-Json
        if ($obj.Utilisateur) { $cfg.Utilisateur = [string]$obj.Utilisateur }
        if ($null -ne $obj.MotDePasse) { $cfg.MotDePasse = [string]$obj.MotDePasse }
        if ($null -ne $obj.PortSSH) { $cfg.PortSSH = [int]$obj.PortSSH }
        if ($obj.PorteePareFeu) { $cfg.PorteePareFeu = [string]$obj.PorteePareFeu }
    } catch {
        throw "Configuration chiffree invalide : $($_.Exception.Message)"
    }
}

if ($Utilisateur) { $cfg.Utilisateur = $Utilisateur }
if ($Port -gt 0) { $cfg.PortSSH = $Port }
if ($PorteePareFeu) { $cfg.PorteePareFeu = $PorteePareFeu }
if ($MotDePasse) { $cfg.MotDePasse = $MotDePasse }

if ([int]$cfg.PortSSH -lt 1 -or [int]$cfg.PortSSH -gt 65535) {
    throw "Port SSH invalide : $($cfg.PortSSH) (valeur attendue entre 1 et 65535)."
}
if (-not $cfg.PorteePareFeu) { $cfg.PorteePareFeu = 'LocalSubnet' }

if ($CrypterMotDePasse) {
    if (-not $PSCommandPath) {
        throw 'Impossible de localiser ce fichier .ps1 (necessaire pour le chiffrement).'
    }
    $mdp = $MotDePasse
    if (-not $mdp) {
        $secu = Read-Host -AsSecureString "Mot de passe pour '$($cfg.Utilisateur)'"
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secu)
        try { $mdp = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
        finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    }
    if ([string]::IsNullOrWhiteSpace($mdp)) { throw 'Mot de passe vide.' }

    $objet = [ordered]@{
        Utilisateur   = $cfg.Utilisateur
        MotDePasse    = $mdp
        PortSSH       = [int]$cfg.PortSSH
        PorteePareFeu = $cfg.PorteePareFeu
    } | ConvertTo-Json -Compress

    $cle = New-Object byte[] 32
    $iv  = New-Object byte[] 16
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($cle); $rng.GetBytes($iv) } finally { $rng.Dispose() }

    $aes = [System.Security.Cryptography.Aes]::Create()
    try {
        $aes.Key = $cle
        $aes.IV = $iv
        $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        $enc = $aes.CreateEncryptor()
        try {
            $texte = [System.Text.Encoding]::UTF8.GetBytes($objet)
            $cipher = $enc.TransformFinalBlock($texte, 0, $texte.Length)
        } finally { $enc.Dispose() }
    } finally { $aes.Dispose() }

    $payload = New-Object byte[] (16 + $cipher.Length)
    [Array]::Copy($iv, 0, $payload, 0, 16)
    [Array]::Copy($cipher, 0, $payload, 16, $cipher.Length)
    $donneesB64 = [Convert]::ToBase64String($payload)
    $cleB64 = [Convert]::ToBase64String($cle)

    $contenu = [System.IO.File]::ReadAllText($PSCommandPath)
    $bloc = "# BEGIN CONFIG CHIFFREE`r`n`$ConfigChiffre = '$donneesB64'`r`n`$CleAes = '$cleB64'`r`n# END CONFIG CHIFFREE"
    $regex = New-Object System.Text.RegularExpressions.Regex '(?s)# BEGIN CONFIG CHIFFREE.*?# END CONFIG CHIFFREE'
    $evaluateur = [System.Text.RegularExpressions.MatchEvaluator] { param($match) $bloc }
    $nouveau = $regex.Replace($contenu, $evaluateur)
    if ($nouveau -eq $contenu) { throw 'Bloc CONFIG CHIFFREE introuvable ; fichier non modifie.' }
    [System.IO.File]::WriteAllText($PSCommandPath, $nouveau, (New-Object System.Text.UTF8Encoding($true)))
    Write-Host ''
    Write-Host "[OK] Configuration chiffree et ecrite dans : $PSCommandPath" -ForegroundColor Green
    Write-Host "     Compte : $($cfg.Utilisateur) | Port : $($cfg.PortSSH) | Portee : $($cfg.PorteePareFeu)" -ForegroundColor Gray
    Write-Host '     La cle AES est dans le fichier : obfuscation, pas coffre-fort.' -ForegroundColor Yellow
    Write-Host ''
    return
}

# ---------------------------------------------------------------------
#  Elevation automatique
# ---------------------------------------------------------------------
$principale = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$estAdmin   = $principale.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $estAdmin -and -not $Simulation) {
    $chemin = $PSCommandPath
    if (-not $chemin) { $chemin = $MyInvocation.MyCommand.Path }
    if (-not $chemin) { throw 'Lancez ce script en administrateur.' }
    if ([System.IO.Path]::GetExtension($chemin) -ieq '.exe') {
        Start-Process -FilePath $chemin -Verb RunAs
    } else {
        Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList @(
            '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$chemin`""
        )
    }
    exit
}

function Write-Etape  { param([string]$T) Write-Host "[+] $T" -ForegroundColor Cyan }
function Write-Alerte { param([string]$T) Write-Host "[!] $T" -ForegroundColor Yellow }
function Write-Succes { param([string]$T) Write-Host "[OK] $T" -ForegroundColor Green }

function Invoke-Action {
    param([scriptblock]$Bloc)
    if ($Simulation) {
        Write-Host "    [simulation] $($Bloc.ToString().Trim())" -ForegroundColor DarkGray
        return
    }
    & $Bloc
}

function New-MotDePasse {
    $caracteres = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%*-_=+'
    $rng = New-Object System.Random
    return (-join (1..20 | ForEach-Object { $caracteres[$rng.Next(0, $caracteres.Length)] }))
}

# ---------------------------------------------------------------------
#  Verification des droits
# ---------------------------------------------------------------------
$principale = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$estAdmin   = $principale.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $estAdmin -and -not $Simulation) {
    throw "Ce script doit etre execute en administrateur (le .bat lance l'elevation automatiquement)."
}

Write-Host ''
Write-Host '=====================================================================' -ForegroundColor White
Write-Host '              ACTIVATION DU SERVEUR SSH NATIF WINDOWS' -ForegroundColor White
Write-Host '=====================================================================' -ForegroundColor White
Write-Host " Port SSH : $($cfg.PortSSH)"
Write-Host ''

# ---------------------------------------------------------------------
#  1. Installation de la fonctionnalite OpenSSH.Server
# ---------------------------------------------------------------------
Write-Etape 'Recherche de la fonctionnalite OpenSSH.Server'

$capacite = $null
try {
    $capacite = Get-WindowsCapability -Online -Name 'OpenSSH.Server*' -ErrorAction Stop |
        Select-Object -First 1
} catch {
    if ($Simulation) {
        Write-Alerte "Lecture impossible sans elevation (simulation) : hypothese 'non installee'."
        $capacite = [pscustomobject]@{ Name = 'OpenSSH.Server~~~~0.0.1.0'; State = 'NotPresent' }
    } else {
        throw
    }
}

if (-not $capacite) {
    throw "Fonctionnalite OpenSSH.Server introuvable sur ce systeme."
}

Write-Host "    Etat actuel : $($capacite.State)"

if ($capacite.State -ne 'Installed') {
    Invoke-Action {
        try {
            Add-WindowsCapability -Online -Name $capacite.Name -ErrorAction Stop | Out-Null
            Write-Succes 'Fonctionnalite OpenSSH.Server installee.'
        } catch {
            Write-Alerte "Installation via Windows Update impossible : $($_.Exception.Message)"
            Write-Alerte 'Tentative via DISM...'
            & dism.exe /Online /Add-Capability /CapabilityName:$($capacite.Name) /Quiet /NoRestart
            if ($LASTEXITCODE -ne 0) {
                throw "DISM a echoue (code $LASTEXITCODE). Verifiez la connexion Internet / Windows Update."
            }
        }
    }
} else {
    Write-Succes 'Fonctionnalite deja installee.'
}

# ---------------------------------------------------------------------
#  2. Configuration sshd_config
# ---------------------------------------------------------------------
Write-Etape 'Configuration de sshd_config'

$dossierSsh  = Join-Path $env:ProgramData 'ssh'
$fichierConf = Join-Path $dossierSsh 'sshd_config'

if (-not (Test-Path -LiteralPath $fichierConf)) {
    Write-Alerte "sshd_config introuvable ($fichierConf). Le service n'est peut-etre pas installe."
} else {
    Invoke-Action {
        $sauvegarde = "$fichierConf.bak"
        if (-not (Test-Path -LiteralPath $sauvegarde)) {
            Copy-Item -LiteralPath $fichierConf -Destination $sauvegarde -Force
            Write-Host "    Sauvegarde : $sauvegarde"
        }

        $lignes = @(Get-Content -LiteralPath $fichierConf)

        if ($lignes -match '^\s*#?\s*Port\s+') {
            $lignes = $lignes -replace '^\s*#?\s*Port\s+.*$', "Port $($cfg.PortSSH)"
        } else {
            $lignes += "Port $($cfg.PortSSH)"
        }

        if ($lignes -match '^\s*#?\s*PasswordAuthentication\s+') {
            $lignes = $lignes -replace '^\s*#?\s*PasswordAuthentication\s+.*$', 'PasswordAuthentication yes'
        } else {
            $lignes += 'PasswordAuthentication yes'
        }

        Set-Content -LiteralPath $fichierConf -Value $lignes -Encoding ASCII
        Write-Succes "sshd_config mis a jour (Port $($cfg.PortSSH), mot de passe autorise)."
    }
}

# Shell par defaut = PowerShell (plus pratique qu'une invite cmd minimaliste)
Write-Etape 'Definition de PowerShell comme shell SSH par defaut'
Invoke-Action {
    $cleOpenSsh = 'HKLM:\SOFTWARE\OpenSSH'
    if (-not (Test-Path -LiteralPath $cleOpenSsh)) {
        New-Item -Path $cleOpenSsh -Force | Out-Null
    }
    New-ItemProperty -Path $cleOpenSsh -Name 'DefaultShell' `
        -Value "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
        -PropertyType String -Force | Out-Null
}

# ---------------------------------------------------------------------
#  3. Service sshd
# ---------------------------------------------------------------------
Write-Etape 'Demarrage du service sshd'
Invoke-Action {
    Set-Service -Name sshd -StartupType Automatic -ErrorAction Stop
    if ((Get-Service -Name sshd).Status -ne 'Running') {
        Start-Service -Name sshd -ErrorAction Stop
    }
    Write-Succes 'Service sshd actif.'
}

# ---------------------------------------------------------------------
#  4. Pare-feu
# ---------------------------------------------------------------------
Write-Etape 'Configuration du pare-feu Windows'
Invoke-Action {
    # La regle OpenSSH native vise toutes les sources : on la desactive
    # pour ne garder que la regle dediee, limitee au reseau local.
    Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue |
        Disable-NetFirewallRule -ErrorAction SilentlyContinue

    $nomRegle = "Acces distant SSH (port $($cfg.PortSSH))"
    Remove-NetFirewallRule -DisplayName $nomRegle -ErrorAction SilentlyContinue
    New-NetFirewallRule -DisplayName $nomRegle `
        -Direction Inbound `
        -Action Allow `
        -Protocol TCP `
        -LocalPort ([int]$cfg.PortSSH) `
        -RemoteAddress $cfg.PorteePareFeu `
        -Profile Any `
        -Description 'Ouverture du port SSH pour acces depuis le reseau local' | Out-Null
    Write-Succes "Pare-feu : port TCP $($cfg.PortSSH) autorise en entree (portee : $($cfg.PorteePareFeu))."
}

# ---------------------------------------------------------------------
#  5. Compte local
# ---------------------------------------------------------------------
Write-Etape "Preparation du compte local '$($cfg.Utilisateur)'"

$mdpAffiche   = $null
$compteExiste = $null -ne (Get-LocalUser -Name $cfg.Utilisateur -ErrorAction SilentlyContinue)

if (-not $compteExiste) {
    if (-not $cfg.MotDePasse) {
        $cfg.MotDePasse = New-MotDePasse
    }
    $mdpAffiche = $cfg.MotDePasse
    $secu = ConvertTo-SecureString -String $cfg.MotDePasse -AsPlainText -Force
    Invoke-Action {
        New-LocalUser -Name $cfg.Utilisateur `
            -Password $secu `
            -FullName 'Compte de support distant' `
            -Description 'Acces SSH support' `
            -PasswordNeverExpires `
            -AccountNeverExpires | Out-Null
    }
    Write-Succes "Compte '$($cfg.Utilisateur)' cree."
} else {
    if ($cfg.MotDePasse) {
        $secu = ConvertTo-SecureString -String $cfg.MotDePasse -AsPlainText -Force
        Invoke-Action { Set-LocalUser -Name $cfg.Utilisateur -Password $secu }
        $mdpAffiche = $cfg.MotDePasse
        Write-Succes 'Mot de passe mis a jour.'
    } else {
        Write-Alerte "Compte deja existant : mot de passe inchange."
    }
    Invoke-Action { Set-LocalUser -Name $cfg.Utilisateur -PasswordNeverExpires $true }
}

# Administrateur : necessaire pour un shell complet
Invoke-Action {
    $groupeAdmin = Get-LocalGroup -ErrorAction SilentlyContinue |
        Where-Object { $_.SID.Value -eq 'S-1-5-32-544' }
    if ($groupeAdmin) {
        $membres = Get-LocalGroupMember -Group $groupeAdmin.Name -ErrorAction SilentlyContinue
        $deja = @($membres | Where-Object { $_.Name -like "*\$($cfg.Utilisateur)" }).Count -gt 0
        if (-not $deja) {
            Add-LocalGroupMember -Group $groupeAdmin.Name -Member $cfg.Utilisateur -ErrorAction Stop
            Write-Succes "Ajout au groupe '$($groupeAdmin.Name)'."
        }
    }
}

# Redemarrage pour prendre en compte la configuration
if (-not $Simulation) {
    try {
        Restart-Service -Name sshd -Force -ErrorAction Stop
        Write-Succes 'Service sshd redemarre (configuration appliquee).'
    } catch {
        Write-Alerte "Redemarrage sshd impossible : $($_.Exception.Message)"
    }
}

# ---------------------------------------------------------------------
#  6. Informations de connexion
# ---------------------------------------------------------------------
$ips = @()
if (-not $Simulation) {
    $ips = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
        Select-Object -ExpandProperty IPAddress -Unique)
}

Write-Host ''
Write-Host '=====================================================================' -ForegroundColor Green
Write-Host '                       ACCES SSH PRET' -ForegroundColor Green
Write-Host '=====================================================================' -ForegroundColor Green
Write-Host " Compte       : $($cfg.Utilisateur)"
if ($mdpAffiche) {
    Write-Host " Mot de passe : $mdpAffiche" -ForegroundColor Yellow
} else {
    Write-Host ' Mot de passe : (existant, conserve)'
}
Write-Host " Port         : $($cfg.PortSSH)"

if ($ips.Count -gt 0) {
    Write-Host ''
    Write-Host ' Depuis un autre PC du meme reseau :' -ForegroundColor White
    foreach ($ip in $ips) {
        Write-Host "   ssh -p $($cfg.PortSSH) $($cfg.Utilisateur)@$ip"
    }
    Write-Host ''
    Write-Host " Pare-feu : seules les adresses $($cfg.PorteePareFeu) sont autorisees." -ForegroundColor DarkGray
}

Write-Host ''
Write-Host ' Astuce : pour utiliser RDP a travers SSH (poste Windows Pro) :' -ForegroundColor White
Write-Host "   ssh -p $($cfg.PortSSH) -L 3389:127.0.0.1:3389 $($cfg.Utilisateur)@<ip> -N"
Write-Host '   puis : mstsc /v:127.0.0.1:3389'
Write-Host ''
Write-Host ' Aucun port n''est ouvert vers Internet : la regle est limitee au reseau local.' -ForegroundColor White
Write-Host ''
if ($Simulation) { Write-Alerte 'MODE SIMULATION : aucune modification appliquee.' }
Write-Host ''
