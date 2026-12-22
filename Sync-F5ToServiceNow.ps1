#Requires -Version 7.0
<#
.SYNOPSIS
    Synchronise l'état des Virtual Servers (LB Services), Pools (LB Pools) et leurs relations
    depuis un F5 BIG-IP LTM vers ServiceNow CMDB via Table API et OAuth2 PKCE.

.DESCRIPTION
    Ce script interroge l'API REST iControl d'un F5 BIG-IP LTM afin d'extraire les Virtual Servers
    (hors ipForward/l2Forward), les Pools (y compris les pools orphelins), leurs membres ainsi que
    les pools référencés via la propriété pool par défaut, les LTM Policies et les iRules.

    Il synchronise ensuite ServiceNow CMDB (cmdb_ci_lb_service, cmdb_ci_lb_pool, cmdb_rel_ci)
    en mode non destructif :
      - Création / mise à jour minimale (PATCH) des LB Services et LB Pools
      - Adoption optionnelle (par défaut) des CIs préexistants sans correlation_id si non ambigus
      - Passage en Retired (operational_status=6) des objets disparus du F5
        (limité aux partitions sélectionnées lorsque -Partition est renseigné)
      - Gestion des relations CMDB :
          * LB service (parent) --[Depends on::Used by]--> LB pool (child)
          * LB pool (parent) --[Depends on::Used by]--> Server / Cloud resource (child)
      - Protection stricte des relations entrantes (ex: Business service -> LB service)

    Avant toute écriture en mode réel, un récapitulatif complet des modifications prévues est
    affiché et une confirmation interactive (Oui / Oui pour tout / Non / Non pour tout) est
    demandée via SupportsShouldProcess (sauf si -Force est spécifié sans -WhatIf).

.PARAMETER F5Fqdn
    FQDN (ou nom d'hôte) du F5 BIG-IP LTM à interroger.

.PARAMETER F5Credential
    Identifiants F5 BIG-IP (PSCredential). Si omis, invite via Get-Credential.

.PARAMETER SnowInstance
    Nom court de l'instance ServiceNow (ex: mycompany), FQDN (mycompany.service-now.com)
    ou URL complète (https://mycompany.service-now.com).

.PARAMETER SnowClientId
    Client ID OAuth2 (Public Client, flux Authorization Code + PKCE) configuré dans ServiceNow.

.PARAMETER RedirectUri
    URI de redirection OAuth2 enregistrée dans ServiceNow. Défaut : http://localhost:8400/callback

.PARAMETER Partition
    Filtre optionnel sur une ou plusieurs partitions F5 (avec ou sans '/' initial).
    Si renseigné, seuls les objets de ces partitions sont synchronisés et retirés.

.PARAMETER F5HostCiName
    Surcharge optionnelle du nom/FQDN utilisé pour résoudre le CI de l'appliance F5 dans ServiceNow.

.PARAMETER F5LoginProvider
    Provider d'authentification F5 iControl REST. Défaut : tmos

.PARAMETER DiscoverySource
    Valeur renseignée dans le champ discovery_source des CIs créés/mis à jour. Défaut : F5-LTM-Sync

.PARAMETER SkipCertificateCheck
    Ignore la validation TLS du certificat SSL du F5 BIG-IP (utile pour les certificats auto-signés).

.PARAMETER ReportPath
    Chemin optionnel d'export du rapport d'exécution (HTML si .html/.htm, CSV si .csv, sinon JSON).
    Le rapport est généré même en mode -WhatIf.

.PARAMETER Force
    Exécute les modifications sans demander de confirmation interactive (ignoré si -WhatIf est actif).

.EXAMPLE
    .\Sync-F5ToServiceNow.ps1 -F5Fqdn 'f5-prod.example.com' -SnowInstance 'mycompany' -SnowClientId '<client-id>' -WhatIf

.EXAMPLE
    $cred = Get-Credential
    .\Sync-F5ToServiceNow.ps1 -F5Fqdn 'f5-prod.example.com' -F5Credential $cred -SnowInstance 'mycompany' -SnowClientId '<client-id>' -SkipCertificateCheck -ReportPath '.\report.json'
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$F5Fqdn,

    [Parameter(Mandatory = $false)]
    [PSCredential]$F5Credential,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$SnowInstance,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$SnowClientId,

    [Parameter(Mandatory = $false)]
    [ValidateNotNullOrEmpty()]
    [string]$RedirectUri = 'http://localhost:8400/callback',

    [Parameter(Mandatory = $false)]
    [string[]]$Partition,

    [Parameter(Mandatory = $false)]
    [string]$F5HostCiName,

    [Parameter(Mandatory = $false)]
    [ValidateNotNullOrEmpty()]
    [string]$F5LoginProvider = 'tmos',

    [Parameter(Mandatory = $false)]
    [ValidateNotNullOrEmpty()]
    [string]$DiscoverySource = 'F5-LTM-Sync',

    [Parameter(Mandatory = $false)]
    [switch]$SkipCertificateCheck,

    [Parameter(Mandatory = $false)]
    [string]$ReportPath,

    [Parameter(Mandatory = $false)]
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

#region Helpers communs

function Get-ObjectPropertyValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        $InputObject,

        [Parameter(Mandatory = $true)]
        [string]$PropertyName,

        [Parameter(Mandatory = $false)]
        $Default = $null
    )

    if ($null -eq $InputObject) {
        return $Default
    }

    if ($InputObject -is [System.Collections.IDictionary]) {
        if ($InputObject.Contains($PropertyName)) {
            return $InputObject[$PropertyName]
        }
        return $Default
    }

    $prop = $InputObject.PSObject.Properties[$PropertyName]
    if ($null -ne $prop) {
        return $prop.Value
    }

    return $Default
}

function Get-SnowFieldValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        $Record,

        [Parameter(Mandatory = $true)]
        [string]$FieldName
    )

    if ($null -eq $Record) {
        return $null
    }

    $direct = Get-ObjectPropertyValue -InputObject $Record -PropertyName $FieldName
    if ($null -ne $direct) {
        if ($direct -is [pscustomobject] -or $direct -is [System.Collections.IDictionary]) {
            $val = Get-ObjectPropertyValue -InputObject $direct -PropertyName 'value'
            if ($null -ne $val) { return [string]$val }
            $disp = Get-ObjectPropertyValue -InputObject $direct -PropertyName 'display_value'
            if ($null -ne $disp) { return [string]$disp }
        }
        return [string]$direct
    }

    # Support dot-walked fields if returned as nested objects (e.g. child.sys_class_name -> $Record.child.sys_class_name)
    if ($FieldName.Contains('.')) {
        $current = $Record
        foreach ($segment in $FieldName.Split('.')) {
            $current = Get-ObjectPropertyValue -InputObject $current -PropertyName $segment
            if ($null -eq $current) { return $null }
        }
        return [string]$current
    }

    return $null
}

function Split-IntoChunks {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [array]$Items,

        [Parameter(Mandatory = $false)]
        [int]$ChunkSize = 50
    )

    $chunks = [System.Collections.Generic.List[array]]::new()
    if ($Items.Count -eq 0) {
        return $chunks
    }

    for ($i = 0; $i -lt $Items.Count; $i += $ChunkSize) {
        $end = [Math]::Min($i + $ChunkSize - 1, $Items.Count - 1)
        $slice = @($Items[$i..$end])
        $chunks.Add($slice)
    }

    return $chunks
}

function Format-PartitionName {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name
    )

    return $Name.Trim().Trim('/')
}

function ConvertTo-Base64Url {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [byte[]]$Bytes
    )

    return [Convert]::ToBase64String($Bytes).Replace('+', '-').Replace('/', '_').TrimEnd('=')
}

function Test-IsIpAddress {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$Value
    )

    if ([string]::IsNullOrWhiteSpace($Value)) {
        return $false
    }

    $parsed = $null
    return [System.Net.IPAddress]::TryParse($Value, [ref]$parsed)
}

function Split-RouteDomain {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$Address
    )

    if ([string]::IsNullOrWhiteSpace($Address)) {
        return [PSCustomObject]@{
            IpAddress   = ''
            RouteDomain = $null
        }
    }

    $clean = $Address.Trim()
    $pctIndex = $clean.IndexOf('%')
    if ($pctIndex -ge 0) {
        return [PSCustomObject]@{
            IpAddress   = $clean.Substring(0, $pctIndex)
            RouteDomain = $clean.Substring($pctIndex + 1)
        }
    }

    return [PSCustomObject]@{
        IpAddress   = $clean
        RouteDomain = $null
    }
}

function Get-PartitionFromFullPath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$FullPath
    )

    if ([string]::IsNullOrWhiteSpace($FullPath)) {
        return $null
    }

    $trimmed = $FullPath.TrimStart('/')
    if ($trimmed.Contains('/')) {
        return $trimmed.Split('/')[0]
    }

    return 'Common'
}

function Get-PartitionFromCorrelationOrName {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$CorrelationId,

        [Parameter(Mandatory = $false)]
        [string]$Name,

        [Parameter(Mandatory = $false)]
        [switch]$HasFilter
    )

    # Format correlation_id: f5:<fqdn>:<type>:/<partition>/...
    if (-not [string]::IsNullOrWhiteSpace($CorrelationId)) {
        $match = [regex]::Match($CorrelationId, '^f5:[^:]+:(?:vs|pool):/([^/]+)/')
        if ($match.Success) {
            return $match.Groups[1].Value
        }
    }

    # Format name: <partition>/<name> when partition != Common, or <name> for Common
    if (-not [string]::IsNullOrWhiteSpace($Name)) {
        $trimmed = $Name.TrimStart('/')
        if ($trimmed.Contains('/')) {
            return $trimmed.Split('/')[0]
        }
        # Sans préfixe et sans correlation_id : si un filtre -Partition est actif,
        # on ne peut pas garantir que le CI appartient à /Common plutôt qu'à un CI legacy
        # créé sans préfixe de partition -> retourner $null pour éviter un retrait accidentel.
        if ($HasFilter) {
            return $null
        }
        return 'Common'
    }

    return $null
}

#endregion

#region F5 BIG-IP iControl REST

function Connect-F5BigIp {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Fqdn,

        [Parameter(Mandatory = $true)]
        [PSCredential]$Credential,

        [Parameter(Mandatory = $false)]
        [string]$LoginProvider = 'tmos',

        [Parameter(Mandatory = $false)]
        [switch]$SkipCertificateCheck
    )

    $baseUrl = "https://$($Fqdn.Trim().TrimEnd('/'))"
    $username = $Credential.UserName
    $password = $Credential.GetNetworkCredential().Password

    $loginBody = @{
        username          = $username
        password          = $password
        loginProviderName = $LoginProvider
    } | ConvertTo-Json -Depth 3

    try {
        $resp = Invoke-RestMethod -Method Post `
            -Uri "$baseUrl/mgmt/shared/authn/login" `
            -ContentType 'application/json' `
            -Body $loginBody `
            -SkipCertificateCheck:$SkipCertificateCheck

        $token = Get-ObjectPropertyValue -InputObject (Get-ObjectPropertyValue -InputObject $resp -PropertyName 'token') -PropertyName 'token'
        if ([string]::IsNullOrWhiteSpace($token)) {
            throw "La réponse d'authentification F5 ne contient pas de token."
        }

        return [PSCustomObject]@{
            BaseUrl              = $baseUrl
            AuthMode             = 'Token'
            Token                = [string]$token
            Headers              = @{ 'X-F5-Auth-Token' = [string]$token }
            SkipCertificateCheck = [bool]$SkipCertificateCheck
        }
    }
    catch {
        $statusCode = $null
        $response = Get-ObjectPropertyValue -InputObject $_.Exception -PropertyName 'Response'
        if ($null -ne $response) {
            $statusCode = [int]$response.StatusCode
        }

        if ($statusCode -eq 404) {
            Write-Warning "Endpoint /mgmt/shared/authn/login introuvable (HTTP 404) : bascule en authentification Basic."
            $basicBytes = [System.Text.Encoding]::UTF8.GetBytes("${username}:${password}")
            $basicHeader = 'Basic ' + [Convert]::ToBase64String($basicBytes)
            return [PSCustomObject]@{
                BaseUrl              = $baseUrl
                AuthMode             = 'Basic'
                Token                = $null
                Headers              = @{ 'Authorization' = $basicHeader }
                SkipCertificateCheck = [bool]$SkipCertificateCheck
            }
        }

        throw "Échec d'authentification sur le F5 '$Fqdn' : $($_.Exception.Message)"
    }
    finally {
        $password = $null
    }
}

function Disconnect-F5BigIp {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        $Session
    )

    if ($null -eq $Session -or $Session.AuthMode -ne 'Token' -or [string]::IsNullOrWhiteSpace($Session.Token)) {
        return
    }

    try {
        Invoke-RestMethod -Method Delete `
            -Uri "$($Session.BaseUrl)/mgmt/shared/authz/tokens/$($Session.Token)" `
            -Headers $Session.Headers `
            -SkipCertificateCheck:$Session.SkipCertificateCheck | Out-Null
    }
    catch {
        Write-Verbose "Déconnexion du token F5 ignorée : $($_.Exception.Message)"
    }
}

function Invoke-F5Api {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Session,

        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $false)]
        [string]$Method = 'Get'
    )

    $uri = "$($Session.BaseUrl)$Path"
    return Invoke-RestMethod -Method $Method `
        -Uri $uri `
        -Headers $Session.Headers `
        -SkipCertificateCheck:$Session.SkipCertificateCheck
}

function ConvertTo-F5RestPath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FullPath
    )

    return '~' + $FullPath.Trim().Trim('/').Replace('/', '~')
}

function Split-F5AddressPort {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$Value = ''
    )

    if ([string]::IsNullOrWhiteSpace($Value)) {
        return [PSCustomObject]@{ Address = ''; Port = $null }
    }

    # IPv6 (ex: 2001:db8::1.443, 2001:db8::1%10.443, ::.any) vs IPv4/nom (ex: 10.1.2.3:443)
    $colonCount = ([regex]::Matches($Value, ':')).Count
    $sep = if ($colonCount -gt 1 -or $Value.StartsWith(':')) { '.' } else { ':' }
    $sepIdx = $Value.LastIndexOf($sep)

    if ($sepIdx -gt 0) {
        return [PSCustomObject]@{
            Address = $Value.Substring(0, $sepIdx)
            Port    = $Value.Substring($sepIdx + 1)
        }
    }

    return [PSCustomObject]@{ Address = $Value; Port = $null }
}

function ConvertFrom-F5Destination {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$Destination
    )

    $result = [PSCustomObject]@{
        Partition   = 'Common'
        IpAddress   = ''
        Port        = $null
        RouteDomain = $null
    }

    if ([string]::IsNullOrWhiteSpace($Destination)) {
        return $result
    }

    $trimmed = $Destination.Trim()
    $remainder = $trimmed

    if ($trimmed.StartsWith('/')) {
        $withoutSlash = $trimmed.Substring(1)
        $firstSlashIdx = $withoutSlash.IndexOf('/')
        if ($firstSlashIdx -gt 0) {
            $result.Partition = $withoutSlash.Substring(0, $firstSlashIdx)
            $lastSlashIdx = $trimmed.LastIndexOf('/')
            $remainder = $trimmed.Substring($lastSlashIdx + 1)
        }
        else {
            $remainder = $withoutSlash
        }
    }

    $split = Split-F5AddressPort -Value $remainder
    $rdInfo = Split-RouteDomain -Address $split.Address
    $result.IpAddress = $rdInfo.IpAddress
    $result.RouteDomain = $rdInfo.RouteDomain

    if (-not [string]::IsNullOrWhiteSpace($split.Port) -and $split.Port.ToLowerInvariant() -ne 'any') {
        $result.Port = $split.Port
    }

    return $result
}

function ConvertFrom-F5Stats {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        $StatsResponse
    )

    $map = @{}
    if ($null -eq $StatsResponse) {
        return $map
    }

    $entries = Get-ObjectPropertyValue -InputObject $StatsResponse -PropertyName 'entries'
    if ($null -eq $entries) {
        return $map
    }

    $entryPairs = if ($entries -is [System.Collections.IDictionary]) {
        $entries.GetEnumerator()
    }
    else {
        $entries.PSObject.Properties
    }

    foreach ($entry in $entryPairs) {
        $entryVal = $entry.Value
        $nestedStats = Get-ObjectPropertyValue -InputObject $entryVal -PropertyName 'nestedStats'
        $nestedEntries = Get-ObjectPropertyValue -InputObject $nestedStats -PropertyName 'entries'
        if ($null -eq $nestedEntries) { continue }

        $tmNameObj = Get-ObjectPropertyValue -InputObject $nestedEntries -PropertyName 'tmName'
        $tmName = Get-ObjectPropertyValue -InputObject $tmNameObj -PropertyName 'description'
        if ([string]::IsNullOrWhiteSpace($tmName)) { continue }

        $availObj = Get-ObjectPropertyValue -InputObject $nestedEntries -PropertyName 'status.availabilityState'
        $enabledObj = Get-ObjectPropertyValue -InputObject $nestedEntries -PropertyName 'status.enabledState'
        $reasonObj = Get-ObjectPropertyValue -InputObject $nestedEntries -PropertyName 'status.statusReason'

        $map[[string]$tmName] = [PSCustomObject]@{
            AvailabilityState = [string](Get-ObjectPropertyValue -InputObject $availObj -PropertyName 'description' -Default '')
            EnabledState      = [string](Get-ObjectPropertyValue -InputObject $enabledObj -PropertyName 'description' -Default '')
            StatusReason      = [string](Get-ObjectPropertyValue -InputObject $reasonObj -PropertyName 'description' -Default '')
        }
    }

    return $map
}

function Resolve-F5PoolFullPath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RawPoolName,

        [Parameter(Mandatory = $true)]
        [string]$DefaultPartition,

        [Parameter(Mandatory = $false)]
        [hashtable]$KnownPoolPaths = @{}
    )

    $name = $RawPoolName.Trim().Trim('"').Trim("'")
    if ([string]::IsNullOrWhiteSpace($name)) {
        return $null
    }

    if ($name.StartsWith('/')) {
        return $name
    }

    $partitionCandidate = "/$DefaultPartition/$name"
    if ($KnownPoolPaths.Count -eq 0 -or $KnownPoolPaths.ContainsKey($partitionCandidate)) {
        return $partitionCandidate
    }

    $commonCandidate = "/Common/$name"
    if ($KnownPoolPaths.ContainsKey($commonCandidate)) {
        return $commonCandidate
    }

    return $partitionCandidate
}

function Resolve-F5PolicyFullPath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        $PolicyRef,

        [Parameter(Mandatory = $true)]
        [string]$DefaultPartition
    )

    if ($null -eq $PolicyRef) { return $null }

    $fullPath = [string](Get-ObjectPropertyValue -InputObject $PolicyRef -PropertyName 'fullPath' -Default '')
    if (-not [string]::IsNullOrWhiteSpace($fullPath)) {
        return $fullPath
    }

    $pPart = [string](Get-ObjectPropertyValue -InputObject $PolicyRef -PropertyName 'partition' -Default $DefaultPartition)
    $pName = [string](Get-ObjectPropertyValue -InputObject $PolicyRef -PropertyName 'name' -Default '')
    if ($pName) {
        return "/$pPart/$pName"
    }

    return $null
}

function Get-F5VirtualServerPools {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $VirtualServer,

        [Parameter(Mandatory = $false)]
        [hashtable]$PoliciesByFullPath = @{},

        [Parameter(Mandatory = $false)]
        [hashtable]$RulesByFullPath = @{},

        [Parameter(Mandatory = $false)]
        [hashtable]$KnownPoolPaths = @{},

        [Parameter(Mandatory = $false)]
        [System.Collections.Generic.List[string]]$Warnings
    )

    $vsFullPath = [string](Get-ObjectPropertyValue -InputObject $VirtualServer -PropertyName 'fullPath' -Default '')
    $vsPartition = [string](Get-ObjectPropertyValue -InputObject $VirtualServer -PropertyName 'partition' -Default '')
    if ([string]::IsNullOrWhiteSpace($vsPartition)) {
        $vsPartition = Get-PartitionFromFullPath -FullPath $vsFullPath
    }
    if ([string]::IsNullOrWhiteSpace($vsPartition)) {
        $vsPartition = 'Common'
    }

    $resolved = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    # 1. Pool par défaut
    $defaultPool = [string](Get-ObjectPropertyValue -InputObject $VirtualServer -PropertyName 'pool' -Default '')
    if (-not [string]::IsNullOrWhiteSpace($defaultPool)) {
        $fp = Resolve-F5PoolFullPath -RawPoolName $defaultPool -DefaultPartition $vsPartition -KnownPoolPaths $KnownPoolPaths
        if ($fp) { [void]$resolved.Add($fp) }
    }

    # 2. LTM Policies attachées au Virtual Server
    $policiesRef = Get-ObjectPropertyValue -InputObject $VirtualServer -PropertyName 'policiesReference'
    $policyItems = @(Get-ObjectPropertyValue -InputObject $policiesRef -PropertyName 'items' -Default @())
    foreach ($pRef in $policyItems) {
        $pFullPath = Resolve-F5PolicyFullPath -PolicyRef $pRef -DefaultPartition $vsPartition
        if ([string]::IsNullOrWhiteSpace($pFullPath)) { continue }

        $policy = if ($PoliciesByFullPath.ContainsKey($pFullPath)) { $PoliciesByFullPath[$pFullPath] } else { $null }
        if ($null -eq $policy) { continue }

        $rulesRef = Get-ObjectPropertyValue -InputObject $policy -PropertyName 'rulesReference'
        $pRules = @(Get-ObjectPropertyValue -InputObject $rulesRef -PropertyName 'items' -Default @())
        foreach ($pRule in $pRules) {
            if ($null -eq $pRule) { continue }
            $actionsRef = Get-ObjectPropertyValue -InputObject $pRule -PropertyName 'actionsReference'
            $actions = @(Get-ObjectPropertyValue -InputObject $actionsRef -PropertyName 'items' -Default @())
            foreach ($action in $actions) {
                if ($null -eq $action) { continue }
                $actionPool = [string](Get-ObjectPropertyValue -InputObject $action -PropertyName 'pool' -Default '')
                if (-not [string]::IsNullOrWhiteSpace($actionPool)) {
                    $fp = Resolve-F5PoolFullPath -RawPoolName $actionPool -DefaultPartition $vsPartition -KnownPoolPaths $KnownPoolPaths
                    if ($fp) { [void]$resolved.Add($fp) }
                }
            }
        }
    }

    # 3. iRules attachées au Virtual Server
    $vsRules = @(Get-ObjectPropertyValue -InputObject $VirtualServer -PropertyName 'rules' -Default @())
    foreach ($ruleRef in $vsRules) {
        if ([string]::IsNullOrWhiteSpace([string]$ruleRef)) { continue }
        $ruleKey = [string]$ruleRef
        if (-not $ruleKey.StartsWith('/')) {
            $ruleKey = "/$vsPartition/$ruleKey"
        }

        $ruleObj = if ($RulesByFullPath.ContainsKey($ruleKey)) {
            $RulesByFullPath[$ruleKey]
        }
        elseif ($RulesByFullPath.ContainsKey("/Common/$([string]$ruleRef)")) {
            $RulesByFullPath["/Common/$([string]$ruleRef)"]
        }
        else {
            $null
        }
        if ($null -eq $ruleObj) { continue }

        $tcl = [string](Get-ObjectPropertyValue -InputObject $ruleObj -PropertyName 'apiAnonymous' -Default '')
        if ([string]::IsNullOrWhiteSpace($tcl)) { continue }

        foreach ($line in ($tcl -split "`r?`n")) {
            # Ignorer les lignes de commentaire Tcl et les instructions log
            if ($line -match '^\s*#' -or $line -match '^\s*log(?:\s|$)') { continue }

            # Retirer un éventuel commentaire en fin de ligne après ';'
            $codePart = $line
            $inlineCommentMatch = [regex]::Match($codePart, ';\s*#.*$')
            if ($inlineCommentMatch.Success) {
                $codePart = $codePart.Substring(0, $inlineCommentMatch.Index)
            }

            # Détection des références dynamiques en début d'instruction Tcl : pool $var ou pool [...]
            if ($codePart -match '(?:^|[;\{])\s*pool\s+(?:\$|\[\s*\S)') {
                if ($null -ne $Warnings) {
                    $Warnings.Add("VS '$vsFullPath' : référence de pool dynamique détectée dans l'iRule '$ruleKey' (ligne ignorée : $($codePart.Trim())).")
                }
                continue
            }

            # Extraction des références statiques en début d'instruction Tcl : pool "nom" ou pool /Partition/nom ou pool nom
            $poolMatches = [regex]::Matches($codePart, '(?:^|[;\{])\s*pool\s+(?:"([^"]+)"|([/\w.\-]+))')
            foreach ($m in $poolMatches) {
                $rawName = if ($m.Groups[1].Success) { $m.Groups[1].Value } else { $m.Groups[2].Value }
                if ([string]::IsNullOrWhiteSpace($rawName)) { continue }
                # Exclure les sous-commandes Tcl de LB::pool / active_members / mots-clés F5 évidents
                if ($rawName -in @('none', 'select', 'members')) { continue }
                $fp = Resolve-F5PoolFullPath -RawPoolName $rawName -DefaultPartition $vsPartition -KnownPoolPaths $KnownPoolPaths
                if ($fp) { [void]$resolved.Add($fp) }
            }
        }
    }

    return @($resolved | Sort-Object)
}

function ConvertFrom-F5NodeName {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$Name
    )

    if ([string]::IsNullOrWhiteSpace($Name)) {
        return [PSCustomObject]@{
            Hostname  = $null
            IpAddress = $null
            Matched   = $false
        }
    }

    $trimmed = $Name.Trim()
    # Convention F5 : h<hostname>_<ipaddress> (ex: hWEB01-PRD_192.0.2.10)
    $nodeMatch = [regex]::Match($trimmed, '^(?i)h(?<hostname>.+)_(?<ip>[^_]+)$')
    if ($nodeMatch.Success) {
        $candidateIp = $nodeMatch.Groups['ip'].Value.Trim()
        if (Test-IsIpAddress -Value $candidateIp) {
            return [PSCustomObject]@{
                Hostname  = $nodeMatch.Groups['hostname'].Value.Trim()
                IpAddress = $candidateIp
                Matched   = $true
            }
        }
    }

    return [PSCustomObject]@{
        Hostname  = $trimmed
        IpAddress = $null
        Matched   = $false
    }
}

function ConvertFrom-F5PoolMember {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Member
    )

    $fullPath = [string](Get-ObjectPropertyValue -InputObject $Member -PropertyName 'fullPath' -Default '')
    $rawName = [string](Get-ObjectPropertyValue -InputObject $Member -PropertyName 'name' -Default '')
    $rawAddress = [string](Get-ObjectPropertyValue -InputObject $Member -PropertyName 'address' -Default '')

    $rdInfo = Split-RouteDomain -Address $rawAddress
    $ipAddress = $rdInfo.IpAddress
    $routeDomain = $rdInfo.RouteDomain

    $split = Split-F5AddressPort -Value $rawName
    $nameWithoutPort = $split.Address
    $port = $split.Port

    $nameRd = Split-RouteDomain -Address $nameWithoutPort
    $nameClean = $nameRd.IpAddress

    $fqdnObj = Get-ObjectPropertyValue -InputObject $Member -PropertyName 'fqdn'
    $fqdnName = [string](Get-ObjectPropertyValue -InputObject $fqdnObj -PropertyName 'tmName' -Default '')

    $nodeName = $null
    $rawNodeCandidate = $null
    if (-not [string]::IsNullOrWhiteSpace($fqdnName)) {
        $rawNodeCandidate = $fqdnName.Trim()
    }
    elseif (-not [string]::IsNullOrWhiteSpace($nameClean) -and -not (Test-IsIpAddress -Value $nameClean)) {
        $rawNodeCandidate = $nameClean.Trim()
    }

    if (-not [string]::IsNullOrWhiteSpace($rawNodeCandidate)) {
        $parsedNode = ConvertFrom-F5NodeName -Name $rawNodeCandidate
        $nodeName = $parsedNode.Hostname
        if ($parsedNode.Matched -and -not (Test-IsIpAddress -Value $ipAddress)) {
            $ipAddress = $parsedNode.IpAddress
        }
    }

    $state = [string](Get-ObjectPropertyValue -InputObject $Member -PropertyName 'state' -Default '')
    $sessionState = [string](Get-ObjectPropertyValue -InputObject $Member -PropertyName 'session' -Default '')

    return [PSCustomObject]@{
        FullPath    = $fullPath
        Name        = $rawName
        IpAddress   = $ipAddress
        Port        = $port
        RouteDomain = $routeDomain
        NodeName    = $nodeName
        State       = $state
        Session     = $sessionState
    }
}

function ConvertFrom-F5LtmData {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [array]$VirtualServers = @(),

        [Parameter(Mandatory = $false)]
        $VirtualStats = $null,

        [Parameter(Mandatory = $false)]
        [array]$Pools = @(),

        [Parameter(Mandatory = $false)]
        $PoolStats = $null,

        [Parameter(Mandatory = $false)]
        [array]$Policies = @(),

        [Parameter(Mandatory = $false)]
        [array]$Rules = @(),

        [Parameter(Mandatory = $false)]
        [string[]]$Partition,

        [Parameter(Mandatory = $false)]
        [System.Collections.Generic.List[string]]$Warnings
    )

    if ($null -eq $Warnings) {
        $Warnings = [System.Collections.Generic.List[string]]::new()
    }

    $partitionFilter = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    if ($null -ne $Partition) {
        foreach ($p in $Partition) {
            if (-not [string]::IsNullOrWhiteSpace($p)) {
                [void]$partitionFilter.Add((Format-PartitionName -Name $p))
            }
        }
    }

    $vsStatsMap = ConvertFrom-F5Stats -StatsResponse $VirtualStats
    $poolStatsMap = ConvertFrom-F5Stats -StatsResponse $PoolStats

    # Indexer les policies publiées et les iRules
    $policiesByPath = @{}
    foreach ($policy in $Policies) {
        if ($null -eq $policy) { continue }
        $fp = [string](Get-ObjectPropertyValue -InputObject $policy -PropertyName 'fullPath' -Default '')
        if ([string]::IsNullOrWhiteSpace($fp)) { continue }
        $subPath = [string](Get-ObjectPropertyValue -InputObject $policy -PropertyName 'subPath' -Default '')
        if ($subPath -eq 'Drafts') { continue }
        $policiesByPath[$fp] = $policy
    }

    $rulesByPath = @{}
    foreach ($rule in $Rules) {
        if ($null -eq $rule) { continue }
        $fp = [string](Get-ObjectPropertyValue -InputObject $rule -PropertyName 'fullPath' -Default '')
        if (-not [string]::IsNullOrWhiteSpace($fp)) {
            $rulesByPath[$fp] = $rule
        }
    }

    # Indexer tous les pools connus pour résolution des noms relatifs
    $knownPoolPaths = @{}
    foreach ($pool in $Pools) {
        if ($null -eq $pool) { continue }
        $fp = [string](Get-ObjectPropertyValue -InputObject $pool -PropertyName 'fullPath' -Default '')
        if (-not [string]::IsNullOrWhiteSpace($fp)) {
            $knownPoolPaths[$fp] = $true
        }
    }

    # Construire l'inventaire des pools (tous, y compris orphelins, filtrés par partition si demandé)
    $parsedPools = [System.Collections.Generic.List[object]]::new()
    foreach ($pool in $Pools) {
        if ($null -eq $pool) { continue }
        $fp = [string](Get-ObjectPropertyValue -InputObject $pool -PropertyName 'fullPath' -Default '')
        $pName = [string](Get-ObjectPropertyValue -InputObject $pool -PropertyName 'name' -Default '')
        $pPart = [string](Get-ObjectPropertyValue -InputObject $pool -PropertyName 'partition' -Default '')
        if ([string]::IsNullOrWhiteSpace($pPart)) {
            $pPart = Get-PartitionFromFullPath -FullPath $fp
        }
        if ([string]::IsNullOrWhiteSpace($pPart)) { $pPart = 'Common' }

        if ($partitionFilter.Count -gt 0 -and -not $partitionFilter.Contains($pPart)) {
            continue
        }

        $membersRef = Get-ObjectPropertyValue -InputObject $pool -PropertyName 'membersReference'
        $memberItems = @(Get-ObjectPropertyValue -InputObject $membersRef -PropertyName 'items' -Default @())
        $members = @($memberItems | Where-Object { $null -ne $_ } | ForEach-Object { ConvertFrom-F5PoolMember -Member $_ })

        $stats = if ($poolStatsMap.ContainsKey($fp)) { $poolStatsMap[$fp] } else { $null }
        $parsedPools.Add([PSCustomObject]@{
            FullPath          = $fp
            Name              = $pName
            Partition         = $pPart
            LoadBalancingMode = [string](Get-ObjectPropertyValue -InputObject $pool -PropertyName 'loadBalancingMode' -Default '')
            Description       = [string](Get-ObjectPropertyValue -InputObject $pool -PropertyName 'description' -Default '')
            ConfigDisabled    = $false
            AvailabilityState = if ($stats) { $stats.AvailabilityState } else { '' }
            EnabledState      = if ($stats) { $stats.EnabledState } else { '' }
            StatusReason      = if ($stats) { $stats.StatusReason } else { '' }
            Members           = $members
        })
    }

    # Construire l'inventaire des Virtual Servers (hors ipForward/l2Forward, filtrés par partition si demandé)
    $parsedVs = [System.Collections.Generic.List[object]]::new()
    $skippedForwarding = 0
    foreach ($vs in $VirtualServers) {
        if ($null -eq $vs) { continue }

        # Exclure les VS ipForward / l2Forward (F5 retourne généralement la propriété à $true quand active)
        $ipFwd = Get-ObjectPropertyValue -InputObject $vs -PropertyName 'ipForward'
        $l2Fwd = Get-ObjectPropertyValue -InputObject $vs -PropertyName 'l2Forward'
        if (($null -ne $ipFwd -and $ipFwd -ne $false) -or ($null -ne $l2Fwd -and $l2Fwd -ne $false)) {
            $skippedForwarding++
            continue
        }

        $fp = [string](Get-ObjectPropertyValue -InputObject $vs -PropertyName 'fullPath' -Default '')
        $vsName = [string](Get-ObjectPropertyValue -InputObject $vs -PropertyName 'name' -Default '')
        $vsPart = [string](Get-ObjectPropertyValue -InputObject $vs -PropertyName 'partition' -Default '')
        if ([string]::IsNullOrWhiteSpace($vsPart)) {
            $vsPart = Get-PartitionFromFullPath -FullPath $fp
        }
        if ([string]::IsNullOrWhiteSpace($vsPart)) { $vsPart = 'Common' }

        if ($partitionFilter.Count -gt 0 -and -not $partitionFilter.Contains($vsPart)) {
            continue
        }

        $dest = ConvertFrom-F5Destination -Destination ([string](Get-ObjectPropertyValue -InputObject $vs -PropertyName 'destination' -Default ''))
        $stats = if ($vsStatsMap.ContainsKey($fp)) { $vsStatsMap[$fp] } else { $null }
        $configDisabled = [bool](Get-ObjectPropertyValue -InputObject $vs -PropertyName 'disabled' -Default $false)

        $referencedPools = @(Get-F5VirtualServerPools -VirtualServer $vs `
            -PoliciesByFullPath $policiesByPath `
            -RulesByFullPath $rulesByPath `
            -KnownPoolPaths $knownPoolPaths `
            -Warnings $Warnings)

        $hasClientSsl = $false
        $hasHttpProfile = $false
        $profilesRef = Get-ObjectPropertyValue -InputObject $vs -PropertyName 'profilesReference'
        foreach ($prof in @(Get-ObjectPropertyValue -InputObject $profilesRef -PropertyName 'items' -Default @())) {
            if ($null -eq $prof) { continue }
            $pName = [string](Get-ObjectPropertyValue -InputObject $prof -PropertyName 'name' -Default '')
            $pContext = [string](Get-ObjectPropertyValue -InputObject $prof -PropertyName 'context' -Default '')
            if (($pName -match '(?i)ssl' -and $pContext -ine 'serverside') -or
                ($pContext -ieq 'clientside' -and $pName -notmatch '(?i)^(f5-)?(tcp|udp|fastl4|http|oneconnect|wan|lan|mptcp|sctp)')) {
                $hasClientSsl = $true
            }
            if ($pName -match '(?i)(^|[-_/])http($|[-_])') {
                $hasHttpProfile = $true
            }
        }

        $parsedVs.Add([PSCustomObject]@{
            FullPath          = $fp
            Name              = $vsName
            Partition         = $vsPart
            IpAddress         = $dest.IpAddress
            Port              = $dest.Port
            RouteDomain       = $dest.RouteDomain
            IpProtocol        = [string](Get-ObjectPropertyValue -InputObject $vs -PropertyName 'ipProtocol' -Default '')
            HasClientSsl      = $hasClientSsl
            HasHttpProfile    = $hasHttpProfile
            Description       = [string](Get-ObjectPropertyValue -InputObject $vs -PropertyName 'description' -Default '')
            ConfigDisabled    = $configDisabled
            AvailabilityState = if ($stats) { $stats.AvailabilityState } else { '' }
            EnabledState      = if ($stats) { $stats.EnabledState } else { '' }
            StatusReason      = if ($stats) { $stats.StatusReason } else { '' }
            Pools             = $referencedPools
        })
    }

    return [PSCustomObject]@{
        VirtualServers          = @($parsedVs)
        Pools                   = @($parsedPools)
        SkippedForwardingCount  = $skippedForwarding
        PartitionFilter         = @($partitionFilter)
        Warnings                = $Warnings
    }
}

function Get-F5LtmInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Session,

        [Parameter(Mandatory = $false)]
        [string[]]$Partition,

        [Parameter(Mandatory = $false)]
        [System.Collections.Generic.List[string]]$Warnings
    )

    Write-Host "  -> Extraction des Virtual Servers..." -ForegroundColor DarkGray
    $vsResp = Invoke-F5Api -Session $Session -Path '/mgmt/tm/ltm/virtual?expandSubcollections=true'
    $vsStats = Invoke-F5Api -Session $Session -Path '/mgmt/tm/ltm/virtual/stats'

    Write-Host "  -> Extraction des Pools et membres..." -ForegroundColor DarkGray
    $poolResp = Invoke-F5Api -Session $Session -Path '/mgmt/tm/ltm/pool?expandSubcollections=true'
    $poolStats = Invoke-F5Api -Session $Session -Path '/mgmt/tm/ltm/pool/stats'

    Write-Host "  -> Extraction des LTM Policies..." -ForegroundColor DarkGray
    $policyResp = $null
    try {
        $policyResp = Invoke-F5Api -Session $Session -Path '/mgmt/tm/ltm/policy?expandSubcollections=true'
    }
    catch {
        if ($null -ne $Warnings) {
            $Warnings.Add("Impossible de récupérer les LTM Policies : $($_.Exception.Message)")
        }
    }

    Write-Host "  -> Extraction des iRules..." -ForegroundColor DarkGray
    $ruleResp = $null
    try {
        $ruleResp = Invoke-F5Api -Session $Session -Path '/mgmt/tm/ltm/rule'
    }
    catch {
        if ($null -ne $Warnings) {
            $Warnings.Add("Impossible de récupérer les iRules : $($_.Exception.Message)")
        }
    }

    $vsItems = @(Get-ObjectPropertyValue -InputObject $vsResp -PropertyName 'items' -Default @())
    $poolItems = @(Get-ObjectPropertyValue -InputObject $poolResp -PropertyName 'items' -Default @())
    $policyItems = @(Get-ObjectPropertyValue -InputObject $policyResp -PropertyName 'items' -Default @())
    $ruleItems = @(Get-ObjectPropertyValue -InputObject $ruleResp -PropertyName 'items' -Default @())

    # Sur BIG-IP, expandSubcollections=true n'expand souvent qu'un seul niveau :
    # si actionsReference.items est absent sur une policy référencée par un VS, on récupère ses règles/actions.
    $referencedPolicies = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($vs in $vsItems) {
        if ($null -eq $vs) { continue }
        $vsPart = [string](Get-ObjectPropertyValue -InputObject $vs -PropertyName 'partition' -Default '')
        if ([string]::IsNullOrWhiteSpace($vsPart)) {
            $vsPart = Get-PartitionFromFullPath -FullPath ([string](Get-ObjectPropertyValue -InputObject $vs -PropertyName 'fullPath' -Default ''))
        }
        if ([string]::IsNullOrWhiteSpace($vsPart)) { $vsPart = 'Common' }
        $pRefObj = Get-ObjectPropertyValue -InputObject $vs -PropertyName 'policiesReference'
        foreach ($pRef in @(Get-ObjectPropertyValue -InputObject $pRefObj -PropertyName 'items' -Default @())) {
            $pfp = Resolve-F5PolicyFullPath -PolicyRef $pRef -DefaultPartition $vsPart
            if (-not [string]::IsNullOrWhiteSpace($pfp)) {
                [void]$referencedPolicies.Add($pfp)
            }
        }
    }

    foreach ($policy in $policyItems) {
        if ($null -eq $policy) { continue }
        $subPath = [string](Get-ObjectPropertyValue -InputObject $policy -PropertyName 'subPath' -Default '')
        if ($subPath -eq 'Drafts') { continue }
        $fp = [string](Get-ObjectPropertyValue -InputObject $policy -PropertyName 'fullPath' -Default '')
        if ([string]::IsNullOrWhiteSpace($fp) -or -not $referencedPolicies.Contains($fp)) { continue }

        $rulesRef = Get-ObjectPropertyValue -InputObject $policy -PropertyName 'rulesReference'
        $pRules = Get-ObjectPropertyValue -InputObject $rulesRef -PropertyName 'items'
        $needsExpand = ($null -eq $pRules)
        if (-not $needsExpand) {
            foreach ($pRule in @($pRules)) {
                if ($null -eq $pRule) { continue }
                $actRef = Get-ObjectPropertyValue -InputObject $pRule -PropertyName 'actionsReference'
                if ($null -eq (Get-ObjectPropertyValue -InputObject $actRef -PropertyName 'items')) {
                    $needsExpand = $true
                    break
                }
            }
        }

        if ($needsExpand) {
            try {
                $restPath = ConvertTo-F5RestPath -FullPath $fp
                Write-Verbose "Expansion profonde des règles/actions pour la LTM Policy '$fp'..."
                $rulesResp = Invoke-F5Api -Session $Session -Path "/mgmt/tm/ltm/policy/$restPath/rules?expandSubcollections=true"
                $expandedRules = @(Get-ObjectPropertyValue -InputObject $rulesResp -PropertyName 'items' -Default @())
                $expandedRef = [PSCustomObject]@{ items = $expandedRules }
                $policy | Add-Member -MemberType NoteProperty -Name 'rulesReference' -Value $expandedRef -Force
            }
            catch {
                if ($null -ne $Warnings) {
                    $Warnings.Add("Impossible d'expandre les règles de la LTM Policy '$fp' : $($_.Exception.Message)")
                }
            }
        }
    }

    return ConvertFrom-F5LtmData `
        -VirtualServers $vsItems `
        -VirtualStats $vsStats `
        -Pools $poolItems `
        -PoolStats $poolStats `
        -Policies $policyItems `
        -Rules $ruleItems `
        -Partition $Partition `
        -Warnings $Warnings
}

#endregion

#region ServiceNow OAuth2 PKCE & Table API

function Resolve-SnowBaseUrl {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$Instance
    )

    $trimmed = $Instance.Trim().TrimEnd('/')
    if ($trimmed -match '^https?://') {
        $uri = [Uri]$trimmed
        return "https://$($uri.Host)"
    }

    if ($trimmed.Contains('.')) {
        return "https://$trimmed"
    }

    return "https://$trimmed.service-now.com"
}

function New-PkceCodePair {
    [CmdletBinding()]
    param()

    $verifierBytes = [byte[]]::new(64)
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($verifierBytes)
    $codeVerifier = ConvertTo-Base64Url -Bytes $verifierBytes

    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    try {
        $challengeBytes = $sha256.ComputeHash([System.Text.Encoding]::ASCII.GetBytes($codeVerifier))
    }
    finally {
        $sha256.Dispose()
    }
    $codeChallenge = ConvertTo-Base64Url -Bytes $challengeBytes

    $stateBytes = [byte[]]::new(24)
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($stateBytes)
    $state = ConvertTo-Base64Url -Bytes $stateBytes

    return [PSCustomObject]@{
        CodeVerifier  = $codeVerifier
        CodeChallenge = $codeChallenge
        State         = $state
    }
}

function Open-BrowserUrl {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Url
    )

    $lastError = $null
    if ($IsWindows) {
        try {
            $psi = [System.Diagnostics.ProcessStartInfo]::new()
            $psi.FileName = $Url
            $psi.UseShellExecute = $true
            $proc = [System.Diagnostics.Process]::Start($psi)
            if ($null -ne $proc) { return $true }
        }
        catch {
            $lastError = $_.Exception.Message
        }

        try {
            $psi = [System.Diagnostics.ProcessStartInfo]::new()
            $psi.FileName = 'explorer.exe'
            $psi.ArgumentList.Add($Url)
            $proc = [System.Diagnostics.Process]::Start($psi)
            if ($null -ne $proc) { return $true }
        }
        catch {
            $lastError = $_.Exception.Message
        }

        try {
            Start-Process -FilePath 'rundll32.exe' -ArgumentList 'url.dll,FileProtocolHandler', $Url | Out-Null
            return $true
        }
        catch {
            $lastError = $_.Exception.Message
        }
    }
    elseif ($IsMacOS) {
        try {
            Start-Process -FilePath 'open' -ArgumentList $Url | Out-Null
            return $true
        }
        catch {
            $lastError = $_.Exception.Message
        }
    }
    else {
        try {
            Start-Process -FilePath 'xdg-open' -ArgumentList $Url | Out-Null
            return $true
        }
        catch {
            $lastError = $_.Exception.Message
        }
    }

    Write-Warning "Impossible d'ouvrir automatiquement le navigateur ($lastError). Ouvrez manuellement l'URL ci-dessus."
    return $false
}

function Connect-ServiceNowOAuth {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$BaseUrl,

        [Parameter(Mandatory = $true)]
        [string]$ClientId,

        [Parameter(Mandatory = $true)]
        [string]$RedirectUri,

        [Parameter(Mandatory = $false)]
        [int]$TimeoutSeconds = 180
    )

    $pkce = New-PkceCodePair

    $prefix = $RedirectUri.Trim()
    if (-not $prefix.EndsWith('/')) {
        $prefix = "$prefix/"
    }

    $authorizeUrl = "$BaseUrl/oauth_auth.do" +
        "?response_type=code" +
        "&client_id=$([Uri]::EscapeDataString($ClientId))" +
        "&redirect_uri=$([Uri]::EscapeDataString($RedirectUri))" +
        "&state=$([Uri]::EscapeDataString($pkce.State))" +
        "&code_challenge=$([Uri]::EscapeDataString($pkce.CodeChallenge))" +
        "&code_challenge_method=S256"

    $listener = [System.Net.HttpListener]::new()
    $listener.Prefixes.Add($prefix)

    $authCode = $null
    try {
        try {
            $listener.Start()
        }
        catch {
            throw "Impossible de démarrer l'écoute HTTP locale sur '$prefix'. Vérifiez que le port n'est pas déjà utilisé (ou configurez netsh http add urlacl si nécessaire). Détail : $($_.Exception.Message)"
        }

        Write-Host "`nAuthentification OAuth2 ServiceNow (PKCE)..." -ForegroundColor Cyan
        Write-Host "Ouverture du navigateur sur :" -ForegroundColor DarkGray
        Write-Host "  $authorizeUrl`n" -ForegroundColor DarkGray

        Open-BrowserUrl -Url $authorizeUrl | Out-Null

        $contextTask = $listener.GetContextAsync()
        $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)

        while (-not $contextTask.IsCompleted) {
            if ([DateTime]::UtcNow -ge $deadline) {
                throw "Délai d'attente expiré ($TimeoutSeconds s) pour le retour OAuth2 sur $prefix."
            }
            Start-Sleep -Milliseconds 200
        }

        $context = $contextTask.GetAwaiter().GetResult()
        $query = $context.Request.QueryString
        $returnedError = $query['error']
        $returnedErrorDesc = $query['error_description']
        $returnedState = $query['state']
        $returnedCode = $query['code']

        $htmlTitle = 'Authentification réussie'
        $htmlMsg = 'Vous pouvez fermer cet onglet et retourner dans votre terminal PowerShell.'
        $statusCode = 200

        if (-not [string]::IsNullOrWhiteSpace($returnedError)) {
            $htmlTitle = 'Erreur d''authentification'
            $htmlMsg = "Erreur OAuth2 : $returnedError — $returnedErrorDesc"
            $statusCode = 400
        }
        elseif ($returnedState -ne $pkce.State) {
            $htmlTitle = 'Erreur de sécurité OAuth2'
            $htmlMsg = 'Le paramètre state retourné ne correspond pas à la requête initiale.'
            $statusCode = 400
        }
        elseif ([string]::IsNullOrWhiteSpace($returnedCode)) {
            $htmlTitle = 'Code manquant'
            $htmlMsg = 'Aucun code d''autorisation reçu depuis ServiceNow.'
            $statusCode = 400
        }

        $html = "<!DOCTYPE html><html lang='fr'><head><meta charset='utf-8'><title>$htmlTitle</title>" +
                "<style>body{font-family:sans-serif;padding:2rem;max-width:600px;margin:auto;}</style></head>" +
                "<body><h2>$htmlTitle</h2><p>$([System.Net.WebUtility]::HtmlEncode($htmlMsg))</p></body></html>"
        $buffer = [System.Text.Encoding]::UTF8.GetBytes($html)
        $context.Response.StatusCode = $statusCode
        $context.Response.ContentType = 'text/html; charset=utf-8'
        $context.Response.ContentLength64 = $buffer.Length
        $context.Response.OutputStream.Write($buffer, 0, $buffer.Length)
        $context.Response.OutputStream.Close()

        if ($statusCode -ne 200) {
            throw "$htmlTitle : $htmlMsg"
        }

        $authCode = $returnedCode
    }
    finally {
        if ($listener.IsListening) {
            $listener.Stop()
        }
        $listener.Close()
    }

    $tokenBody = @{
        grant_type    = 'authorization_code'
        client_id     = $ClientId
        code          = $authCode
        redirect_uri  = $RedirectUri
        code_verifier = $pkce.CodeVerifier
    }

    $tokenResp = Invoke-RestMethod -Method Post `
        -Uri "$BaseUrl/oauth_token.do" `
        -ContentType 'application/x-www-form-urlencoded' `
        -Body $tokenBody

    $expiresIn = [int](Get-ObjectPropertyValue -InputObject $tokenResp -PropertyName 'expires_in' -Default 1800)

    return [PSCustomObject]@{
        BaseUrl      = $BaseUrl
        ClientId     = $ClientId
        AccessToken  = [string]$tokenResp.access_token
        RefreshToken = [string](Get-ObjectPropertyValue -InputObject $tokenResp -PropertyName 'refresh_token' -Default '')
        ExpiresAt    = [DateTime]::UtcNow.AddSeconds($expiresIn)
    }
}

function Update-SnowOAuthToken {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Session
    )

    if ([string]::IsNullOrWhiteSpace($Session.RefreshToken)) {
        throw "Le token OAuth2 ServiceNow a expiré et aucun refresh_token n'est disponible."
    }

    Write-Verbose "Rafraîchissement du token OAuth2 ServiceNow en mémoire..."
    $tokenBody = @{
        grant_type    = 'refresh_token'
        client_id     = $Session.ClientId
        refresh_token = $Session.RefreshToken
    }

    $tokenResp = Invoke-RestMethod -Method Post `
        -Uri "$($Session.BaseUrl)/oauth_token.do" `
        -ContentType 'application/x-www-form-urlencoded' `
        -Body $tokenBody

    $expiresIn = [int](Get-ObjectPropertyValue -InputObject $tokenResp -PropertyName 'expires_in' -Default 1800)
    $Session.AccessToken = [string]$tokenResp.access_token
    $newRefresh = [string](Get-ObjectPropertyValue -InputObject $tokenResp -PropertyName 'refresh_token' -Default '')
    if (-not [string]::IsNullOrWhiteSpace($newRefresh)) {
        $Session.RefreshToken = $newRefresh
    }
    $Session.ExpiresAt = [DateTime]::UtcNow.AddSeconds($expiresIn)
}

function Invoke-SnowApi {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Session,

        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $false)]
        [string]$Method = 'Get',

        [Parameter(Mandatory = $false)]
        $Body = $null,

        [Parameter(Mandatory = $false)]
        [int]$MaxRetries = 3
    )

    if ([DateTime]::UtcNow -ge $Session.ExpiresAt.AddSeconds(-60)) {
        Update-SnowOAuthToken -Session $Session
    }

    $uri = "$($Session.BaseUrl)$Path"
    $jsonBody = $null
    if ($null -ne $Body) {
        $jsonBody = if ($Body -is [string]) { $Body } else { $Body | ConvertTo-Json -Depth 6 -Compress }
    }

    $attempt = 0
    while ($true) {
        $attempt++
        $headers = @{
            'Authorization' = "Bearer $($Session.AccessToken)"
            'Accept'        = 'application/json'
        }

        try {
            $params = @{
                Method  = $Method
                Uri     = $uri
                Headers = $headers
            }
            if ($null -ne $jsonBody) {
                $params['ContentType'] = 'application/json; charset=utf-8'
                $params['Body'] = [System.Text.Encoding]::UTF8.GetBytes($jsonBody)
            }
            return Invoke-RestMethod @params
        }
        catch {
            $statusCode = $null
            $retryAfterSec = $null
            $response = Get-ObjectPropertyValue -InputObject $_.Exception -PropertyName 'Response'
            if ($null -ne $response) {
                $statusCode = [int]$response.StatusCode
                try {
                    $raHeader = $response.Headers.GetValues('Retry-After')
                    if ($raHeader) {
                        $parsedRa = 0
                        if ([int]::TryParse($raHeader[0], [ref]$parsedRa)) {
                            $retryAfterSec = $parsedRa
                        }
                    }
                }
                catch { }
            }

            if ($statusCode -in @(429, 502, 503, 504) -and $attempt -lt $MaxRetries) {
                $waitSec = if ($null -ne $retryAfterSec -and $retryAfterSec -gt 0) {
                    $retryAfterSec
                }
                else {
                    [Math]::Pow(2, $attempt)
                }
                Write-Warning "ServiceNow HTTP $statusCode sur $Path (tentative $attempt/$MaxRetries), nouvel essai dans ${waitSec}s..."
                Start-Sleep -Seconds $waitSec
                continue
            }

            throw
        }
    }
}

function Add-SnowOrderBySysId {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$Query = ''
    )

    if ([string]::IsNullOrWhiteSpace($Query)) {
        return 'ORDERBYsys_id'
    }
    if ($Query -match '(^|\^)ORDERBY') {
        return $Query
    }
    return "$Query^ORDERBYsys_id"
}

function Get-SnowTableRecords {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Session,

        [Parameter(Mandatory = $true)]
        [string]$Table,

        [Parameter(Mandatory = $false)]
        [string]$Query = '',

        [Parameter(Mandatory = $false)]
        [string[]]$Fields = @(),

        [Parameter(Mandatory = $false)]
        [int]$PageSize = 500
    )

    $all = [System.Collections.Generic.List[object]]::new()
    $offset = 0
    $effectiveQuery = Add-SnowOrderBySysId -Query $Query

    while ($true) {
        $qs = [System.Collections.Generic.List[string]]::new()
        $qs.Add("sysparm_query=$([Uri]::EscapeDataString($effectiveQuery))")
        if ($Fields.Count -gt 0) {
            $qs.Add("sysparm_fields=$([Uri]::EscapeDataString(($Fields -join ',')))")
        }
        $qs.Add('sysparm_exclude_reference_link=true')
        $qs.Add("sysparm_limit=$PageSize")
        $qs.Add("sysparm_offset=$offset")

        $path = "/api/now/table/$Table`?$($qs -join '&')"
        $resp = Invoke-SnowApi -Session $Session -Path $path -Method 'Get'
        $batch = @(Get-ObjectPropertyValue -InputObject $resp -PropertyName 'result' -Default @())
        Write-Verbose "ServiceNow GET $Table (offset=$offset, count=$($batch.Count))"

        foreach ($item in $batch) {
            if ($null -ne $item) {
                $all.Add($item)
            }
        }

        if ($batch.Count -lt $PageSize) {
            break
        }
        $offset += $PageSize
    }

    return @($all)
}

#endregion

#region CMDB Resolution, Mapping & Diff Planning

function Get-SnowActiveRecords {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Session,

        [Parameter(Mandatory = $true)]
        [string]$Table,

        [Parameter(Mandatory = $true)]
        [string]$Query,

        [Parameter(Mandatory = $true)]
        [string[]]$Fields
    )

    $queryFields = if ($Fields -contains 'operational_status') { $Fields } else { @($Fields + 'operational_status') }
    $records = @(Get-SnowTableRecords -Session $Session -Table $Table -Query $Query -Fields $queryFields)
    return @($records | Where-Object { (Get-SnowFieldValue -Record $_ -FieldName 'operational_status') -ne '6' })
}

function Format-SnowShortDescription {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Prefix,

        [Parameter(Mandatory = $true)]
        [string]$CiName,

        [Parameter(Mandatory = $true)]
        [string]$StatusSummary,

        [Parameter(Mandatory = $false)]
        [string]$Description = ''
    )

    $text = "$Prefix $CiName [$StatusSummary]"
    if (-not [string]::IsNullOrWhiteSpace($Description)) {
        $text = "$text - $($Description.Trim())"
    }
    if ($text.Length -gt 160) {
        return $text.Substring(0, 157) + '...'
    }
    return $text
}

function Format-SnowCiName {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,

        [Parameter(Mandatory = $false)]
        [string]$Partition = 'Common'
    )

    $part = Format-PartitionName -Name $(if ([string]::IsNullOrWhiteSpace($Partition)) { 'Common' } else { $Partition })
    if ($part -ieq 'Common') {
        return ($Name -replace '(?i)^/Common/', '')
    }
    return "$part/$Name"
}

function Format-SnowInputUrl {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$IpAddress = '',

        [Parameter(Mandatory = $false)]
        [string]$Port = '',

        [Parameter(Mandatory = $false)]
        [string]$IpProtocol = '',

        [Parameter(Mandatory = $false)]
        [bool]$HasClientSsl = $false,

        [Parameter(Mandatory = $false)]
        [bool]$HasHttpProfile = $false
    )

    if ([string]::IsNullOrWhiteSpace($IpAddress)) {
        return $null
    }

    $ipTrim = $IpAddress.Trim()
    $hostPart = if ($ipTrim.Contains(':')) { "[$ipTrim]" } else { $ipTrim }

    $scheme = if ($HasClientSsl) {
        'https'
    }
    elseif ($HasHttpProfile) {
        'http'
    }
    elseif (-not [string]::IsNullOrWhiteSpace($IpProtocol)) {
        $IpProtocol.Trim().ToLowerInvariant()
    }
    else {
        'tcp'
    }

    $portTrim = if ($null -eq $Port) { '' } else { $Port.Trim() }
    $includePort = -not [string]::IsNullOrWhiteSpace($portTrim) -and -not (
        ($scheme -eq 'https' -and $portTrim -eq '443') -or
        ($scheme -eq 'http' -and $portTrim -eq '80')
    )

    if ($includePort) {
        return "${scheme}://${hostPart}:${portTrim}"
    }
    return "${scheme}://${hostPart}"
}

function Format-CorrelationId {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$F5Fqdn,

        [Parameter(Mandatory = $true)]
        [ValidateSet('vs', 'pool')]
        [string]$Type,

        [Parameter(Mandatory = $true)]
        [string]$FullPath
    )

    return "f5:$($F5Fqdn.Trim().ToLowerInvariant()):${Type}:$FullPath"
}

function ConvertTo-SnowStatus {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$AvailabilityState = '',

        [Parameter(Mandatory = $false)]
        [string]$EnabledState = '',

        [Parameter(Mandatory = $false)]
        [string]$StatusReason = '',

        [Parameter(Mandatory = $false)]
        [bool]$ConfigDisabled = $false,

        [Parameter(Mandatory = $false)]
        [switch]$Disappeared
    )

    if ($Disappeared) {
        return [PSCustomObject]@{
            OperationalStatus = '6'  # Retired
            StatusLabel       = 'Retired'
            StatusSummary     = 'Absent du F5'
        }
    }

    $enabledNorm = $EnabledState.Trim().ToLowerInvariant()
    $isDisabled = $ConfigDisabled -or ($enabledNorm -in @('disabled', 'disabled-by-parent'))

    $availNorm = if ([string]::IsNullOrWhiteSpace($AvailabilityState)) { 'unknown' } else { $AvailabilityState.Trim().ToLowerInvariant() }
    $summaryParts = [System.Collections.Generic.List[string]]::new()
    $summaryParts.Add("availability=$availNorm")
    if (-not [string]::IsNullOrWhiteSpace($enabledNorm)) {
        $summaryParts.Add("enabled=$enabledNorm")
    }
    if (-not [string]::IsNullOrWhiteSpace($StatusReason)) {
        $summaryParts.Add("reason=$($StatusReason.Trim())")
    }

    if ($isDisabled) {
        return [PSCustomObject]@{
            OperationalStatus = '2'  # Non-Operational
            StatusLabel       = 'Non-Operational'
            StatusSummary     = ($summaryParts -join '; ')
        }
    }

    # Note : si availability=offline (healthcheck KO), on conserve Operational (1)
    # et on trace l'état détaillé dans short_description.
    return [PSCustomObject]@{
        OperationalStatus = '1'  # Operational
        StatusLabel       = 'Operational'
        StatusSummary     = ($summaryParts -join '; ')
    }
}

function ConvertTo-SnowLbMethod {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$F5Mode = '',

        [Parameter(Mandatory = $false)]
        [array]$Choices = @()
    )

    if ([string]::IsNullOrWhiteSpace($F5Mode)) {
        return $null
    }

    $modeKey = $F5Mode.Trim().ToLowerInvariant()

    # Correspondance F5 BIG-IP LTM -> candidats classés (du plus spécifique au plus standard) + fallback OOB
    $mapping = @{
        'round-robin'                      = @{ Candidates = @('round-robin', 'Round Robin'); Fallback = 'Round Robin' }
        'least-connections-member'         = @{ Candidates = @('least-connections-member', 'Least Connections (member)', 'least-connections', 'Least Connections'); Fallback = 'Least Connections' }
        'least-connections-node'           = @{ Candidates = @('least-connections-node', 'Least Connections (node)', 'least-connections', 'Least Connections'); Fallback = 'Least Connections' }
        'weighted-least-connections-member'= @{ Candidates = @('weighted-least-connections-member', 'Weighted Least Connections (member)', 'weighted-least-connections', 'Weighted Least Connections', 'least-connections', 'Least Connections'); Fallback = 'Weighted Least Connections' }
        'weighted-least-connections-node'  = @{ Candidates = @('weighted-least-connections-node', 'Weighted Least Connections (node)', 'weighted-least-connections', 'Weighted Least Connections', 'least-connections', 'Least Connections'); Fallback = 'Weighted Least Connections' }
        'least-sessions'                   = @{ Candidates = @('least-sessions', 'Least Sessions', 'least-connections', 'Least Connections'); Fallback = 'Least Sessions' }
        'ratio-member'                     = @{ Candidates = @('ratio-member', 'Ratio (member)', 'ratio', 'Ratio', 'weighted-round-robin', 'Weighted Round Robin'); Fallback = 'Ratio' }
        'ratio-node'                       = @{ Candidates = @('ratio-node', 'Ratio (node)', 'ratio', 'Ratio', 'weighted-round-robin', 'Weighted Round Robin'); Fallback = 'Ratio' }
        'ratio-session'                    = @{ Candidates = @('ratio-session', 'Ratio (session)', 'ratio', 'Ratio'); Fallback = 'Ratio' }
        'ratio-least-connections-member'   = @{ Candidates = @('ratio-least-connections-member', 'Ratio Least Connections (member)', 'weighted-least-connections', 'Weighted Least Connections', 'least-connections', 'Least Connections', 'ratio', 'Ratio'); Fallback = 'Ratio' }
        'ratio-least-connections-node'     = @{ Candidates = @('ratio-least-connections-node', 'Ratio Least Connections (node)', 'weighted-least-connections', 'Weighted Least Connections', 'least-connections', 'Least Connections', 'ratio', 'Ratio'); Fallback = 'Ratio' }
        'dynamic-ratio-member'             = @{ Candidates = @('dynamic-ratio-member', 'Dynamic Ratio (member)', 'dynamic-ratio', 'Dynamic Ratio', 'ratio', 'Ratio'); Fallback = 'Dynamic Ratio' }
        'dynamic-ratio-node'               = @{ Candidates = @('dynamic-ratio-node', 'Dynamic Ratio (node)', 'dynamic-ratio', 'Dynamic Ratio', 'ratio', 'Ratio'); Fallback = 'Dynamic Ratio' }
        'fastest-node'                     = @{ Candidates = @('fastest-node', 'Fastest (node)', 'fastest-response', 'Fastest Response', 'fastest', 'Fastest'); Fallback = 'Fastest' }
        'fastest-app-response'             = @{ Candidates = @('fastest-app-response', 'Fastest (application)', 'fastest-response', 'Fastest Response', 'fastest', 'Fastest'); Fallback = 'Fastest' }
        'observed-member'                  = @{ Candidates = @('observed-member', 'Observed (member)', 'observed', 'Observed'); Fallback = 'Observed' }
        'observed-node'                    = @{ Candidates = @('observed-node', 'Observed (node)', 'observed', 'Observed'); Fallback = 'Observed' }
        'predictive-member'                = @{ Candidates = @('predictive-member', 'Predictive (member)', 'predictive', 'Predictive'); Fallback = 'Predictive' }
        'predictive-node'                  = @{ Candidates = @('predictive-node', 'Predictive (node)', 'predictive', 'Predictive'); Fallback = 'Predictive' }
    }

    if (-not $mapping.ContainsKey($modeKey)) {
        return $null
    }

    $entry = $mapping[$modeKey]
    if ($null -eq $Choices -or $Choices.Count -eq 0) {
        return $entry.Fallback
    }

    $normalizeKey = { param([string]$s) ($s -replace '[^a-zA-Z0-9]', '').ToLowerInvariant() }

    foreach ($candidate in $entry.Candidates) {
        $candNorm = & $normalizeKey $candidate
        foreach ($choice in $Choices) {
            if ($null -eq $choice) { continue }
            $val = [string](Get-ObjectPropertyValue -InputObject $choice -PropertyName 'Value' -Default '')
            if (-not [string]::IsNullOrWhiteSpace($val) -and (& $normalizeKey $val) -eq $candNorm) {
                return $val
            }
            $labels = @(Get-ObjectPropertyValue -InputObject $choice -PropertyName 'Labels' -Default @())
            $singleLabel = [string](Get-ObjectPropertyValue -InputObject $choice -PropertyName 'Label' -Default '')
            if (-not [string]::IsNullOrWhiteSpace($singleLabel)) {
                $labels += $singleLabel
            }
            foreach ($lbl in $labels) {
                if (-not [string]::IsNullOrWhiteSpace([string]$lbl) -and (& $normalizeKey ([string]$lbl)) -eq $candNorm) {
                    return $val
                }
            }
        }
    }

    return $null
}

function Resolve-SnowLbMethodFieldName {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string[]]$PropertyNames = @()
    )

    if ($null -eq $PropertyNames -or $PropertyNames.Count -eq 0) {
        return $null
    }

    $priorityList = @('load_balancing_method', 'load_balance_method', 'lb_method', 'load_balancing_algorithm', 'lb_algorithm', 'method')
    foreach ($candidate in $priorityList) {
        foreach ($prop in $PropertyNames) {
            if ($prop -ieq $candidate) {
                return $prop
            }
        }
    }

    foreach ($prop in $PropertyNames) {
        if ($prop -ieq 'load_balancer') { continue }
        if ($prop -match '(?i)(?:load_balanc.*method|lb_.*method|balanc.*algorithm)') {
            return $prop
        }
    }

    return $null
}

function Get-SnowLbMethodConfig {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Session,

        [Parameter(Mandatory = $false)]
        [System.Collections.Generic.List[string]]$Warnings
    )

    $candidateFields = @('load_balancing_method', 'load_balance_method', 'lb_method', 'load_balancing_algorithm', 'lb_algorithm', 'method')
    $detectedField = $null

    # Étape 1 : inspecter directement un enregistrement réel de cmdb_ci_lb_pool (pas de sysparm_fields)
    try {
        $probeResp = Invoke-SnowApi -Session $Session -Path '/api/now/table/cmdb_ci_lb_pool?sysparm_limit=1&sysparm_exclude_reference_link=true' -Method 'Get'
        $probeRows = @(Get-ObjectPropertyValue -InputObject $probeResp -PropertyName 'result' -Default @())
        if ($probeRows.Count -gt 0 -and $null -ne $probeRows[0]) {
            $props = if ($probeRows[0] -is [System.Collections.IDictionary]) {
                @($probeRows[0].Keys | ForEach-Object { [string]$_ })
            }
            else {
                @($probeRows[0].PSObject.Properties | ForEach-Object { [string]$_.Name })
            }
            $detectedField = Resolve-SnowLbMethodFieldName -PropertyNames $props
            if ($detectedField) {
                Write-Verbose "Colonne Load balancing method détectée via cmdb_ci_lb_pool : '$detectedField'."
            }
        }
    }
    catch {
        Write-Verbose "Inspection schéma cmdb_ci_lb_pool impossible : $($_.Exception.Message)"
    }

    # Étape 2 : fallback via sys_dictionary si la table est vide ou non concluante
    if ([string]::IsNullOrWhiteSpace($detectedField)) {
        try {
            $dictQuery = "name=cmdb_ci_lb_pool^elementIN$($candidateFields -join ',')"
            $dictRows = @(Get-SnowTableRecords -Session $Session -Table 'sys_dictionary' -Query $dictQuery -Fields @('element', 'column_label'))
            if ($dictRows.Count -eq 0) {
                $dictRows = @(Get-SnowTableRecords -Session $Session -Table 'sys_dictionary' -Query 'name=cmdb_ci_lb_pool^column_labelLIKEbalancing' -Fields @('element', 'column_label'))
            }
            $dictElements = @($dictRows | ForEach-Object { Get-SnowFieldValue -Record $_ -FieldName 'element' } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
            $detectedField = Resolve-SnowLbMethodFieldName -PropertyNames $dictElements
            if ($detectedField) {
                Write-Verbose "Colonne Load balancing method détectée via sys_dictionary : '$detectedField'."
            }
        }
        catch {
            Write-Verbose "Inspection sys_dictionary impossible : $($_.Exception.Message)"
        }
    }

    # Étape 3 : charger les choix actifs dans sys_choice
    $choiceList = @()
    $source = 'fallback'
    try {
        $choiceQuery = if (-not [string]::IsNullOrWhiteSpace($detectedField)) {
            "name=cmdb_ci_lb_pool^element=$detectedField"
        }
        else {
            "name=cmdb_ci_lb_pool^elementIN$($candidateFields -join ',')"
        }

        $records = @(Get-SnowTableRecords -Session $Session -Table 'sys_choice' `
            -Query $choiceQuery `
            -Fields @('element', 'value', 'label', 'language', 'inactive'))

        $active = @($records | Where-Object {
            $inactive = Get-SnowFieldValue -Record $_ -FieldName 'inactive'
            $inactive -ne 'true' -and -not [string]::IsNullOrWhiteSpace((Get-SnowFieldValue -Record $_ -FieldName 'value'))
        })

        if ($active.Count -gt 0) {
            if ([string]::IsNullOrWhiteSpace($detectedField)) {
                $elements = @($active | ForEach-Object { Get-SnowFieldValue -Record $_ -FieldName 'element' } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
                $detectedField = Resolve-SnowLbMethodFieldName -PropertyNames $elements
                if ([string]::IsNullOrWhiteSpace($detectedField)) {
                    $detectedField = $elements[0]
                }
            }

            $byValue = @{}
            foreach ($rec in $active) {
                if ((Get-SnowFieldValue -Record $rec -FieldName 'element') -ne $detectedField) { continue }
                $val = (Get-SnowFieldValue -Record $rec -FieldName 'value').Trim()
                $lbl = [string](Get-SnowFieldValue -Record $rec -FieldName 'label')
                $lang = [string](Get-SnowFieldValue -Record $rec -FieldName 'language')
                $vk = $val.ToLowerInvariant()

                if (-not $byValue.ContainsKey($vk)) {
                    $byValue[$vk] = [PSCustomObject]@{
                        Value        = $val
                        PrimaryLabel = $lbl
                        PrimaryIsEn  = ($lang -ieq 'en' -or [string]::IsNullOrWhiteSpace($lang))
                        Labels       = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                    }
                }
                else {
                    if (-not $byValue[$vk].PrimaryIsEn -and ($lang -ieq 'en' -or [string]::IsNullOrWhiteSpace($lang))) {
                        $byValue[$vk].PrimaryLabel = $lbl
                        $byValue[$vk].PrimaryIsEn = $true
                    }
                }
                if (-not [string]::IsNullOrWhiteSpace($lbl)) {
                    [void]$byValue[$vk].Labels.Add($lbl.Trim())
                }
            }

            $choiceList = @($byValue.Values | ForEach-Object {
                [PSCustomObject]@{
                    Value  = $_.Value
                    Label  = $_.PrimaryLabel
                    Labels = @($_.Labels)
                }
            })
            if ($choiceList.Count -gt 0) {
                $source = 'sys_choice'
            }
        }
        else {
            if ($null -ne $Warnings -and -not [string]::IsNullOrWhiteSpace($detectedField)) {
                $Warnings.Add("Aucun choix actif trouvé dans sys_choice pour cmdb_ci_lb_pool.$detectedField — utilisation des valeurs standards OOB en fallback.")
            }
        }
    }
    catch {
        if ($null -ne $Warnings) {
            $Warnings.Add("Impossible de lire sys_choice pour Load balancing method ($($_.Exception.Message)) — utilisation des valeurs standards OOB en fallback.")
        }
    }

    if ([string]::IsNullOrWhiteSpace($detectedField)) {
        $detectedField = 'load_balancing_method'
        if ($null -ne $Warnings) {
            $Warnings.Add("Impossible de confirmer le nom technique du champ 'Load balancing method' sur cmdb_ci_lb_pool (table vide / sys_dictionary / sys_choice inaccessibles) — utilisation de '$detectedField' par défaut.")
        }
    }

    Write-Verbose "Champ Load balancing method retenu : '$detectedField' (source=$source, choix=$($choiceList.Count))."
    return [PSCustomObject]@{
        FieldName = $detectedField
        Choices   = $choiceList
        Source    = $source
    }
}

function Resolve-SnowRelTypes {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Session
    )

    $needed = @('Depends on::Used by')
    $records = Get-SnowTableRecords -Session $Session -Table 'cmdb_rel_type' `
        -Query "name=Depends on::Used by" `
        -Fields @('sys_id', 'name')

    $map = @{}
    foreach ($rec in $records) {
        $name = Get-SnowFieldValue -Record $rec -FieldName 'name'
        $sysId = Get-SnowFieldValue -Record $rec -FieldName 'sys_id'
        if ($name -and $sysId) {
            $map[$name] = $sysId
        }
    }

    foreach ($n in $needed) {
        if (-not $map.ContainsKey($n)) {
            throw "Type de relation CMDB introuvable dans ServiceNow (table cmdb_rel_type) : '$n'."
        }
    }

    return [PSCustomObject]@{
        DependsOnSysId = $map['Depends on::Used by']
    }
}

function Resolve-SnowF5HostCi {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Session,

        [Parameter(Mandatory = $true)]
        [string]$F5Fqdn,

        [Parameter(Mandatory = $false)]
        [string]$F5HostCiName
    )

    $candidates = [System.Collections.Generic.List[string]]::new()
    if (-not [string]::IsNullOrWhiteSpace($F5HostCiName)) {
        $candidates.Add($F5HostCiName.Trim())
    }
    else {
        $fqdnTrim = $F5Fqdn.Trim()
        $candidates.Add($fqdnTrim)
        $short = $fqdnTrim.Split('.')[0]
        if ($short -and $short -ine $fqdnTrim) {
            $candidates.Add($short)
        }
    }

    $exactPrimary = $candidates[0]
    $tables = @('cmdb_ci_netgear', 'cmdb_ci_cmp_resource', 'cmdb_ci_server')
    $candidateList = $candidates -join ','
    $query = "nameIN$candidateList^ORfqdnIN$candidateList"
    $retiredMatches = [System.Collections.Generic.List[string]]::new()

    foreach ($table in $tables) {
        Write-Verbose "Recherche CI F5 dans '$table' avec query: $query"
        $allRecords = @(Get-SnowTableRecords -Session $Session -Table $table `
            -Query $query `
            -Fields @('sys_id', 'name', 'fqdn', 'sys_class_name', 'operational_status'))

        $records = @($allRecords | Where-Object {
            (Get-SnowFieldValue -Record $_ -FieldName 'operational_status') -ne '6'
        })

        if ($records.Count -eq 0) {
            foreach ($r in $allRecords) {
                $retiredMatches.Add("$(Get-SnowFieldValue $r 'name') [$table, operational_status=$(Get-SnowFieldValue $r 'operational_status')]")
            }
            continue
        }

        if ($records.Count -gt 1) {
            # Préférer une correspondance exacte sur le FQDN / nom surcharge
            $exact = @($records | Where-Object {
                (Get-SnowFieldValue -Record $_ -FieldName 'fqdn') -ieq $exactPrimary -or
                (Get-SnowFieldValue -Record $_ -FieldName 'name') -ieq $exactPrimary
            })
            if ($exact.Count -eq 1) {
                $records = $exact
            }
            else {
                $desc = ($records | ForEach-Object { "$(Get-SnowFieldValue $_ 'name') ($(Get-SnowFieldValue $_ 'sys_id'))" }) -join ', '
                throw "Plusieurs CIs actifs trouvés pour le F5 '$exactPrimary' dans la table '$table' : $desc. Utilisez -F5HostCiName pour lever l'ambiguïté."
            }
        }

        $chosen = $records[0]
        return [PSCustomObject]@{
            SysId     = Get-SnowFieldValue -Record $chosen -FieldName 'sys_id'
            Name      = Get-SnowFieldValue -Record $chosen -FieldName 'name'
            Fqdn      = Get-SnowFieldValue -Record $chosen -FieldName 'fqdn'
            ClassName = $(Get-SnowFieldValue -Record $chosen -FieldName 'sys_class_name') ?? $table
            Table     = $table
        }
    }

    if ($retiredMatches.Count -gt 0) {
        throw "Impossible de trouver un CI actif pour le F5 '$($candidates -join ' / ')' dans les tables $($tables -join ', '). CIs trouvés mais Retired : $($retiredMatches -join ', ')."
    }
    throw "Impossible de trouver un CI actif pour le F5 '$($candidates -join ' / ')' dans les tables $($tables -join ', '). Vérifiez l'existence du CI ou utilisez -F5HostCiName."
}

function Resolve-SnowPoolMembers {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [array]$Pools,

        [Parameter(Mandatory = $false)]
        [array]$ServerRecordsByIp = @(),

        [Parameter(Mandatory = $false)]
        [array]$CloudRecordsByIp = @(),

        [Parameter(Mandatory = $false)]
        [array]$IpAddressRecords = @(),

        [Parameter(Mandatory = $false)]
        [array]$SecondaryValidatedCis = @(),

        [Parameter(Mandatory = $false)]
        [array]$ServerRecordsByName = @(),

        [Parameter(Mandatory = $false)]
        [array]$CloudRecordsByName = @(),

        [Parameter(Mandatory = $false)]
        [System.Collections.Generic.List[string]]$Warnings
    )

    if ($null -eq $Warnings) {
        $Warnings = [System.Collections.Generic.List[string]]::new()
    }

    # Index IP directe -> HashSet<sys_id>
    $ipToCis = @{}
    $ciMetaBySysId = @{}

    foreach ($rec in @($ServerRecordsByIp + $CloudRecordsByIp)) {
        if ($null -eq $rec) { continue }
        $sysId = Get-SnowFieldValue -Record $rec -FieldName 'sys_id'
        $ip = Get-SnowFieldValue -Record $rec -FieldName 'ip_address'
        $className = Get-SnowFieldValue -Record $rec -FieldName 'sys_class_name'
        $name = Get-SnowFieldValue -Record $rec -FieldName 'name'
        if (-not $sysId -or -not $ip) { continue }
        $ipKey = $ip.Trim().ToLowerInvariant()
        if (-not $ipToCis.ContainsKey($ipKey)) {
            $ipToCis[$ipKey] = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        }
        [void]$ipToCis[$ipKey].Add($sysId)
        $ciMetaBySysId[$sysId] = [PSCustomObject]@{ SysId = $sysId; Name = $name; ClassName = $className }
    }

    # Index des CIs valides issus de cmdb_ci_ip_address
    $validSecondarySysIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($rec in $SecondaryValidatedCis) {
        if ($null -eq $rec) { continue }
        $sysId = Get-SnowFieldValue -Record $rec -FieldName 'sys_id'
        if (-not $sysId) { continue }
        [void]$validSecondarySysIds.Add($sysId)
        $ciMetaBySysId[$sysId] = [PSCustomObject]@{
            SysId     = $sysId
            Name      = Get-SnowFieldValue -Record $rec -FieldName 'name'
            ClassName = Get-SnowFieldValue -Record $rec -FieldName 'sys_class_name'
        }
    }

    # Ajouter les correspondances IP secondaires validées
    foreach ($ipRec in $IpAddressRecords) {
        if ($null -eq $ipRec) { continue }
        $ip = Get-SnowFieldValue -Record $ipRec -FieldName 'ip_address'
        $ciSysId = Get-SnowFieldValue -Record $ipRec -FieldName 'nic.cmdb_ci'
        if (-not $ip -or -not $ciSysId) { continue }
        if (-not $validSecondarySysIds.Contains($ciSysId)) { continue }
        $ipKey = $ip.Trim().ToLowerInvariant()
        if (-not $ipToCis.ContainsKey($ipKey)) {
            $ipToCis[$ipKey] = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        }
        [void]$ipToCis[$ipKey].Add($ciSysId)
    }

    # Index nom / FQDN -> HashSet<sys_id>
    $nameToCis = @{}
    foreach ($rec in @($ServerRecordsByName + $CloudRecordsByName)) {
        if ($null -eq $rec) { continue }
        $sysId = Get-SnowFieldValue -Record $rec -FieldName 'sys_id'
        $name = Get-SnowFieldValue -Record $rec -FieldName 'name'
        $fqdn = Get-SnowFieldValue -Record $rec -FieldName 'fqdn'
        $className = Get-SnowFieldValue -Record $rec -FieldName 'sys_class_name'
        if (-not $sysId) { continue }
        $ciMetaBySysId[$sysId] = [PSCustomObject]@{ SysId = $sysId; Name = $name; ClassName = $className }

        foreach ($label in @($name, $fqdn)) {
            if ([string]::IsNullOrWhiteSpace($label)) { continue }
            $k = $label.Trim().ToLowerInvariant()
            if (-not $nameToCis.ContainsKey($k)) {
                $nameToCis[$k] = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            }
            [void]$nameToCis[$k].Add($sysId)
        }
    }

    $poolToMemberCis = @{}
    $allResolvedSysIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $unresolvedCount = 0
    $ambiguousCount = 0

    foreach ($pool in $Pools) {
        $resolvedForPool = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

        foreach ($member in @($pool.Members)) {
            $ipKey = if (-not [string]::IsNullOrWhiteSpace($member.IpAddress)) { $member.IpAddress.Trim().ToLowerInvariant() } else { '' }
            $candidates = $null
            $methodUsed = $null

            # 1. Lookup par IP (directe + secondaire)
            if ($ipKey -and $ipToCis.ContainsKey($ipKey)) {
                $candidates = @($ipToCis[$ipKey])
                $methodUsed = "IP '$($member.IpAddress)'"
            }
            # 2. Fallback par nom / FQDN
            elseif (-not [string]::IsNullOrWhiteSpace($member.NodeName)) {
                $nodeFull = $member.NodeName.Trim().ToLowerInvariant()
                $nodeShort = $nodeFull.Split('.')[0]

                if ($nameToCis.ContainsKey($nodeFull)) {
                    $candidates = @($nameToCis[$nodeFull])
                    $methodUsed = "nom '$($member.NodeName)'"
                }
                elseif ($nodeShort -and $nameToCis.ContainsKey($nodeShort)) {
                    $candidates = @($nameToCis[$nodeShort])
                    $methodUsed = "nom court '$nodeShort'"
                }
            }

            $poolDisplayName = Format-SnowCiName -Name ($pool.FullPath -replace '^/[^/]+/', '') -Partition (Get-PartitionFromFullPath -FullPath $pool.FullPath)
            if ($null -eq $candidates -or $candidates.Count -eq 0) {
                $unresolvedCount++
                $Warnings.Add("Pool '$poolDisplayName' : membre '$($member.Name)' (IP=$($member.IpAddress), Node=$($member.NodeName)) introuvable dans ServiceNow — ignoré.")
                continue
            }

            if ($candidates.Count -gt 1) {
                $ambiguousCount++
                $Warnings.Add("Pool '$poolDisplayName' : membre '$($member.Name)' ambigu via $methodUsed ($($candidates.Count) CIs trouvés : $($candidates -join ', ')) — ignoré.")
                continue
            }

            $sysId = $candidates[0]
            [void]$resolvedForPool.Add($sysId)
            [void]$allResolvedSysIds.Add($sysId)
        }

        $poolToMemberCis[$pool.FullPath] = @($resolvedForPool | Sort-Object)
    }

    return [PSCustomObject]@{
        PoolToMemberCis   = $poolToMemberCis
        ResolvedCiSysIds  = $allResolvedSysIds
        CiMetaBySysId     = $ciMetaBySysId
        UnresolvedCount   = $unresolvedCount
        AmbiguousCount    = $ambiguousCount
    }
}

function Get-SnowPoolMemberData {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Session,

        [Parameter(Mandatory = $true)]
        [array]$Pools,

        [Parameter(Mandatory = $false)]
        [System.Collections.Generic.List[string]]$Warnings
    )

    $allIps = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $allNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($pool in $Pools) {
        foreach ($member in @($pool.Members)) {
            if (-not [string]::IsNullOrWhiteSpace($member.IpAddress)) {
                [void]$allIps.Add($member.IpAddress.Trim())
            }
            if (-not [string]::IsNullOrWhiteSpace($member.NodeName)) {
                $n = $member.NodeName.Trim()
                [void]$allNames.Add($n)
                $short = $n.Split('.')[0]
                if ($short) { [void]$allNames.Add($short) }
            }
        }
    }

    $serverByIp = [System.Collections.Generic.List[object]]::new()
    $cloudByIp = [System.Collections.Generic.List[object]]::new()
    $ipAddrRecs = [System.Collections.Generic.List[object]]::new()
    $secondarySysIdsToValidate = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    if ($allIps.Count -gt 0) {
        foreach ($chunk in (Split-IntoChunks -Items @($allIps) -ChunkSize 40)) {
            $ipList = $chunk -join ','
            $q = "ip_addressIN$ipList"
            $fields = @('sys_id', 'name', 'ip_address', 'sys_class_name')
            foreach ($r in (Get-SnowActiveRecords -Session $Session -Table 'cmdb_ci_server' -Query $q -Fields $fields)) {
                $serverByIp.Add($r)
            }
            foreach ($r in (Get-SnowActiveRecords -Session $Session -Table 'cmdb_ci_cmp_resource' -Query $q -Fields $fields)) {
                $cloudByIp.Add($r)
            }
            try {
                foreach ($r in (Get-SnowTableRecords -Session $Session -Table 'cmdb_ci_ip_address' -Query $q -Fields @('ip_address', 'nic.cmdb_ci'))) {
                    $ipAddrRecs.Add($r)
                    $ciId = Get-SnowFieldValue -Record $r -FieldName 'nic.cmdb_ci'
                    if ($ciId) { [void]$secondarySysIdsToValidate.Add($ciId) }
                }
            }
            catch {
                if ($null -ne $Warnings) {
                    $Warnings.Add("Recherche secondaire sur cmdb_ci_ip_address ignorée : $($_.Exception.Message)")
                }
            }
        }
    }

    $secondaryValidated = [System.Collections.Generic.List[object]]::new()
    if ($secondarySysIdsToValidate.Count -gt 0) {
        foreach ($chunk in (Split-IntoChunks -Items @($secondarySysIdsToValidate) -ChunkSize 40)) {
            $q = "sys_idIN$($chunk -join ',')"
            $fields = @('sys_id', 'name', 'sys_class_name')
            foreach ($r in (Get-SnowActiveRecords -Session $Session -Table 'cmdb_ci_server' -Query $q -Fields $fields)) {
                $secondaryValidated.Add($r)
            }
            foreach ($r in (Get-SnowActiveRecords -Session $Session -Table 'cmdb_ci_cmp_resource' -Query $q -Fields $fields)) {
                $secondaryValidated.Add($r)
            }
        }
    }

    $serverByName = [System.Collections.Generic.List[object]]::new()
    $cloudByName = [System.Collections.Generic.List[object]]::new()
    if ($allNames.Count -gt 0) {
        # Lots réduits à 20 car la liste est répétée deux fois (nameIN...^ORfqdnIN...) afin d'éviter HTTP 414 URI Too Long
        foreach ($chunk in (Split-IntoChunks -Items @($allNames) -ChunkSize 20)) {
            $nameList = $chunk -join ','
            $q = "nameIN$nameList^ORfqdnIN$nameList"
            $fields = @('sys_id', 'name', 'fqdn', 'sys_class_name')
            foreach ($r in (Get-SnowActiveRecords -Session $Session -Table 'cmdb_ci_server' -Query $q -Fields $fields)) {
                $serverByName.Add($r)
            }
            foreach ($r in (Get-SnowActiveRecords -Session $Session -Table 'cmdb_ci_cmp_resource' -Query $q -Fields $fields)) {
                $cloudByName.Add($r)
            }
        }
    }

    return Resolve-SnowPoolMembers `
        -Pools $Pools `
        -ServerRecordsByIp @($serverByIp) `
        -CloudRecordsByIp @($cloudByIp) `
        -IpAddressRecords @($ipAddrRecs) `
        -SecondaryValidatedCis @($secondaryValidated) `
        -ServerRecordsByName @($serverByName) `
        -CloudRecordsByName @($cloudByName) `
        -Warnings $Warnings
}

function Get-FieldDiff {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $ExistingRecord,

        [Parameter(Mandatory = $true)]
        [hashtable]$DesiredFields
    )

    $changes = @{}
    foreach ($key in $DesiredFields.Keys) {
        $desiredVal = if ($null -eq $DesiredFields[$key]) { '' } else { [string]$DesiredFields[$key] }
        $existingVal = Get-SnowFieldValue -Record $ExistingRecord -FieldName $key
        if ($null -eq $existingVal) { $existingVal = '' }

        if ($existingVal -cne $desiredVal) {
            $changes[$key] = $desiredVal
        }
    }

    return $changes
}

function Test-IsServerOrCloudClass {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$ClassName,

        [Parameter(Mandatory = $false)]
        [string]$ChildSysId,

        [Parameter(Mandatory = $false)]
        [System.Collections.Generic.HashSet[string]]$KnownServerCloudSysIds
    )

    if ($null -ne $KnownServerCloudSysIds -and $ChildSysId -and $KnownServerCloudSysIds.Contains($ChildSysId)) {
        return $true
    }

    if ([string]::IsNullOrWhiteSpace($ClassName)) {
        return $false
    }

    return ($ClassName -match '^(cmdb_ci_server|cmdb_ci_.*_server|cmdb_ci_cmp_resource|cmdb_ci_cloud_.*|cmdb_ci_vm_instance|cmdb_ci_azure_.*|cmdb_ci_aws_.*|cmdb_ci_gcp_.*)$')
}

function New-SyncPlan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$F5Fqdn,

        [Parameter(Mandatory = $true)]
        $F5HostCi,

        [Parameter(Mandatory = $true)]
        $Inventory,

        [Parameter(Mandatory = $true)]
        $RelTypes,

        [Parameter(Mandatory = $true)]
        $MemberResolution,

        [Parameter(Mandatory = $false)]
        [string]$DiscoverySource = 'F5-LTM-Sync',

        [Parameter(Mandatory = $false)]
        $LbMethodConfig = $null,

        [Parameter(Mandatory = $false)]
        [array]$ExistingPools = @(),

        [Parameter(Mandatory = $false)]
        [array]$ExistingServices = @(),

        [Parameter(Mandatory = $false)]
        [array]$AdoptablePools = @(),

        [Parameter(Mandatory = $false)]
        [array]$AdoptableServices = @(),

        [Parameter(Mandatory = $false)]
        [array]$ExistingRelations = @(),

        [Parameter(Mandatory = $false)]
        [System.Collections.Generic.List[string]]$Warnings
    )

    if ($null -eq $Warnings) {
        $Warnings = [System.Collections.Generic.List[string]]::new()
    }

    if ($null -eq $LbMethodConfig) {
        $LbMethodConfig = [PSCustomObject]@{
            FieldName = 'load_balancing_method'
            Choices   = @()
        }
    }

    $partitionFilter = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($p in @($Inventory.PartitionFilter)) {
        if (-not [string]::IsNullOrWhiteSpace($p)) {
            [void]$partitionFilter.Add((Format-PartitionName -Name $p))
        }
    }
    $hasPartitionFilter = $partitionFilter.Count -gt 0

    $poolActions = [System.Collections.Generic.List[object]]::new()
    $serviceActions = [System.Collections.Generic.List[object]]::new()

    # Index existants par correlation_id et sys_id
    $existingPoolsByCorr = @{}
    $existingPoolsBySysId = @{}
    foreach ($rec in $ExistingPools) {
        if ($null -eq $rec) { continue }
        $sid = Get-SnowFieldValue -Record $rec -FieldName 'sys_id'
        $cid = Get-SnowFieldValue -Record $rec -FieldName 'correlation_id'
        if ($sid) { $existingPoolsBySysId[$sid] = $rec }
        if ($cid) { $existingPoolsByCorr[$cid.ToLowerInvariant()] = $rec }
    }

    $adoptablePoolsByName = @{}
    foreach ($rec in $AdoptablePools) {
        if ($null -eq $rec) { continue }
        $n = Get-SnowFieldValue -Record $rec -FieldName 'name'
        if ([string]::IsNullOrWhiteSpace($n)) { continue }
        $k = $n.Trim().ToLowerInvariant()
        if (-not $adoptablePoolsByName.ContainsKey($k)) {
            $adoptablePoolsByName[$k] = [System.Collections.Generic.List[object]]::new()
        }
        $adoptablePoolsByName[$k].Add($rec)
    }

    $existingServicesByCorr = @{}
    $existingServicesBySysId = @{}
    foreach ($rec in $ExistingServices) {
        if ($null -eq $rec) { continue }
        $sid = Get-SnowFieldValue -Record $rec -FieldName 'sys_id'
        $cid = Get-SnowFieldValue -Record $rec -FieldName 'correlation_id'
        if ($sid) { $existingServicesBySysId[$sid] = $rec }
        if ($cid) { $existingServicesByCorr[$cid.ToLowerInvariant()] = $rec }
    }

    $adoptableServicesByName = @{}
    foreach ($rec in $AdoptableServices) {
        if ($null -eq $rec) { continue }
        $n = Get-SnowFieldValue -Record $rec -FieldName 'name'
        if ([string]::IsNullOrWhiteSpace($n)) { continue }
        $k = $n.Trim().ToLowerInvariant()
        if (-not $adoptableServicesByName.ContainsKey($k)) {
            $adoptableServicesByName[$k] = [System.Collections.Generic.List[object]]::new()
        }
        $adoptableServicesByName[$k].Add($rec)
    }

    # --- PLAN POOLS ---
    $matchedPoolSysIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $poolKeyByFullPath = @{}   # fullPath -> sys_id OU placeholder "NEW:pool:<fullPath>"
    $managedPoolSysIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($sid in $existingPoolsBySysId.Keys) {
        [void]$managedPoolSysIds.Add($sid)
    }

    foreach ($pool in @($Inventory.Pools)) {
        $corrId = Format-CorrelationId -F5Fqdn $F5Fqdn -Type 'pool' -FullPath $pool.FullPath
        $ciName = Format-SnowCiName -Name $pool.Name -Partition $pool.Partition
        $status = ConvertTo-SnowStatus -AvailabilityState $pool.AvailabilityState `
            -EnabledState $pool.EnabledState `
            -StatusReason $pool.StatusReason `
            -ConfigDisabled $pool.ConfigDisabled

        $shortDesc = Format-SnowShortDescription -Prefix 'F5 Pool' -CiName $ciName -StatusSummary $status.StatusSummary -Description $pool.Description

        $desired = @{
            name               = $ciName
            correlation_id     = $corrId
            load_balancer      = $F5HostCi.SysId
            discovery_source   = $DiscoverySource
            operational_status = $status.OperationalStatus
            short_description  = $shortDesc
        }

        $f5LbMode = [string](Get-ObjectPropertyValue -InputObject $pool -PropertyName 'LoadBalancingMode' -Default '')
        if (-not [string]::IsNullOrWhiteSpace($f5LbMode)) {
            $mappedLbMethod = ConvertTo-SnowLbMethod -F5Mode $f5LbMode -Choices @($LbMethodConfig.Choices)
            if (-not [string]::IsNullOrWhiteSpace($mappedLbMethod)) {
                $desired[$LbMethodConfig.FieldName] = $mappedLbMethod
            }
            else {
                $Warnings.Add("Pool '$ciName' : méthode d'équilibrage F5 '$f5LbMode' sans correspondance dans ServiceNow ($($LbMethodConfig.FieldName)) — champ ignoré.")
            }
        }

        $match = $null
        $adopted = $false
        if ($existingPoolsByCorr.ContainsKey($corrId.ToLowerInvariant())) {
            $match = $existingPoolsByCorr[$corrId.ToLowerInvariant()]
        }
        elseif ($adoptablePoolsByName.ContainsKey($ciName.ToLowerInvariant())) {
            $candidates = @($adoptablePoolsByName[$ciName.ToLowerInvariant()] | Where-Object {
                $lb = Get-SnowFieldValue -Record $_ -FieldName 'load_balancer'
                [string]::IsNullOrWhiteSpace($lb) -or $lb -eq $F5HostCi.SysId
            })
            if ($candidates.Count -eq 1) {
                $match = $candidates[0]
                $adopted = $true
            }
            elseif ($candidates.Count -gt 1) {
                $Warnings.Add("Pool '$ciName' : plusieurs CIs préexistants sans correlation_id nommés '$ciName' — création d'un nouveau CI.")
            }
        }

        if ($null -eq $match) {
            $placeholder = "NEW:pool:$($pool.FullPath)"
            $poolKeyByFullPath[$pool.FullPath] = $placeholder
            $poolActions.Add([PSCustomObject]@{
                Action     = 'Create'
                Table      = 'cmdb_ci_lb_pool'
                SysId      = $null
                Key        = $placeholder
                FullPath   = $pool.FullPath
                Name       = $ciName
                Adopted    = $false
                Fields     = $desired
            })
        }
        else {
            $sid = Get-SnowFieldValue -Record $match -FieldName 'sys_id'
            [void]$matchedPoolSysIds.Add($sid)
            [void]$managedPoolSysIds.Add($sid)
            $poolKeyByFullPath[$pool.FullPath] = $sid

            $diff = Get-FieldDiff -ExistingRecord $match -DesiredFields $desired
            if ($diff.Count -gt 0) {
                $poolActions.Add([PSCustomObject]@{
                    Action   = if ($adopted) { 'AdoptUpdate' } else { 'Update' }
                    Table    = 'cmdb_ci_lb_pool'
                    SysId    = $sid
                    Key      = $sid
                    FullPath = $pool.FullPath
                    Name     = $ciName
                    Adopted  = $adopted
                    Fields   = $diff
                })
            }
        }
    }

    # Pools disparus -> Retired (respect du filtre -Partition)
    foreach ($rec in $ExistingPools) {
        if ($null -eq $rec) { continue }
        $sid = Get-SnowFieldValue -Record $rec -FieldName 'sys_id'
        if (-not $sid -or $matchedPoolSysIds.Contains($sid)) { continue }

        $cid = Get-SnowFieldValue -Record $rec -FieldName 'correlation_id'
        $name = Get-SnowFieldValue -Record $rec -FieldName 'name'
        $oper = Get-SnowFieldValue -Record $rec -FieldName 'operational_status'

        if ($hasPartitionFilter) {
            $ciPart = Get-PartitionFromCorrelationOrName -CorrelationId $cid -Name $name -HasFilter
            if ([string]::IsNullOrWhiteSpace($ciPart) -or -not $partitionFilter.Contains($ciPart)) {
                continue
            }
        }

        if ($oper -eq '6') {
            continue
        }

        $poolActions.Add([PSCustomObject]@{
            Action   = 'Retire'
            Table    = 'cmdb_ci_lb_pool'
            SysId    = $sid
            Key      = $sid
            FullPath = $cid
            Name     = $name
            Adopted  = $false
            Fields   = @{
                operational_status = '6'
                discovery_source   = $DiscoverySource
            }
        })
    }

    # --- PLAN SERVICES (Virtual Servers) ---
    $matchedServiceSysIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $serviceKeyByFullPath = @{}
    $managedServiceSysIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($sid in $existingServicesBySysId.Keys) {
        [void]$managedServiceSysIds.Add($sid)
    }

    foreach ($vs in @($Inventory.VirtualServers)) {
        $corrId = Format-CorrelationId -F5Fqdn $F5Fqdn -Type 'vs' -FullPath $vs.FullPath
        $ciName = Format-SnowCiName -Name $vs.Name -Partition $vs.Partition
        $status = ConvertTo-SnowStatus -AvailabilityState $vs.AvailabilityState `
            -EnabledState $vs.EnabledState `
            -StatusReason $vs.StatusReason `
            -ConfigDisabled $vs.ConfigDisabled

        $shortDesc = Format-SnowShortDescription -Prefix 'F5 VS' -CiName $ciName -StatusSummary $status.StatusSummary -Description $vs.Description

        $desired = @{
            name               = $ciName
            correlation_id     = $corrId
            load_balancer      = $F5HostCi.SysId
            discovery_source   = $DiscoverySource
            operational_status = $status.OperationalStatus
            short_description  = $shortDesc
        }
        if (-not [string]::IsNullOrWhiteSpace($vs.IpAddress)) {
            $desired['ip_address'] = $vs.IpAddress
        }
        if (-not [string]::IsNullOrWhiteSpace($vs.Port)) {
            $desired['port'] = [string]$vs.Port
        }
        $inputUrl = Format-SnowInputUrl `
            -IpAddress ([string](Get-ObjectPropertyValue -InputObject $vs -PropertyName 'IpAddress' -Default '')) `
            -Port ([string](Get-ObjectPropertyValue -InputObject $vs -PropertyName 'Port' -Default '')) `
            -IpProtocol ([string](Get-ObjectPropertyValue -InputObject $vs -PropertyName 'IpProtocol' -Default '')) `
            -HasClientSsl ([bool](Get-ObjectPropertyValue -InputObject $vs -PropertyName 'HasClientSsl' -Default $false)) `
            -HasHttpProfile ([bool](Get-ObjectPropertyValue -InputObject $vs -PropertyName 'HasHttpProfile' -Default $false))
        if (-not [string]::IsNullOrWhiteSpace($inputUrl)) {
            $desired['input_url'] = $inputUrl
        }

        $match = $null
        $adopted = $false
        if ($existingServicesByCorr.ContainsKey($corrId.ToLowerInvariant())) {
            $match = $existingServicesByCorr[$corrId.ToLowerInvariant()]
        }
        elseif ($adoptableServicesByName.ContainsKey($ciName.ToLowerInvariant())) {
            $candidates = @($adoptableServicesByName[$ciName.ToLowerInvariant()] | Where-Object {
                $lb = Get-SnowFieldValue -Record $_ -FieldName 'load_balancer'
                $ip = Get-SnowFieldValue -Record $_ -FieldName 'ip_address'
                $lbOk = [string]::IsNullOrWhiteSpace($lb) -or $lb -eq $F5HostCi.SysId
                $ipOk = [string]::IsNullOrWhiteSpace($ip) -or [string]::IsNullOrWhiteSpace($vs.IpAddress) -or $ip -eq $vs.IpAddress
                $lbOk -and $ipOk
            })
            if ($candidates.Count -eq 1) {
                $match = $candidates[0]
                $adopted = $true
            }
            elseif ($candidates.Count -gt 1) {
                $Warnings.Add("VS '$ciName' : plusieurs CIs préexistants sans correlation_id nommés '$ciName' — création d'un nouveau CI.")
            }
        }

        if ($null -eq $match) {
            $placeholder = "NEW:vs:$($vs.FullPath)"
            $serviceKeyByFullPath[$vs.FullPath] = $placeholder
            $serviceActions.Add([PSCustomObject]@{
                Action   = 'Create'
                Table    = 'cmdb_ci_lb_service'
                SysId    = $null
                Key      = $placeholder
                FullPath = $vs.FullPath
                Name     = $ciName
                Adopted  = $false
                Fields   = $desired
            })
        }
        else {
            $sid = Get-SnowFieldValue -Record $match -FieldName 'sys_id'
            [void]$matchedServiceSysIds.Add($sid)
            [void]$managedServiceSysIds.Add($sid)
            $serviceKeyByFullPath[$vs.FullPath] = $sid

            $diff = Get-FieldDiff -ExistingRecord $match -DesiredFields $desired
            if ($diff.Count -gt 0) {
                $serviceActions.Add([PSCustomObject]@{
                    Action   = if ($adopted) { 'AdoptUpdate' } else { 'Update' }
                    Table    = 'cmdb_ci_lb_service'
                    SysId    = $sid
                    Key      = $sid
                    FullPath = $vs.FullPath
                    Name     = $ciName
                    Adopted  = $adopted
                    Fields   = $diff
                })
            }
        }
    }

    # Services disparus -> Retired (respect du filtre -Partition)
    foreach ($rec in $ExistingServices) {
        if ($null -eq $rec) { continue }
        $sid = Get-SnowFieldValue -Record $rec -FieldName 'sys_id'
        if (-not $sid -or $matchedServiceSysIds.Contains($sid)) { continue }

        $cid = Get-SnowFieldValue -Record $rec -FieldName 'correlation_id'
        $name = Get-SnowFieldValue -Record $rec -FieldName 'name'
        $oper = Get-SnowFieldValue -Record $rec -FieldName 'operational_status'

        if ($hasPartitionFilter) {
            $ciPart = Get-PartitionFromCorrelationOrName -CorrelationId $cid -Name $name -HasFilter
            if ([string]::IsNullOrWhiteSpace($ciPart) -or -not $partitionFilter.Contains($ciPart)) {
                continue
            }
        }

        if ($oper -eq '6') {
            continue
        }

        $serviceActions.Add([PSCustomObject]@{
            Action   = 'Retire'
            Table    = 'cmdb_ci_lb_service'
            SysId    = $sid
            Key      = $sid
            FullPath = $cid
            Name     = $name
            Adopted  = $false
            Fields   = @{
                operational_status = '6'
                discovery_source   = $DiscoverySource
            }
        })
    }

    # --- PLAN RELATIONS ---
    $desiredRelMap = @{} # "parentKey|typeSysId|childKey" -> descriptor

    $poolCiNameByFullPath = @{}
    foreach ($pool in @($Inventory.Pools)) {
        $poolCiNameByFullPath[$pool.FullPath] = Format-SnowCiName -Name $pool.Name -Partition $pool.Partition
    }

    # 1. LB service (parent) --[Depends on::Used by]--> LB pool (child)
    foreach ($vs in @($Inventory.VirtualServers)) {
        $svcKey = $serviceKeyByFullPath[$vs.FullPath]
        $vsCiName = Format-SnowCiName -Name $vs.Name -Partition $vs.Partition
        foreach ($poolPath in @($vs.Pools)) {
            $poolDisplay = if ($poolCiNameByFullPath.ContainsKey($poolPath)) {
                $poolCiNameByFullPath[$poolPath]
            }
            else {
                Format-SnowCiName -Name ($poolPath -replace '^/[^/]+/', '') -Partition (Get-PartitionFromFullPath -FullPath $poolPath)
            }
            if (-not $poolKeyByFullPath.ContainsKey($poolPath)) {
                $Warnings.Add("VS '$vsCiName' référence le pool '$poolDisplay' absent de l'inventaire extrait — relation ignorée.")
                continue
            }
            $pKey = $poolKeyByFullPath[$poolPath]
            $rk = "$svcKey|$($RelTypes.DependsOnSysId)|$pKey"
            $desiredRelMap[$rk] = [PSCustomObject]@{
                ParentKey   = $svcKey
                TypeSysId   = $RelTypes.DependsOnSysId
                ChildKey    = $pKey
                Description = "LB service '$vsCiName' Depends on::Used by LB pool '$poolDisplay'"
            }
        }
    }

    # 3. LB pool (parent) --[Depends on::Used by]--> Server / Cloud resource (child)
    foreach ($pool in @($Inventory.Pools)) {
        $pKey = $poolKeyByFullPath[$pool.FullPath]
        $poolCiName = $poolCiNameByFullPath[$pool.FullPath]
        $memberSysIds = @()
        if ($MemberResolution.PoolToMemberCis.ContainsKey($pool.FullPath)) {
            $memberSysIds = @($MemberResolution.PoolToMemberCis[$pool.FullPath])
        }
        foreach ($mSysId in $memberSysIds) {
            $rk = "$pKey|$($RelTypes.DependsOnSysId)|$mSysId"
            $meta = if ($MemberResolution.CiMetaBySysId.ContainsKey($mSysId)) { $MemberResolution.CiMetaBySysId[$mSysId].Name } else { $mSysId }
            $desiredRelMap[$rk] = [PSCustomObject]@{
                ParentKey   = $pKey
                TypeSysId   = $RelTypes.DependsOnSysId
                ChildKey    = $mSysId
                Description = "LB pool '$poolCiName' Depends on::Used by '$meta'"
            }
        }
    }

    # Relations existantes indexées
    $existingRelKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $relDeleteActions = [System.Collections.Generic.List[object]]::new()

    foreach ($rel in $ExistingRelations) {
        if ($null -eq $rel) { continue }
        $relSysId = Get-SnowFieldValue -Record $rel -FieldName 'sys_id'
        $parentId = Get-SnowFieldValue -Record $rel -FieldName 'parent'
        $childId = Get-SnowFieldValue -Record $rel -FieldName 'child'
        $typeId = Get-SnowFieldValue -Record $rel -FieldName 'type'
        $childClass = Get-SnowFieldValue -Record $rel -FieldName 'child.sys_class_name'

        if (-not $relSysId -or -not $parentId -or -not $childId -or -not $typeId) { continue }
        $rk = "$parentId|$typeId|$childId"
        [void]$existingRelKeys.Add($rk)

        # Sécurité absolue : ne jamais toucher une relation où parent n'est pas un de nos services/pools gérés
        $isManagedServiceParent = $managedServiceSysIds.Contains($parentId)
        $isManagedPoolParent = $managedPoolSysIds.Contains($parentId)
        if (-not $isManagedServiceParent -and -not $isManagedPoolParent) {
            continue
        }

        # Si un filtre -Partition est actif, ne pas supprimer les relations sortantes des CIs hors filtre
        if ($hasPartitionFilter) {
            $parentRec = if ($isManagedServiceParent) { $existingServicesBySysId[$parentId] } else { $existingPoolsBySysId[$parentId] }
            $pCid = Get-SnowFieldValue -Record $parentRec -FieldName 'correlation_id'
            $pName = Get-SnowFieldValue -Record $parentRec -FieldName 'name'
            $pPart = Get-PartitionFromCorrelationOrName -CorrelationId $pCid -Name $pName -HasFilter
            if ([string]::IsNullOrWhiteSpace($pPart) -or -not $partitionFilter.Contains($pPart)) {
                continue
            }
        }

        # Conserver les relations toujours désirées
        if ($desiredRelMap.ContainsKey($rk)) {
            continue
        }

        # Ne jamais supprimer les relations d'un autre type que Depends on::Used by (ex: relations manuelles)
        if ($typeId -ne $RelTypes.DependsOnSysId) {
            continue
        }

        # Supprimer uniquement les liens Depends on::Used by sortants obsolètes de type attendu :
        #   - LB service -> cmdb_ci_lb_pool (ou pool géré)
        #   - LB pool -> Server / Cloud resource
        $shouldDelete = $false
        $desc = ''
        if ($isManagedServiceParent -and ($childClass -eq 'cmdb_ci_lb_pool' -or $managedPoolSysIds.Contains($childId))) {
            $shouldDelete = $true
            $desc = "Suppression lien obsolète LB service ($parentId) -> LB pool ($childId)"
        }
        elseif ($isManagedPoolParent -and (Test-IsServerOrCloudClass -ClassName $childClass -ChildSysId $childId -KnownServerCloudSysIds $MemberResolution.ResolvedCiSysIds)) {
            $shouldDelete = $true
            $desc = "Suppression lien obsolète LB pool ($parentId) -> Membre ($childId / $childClass)"
        }

        if ($shouldDelete) {
            $relDeleteActions.Add([PSCustomObject]@{
                Action      = 'DeleteRelation'
                RelSysId    = $relSysId
                ParentId    = $parentId
                TypeSysId   = $typeId
                ChildId     = $childId
                Description = $desc
            })
        }
    }

    $relCreateActions = [System.Collections.Generic.List[object]]::new()
    foreach ($rk in ($desiredRelMap.Keys | Sort-Object)) {
        if (-not $existingRelKeys.Contains($rk)) {
            $item = $desiredRelMap[$rk]
            $relCreateActions.Add([PSCustomObject]@{
                Action      = 'CreateRelation'
                ParentKey   = $item.ParentKey
                TypeSysId   = $item.TypeSysId
                ChildKey    = $item.ChildKey
                Description = $item.Description
            })
        }
    }

    return [PSCustomObject]@{
        PoolActions      = @($poolActions)
        ServiceActions   = @($serviceActions)
        RelCreateActions = @($relCreateActions)
        RelDeleteActions = @($relDeleteActions)
        Warnings         = $Warnings
    }
}

function Get-SnowExistingCmdbState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Session,

        [Parameter(Mandatory = $true)]
        [string]$F5Fqdn,

        [Parameter(Mandatory = $true)]
        $F5HostCi,

        [Parameter(Mandatory = $true)]
        $Inventory,

        [Parameter(Mandatory = $false)]
        $LbMethodConfig = $null
    )

    if ($null -eq $LbMethodConfig) {
        $LbMethodConfig = [PSCustomObject]@{
            FieldName = 'load_balancing_method'
            Choices   = @()
        }
    }

    $fqdnLower = $F5Fqdn.Trim().ToLowerInvariant()
    $poolFields = @('sys_id', 'name', 'correlation_id', 'load_balancer', 'discovery_source', 'operational_status', 'short_description', $LbMethodConfig.FieldName)
    $svcFields = @('sys_id', 'name', 'correlation_id', 'load_balancer', 'discovery_source', 'operational_status', 'short_description', 'ip_address', 'port', 'input_url')

    $poolQuery = "correlation_idSTARTSWITHf5:${fqdnLower}:pool:^ORload_balancer=$($F5HostCi.SysId)"
    $existingPools = @(Get-SnowTableRecords -Session $Session -Table 'cmdb_ci_lb_pool' -Query $poolQuery -Fields $poolFields)

    $svcQuery = "correlation_idSTARTSWITHf5:${fqdnLower}:vs:^ORload_balancer=$($F5HostCi.SysId)"
    $existingServices = @(Get-SnowTableRecords -Session $Session -Table 'cmdb_ci_lb_service' -Query $svcQuery -Fields $svcFields)

    # CIs préexistants sans correlation_id pour adoption (évite les doublons)
    $adoptablePools = [System.Collections.Generic.List[object]]::new()
    $poolNames = @($Inventory.Pools | ForEach-Object { Format-SnowCiName -Name $_.Name -Partition $_.Partition } | Select-Object -Unique)
    if ($poolNames.Count -gt 0) {
        foreach ($chunk in (Split-IntoChunks -Items $poolNames -ChunkSize 25)) {
            $q = "correlation_idISEMPTY^nameIN$($chunk -join ',')"
            foreach ($rec in (Get-SnowTableRecords -Session $Session -Table 'cmdb_ci_lb_pool' -Query $q -Fields $poolFields)) {
                $adoptablePools.Add($rec)
            }
        }
    }

    $adoptableServices = [System.Collections.Generic.List[object]]::new()
    $svcNames = @($Inventory.VirtualServers | ForEach-Object { Format-SnowCiName -Name $_.Name -Partition $_.Partition } | Select-Object -Unique)
    if ($svcNames.Count -gt 0) {
        foreach ($chunk in (Split-IntoChunks -Items $svcNames -ChunkSize 25)) {
            $q = "correlation_idISEMPTY^nameIN$($chunk -join ',')"
            foreach ($rec in (Get-SnowTableRecords -Session $Session -Table 'cmdb_ci_lb_service' -Query $q -Fields $svcFields)) {
                $adoptableServices.Add($rec)
            }
        }
    }

    # Relations existantes dont le parent est un de nos LB services ou LB pools
    $parentIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($p in @($existingPools + $adoptablePools)) {
        $sid = Get-SnowFieldValue -Record $p -FieldName 'sys_id'
        if ($sid) { [void]$parentIds.Add($sid) }
    }
    foreach ($s in @($existingServices + $adoptableServices)) {
        $sid = Get-SnowFieldValue -Record $s -FieldName 'sys_id'
        if ($sid) { [void]$parentIds.Add($sid) }
    }

    $existingRelations = [System.Collections.Generic.List[object]]::new()
    if ($parentIds.Count -gt 0) {
        foreach ($chunk in (Split-IntoChunks -Items @($parentIds) -ChunkSize 40)) {
            $q = "parentIN$($chunk -join ',')"
            foreach ($rel in (Get-SnowTableRecords -Session $Session -Table 'cmdb_rel_ci' -Query $q -Fields @('sys_id', 'parent', 'child', 'type', 'child.sys_class_name'))) {
                $existingRelations.Add($rel)
            }
        }
    }

    return [PSCustomObject]@{
        ExistingPools     = $existingPools
        ExistingServices  = $existingServices
        AdoptablePools    = @($adoptablePools)
        AdoptableServices = @($adoptableServices)
        ExistingRelations = @($existingRelations)
    }
}

#endregion

#region Exécution principale

function Write-SyncPlanSummary {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Plan,

        [Parameter(Mandatory = $true)]
        $F5HostCi,

        [Parameter(Mandatory = $true)]
        $Inventory,

        [Parameter(Mandatory = $false)]
        $LbMethodConfig = $null
    )

    $poolCreate = @($Plan.PoolActions | Where-Object { $_.Action -eq 'Create' }).Count
    $poolUpdate = @($Plan.PoolActions | Where-Object { $_.Action -in @('Update', 'AdoptUpdate') }).Count
    $poolAdopt  = @($Plan.PoolActions | Where-Object { $_.Action -eq 'AdoptUpdate' }).Count
    $poolRetire = @($Plan.PoolActions | Where-Object { $_.Action -eq 'Retire' }).Count

    $svcCreate  = @($Plan.ServiceActions | Where-Object { $_.Action -eq 'Create' }).Count
    $svcUpdate  = @($Plan.ServiceActions | Where-Object { $_.Action -in @('Update', 'AdoptUpdate') }).Count
    $svcAdopt   = @($Plan.ServiceActions | Where-Object { $_.Action -eq 'AdoptUpdate' }).Count
    $svcRetire  = @($Plan.ServiceActions | Where-Object { $_.Action -eq 'Retire' }).Count

    Write-Host "`n==================== PLAN DE SYNCHRONISATION ====================" -ForegroundColor Cyan
    Write-Host "Appliance F5 CI       : $($F5HostCi.Name) [$($F5HostCi.ClassName)] ($($F5HostCi.SysId))"
    Write-Host "Virtual Servers F5    : $($Inventory.VirtualServers.Count) (forwarding exclus : $($Inventory.SkippedForwardingCount))"
    Write-Host "Pools F5              : $($Inventory.Pools.Count)"
    if ($null -ne $LbMethodConfig) {
        $lbModeInfo = if (@($LbMethodConfig.Choices).Count -gt 0) { "$(@($LbMethodConfig.Choices).Count) choix sys_choice" } else { 'mode fallback OOB' }
        Write-Host "Champ LB method       : $($LbMethodConfig.FieldName) ($lbModeInfo)"
    }
    if ($Inventory.PartitionFilter.Count -gt 0) {
        Write-Host "Filtre partitions     : $($Inventory.PartitionFilter -join ', ')"
    }
    Write-Host "-----------------------------------------------------------------"
    Write-Host "LB Pools (cmdb_ci_lb_pool)       : +$poolCreate créer | ~$poolUpdate MAJ (dont $poolAdopt adoptés) | -$poolRetire retirer"
    Write-Host "LB Services (cmdb_ci_lb_service) : +$svcCreate créer | ~$svcUpdate MAJ (dont $svcAdopt adoptés) | -$svcRetire retirer"
    Write-Host "Relations (cmdb_rel_ci)          : +$($Plan.RelCreateActions.Count) créer | -$($Plan.RelDeleteActions.Count) supprimer"
    Write-Host "Avertissements                   : $($Plan.Warnings.Count)"
    Write-Host "=================================================================" -ForegroundColor Cyan

    foreach ($a in $Plan.PoolActions) {
        Write-Host "  [POOL:$($a.Action.ToUpper())] $($a.Name) ($($a.Fields.Keys -join ', '))" -ForegroundColor DarkGray
    }
    foreach ($a in $Plan.ServiceActions) {
        Write-Host "  [SVC:$($a.Action.ToUpper())]  $($a.Name) ($($a.Fields.Keys -join ', '))" -ForegroundColor DarkGray
    }
    foreach ($r in $Plan.RelCreateActions) {
        Write-Host "  [REL:+] $($r.Description)" -ForegroundColor DarkGray
    }
    foreach ($r in $Plan.RelDeleteActions) {
        Write-Host "  [REL:-] $($r.Description)" -ForegroundColor Yellow
    }
    foreach ($w in $Plan.Warnings) {
        Write-Warning $w
    }
    Write-Host ''
}

function ConvertTo-SyncHtmlReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $ReportData
    )

    $enc = { param($v) [System.Net.WebUtility]::HtmlEncode($(if ($null -eq $v) { '' } else { [string]$v })) }

    $modeLabel = if ($ReportData.WhatIf) { 'SIMULATION (-WhatIf)' } else { 'REEL' }
    $modeClass = if ($ReportData.WhatIf) { 'badge-whatif' } else { 'badge-real' }
    $hostCiText = if ($null -ne $ReportData.F5HostCi) {
        "$($ReportData.F5HostCi.Name) [$($ReportData.F5HostCi.ClassName)] ($($ReportData.F5HostCi.SysId))"
    }
    else {
        ''
    }
    $partitionText = if (@($ReportData.Partition).Count -gt 0 -and ($ReportData.Partition -join '').Trim()) {
        ($ReportData.Partition -join ', ')
    }
    else {
        'Toutes'
    }

    $rowsSb = [System.Text.StringBuilder]::new()
    $outcomesList = @($ReportData.Outcomes)
    if ($outcomesList.Count -eq 0) {
        [void]$rowsSb.AppendLine('<tr><td colspan="7" class="empty">Aucune opération planifiée ou exécutée.</td></tr>')
    }
    else {
        foreach ($o in $outcomesList) {
            $status = [string]$o.Status
            $statusClass = switch ($status) {
                'Applied' { 'status-applied' }
                'WhatIf'  { 'status-whatif' }
                'Skipped' { 'status-skipped' }
                'Failed'  { 'status-failed' }
                default   { 'status-skipped' }
            }
            $details = Get-ObjectPropertyValue -InputObject $o -PropertyName 'Details' -Default ''
            [void]$rowsSb.AppendLine(
                "<tr>" +
                "<td>$(& $enc $o.Type)</td>" +
                "<td>$(& $enc $o.Action)</td>" +
                "<td class=`"mono`">$(& $enc $o.Target)</td>" +
                "<td class=`"details`">$(& $enc $details)</td>" +
                "<td><span class=`"pill $statusClass`">$(& $enc $status)</span></td>" +
                "<td class=`"mono`">$(& $enc $o.SysId)</td>" +
                "<td class=`"err`">$(& $enc $o.Error)</td>" +
                "</tr>"
            )
        }
    }

    $warningsList = @($ReportData.Warnings)
    $warnSection = if ($warningsList.Count -eq 0) {
        '<p class="empty">Aucun avertissement.</p>'
    }
    else {
        $wItems = ($warningsList | ForEach-Object { "<li>$(& $enc $_)</li>" }) -join "`n"
        "<ul class=`"warnings-list`">$wItems</ul>"
    }

    $warnCardClass = if ($warningsList.Count -gt 0) { 'kpi kpi-warn' } else { 'kpi' }
    $failCardClass = if ([int]$ReportData.Summary.Failed -gt 0) { 'kpi kpi-fail' } else { 'kpi' }

    return @"
<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Rapport F5 -> ServiceNow - $(& $enc $ReportData.F5Fqdn)</title>
<style>
  :root { color-scheme: light dark; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; padding: 24px; background: #f4f6f9; color: #1f2937; }
  .container { max-width: 1400px; margin: 0 auto; }
  header { background: #ffffff; border-radius: 10px; padding: 20px 24px; box-shadow: 0 1px 3px rgba(0,0,0,.08); margin-bottom: 20px; }
  .title-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
  h1 { margin: 0; font-size: 1.4rem; }
  .badge { padding: 5px 12px; border-radius: 999px; font-size: .8rem; font-weight: 700; letter-spacing: .03em; }
  .badge-whatif { background: #dbeafe; color: #1e40af; }
  .badge-real { background: #dcfce7; color: #166534; }
  .meta { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 8px 16px; margin-top: 14px; font-size: .9rem; color: #4b5563; }
  .meta strong { color: #111827; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 20px; }
  .kpi { background: #ffffff; border-radius: 10px; padding: 14px 18px; box-shadow: 0 1px 3px rgba(0,0,0,.08); border-left: 4px solid #cbd5e1; }
  .kpi-applied { border-left-color: #16a34a; }
  .kpi-whatif { border-left-color: #2563eb; }
  .kpi-skipped { border-left-color: #6b7280; }
  .kpi-fail { border-left-color: #dc2626; }
  .kpi-warn { border-left-color: #d97706; }
  .kpi .val { font-size: 1.8rem; font-weight: 700; line-height: 1.1; }
  .kpi .lbl { font-size: .8rem; text-transform: uppercase; color: #6b7280; margin-top: 4px; }
  section { background: #ffffff; border-radius: 10px; padding: 18px 22px; box-shadow: 0 1px 3px rgba(0,0,0,.08); margin-bottom: 20px; overflow-x: auto; }
  h2 { margin: 0 0 12px 0; font-size: 1.1rem; }
  table { width: 100%; border-collapse: collapse; font-size: .88rem; }
  th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid #e5e7eb; vertical-align: top; }
  th { background: #f8fafc; font-weight: 600; color: #374151; white-space: nowrap; }
  tr:hover td { background: #f9fafb; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .82rem; word-break: break-all; }
  .details { font-size: .82rem; color: #374151; word-break: break-word; }
  .err { color: #b91c1c; font-size: .82rem; }
  .pill { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: .78rem; font-weight: 600; white-space: nowrap; }
  .status-applied { background: #dcfce7; color: #166534; }
  .status-whatif { background: #dbeafe; color: #1e40af; }
  .status-skipped { background: #e5e7eb; color: #374151; }
  .status-failed { background: #fee2e2; color: #991b1b; }
  .warnings-list { margin: 0; padding-left: 20px; color: #92400e; font-size: .88rem; }
  .warnings-list li { margin-bottom: 6px; }
  .empty { color: #6b7280; font-style: italic; margin: 4px 0; }
  @media (prefers-color-scheme: dark) {
    body { background: #111827; color: #e5e7eb; }
    header, .kpi, section { background: #1f2937; box-shadow: none; }
    .meta { color: #9ca3af; }
    .meta strong { color: #f3f4f6; }
    th { background: #374151; color: #f3f4f6; }
    th, td { border-bottom-color: #374151; }
    tr:hover td { background: #263244; }
    .details { color: #d1d5db; }
    .warnings-list { color: #fcd34d; }
  }
</style>
</head>
<body>
<div class="container">
  <header>
    <div class="title-row">
      <h1>Rapport de synchronisation F5 LTM &rarr; ServiceNow CMDB</h1>
      <span class="badge $modeClass">$(& $enc $modeLabel)</span>
    </div>
    <div class="meta">
      <div><strong>F5 BIG-IP :</strong> $(& $enc $ReportData.F5Fqdn)</div>
      <div><strong>ServiceNow :</strong> $(& $enc $ReportData.SnowInstance)</div>
      <div><strong>Appliance CI :</strong> $(& $enc $hostCiText)</div>
      <div><strong>Partitions :</strong> $(& $enc $partitionText)</div>
      <div><strong>Horodatage :</strong> $(& $enc $ReportData.Timestamp)</div>
    </div>
  </header>

  <div class="kpis">
    <div class="kpi kpi-applied"><div class="val">$([int]$ReportData.Summary.Applied)</div><div class="lbl">Appliqu&eacute;s</div></div>
    <div class="kpi kpi-whatif"><div class="val">$([int]$ReportData.Summary.WhatIf)</div><div class="lbl">WhatIf</div></div>
    <div class="kpi kpi-skipped"><div class="val">$([int]$ReportData.Summary.Skipped)</div><div class="lbl">Ignor&eacute;s</div></div>
    <div class="$failCardClass"><div class="val">$([int]$ReportData.Summary.Failed)</div><div class="lbl">Erreurs</div></div>
    <div class="$warnCardClass"><div class="val">$([int]$ReportData.Summary.Warnings)</div><div class="lbl">Avertissements</div></div>
  </div>

  <section>
    <h2>Op&eacute;rations ($($outcomesList.Count))</h2>
    <table>
      <thead>
        <tr>
          <th>Type</th>
          <th>Action</th>
          <th>Cible</th>
          <th>D&eacute;tails</th>
          <th>Statut</th>
          <th>SysId</th>
          <th>Erreur</th>
        </tr>
      </thead>
      <tbody>
        $($rowsSb.ToString())
      </tbody>
    </table>
  </section>

  <section>
    <h2>Avertissements ($($warningsList.Count))</h2>
    $warnSection
  </section>
</div>
</body>
</html>
"@
}

function Export-SyncReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ReportPath,

        [Parameter(Mandatory = $true)]
        $ReportData
    )

    $resolvedPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ReportPath)
    $parentDir = Split-Path -Path $resolvedPath -Parent
    if ($parentDir -and -not (Test-Path -LiteralPath $parentDir)) {
        New-Item -ItemType Directory -Path $parentDir -Force -WhatIf:$false -Confirm:$false | Out-Null
    }

    $ext = [System.IO.Path]::GetExtension($resolvedPath).ToLowerInvariant()
    switch ($ext) {
        { $_ -in @('.html', '.htm') } {
            $html = ConvertTo-SyncHtmlReport -ReportData $ReportData
            Set-Content -LiteralPath $resolvedPath -Value $html -Encoding utf8 -WhatIf:$false -Confirm:$false
        }
        '.csv' {
            $rows = @($ReportData.Outcomes)
            if ($rows.Count -eq 0) {
                Set-Content -LiteralPath $resolvedPath -Value 'Type,Action,Target,Details,Status,SysId,Error' -Encoding utf8 -WhatIf:$false -Confirm:$false
            }
            else {
                $rows | Export-Csv -LiteralPath $resolvedPath -NoTypeInformation -Encoding utf8 -WhatIf:$false -Confirm:$false
            }
        }
        default {
            $ReportData | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $resolvedPath -Encoding utf8 -WhatIf:$false -Confirm:$false
        }
    }

    return $resolvedPath
}

function Confirm-SyncAction {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Cmdlet,

        [Parameter(Mandatory = $true)]
        [string]$Target,

        [Parameter(Mandatory = $true)]
        [string]$Action,

        [Parameter(Mandatory = $false)]
        [switch]$WhatIfMode,

        [Parameter(Mandatory = $false)]
        [switch]$Force
    )

    if ($WhatIfMode) {
        return $Cmdlet.ShouldProcess($Target, $Action)
    }
    if ($Force) {
        return $true
    }
    return $Cmdlet.ShouldProcess($Target, $Action)
}

if ($MyInvocation.InvocationName -ne '.') {
    $warnings = [System.Collections.Generic.List[string]]::new()
    $outcomes = [System.Collections.Generic.List[object]]::new()
    $f5Session = $null
    $snowSession = $null
    $startedAt = Get-Date

    try {
        if ($null -eq $F5Credential) {
            $F5Credential = Get-Credential -Message "Identifiants F5 BIG-IP ($F5Fqdn)"
        }

        $snowBaseUrl = Resolve-SnowBaseUrl -Instance $SnowInstance

        Write-Host "[1/5] Connexion au F5 BIG-IP '$F5Fqdn'..." -ForegroundColor Cyan
        $f5Session = Connect-F5BigIp -Fqdn $F5Fqdn -Credential $F5Credential `
            -LoginProvider $F5LoginProvider -SkipCertificateCheck:$SkipCertificateCheck

        Write-Host "[2/5] Extraction de l'inventaire F5 LTM..." -ForegroundColor Cyan
        $inventory = Get-F5LtmInventory -Session $f5Session -Partition $Partition -Warnings $warnings

        # Libération immédiate du token F5 dès l'extraction terminée
        Disconnect-F5BigIp -Session $f5Session
        $f5Session = $null

        Write-Host "[3/5] Connexion OAuth2 PKCE à ServiceNow ($snowBaseUrl)..." -ForegroundColor Cyan
        $snowSession = Connect-ServiceNowOAuth -BaseUrl $snowBaseUrl -ClientId $SnowClientId -RedirectUri $RedirectUri

        Write-Host "[4/5] Résolution CMDB et calcul du différentiel..." -ForegroundColor Cyan
        $relTypes = Resolve-SnowRelTypes -Session $snowSession
        $lbMethodConfig = Get-SnowLbMethodConfig -Session $snowSession -Warnings $warnings
        $f5HostCi = Resolve-SnowF5HostCi -Session $snowSession -F5Fqdn $F5Fqdn -F5HostCiName $F5HostCiName
        $memberRes = Get-SnowPoolMemberData -Session $snowSession -Pools $inventory.Pools -Warnings $warnings
        $existingState = Get-SnowExistingCmdbState -Session $snowSession -F5Fqdn $F5Fqdn `
            -F5HostCi $f5HostCi -Inventory $inventory -LbMethodConfig $lbMethodConfig

        $plan = New-SyncPlan `
            -F5Fqdn $F5Fqdn `
            -F5HostCi $f5HostCi `
            -Inventory $inventory `
            -RelTypes $relTypes `
            -MemberResolution $memberRes `
            -DiscoverySource $DiscoverySource `
            -LbMethodConfig $lbMethodConfig `
            -ExistingPools $existingState.ExistingPools `
            -ExistingServices $existingState.ExistingServices `
            -AdoptablePools $existingState.AdoptablePools `
            -AdoptableServices $existingState.AdoptableServices `
            -ExistingRelations $existingState.ExistingRelations `
            -Warnings $warnings

        Write-SyncPlanSummary -Plan $plan -F5HostCi $f5HostCi -Inventory $inventory -LbMethodConfig $lbMethodConfig

        $totalChanges = $plan.PoolActions.Count + $plan.ServiceActions.Count + $plan.RelCreateActions.Count + $plan.RelDeleteActions.Count
        if ($totalChanges -eq 0) {
            Write-Host "Aucune modification nécessaire : ServiceNow CMDB est déjà synchronisé avec $F5Fqdn." -ForegroundColor Green
        }
        else {
            Write-Host "[5/5] Application des modifications..." -ForegroundColor Cyan

            # Table de correspondance des clés (placeholders NEW:... -> sys_id réel)
            $keyToSysId = @{}

            # --- 1. POOLS ---
            foreach ($act in $plan.PoolActions) {
                $target = "$($act.Table): $($act.Name)"
                $desc = "$($act.Action) ($($act.Fields.Keys -join ', '))"
                $fieldDetails = (($act.Fields.Keys | Sort-Object | ForEach-Object { "$_=$($act.Fields[$_])" }) -join '; ')
                $shouldRun = Confirm-SyncAction -Cmdlet $PSCmdlet -Target $target -Action $desc -WhatIfMode:$WhatIfPreference -Force:$Force

                if (-not $shouldRun) {
                    $outcomes.Add([PSCustomObject]@{ Type = 'Pool'; Action = $act.Action; Target = $act.Name; Details = $fieldDetails; Status = $(if ($WhatIfPreference) { 'WhatIf' } else { 'Skipped' }); SysId = $act.SysId; Error = '' })
                    continue
                }

                try {
                    if ($act.Action -eq 'Create') {
                        $resp = Invoke-SnowApi -Session $snowSession -Path "/api/now/table/$($act.Table)" -Method 'Post' -Body $act.Fields
                        $newId = Get-SnowFieldValue -Record $resp.result -FieldName 'sys_id'
                        $keyToSysId[$act.Key] = $newId
                        if ($act.Fields.ContainsKey($lbMethodConfig.FieldName) -and -not [string]::IsNullOrWhiteSpace([string]$act.Fields[$lbMethodConfig.FieldName])) {
                            $savedVal = Get-SnowFieldValue -Record $resp.result -FieldName $lbMethodConfig.FieldName
                            if ([string]::IsNullOrWhiteSpace($savedVal)) {
                                $warnMsg = "ServiceNow n'a pas enregistré '$($lbMethodConfig.FieldName)' = '$($act.Fields[$lbMethodConfig.FieldName])' sur le pool '$($act.Name)' — vérifiez le nom technique du champ ou la liste de choix."
                                $warnings.Add($warnMsg)
                                Write-Warning $warnMsg
                            }
                        }
                        $outcomes.Add([PSCustomObject]@{ Type = 'Pool'; Action = $act.Action; Target = $act.Name; Details = $fieldDetails; Status = 'Applied'; SysId = $newId; Error = '' })
                    }
                    else {
                        $resp = Invoke-SnowApi -Session $snowSession -Path "/api/now/table/$($act.Table)/$($act.SysId)" -Method 'Patch' -Body $act.Fields
                        if ($act.Fields.ContainsKey($lbMethodConfig.FieldName) -and -not [string]::IsNullOrWhiteSpace([string]$act.Fields[$lbMethodConfig.FieldName])) {
                            $savedVal = Get-SnowFieldValue -Record $resp.result -FieldName $lbMethodConfig.FieldName
                            if ([string]::IsNullOrWhiteSpace($savedVal)) {
                                $warnMsg = "ServiceNow n'a pas enregistré '$($lbMethodConfig.FieldName)' = '$($act.Fields[$lbMethodConfig.FieldName])' sur le pool '$($act.Name)' — vérifiez le nom technique du champ ou la liste de choix."
                                $warnings.Add($warnMsg)
                                Write-Warning $warnMsg
                            }
                        }
                        $outcomes.Add([PSCustomObject]@{ Type = 'Pool'; Action = $act.Action; Target = $act.Name; Details = $fieldDetails; Status = 'Applied'; SysId = $act.SysId; Error = '' })
                    }
                }
                catch {
                    $outcomes.Add([PSCustomObject]@{ Type = 'Pool'; Action = $act.Action; Target = $act.Name; Details = $fieldDetails; Status = 'Failed'; SysId = $act.SysId; Error = $_.Exception.Message })
                    Write-Error "Échec sur pool '$($act.Name)' : $($_.Exception.Message)" -ErrorAction Continue
                }
            }

            # --- 2. SERVICES ---
            foreach ($act in $plan.ServiceActions) {
                $target = "$($act.Table): $($act.Name)"
                $desc = "$($act.Action) ($($act.Fields.Keys -join ', '))"
                $fieldDetails = (($act.Fields.Keys | Sort-Object | ForEach-Object { "$_=$($act.Fields[$_])" }) -join '; ')
                $shouldRun = Confirm-SyncAction -Cmdlet $PSCmdlet -Target $target -Action $desc -WhatIfMode:$WhatIfPreference -Force:$Force

                if (-not $shouldRun) {
                    $outcomes.Add([PSCustomObject]@{ Type = 'Service'; Action = $act.Action; Target = $act.Name; Details = $fieldDetails; Status = $(if ($WhatIfPreference) { 'WhatIf' } else { 'Skipped' }); SysId = $act.SysId; Error = '' })
                    continue
                }

                try {
                    if ($act.Action -eq 'Create') {
                        $resp = Invoke-SnowApi -Session $snowSession -Path "/api/now/table/$($act.Table)" -Method 'Post' -Body $act.Fields
                        $newId = Get-SnowFieldValue -Record $resp.result -FieldName 'sys_id'
                        $keyToSysId[$act.Key] = $newId
                        $outcomes.Add([PSCustomObject]@{ Type = 'Service'; Action = $act.Action; Target = $act.Name; Details = $fieldDetails; Status = 'Applied'; SysId = $newId; Error = '' })
                    }
                    else {
                        Invoke-SnowApi -Session $snowSession -Path "/api/now/table/$($act.Table)/$($act.SysId)" -Method 'Patch' -Body $act.Fields | Out-Null
                        $outcomes.Add([PSCustomObject]@{ Type = 'Service'; Action = $act.Action; Target = $act.Name; Details = $fieldDetails; Status = 'Applied'; SysId = $act.SysId; Error = '' })
                    }
                }
                catch {
                    $outcomes.Add([PSCustomObject]@{ Type = 'Service'; Action = $act.Action; Target = $act.Name; Details = $fieldDetails; Status = 'Failed'; SysId = $act.SysId; Error = $_.Exception.Message })
                    Write-Error "Échec sur service '$($act.Name)' : $($_.Exception.Message)" -ErrorAction Continue
                }
            }

            # --- 3. CREATION RELATIONS ---
            foreach ($rel in $plan.RelCreateActions) {
                $parentId = if ($rel.ParentKey.StartsWith('NEW:')) { $keyToSysId[$rel.ParentKey] } else { $rel.ParentKey }
                $childId  = if ($rel.ChildKey.StartsWith('NEW:'))  { $keyToSysId[$rel.ChildKey] }  else { $rel.ChildKey }

                $shouldRun = Confirm-SyncAction -Cmdlet $PSCmdlet -Target $rel.Description -Action 'CreateRelation' -WhatIfMode:$WhatIfPreference -Force:$Force

                if (-not $shouldRun) {
                    $outcomes.Add([PSCustomObject]@{ Type = 'Relation'; Action = 'Create'; Target = $rel.Description; Details = ''; Status = $(if ($WhatIfPreference) { 'WhatIf' } else { 'Skipped' }); SysId = ''; Error = '' })
                    continue
                }

                if ([string]::IsNullOrWhiteSpace($parentId) -or [string]::IsNullOrWhiteSpace($childId)) {
                    $outcomes.Add([PSCustomObject]@{ Type = 'Relation'; Action = 'Create'; Target = $rel.Description; Details = ''; Status = 'Skipped'; SysId = ''; Error = 'CI parent ou child non créé / ignoré' })
                    continue
                }

                try {
                    $body = @{
                        parent = $parentId
                        child  = $childId
                        type   = $rel.TypeSysId
                    }
                    $resp = Invoke-SnowApi -Session $snowSession -Path '/api/now/table/cmdb_rel_ci' -Method 'Post' -Body $body
                    $relId = Get-SnowFieldValue -Record $resp.result -FieldName 'sys_id'
                    $outcomes.Add([PSCustomObject]@{ Type = 'Relation'; Action = 'Create'; Target = $rel.Description; Details = "parent=$parentId; child=$childId"; Status = 'Applied'; SysId = $relId; Error = '' })
                }
                catch {
                    $outcomes.Add([PSCustomObject]@{ Type = 'Relation'; Action = 'Create'; Target = $rel.Description; Details = "parent=$parentId; child=$childId"; Status = 'Failed'; SysId = ''; Error = $_.Exception.Message })
                    Write-Error "Échec création relation '$($rel.Description)' : $($_.Exception.Message)" -ErrorAction Continue
                }
            }

            # --- 4. SUPPRESSION RELATIONS OBSOLETES ---
            foreach ($rel in $plan.RelDeleteActions) {
                $shouldRun = Confirm-SyncAction -Cmdlet $PSCmdlet -Target $rel.Description -Action 'DeleteRelation' -WhatIfMode:$WhatIfPreference -Force:$Force

                if (-not $shouldRun) {
                    $outcomes.Add([PSCustomObject]@{ Type = 'Relation'; Action = 'Delete'; Target = $rel.Description; Details = "parent=$($rel.ParentId); child=$($rel.ChildId)"; Status = $(if ($WhatIfPreference) { 'WhatIf' } else { 'Skipped' }); SysId = $rel.RelSysId; Error = '' })
                    continue
                }

                try {
                    Invoke-SnowApi -Session $snowSession -Path "/api/now/table/cmdb_rel_ci/$($rel.RelSysId)" -Method 'Delete' | Out-Null
                    $outcomes.Add([PSCustomObject]@{ Type = 'Relation'; Action = 'Delete'; Target = $rel.Description; Details = "parent=$($rel.ParentId); child=$($rel.ChildId)"; Status = 'Applied'; SysId = $rel.RelSysId; Error = '' })
                }
                catch {
                    $outcomes.Add([PSCustomObject]@{ Type = 'Relation'; Action = 'Delete'; Target = $rel.Description; Details = "parent=$($rel.ParentId); child=$($rel.ChildId)"; Status = 'Failed'; SysId = $rel.RelSysId; Error = $_.Exception.Message })
                    Write-Error "Échec suppression relation '$($rel.Description)' : $($_.Exception.Message)" -ErrorAction Continue
                }
            }
        }

        $applied = @($outcomes | Where-Object { $_.Status -eq 'Applied' }).Count
        $skipped = @($outcomes | Where-Object { $_.Status -eq 'Skipped' }).Count
        $whatIfC = @($outcomes | Where-Object { $_.Status -eq 'WhatIf' }).Count
        $failed  = @($outcomes | Where-Object { $_.Status -eq 'Failed' }).Count

        Write-Host "`n==================== BILAN D'EXECUTION ====================" -ForegroundColor Cyan
        Write-Host "Appliqués : $applied | Ignorés : $skipped | WhatIf : $whatIfC | Erreurs : $failed | Warnings : $($warnings.Count)"
        Write-Host "Durée     : $([Math]::Round(((Get-Date) - $startedAt).TotalSeconds, 1)) s"
        Write-Host "===========================================================" -ForegroundColor Cyan

        if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
            $reportObj = [PSCustomObject]@{
                Timestamp      = (Get-Date).ToString('o')
                F5Fqdn         = $F5Fqdn
                F5HostCi       = $f5HostCi
                SnowInstance   = $snowBaseUrl
                WhatIf         = [bool]$WhatIfPreference
                Partition      = @($Partition)
                Summary        = [PSCustomObject]@{
                    Applied  = $applied
                    Skipped  = $skipped
                    WhatIf   = $whatIfC
                    Failed   = $failed
                    Warnings = $warnings.Count
                }
                Outcomes       = @($outcomes)
                Warnings       = @($warnings)
            }
            $exportedPath = Export-SyncReport -ReportPath $ReportPath -ReportData $reportObj
            Write-Host "Rapport exporté : $exportedPath" -ForegroundColor Green
        }

        if ($failed -gt 0) {
            exit 1
        }
    }
    finally {
        Disconnect-F5BigIp -Session $f5Session
    }
}

#endregion
