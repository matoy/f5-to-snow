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
    Valeur optionnelle renseignée dans le champ discovery_source des CIs créés/mis à jour. Omis par défaut afin d'éviter les boucles de mise à jour si l'ACL ou la liste sys_choice de ServiceNow bloque ce champ.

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
    [string]$DiscoverySource = '',

    [Parameter(Mandatory = $false)]
    [switch]$SkipCertificateCheck,

    [Parameter(Mandatory = $false)]
    [string]$ReportPath,

    [Parameter(Mandatory = $false)]
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'lib\SnowCmdbSync.psm1') -Force

#region Helpers F5

function Format-PartitionName {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name
    )

    return $Name.Trim().Trim('/')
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

function Get-F5ApmPolicyPools {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string[]]$StartPolicyPaths = @(),

        [Parameter(Mandatory = $true)]
        [string]$DefaultPartition,

        [Parameter(Mandatory = $false)]
        [hashtable]$ApmPoliciesByFullPath = @{},

        [Parameter(Mandatory = $false)]
        [hashtable]$ApmPolicyItemsByFullPath = @{},

        [Parameter(Mandatory = $false)]
        [hashtable]$ApmResourceAssignByFullPath = @{},

        [Parameter(Mandatory = $false)]
        [hashtable]$KnownPoolPaths = @{}
    )

    $resolvedPools = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $visitedPolicies = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $queue = [System.Collections.Generic.Queue[string]]::new()

    foreach ($sp in $StartPolicyPaths) {
        if ([string]::IsNullOrWhiteSpace($sp)) { continue }
        $norm = $sp.Trim()
        if (-not $norm.StartsWith('/')) { $norm = "/$DefaultPartition/$norm" }
        $queue.Enqueue($norm)
    }

    while ($queue.Count -gt 0) {
        $polPath = $queue.Dequeue()
        if (-not $visitedPolicies.Add($polPath)) { continue }
        if (-not $ApmPoliciesByFullPath.ContainsKey($polPath)) { continue }

        $pol = $ApmPoliciesByFullPath[$polPath]
        $polPart = [string](Get-ObjectPropertyValue -InputObject $pol -PropertyName 'partition' -Default $DefaultPartition)
        if ([string]::IsNullOrWhiteSpace($polPart)) { $polPart = $DefaultPartition }

        # Suivre les macros APM (récursif, protégé contre les cycles par $visitedPolicies)
        foreach ($macroRef in @(Get-ObjectPropertyValue -InputObject $pol -PropertyName 'macros' -Default @())) {
            $mPath = [string]$macroRef
            if ([string]::IsNullOrWhiteSpace($mPath)) { continue }
            if (-not $mPath.StartsWith('/')) { $mPath = "/$polPart/$mPath" }
            if (-not $visitedPolicies.Contains($mPath)) {
                $queue.Enqueue($mPath)
            }
        }

        foreach ($itemRef in @(Get-ObjectPropertyValue -InputObject $pol -PropertyName 'items' -Default @())) {
            if ($null -eq $itemRef) { continue }
            $piPath = [string](Get-ObjectPropertyValue -InputObject $itemRef -PropertyName 'fullPath' -Default '')
            if ([string]::IsNullOrWhiteSpace($piPath)) {
                $iPart = [string](Get-ObjectPropertyValue -InputObject $itemRef -PropertyName 'partition' -Default $polPart)
                $iName = [string](Get-ObjectPropertyValue -InputObject $itemRef -PropertyName 'name' -Default '')
                if ([string]::IsNullOrWhiteSpace($iName)) { continue }
                $piPath = "/$iPart/$iName"
            }
            if (-not $ApmPolicyItemsByFullPath.ContainsKey($piPath)) { continue }

            $pi = $ApmPolicyItemsByFullPath[$piPath]
            $piPart = [string](Get-ObjectPropertyValue -InputObject $pi -PropertyName 'partition' -Default $polPart)
            if ([string]::IsNullOrWhiteSpace($piPart)) { $piPart = $polPart }

            $piMacro = [string](Get-ObjectPropertyValue -InputObject $pi -PropertyName 'macro' -Default '')
            if (-not [string]::IsNullOrWhiteSpace($piMacro)) {
                $mPath = if ($piMacro.StartsWith('/')) { $piMacro.Trim() } else { "/$piPart/$($piMacro.Trim())" }
                if (-not $visitedPolicies.Contains($mPath)) {
                    $queue.Enqueue($mPath)
                }
            }

            foreach ($agentRef in @(Get-ObjectPropertyValue -InputObject $pi -PropertyName 'agents' -Default @())) {
                if ($null -eq $agentRef) { continue }
                $agType = [string](Get-ObjectPropertyValue -InputObject $agentRef -PropertyName 'type' -Default '')
                if (-not [string]::IsNullOrWhiteSpace($agType) -and $agType -ine 'resource-assign') {
                    continue
                }
                $agPath = [string](Get-ObjectPropertyValue -InputObject $agentRef -PropertyName 'fullPath' -Default '')
                if ([string]::IsNullOrWhiteSpace($agPath)) {
                    $agPart = [string](Get-ObjectPropertyValue -InputObject $agentRef -PropertyName 'partition' -Default $piPart)
                    $agName = [string](Get-ObjectPropertyValue -InputObject $agentRef -PropertyName 'name' -Default '')
                    if ([string]::IsNullOrWhiteSpace($agName)) { continue }
                    $agPath = "/$agPart/$agName"
                }
                if (-not $ApmResourceAssignByFullPath.ContainsKey($agPath)) { continue }

                $ra = $ApmResourceAssignByFullPath[$agPath]
                foreach ($raRule in @(Get-ObjectPropertyValue -InputObject $ra -PropertyName 'rules' -Default @())) {
                    if ($null -eq $raRule) { continue }
                    $singlePool = [string](Get-ObjectPropertyValue -InputObject $raRule -PropertyName 'pool' -Default '')
                    if (-not [string]::IsNullOrWhiteSpace($singlePool)) {
                        $fp = Resolve-F5PoolFullPath -RawPoolName $singlePool -DefaultPartition $DefaultPartition -KnownPoolPaths $KnownPoolPaths
                        if ($fp) { [void]$resolvedPools.Add($fp) }
                    }
                    foreach ($multiPool in @(Get-ObjectPropertyValue -InputObject $raRule -PropertyName 'pools' -Default @())) {
                        $mpStr = [string]$multiPool
                        if ([string]::IsNullOrWhiteSpace($mpStr)) { continue }
                        $fp = Resolve-F5PoolFullPath -RawPoolName $mpStr -DefaultPartition $DefaultPartition -KnownPoolPaths $KnownPoolPaths
                        if ($fp) { [void]$resolvedPools.Add($fp) }
                    }
                }
            }
        }
    }

    return @($resolvedPools | Sort-Object)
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
        [hashtable]$ApmProfilesByFullPath = @{},

        [Parameter(Mandatory = $false)]
        [hashtable]$ApmPoliciesByFullPath = @{},

        [Parameter(Mandatory = $false)]
        [hashtable]$ApmPolicyItemsByFullPath = @{},

        [Parameter(Mandatory = $false)]
        [hashtable]$ApmResourceAssignByFullPath = @{},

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

    # 4. APM Access Profiles attachés au Virtual Server (Access Policy + macros -> resource-assign -> pools)
    if ($ApmProfilesByFullPath.Count -gt 0 -and $ApmPoliciesByFullPath.Count -gt 0) {
        $startApmPolicies = [System.Collections.Generic.List[string]]::new()
        $profilesRef = Get-ObjectPropertyValue -InputObject $VirtualServer -PropertyName 'profilesReference'
        foreach ($prof in @(Get-ObjectPropertyValue -InputObject $profilesRef -PropertyName 'items' -Default @())) {
            if ($null -eq $prof) { continue }
            $profPath = [string](Get-ObjectPropertyValue -InputObject $prof -PropertyName 'fullPath' -Default '')
            if ([string]::IsNullOrWhiteSpace($profPath)) {
                $pPart = [string](Get-ObjectPropertyValue -InputObject $prof -PropertyName 'partition' -Default $vsPartition)
                $pName = [string](Get-ObjectPropertyValue -InputObject $prof -PropertyName 'name' -Default '')
                if ([string]::IsNullOrWhiteSpace($pName)) { continue }
                $profPath = "/$pPart/$pName"
            }
            if (-not $ApmProfilesByFullPath.ContainsKey($profPath)) { continue }

            $apmProf = $ApmProfilesByFullPath[$profPath]
            foreach ($polField in @('accessPolicy', 'perRequestPolicy')) {
                $polVal = [string](Get-ObjectPropertyValue -InputObject $apmProf -PropertyName $polField -Default '')
                if (-not [string]::IsNullOrWhiteSpace($polVal)) {
                    $startApmPolicies.Add($polVal)
                }
            }
        }

        if ($startApmPolicies.Count -gt 0) {
            foreach ($apmPool in (Get-F5ApmPolicyPools `
                        -StartPolicyPaths @($startApmPolicies) `
                        -DefaultPartition $vsPartition `
                        -ApmPoliciesByFullPath $ApmPoliciesByFullPath `
                        -ApmPolicyItemsByFullPath $ApmPolicyItemsByFullPath `
                        -ApmResourceAssignByFullPath $ApmResourceAssignByFullPath `
                        -KnownPoolPaths $KnownPoolPaths)) {
                [void]$resolved.Add($apmPool)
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
        [array]$ApmProfiles = @(),

        [Parameter(Mandatory = $false)]
        [array]$ApmPolicies = @(),

        [Parameter(Mandatory = $false)]
        [array]$ApmPolicyItems = @(),

        [Parameter(Mandatory = $false)]
        [array]$ApmResourceAssignAgents = @(),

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

    $indexByFullPath = {
        param([array]$Items)
        $idx = @{}
        foreach ($it in $Items) {
            if ($null -eq $it) { continue }
            $fp = [string](Get-ObjectPropertyValue -InputObject $it -PropertyName 'fullPath' -Default '')
            if ([string]::IsNullOrWhiteSpace($fp)) {
                $pPart = [string](Get-ObjectPropertyValue -InputObject $it -PropertyName 'partition' -Default 'Common')
                $pName = [string](Get-ObjectPropertyValue -InputObject $it -PropertyName 'name' -Default '')
                if (-not [string]::IsNullOrWhiteSpace($pName)) { $fp = "/$pPart/$pName" }
            }
            if (-not [string]::IsNullOrWhiteSpace($fp)) { $idx[$fp] = $it }
        }
        return $idx
    }
    $apmProfilesByPath = & $indexByFullPath $ApmProfiles
    $apmPoliciesByPath = & $indexByFullPath $ApmPolicies
    $apmPolicyItemsByPath = & $indexByFullPath $ApmPolicyItems
    $apmResourceAssignByPath = & $indexByFullPath $ApmResourceAssignAgents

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
                -ApmProfilesByFullPath $apmProfilesByPath `
                -ApmPoliciesByFullPath $apmPoliciesByPath `
                -ApmPolicyItemsByFullPath $apmPolicyItemsByPath `
                -ApmResourceAssignByFullPath $apmResourceAssignByPath `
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
        VirtualServers         = @($parsedVs)
        Pools                  = @($parsedPools)
        SkippedForwardingCount = $skippedForwarding
        PartitionFilter        = @($partitionFilter)
        Warnings               = $Warnings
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

    # Extraction optionnelle F5 APM (silencieuse si APM n'est pas provisionné)
    $apmProfileItems = @()
    $apmPolicyItems = @()
    $apmPolicyNodeItems = @()
    $apmResourceAssignItems = @()
    try {
        $apmProfResp = Invoke-F5Api -Session $Session -Path '/mgmt/tm/apm/profile/access'
        $apmProfileItems = @(Get-ObjectPropertyValue -InputObject $apmProfResp -PropertyName 'items' -Default @())
    }
    catch {
        Write-Verbose "Module F5 APM non disponible ou profils access inaccessibles : $($_.Exception.Message)"
    }

    if ($apmProfileItems.Count -gt 0) {
        $knownApmProfPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($ap in $apmProfileItems) {
            if ($null -eq $ap) { continue }
            $apFp = [string](Get-ObjectPropertyValue -InputObject $ap -PropertyName 'fullPath' -Default '')
            if ($apFp) { [void]$knownApmProfPaths.Add($apFp) }
        }

        $hasApmAttached = $false
        foreach ($vs in $vsItems) {
            if ($null -eq $vs) { continue }
            $pRefObj = Get-ObjectPropertyValue -InputObject $vs -PropertyName 'profilesReference'
            foreach ($prof in @(Get-ObjectPropertyValue -InputObject $pRefObj -PropertyName 'items' -Default @())) {
                $pfp = [string](Get-ObjectPropertyValue -InputObject $prof -PropertyName 'fullPath' -Default '')
                if ($pfp -and $knownApmProfPaths.Contains($pfp)) {
                    $hasApmAttached = $true
                    break
                }
            }
            if ($hasApmAttached) { break }
        }

        if ($hasApmAttached) {
            Write-Host "  -> Extraction des APM Access Policies / Resource Assign..." -ForegroundColor DarkGray
            try {
                $apmPolResp = Invoke-F5Api -Session $Session -Path '/mgmt/tm/apm/policy/access-policy'
                $apmPolicyItems = @(Get-ObjectPropertyValue -InputObject $apmPolResp -PropertyName 'items' -Default @())
            }
            catch {
                if ($null -ne $Warnings) { $Warnings.Add("Impossible de récupérer les APM access-policies : $($_.Exception.Message)") }
            }
            try {
                $apmItemResp = Invoke-F5Api -Session $Session -Path '/mgmt/tm/apm/policy/policy-item'
                $apmPolicyNodeItems = @(Get-ObjectPropertyValue -InputObject $apmItemResp -PropertyName 'items' -Default @())
            }
            catch {
                if ($null -ne $Warnings) { $Warnings.Add("Impossible de récupérer les APM policy-items : $($_.Exception.Message)") }
            }
            try {
                $apmRaResp = Invoke-F5Api -Session $Session -Path '/mgmt/tm/apm/policy/agent/resource-assign'
                $apmResourceAssignItems = @(Get-ObjectPropertyValue -InputObject $apmRaResp -PropertyName 'items' -Default @())
            }
            catch {
                if ($null -ne $Warnings) { $Warnings.Add("Impossible de récupérer les agents APM resource-assign : $($_.Exception.Message)") }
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
        -ApmProfiles $apmProfileItems `
        -ApmPolicies $apmPolicyItems `
        -ApmPolicyItems $apmPolicyNodeItems `
        -ApmResourceAssignAgents $apmResourceAssignItems `
        -Partition $Partition `
        -Warnings $Warnings
}

#endregion


#region Adaptation CMDB F5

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
        [string]$DiscoverySource = '',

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

    $partitionFilter = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($p in @($Inventory.PartitionFilter)) {
        if (-not [string]::IsNullOrWhiteSpace($p)) {
            [void]$partitionFilter.Add((Format-PartitionName -Name $p))
        }
    }
    $hasPartitionFilter = $partitionFilter.Count -gt 0

    $poolDisplayMap = @{}
    $desiredPools = [System.Collections.Generic.List[object]]::new()
    foreach ($pool in @($Inventory.Pools)) {
        $ciName = Format-SnowCiName -Name $pool.Name -Partition $pool.Partition
        $status = ConvertTo-SnowStatus -AvailabilityState $pool.AvailabilityState `
            -EnabledState $pool.EnabledState `
            -StatusReason $pool.StatusReason `
            -ConfigDisabled $pool.ConfigDisabled
        $shortDesc = Format-SnowShortDescription -Prefix 'F5 Pool' -CiName $ciName -StatusSummary $status.StatusSummary -Description $pool.Description
        $poolDisplayMap[$pool.FullPath] = $ciName

        $desiredPools.Add([PSCustomObject]@{
            Key               = $pool.FullPath
            Name              = $ciName
            ShortName         = ''
            CorrelationId     = Format-CorrelationId -F5Fqdn $F5Fqdn -Type 'pool' -FullPath $pool.FullPath
            LoadBalancerSysId = $F5HostCi.SysId
            OperationalStatus = $status.OperationalStatus
            ShortDescription  = $shortDesc
            LoadBalancingMode = [string](Get-ObjectPropertyValue -InputObject $pool -PropertyName 'LoadBalancingMode' -Default '')
            SourceMemberCount = @($pool.Members).Count
        })
    }

    $desiredServices = [System.Collections.Generic.List[object]]::new()
    foreach ($vs in @($Inventory.VirtualServers)) {
        $ciName = Format-SnowCiName -Name $vs.Name -Partition $vs.Partition
        $status = ConvertTo-SnowStatus -AvailabilityState $vs.AvailabilityState `
            -EnabledState $vs.EnabledState `
            -StatusReason $vs.StatusReason `
            -ConfigDisabled $vs.ConfigDisabled
        $shortDesc = Format-SnowShortDescription -Prefix 'F5 VS' -CiName $ciName -StatusSummary $status.StatusSummary -Description $vs.Description
        $inputUrl = Format-SnowInputUrl `
            -IpAddress ([string](Get-ObjectPropertyValue -InputObject $vs -PropertyName 'IpAddress' -Default '')) `
            -Port ([string](Get-ObjectPropertyValue -InputObject $vs -PropertyName 'Port' -Default '')) `
            -IpProtocol ([string](Get-ObjectPropertyValue -InputObject $vs -PropertyName 'IpProtocol' -Default '')) `
            -HasClientSsl ([bool](Get-ObjectPropertyValue -InputObject $vs -PropertyName 'HasClientSsl' -Default $false)) `
            -HasHttpProfile ([bool](Get-ObjectPropertyValue -InputObject $vs -PropertyName 'HasHttpProfile' -Default $false))

        $desiredServices.Add([PSCustomObject]@{
            Key               = $vs.FullPath
            Name              = $ciName
            ShortName         = ''
            CorrelationId     = Format-CorrelationId -F5Fqdn $F5Fqdn -Type 'vs' -FullPath $vs.FullPath
            LoadBalancerSysId = $F5HostCi.SysId
            OperationalStatus = $status.OperationalStatus
            ShortDescription  = $shortDesc
            IpAddress         = [string](Get-ObjectPropertyValue -InputObject $vs -PropertyName 'IpAddress' -Default '')
            Port              = [string](Get-ObjectPropertyValue -InputObject $vs -PropertyName 'Port' -Default '')
            InputUrl          = [string]$inputUrl
            PoolKeys          = @($vs.Pools)
            PoolDisplayMap    = $poolDisplayMap
        })
    }

    $scopePredicate = {
        param($Record)
        if (-not $hasPartitionFilter) {
            return $true
        }
        $cid = Get-SnowFieldValue -Record $Record -FieldName 'correlation_id'
        $name = Get-SnowFieldValue -Record $Record -FieldName 'name'
        $ciPart = Get-PartitionFromCorrelationOrName -CorrelationId $cid -Name $name -HasFilter
        return (-not [string]::IsNullOrWhiteSpace($ciPart) -and $partitionFilter.Contains($ciPart))
    }

    return New-SnowCmdbSyncPlan `
        -DesiredPools @($desiredPools) `
        -DesiredServices @($desiredServices) `
        -RelTypes $RelTypes `
        -MemberResolution $MemberResolution `
        -DiscoverySource $DiscoverySource `
        -LbMethodConfig $LbMethodConfig `
        -ExistingPools $ExistingPools `
        -ExistingServices $ExistingServices `
        -AdoptablePools $AdoptablePools `
        -AdoptableServices $AdoptableServices `
        -ExistingRelations $ExistingRelations `
        -ScopePredicate $scopePredicate `
        -Warnings $Warnings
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
    $poolAdopt = @($Plan.PoolActions | Where-Object { $_.Action -eq 'AdoptUpdate' }).Count
    $poolRetire = @($Plan.PoolActions | Where-Object { $_.Action -eq 'Retire' }).Count

    $svcCreate = @($Plan.ServiceActions | Where-Object { $_.Action -eq 'Create' }).Count
    $svcUpdate = @($Plan.ServiceActions | Where-Object { $_.Action -in @('Update', 'AdoptUpdate') }).Count
    $svcAdopt = @($Plan.ServiceActions | Where-Object { $_.Action -eq 'AdoptUpdate' }).Count
    $svcRetire = @($Plan.ServiceActions | Where-Object { $_.Action -eq 'Retire' }).Count
    $poolSkipped = [int](Get-ObjectPropertyValue -InputObject $Plan -PropertyName 'SkippedPoolCount' -Default 0)
    $svcSkippedNoPool = [int](Get-ObjectPropertyValue -InputObject $Plan -PropertyName 'SkippedNoPoolServiceCount' -Default 0)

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
    Write-Host "LB Pools (cmdb_ci_lb_pool)       : +$poolCreate créer | ~$poolUpdate MAJ (dont $poolAdopt adoptés) | -$poolRetire retirer | ignorés (sans parent/membre CMDB) : $poolSkipped"
    Write-Host "LB Services (cmdb_ci_lb_service) : +$svcCreate créer | ~$svcUpdate MAJ (dont $svcAdopt adoptés) | -$svcRetire retirer | ignorés sans pool : $svcSkippedNoPool"
    Write-Host "Relations (cmdb_rel_ci)          : +$($Plan.RelCreateActions.Count) créer | -$($Plan.RelDeleteActions.Count) supprimer"
    Write-Host "Avertissements                   : $($Plan.Warnings.Count)"
    Write-Host "=================================================================" -ForegroundColor Cyan

    foreach ($a in $Plan.PoolActions) {
        if ($a.Action -in @('Update', 'AdoptUpdate', 'Retire')) {
            Write-Host "  [POOL:$($a.Action.ToUpper())] $($a.Name) — $(Format-SnowActionDetails -Action $a)" -ForegroundColor DarkGray
        }
        else {
            Write-Host "  [POOL:$($a.Action.ToUpper())] $($a.Name) ($($a.Fields.Keys -join ', '))" -ForegroundColor DarkGray
        }
    }
    foreach ($a in $Plan.ServiceActions) {
        if ($a.Action -in @('Update', 'AdoptUpdate', 'Retire')) {
            Write-Host "  [SVC:$($a.Action.ToUpper())]  $($a.Name) — $(Format-SnowActionDetails -Action $a)" -ForegroundColor DarkGray
        }
        else {
            Write-Host "  [SVC:$($a.Action.ToUpper())]  $($a.Name) ($($a.Fields.Keys -join ', '))" -ForegroundColor DarkGray
        }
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

if ($MyInvocation.InvocationName -ne '.') {
    $warnings = [System.Collections.Generic.List[string]]::new()
    $outcomes = @()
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
            $outcomes = @(Invoke-SnowSyncPlan `
                -SnowSession $snowSession `
                -Plan $plan `
                -LbMethodConfig $lbMethodConfig `
                -Cmdlet $PSCmdlet `
                -WhatIfMode:$WhatIfPreference `
                -Force:$Force `
                -Warnings $warnings)
        }

        $applied = @($outcomes | Where-Object { $_.Status -eq 'Applied' }).Count
        $skipped = @($outcomes | Where-Object { $_.Status -eq 'Skipped' }).Count
        $whatIfC = @($outcomes | Where-Object { $_.Status -eq 'WhatIf' }).Count
        $failed = @($outcomes | Where-Object { $_.Status -eq 'Failed' }).Count

        Write-Host "`n==================== BILAN D'EXECUTION ====================" -ForegroundColor Cyan
        Write-Host "Appliqués : $applied | Ignorés : $skipped | WhatIf : $whatIfC | Erreurs : $failed | Warnings : $($warnings.Count)"
        Write-Host "Durée     : $([Math]::Round(((Get-Date) - $startedAt).TotalSeconds, 1)) s"
        Write-Host "===========================================================" -ForegroundColor Cyan

        if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
            $reportObj = [PSCustomObject]@{
                Timestamp    = (Get-Date).ToString('o')
                F5Fqdn       = $F5Fqdn
                F5HostCi     = $f5HostCi
                SnowInstance = $snowBaseUrl
                WhatIf       = [bool]$WhatIfPreference
                Partition    = @($Partition)
                Summary      = [PSCustomObject]@{
                    Applied  = $applied
                    Skipped  = $skipped
                    WhatIf   = $whatIfC
                    Failed   = $failed
                    Warnings = $warnings.Count
                }
                Outcomes     = @($outcomes)
                Warnings     = @($warnings)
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