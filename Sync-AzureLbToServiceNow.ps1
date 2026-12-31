#Requires -Version 7.0
<#
.SYNOPSIS
    Synchronise l'état des Azure Load Balancers (L4), Azure Application Gateways (L7) et leurs relations
    vers ServiceNow CMDB via le module partagé lib/SnowCmdbSync.psm1 (Table API + OAuth2 PKCE).

.DESCRIPTION
    Ce script découvre les Azure Load Balancers (Microsoft.Network/loadBalancers) et Azure Application
    Gateways (Microsoft.Network/applicationGateways) sur toutes les souscriptions accessibles (ou filtrées)
    via Az.Accounts et Az.ResourceGraph (avec complément best-effort Az.Network pour les VMSS Uniform).

    Il applique exactement les mêmes règles métier CMDB que Sync-F5ToServiceNow.ps1 :
      - Nommage : <lbName>/<ruleName> (cmdb_ci_lb_service) et <lbName>/<poolName> (cmdb_ci_lb_pool)
      - Unicité : correlation_id = azure:<lb_resource_id_lower>:rule|pool:<item_name_lower>
      - Parent CI (lookup par name uniquement) : cmdb_ci_cmp_resource -> cmdb_ci_cloud_load_balancer
        (aucune relation cmdb_rel_ci créée vers le LB parent ; si introuvable ou ambigu, warning + skip)
      - Membres de pools : IP directe -> cmdb_ci_ip_address -> hostname/FQDN sur cmdb_ci_server + cmdb_ci_cmp_resource
      - Relations : LB service --[Depends on::Used by]--> LB pool --[Depends on::Used by]--> Server/Cloud
      - Protection stricte des relations entrantes (ex: Business service -> LB service)
      - Statut basé uniquement sur operational_status (1=Operational, 2=Non-Operational, 6=Retired)
      - load_balancing_method : 'round-robin' pour Application Gateway ; laissé vide pour Azure LB L4
      - Confirmation interactive (Oui / Oui pour tout / Non / Non pour tout) et support -WhatIf / -ReportPath

.PARAMETER SnowInstance
    Nom court de l'instance ServiceNow (ex: mycompany), FQDN ou URL complète.

.PARAMETER SnowClientId
    Client ID OAuth2 (Public Client, flux Authorization Code + PKCE) configuré dans ServiceNow.

.PARAMETER RedirectUri
    URI de redirection OAuth2 enregistrée dans ServiceNow. Défaut : http://localhost:8400/callback

.PARAMETER SubscriptionId
    Filtre optionnel sur une ou plusieurs souscriptions Azure.

.PARAMETER ResourceGroupName
    Filtre optionnel sur un ou plusieurs groupes de ressources Azure.

.PARAMETER LoadBalancerName
    Filtre optionnel sur un ou plusieurs noms d'Azure Load Balancer ou Application Gateway.

.PARAMETER ResourceType
    Types de ressources Azure à synchroniser : LoadBalancer, ApplicationGateway. Défaut : les deux.

.PARAMETER TenantId
    Identifiant optionnel du tenant Entra ID pour Connect-AzAccount.

.PARAMETER UseDeviceAuthentication
    Utilise l'authentification par Device Code (Connect-AzAccount -UseDeviceAuthentication) lorsque la connexion Azure est requise.

.PARAMETER DiscoverySource
    Valeur optionnelle renseignée dans discovery_source des CIs créés/mis à jour. Omis par défaut afin d'éviter les boucles de mise à jour si l'ACL ou la liste sys_choice de ServiceNow bloque ce champ.

.PARAMETER ReportPath
    Chemin optionnel d'export du rapport d'exécution (HTML si .html/.htm, CSV si .csv, sinon JSON).
    Le rapport est généré même en mode -WhatIf.

.PARAMETER Force
    Exécute les modifications sans demander de confirmation interactive (ignoré si -WhatIf est actif).

.EXAMPLE
    .\Sync-AzureLbToServiceNow.ps1 -SnowInstance 'mycompany' -SnowClientId '<client-id>' -ReportPath '.\output\azure-report.html' -WhatIf

.EXAMPLE
    .\Sync-AzureLbToServiceNow.ps1 -SnowInstance 'mycompany' -SnowClientId '<client-id>' -SubscriptionId '<sub-id>' -ResourceType 'ApplicationGateway'
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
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
    [string[]]$SubscriptionId = @(),

    [Parameter(Mandatory = $false)]
    [string[]]$ResourceGroupName = @(),

    [Parameter(Mandatory = $false)]
    [string[]]$LoadBalancerName = @(),

    [Parameter(Mandatory = $false)]
    [ValidateSet('LoadBalancer', 'ApplicationGateway')]
    [string[]]$ResourceType = @('LoadBalancer', 'ApplicationGateway'),

    [Parameter(Mandatory = $false)]
    [string]$TenantId,

    [Parameter(Mandatory = $false)]
    [switch]$UseDeviceAuthentication,

    [Parameter(Mandatory = $false)]
    [string]$DiscoverySource = '',

    [Parameter(Mandatory = $false)]
    [string]$ReportPath,

    [Parameter(Mandatory = $false)]
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'lib\SnowCmdbSync.psm1') -Force

#region Helpers Azure

function Get-AzureResourceNameFromId {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$ResourceId = '',

        [Parameter(Mandatory = $false)]
        [string]$Segment = ''
    )

    if ([string]::IsNullOrWhiteSpace($ResourceId)) {
        return $null
    }

    $trimmed = $ResourceId.Trim().TrimEnd('/')
    if ([string]::IsNullOrWhiteSpace($Segment)) {
        $lastSlash = $trimmed.LastIndexOf('/')
        if ($lastSlash -ge 0) {
            return $trimmed.Substring($lastSlash + 1)
        }
        return $trimmed
    }

    $pattern = "/$([regex]::Escape($Segment))/([^/]+)"
    $segMatch = [regex]::Match($trimmed, $pattern, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if ($segMatch.Success) {
        return $segMatch.Groups[1].Value
    }

    return $null
}

function ConvertFrom-AzureCorrelationId {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$CorrelationId = ''
    )

    if ([string]::IsNullOrWhiteSpace($CorrelationId)) {
        return $null
    }

    $cidMatch = [regex]::Match(
        $CorrelationId.Trim(),
        '^(?i)azure:(?<lbId>/subscriptions/(?<subId>[^/]+)/resourcegroups/(?<rg>[^/]+)/providers/microsoft\.network/(?<provider>loadbalancers|applicationgateways)/(?<lbName>[^/:]+)):(?<itemType>rule|pool):(?<itemName>.+)$'
    )
    if (-not $cidMatch.Success) {
        return $null
    }

    $resType = if ($cidMatch.Groups['provider'].Value -ieq 'applicationgateways') {
        'ApplicationGateway'
    }
    else {
        'LoadBalancer'
    }

    return [PSCustomObject]@{
        LbResourceId      = $cidMatch.Groups['lbId'].Value.ToLowerInvariant()
        SubscriptionId    = $cidMatch.Groups['subId'].Value.ToLowerInvariant()
        ResourceGroupName = $cidMatch.Groups['rg'].Value.ToLowerInvariant()
        ResourceType      = $resType
        LbName            = $cidMatch.Groups['lbName'].Value
        ItemType          = $cidMatch.Groups['itemType'].Value.ToLowerInvariant()
        ItemName          = $cidMatch.Groups['itemName'].Value
    }
}

function Format-AzureCorrelationId {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$LbResourceId,

        [Parameter(Mandatory = $true)]
        [ValidateSet('rule', 'pool')]
        [string]$ItemType,

        [Parameter(Mandatory = $true)]
        [string]$ItemName
    )

    return "azure:$($LbResourceId.Trim().ToLowerInvariant()):${ItemType}:$($ItemName.Trim().ToLowerInvariant())"
}

function ConvertTo-AzureOperationalStatus {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('LoadBalancer', 'ApplicationGateway')]
        [string]$ResourceKind,

        [Parameter(Mandatory = $false)]
        [string]$ProvisioningState = '',

        [Parameter(Mandatory = $false)]
        [string]$OperationalState = ''
    )

    $provNorm = if ([string]::IsNullOrWhiteSpace($ProvisioningState)) { 'unknown' } else { $ProvisioningState.Trim() }
    $opNorm = if ([string]::IsNullOrWhiteSpace($OperationalState)) { '' } else { $OperationalState.Trim() }

    if ($ResourceKind -eq 'ApplicationGateway') {
        $summary = if ($opNorm) { "state=$opNorm; provisioning=$provNorm" } else { "provisioning=$provNorm" }
        $isOperational = if ($opNorm) {
            $opNorm -ieq 'Running'
        }
        else {
            $provNorm -ieq 'Succeeded'
        }

        return [PSCustomObject]@{
            OperationalStatus = if ($isOperational) { '1' } else { '2' }
            StatusLabel       = if ($isOperational) { 'Operational' } else { 'Non-Operational' }
            StatusSummary     = $summary
        }
    }

    $lbOperational = ($provNorm -ieq 'Succeeded')
    return [PSCustomObject]@{
        OperationalStatus = if ($lbOperational) { '1' } else { '2' }
        StatusLabel       = if ($lbOperational) { 'Operational' } else { 'Non-Operational' }
        StatusSummary     = "provisioning=$provNorm"
    }
}

function Resolve-AzureListenerHostName {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$SingleHostName = '',

        [Parameter(Mandatory = $false)]
        [string[]]$HostNames = @()
    )

    $candidates = [System.Collections.Generic.List[string]]::new()
    if (-not [string]::IsNullOrWhiteSpace($SingleHostName)) {
        $candidates.Add($SingleHostName.Trim())
    }
    foreach ($h in @($HostNames)) {
        if (-not [string]::IsNullOrWhiteSpace($h)) {
            $candidates.Add($h.Trim())
        }
    }

    foreach ($cand in $candidates) {
        if (-not $cand.Contains('*')) {
            return $cand
        }
    }

    return $null
}

function ConvertTo-KqlStringList {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Values
    )

    return (@($Values | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object {
                "'$($_.Trim().Replace("'", "''"))'"
            }) -join ', ')
}

function Test-AzureCiInScope {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Record,

        [Parameter(Mandatory = $false)]
        [string[]]$SubscriptionFilter = @(),

        [Parameter(Mandatory = $false)]
        [string[]]$ResourceGroupFilter = @(),

        [Parameter(Mandatory = $false)]
        [string[]]$LoadBalancerNameFilter = @(),

        [Parameter(Mandatory = $false)]
        [string[]]$ResourceTypeFilter = @('LoadBalancer', 'ApplicationGateway'),

        [Parameter(Mandatory = $false)]
        [System.Collections.Generic.HashSet[string]]$SkippedLbResourceIds = $null,

        [Parameter(Mandatory = $false)]
        [System.Collections.Generic.HashSet[string]]$MatchedLoadBalancerSysIds = $null
    )

    $cid = Get-SnowFieldValue -Record $Record -FieldName 'correlation_id'
    $parsed = ConvertFrom-AzureCorrelationId -CorrelationId $cid

    if ($null -eq $parsed) {
        # CI sans correlation_id azure: — ne jamais retirer un CI non-Azure ou adopté d'une source inconnue
        $lbSysId = Get-SnowFieldValue -Record $Record -FieldName 'load_balancer'
        if ($null -ne $MatchedLoadBalancerSysIds -and $lbSysId -and $MatchedLoadBalancerSysIds.Contains($lbSysId)) {
            return $false
        }
        return $false
    }

    # Protéger strictement tout LB ignoré (parent introuvable ou ambigu dans ServiceNow)
    if ($null -ne $SkippedLbResourceIds -and $SkippedLbResourceIds.Contains($parsed.LbResourceId)) {
        return $false
    }

    $cleanSubFilter = @($SubscriptionFilter | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })
    if ($cleanSubFilter.Count -gt 0 -and -not ($cleanSubFilter -contains $parsed.SubscriptionId)) {
        return $false
    }

    $cleanRgFilter = @($ResourceGroupFilter | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })
    if ($cleanRgFilter.Count -gt 0 -and -not ($cleanRgFilter -contains $parsed.ResourceGroupName)) {
        return $false
    }

    $cleanLbFilter = @($LoadBalancerNameFilter | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })
    if ($cleanLbFilter.Count -gt 0 -and -not ($cleanLbFilter -contains $parsed.LbName)) {
        return $false
    }

    $cleanTypeFilter = @($ResourceTypeFilter | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })
    if ($cleanTypeFilter.Count -gt 0 -and -not ($cleanTypeFilter -contains $parsed.ResourceType)) {
        return $false
    }

    return $true
}

#endregion

#region Authentification & Extraction Azure

function Test-AzureContextValid {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        $Context = $null,

        [Parameter(Mandatory = $false)]
        [string]$TenantId = '',

        [Parameter(Mandatory = $false)]
        [scriptblock]$TokenProbe = $null
    )

    $account = Get-ObjectPropertyValue -InputObject $Context -PropertyName 'Account'
    if ($null -eq $Context -or $null -eq $account) {
        return [PSCustomObject]@{
            NeedsLogin = $true
            Reason     = 'aucune session Azure active'
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($TenantId)) {
        $ctxTenant = Get-ObjectPropertyValue -InputObject $Context -PropertyName 'Tenant'
        $ctxTenantId = [string](Get-ObjectPropertyValue -InputObject $ctxTenant -PropertyName 'Id' -Default '')
        if ($ctxTenantId -ine $TenantId.Trim()) {
            return [PSCustomObject]@{
                NeedsLogin = $true
                Reason     = "changement vers le tenant '$($TenantId.Trim())'"
            }
        }
    }

    if ($null -ne $TokenProbe) {
        try {
            & $TokenProbe | Out-Null
        }
        catch {
            return [PSCustomObject]@{
                NeedsLogin = $true
                Reason     = 'session Azure expirée ou invalide'
            }
        }
    }

    return [PSCustomObject]@{
        NeedsLogin = $false
        Reason     = ''
    }
}

function Get-AzureConnectParameters {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$TenantId = '',

        [Parameter(Mandatory = $false)]
        [string[]]$SubscriptionId = @(),

        [Parameter(Mandatory = $false)]
        [switch]$UseDeviceAuthentication
    )

    $params = @{
        WhatIf      = $false
        Confirm     = $false
        ErrorAction = 'Stop'
    }

    if (-not [string]::IsNullOrWhiteSpace($TenantId)) {
        $params['Tenant'] = $TenantId.Trim()
    }

    $firstSub = @($SubscriptionId | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -First 1)
    if ($firstSub.Count -gt 0) {
        $params['Subscription'] = ([string]$firstSub[0]).Trim()
    }

    if ($UseDeviceAuthentication) {
        $params['UseDeviceAuthentication'] = $true
    }

    return $params
}

function Connect-AzureSession {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$TenantId,

        [Parameter(Mandatory = $false)]
        [string[]]$SubscriptionId = @(),

        [Parameter(Mandatory = $false)]
        [switch]$UseDeviceAuthentication
    )

    Import-Module Az.Accounts -ErrorAction Stop
    $ctx = Get-AzContext -ErrorAction SilentlyContinue

    $check = Test-AzureContextValid -Context $ctx -TenantId $TenantId -TokenProbe {
        Get-AzAccessToken -ResourceTypeName Arm -AsSecureString -WarningAction SilentlyContinue -ErrorAction Stop
    }

    if ($check.NeedsLogin) {
        $modeNote = if ($UseDeviceAuthentication) { ' (mode Device Code)' } else { '' }
        Write-Host "  -> Authentification Azure requise ($($check.Reason))$modeNote..." -ForegroundColor Yellow

        $loginParams = Get-AzureConnectParameters `
            -TenantId $TenantId `
            -SubscriptionId @($SubscriptionId) `
            -UseDeviceAuthentication:$UseDeviceAuthentication

        $prevLoginExp = $null
        $changedLoginExp = $false
        try {
            $cfg = Get-AzConfig -LoginExperienceV2 -ErrorAction SilentlyContinue
            $cfgVal = Get-ObjectPropertyValue -InputObject $cfg -PropertyName 'Value'
            $cfgValStr = if ($null -eq $cfgVal) { '' } else { ([string]$cfgVal).Trim() }
            if ($null -ne $cfg -and -not [string]::IsNullOrWhiteSpace($cfgValStr) -and $cfgValStr -ine 'Off' -and $cfgValStr -ine 'False') {
                $prevLoginExp = $cfgValStr
                Update-AzConfig -LoginExperienceV2 Off -Scope Process -WhatIf:$false -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
                $changedLoginExp = $true
            }
        }
        catch {
            Write-Verbose "Désactivation temporaire de LoginExperienceV2 ignorée : $($_.Exception.Message)"
        }

        try {
            Connect-AzAccount @loginParams | Out-Null
        }
        catch {
            throw "Échec de connexion Azure : $($_.Exception.Message). Si la fenêtre d'authentification ne s'ouvre pas, relancez avec -UseDeviceAuthentication."
        }
        finally {
            if ($changedLoginExp) {
                try {
                    Update-AzConfig -LoginExperienceV2 $prevLoginExp -Scope Process -WhatIf:$false -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
                }
                catch {
                    Write-Verbose "Restauration de LoginExperienceV2 ignorée : $($_.Exception.Message)"
                }
            }
        }

        $ctx = Get-AzContext -ErrorAction SilentlyContinue
    }

    $finalAccount = Get-ObjectPropertyValue -InputObject $ctx -PropertyName 'Account'
    if ($null -eq $ctx -or $null -eq $finalAccount) {
        throw "Connexion Azure annulée ou contexte introuvable après Connect-AzAccount. Relancez le script ou utilisez -UseDeviceAuthentication."
    }

    $finalTenant = Get-ObjectPropertyValue -InputObject $ctx -PropertyName 'Tenant'
    return [PSCustomObject]@{
        AccountId = [string](Get-ObjectPropertyValue -InputObject $finalAccount -PropertyName 'Id' -Default '')
        TenantId  = [string](Get-ObjectPropertyValue -InputObject $finalTenant -PropertyName 'Id' -Default '')
    }
}

function Invoke-AzureResourceGraphQuery {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Query,

        [Parameter(Mandatory = $false)]
        [string[]]$SubscriptionIds = @()
    )

    Import-Module Az.ResourceGraph -ErrorAction Stop
    $results = [System.Collections.Generic.List[object]]::new()
    $skipToken = $null

    $cleanSubs = @($SubscriptionIds | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })

    while ($true) {
        $params = @{
            Query = $Query
            First = 1000
        }
        if ($cleanSubs.Count -gt 0) {
            $params['Subscription'] = $cleanSubs
        }
        if (-not [string]::IsNullOrWhiteSpace($skipToken)) {
            $params['SkipToken'] = $skipToken
        }

        $resp = Search-AzGraph @params -ErrorAction Stop
        foreach ($row in @($resp.Data)) {
            if ($null -ne $row) {
                $results.Add($row)
            }
        }

        $skipToken = [string](Get-ObjectPropertyValue -InputObject $resp -PropertyName 'SkipToken' -Default '')
        if ([string]::IsNullOrWhiteSpace($skipToken)) {
            break
        }
    }

    return @($results)
}

function ConvertFrom-AzureLbData {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [array]$LoadBalancers = @(),

        [Parameter(Mandatory = $false)]
        [array]$ApplicationGateways = @(),

        [Parameter(Mandatory = $false)]
        [array]$PublicIpAddresses = @(),

        [Parameter(Mandatory = $false)]
        [array]$NetworkInterfaces = @(),

        [Parameter(Mandatory = $false)]
        [array]$VirtualMachines = @(),

        [Parameter(Mandatory = $false)]
        [array]$VirtualMachineScaleSets = @(),

        [Parameter(Mandatory = $false)]
        [hashtable]$VmssNicIpConfigs = @{},

        [Parameter(Mandatory = $false)]
        [System.Collections.Generic.List[string]]$Warnings
    )

    if ($null -eq $Warnings) {
        $Warnings = [System.Collections.Generic.List[string]]::new()
    }

    # Index Public IPs by lowercase resource ID
    $pipById = @{}
    foreach ($pip in $PublicIpAddresses) {
        if ($null -eq $pip) { continue }
        $pipId = [string](Get-ObjectPropertyValue -InputObject $pip -PropertyName 'id' -Default '')
        if ([string]::IsNullOrWhiteSpace($pipId)) { continue }
        $props = Get-ObjectPropertyValue -InputObject $pip -PropertyName 'properties'
        $dns = Get-ObjectPropertyValue -InputObject $props -PropertyName 'dnsSettings'
        $pipById[$pipId.ToLowerInvariant()] = [PSCustomObject]@{
            IpAddress = [string](Get-ObjectPropertyValue -InputObject $props -PropertyName 'ipAddress' -Default '')
            Fqdn      = [string](Get-ObjectPropertyValue -InputObject $dns -PropertyName 'fqdn' -Default '')
        }
    }

    # Index VMs by lowercase resource ID -> preferred hostname (osProfile.computerName else name)
    $vmNameById = @{}
    foreach ($vm in $VirtualMachines) {
        if ($null -eq $vm) { continue }
        $vmId = [string](Get-ObjectPropertyValue -InputObject $vm -PropertyName 'id' -Default '')
        if ([string]::IsNullOrWhiteSpace($vmId)) { continue }
        $vmName = [string](Get-ObjectPropertyValue -InputObject $vm -PropertyName 'name' -Default '')
        $props = Get-ObjectPropertyValue -InputObject $vm -PropertyName 'properties'
        $osProfile = Get-ObjectPropertyValue -InputObject $props -PropertyName 'osProfile'
        $compName = [string](Get-ObjectPropertyValue -InputObject $osProfile -PropertyName 'computerName' -Default '')
        $vmNameById[$vmId.ToLowerInvariant()] = if (-not [string]::IsNullOrWhiteSpace($compName)) { $compName.Trim() } else { $vmName.Trim() }
    }

    # Index VMSS by lowercase resource ID -> name
    $vmssNameById = @{}
    foreach ($vmss in $VirtualMachineScaleSets) {
        if ($null -eq $vmss) { continue }
        $vmssId = [string](Get-ObjectPropertyValue -InputObject $vmss -PropertyName 'id' -Default '')
        if ([string]::IsNullOrWhiteSpace($vmssId)) { continue }
        $vmssNameById[$vmssId.ToLowerInvariant()] = [string](Get-ObjectPropertyValue -InputObject $vmss -PropertyName 'name' -Default '')
    }

    # Index NIC IP configurations + reverse IP -> unique NodeName
    $ipConfigById = @{}
    $nodeNamesByIp = @{}
    foreach ($nic in $NetworkInterfaces) {
        if ($null -eq $nic) { continue }
        $props = Get-ObjectPropertyValue -InputObject $nic -PropertyName 'properties'
        $vmRef = Get-ObjectPropertyValue -InputObject $props -PropertyName 'virtualMachine'
        $vmId = [string](Get-ObjectPropertyValue -InputObject $vmRef -PropertyName 'id' -Default '')
        $peRef = Get-ObjectPropertyValue -InputObject $props -PropertyName 'privateEndpoint'
        $peId = [string](Get-ObjectPropertyValue -InputObject $peRef -PropertyName 'id' -Default '')
        $nicName = [string](Get-ObjectPropertyValue -InputObject $nic -PropertyName 'name' -Default '')

        $nodeName = ''
        if ($vmId) {
            $vmKey = $vmId.ToLowerInvariant()
            $nodeName = if ($vmNameById.ContainsKey($vmKey)) { $vmNameById[$vmKey] } else { Get-AzureResourceNameFromId -ResourceId $vmId }
        }
        elseif ($peId) {
            $nodeName = Get-AzureResourceNameFromId -ResourceId $peId
        }
        else {
            $nicId = [string](Get-ObjectPropertyValue -InputObject $nic -PropertyName 'id' -Default '')
            $vmssName = Get-AzureResourceNameFromId -ResourceId $nicId -Segment 'virtualMachineScaleSets'
            if ($vmssName) {
                $vmssMatch = $vmssNameById.Keys | Where-Object { $_ -like "*/virtualmachinescalesets/$($vmssName.ToLowerInvariant())" } | Select-Object -First 1
                $nodeName = if ($vmssMatch) { $vmssNameById[$vmssMatch] } else { $vmssName }
            }
            else {
                $nodeName = $nicName
            }
        }

        foreach ($ipc in @(Get-ObjectPropertyValue -InputObject $props -PropertyName 'ipConfigurations' -Default @())) {
            if ($null -eq $ipc) { continue }
            $ipcId = [string](Get-ObjectPropertyValue -InputObject $ipc -PropertyName 'id' -Default '')
            $ipcProps = Get-ObjectPropertyValue -InputObject $ipc -PropertyName 'properties'
            $privIp = [string](Get-ObjectPropertyValue -InputObject $ipcProps -PropertyName 'privateIPAddress' -Default '')
            if ($ipcId) {
                $ipConfigById[$ipcId.ToLowerInvariant()] = [PSCustomObject]@{
                    IpAddress = $privIp.Trim()
                    NodeName  = $nodeName.Trim()
                }
            }
            if (-not [string]::IsNullOrWhiteSpace($privIp) -and -not [string]::IsNullOrWhiteSpace($nodeName)) {
                $ipKey = $privIp.Trim().ToLowerInvariant()
                if (-not $nodeNamesByIp.ContainsKey($ipKey)) {
                    $nodeNamesByIp[$ipKey] = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                }
                [void]$nodeNamesByIp[$ipKey].Add($nodeName.Trim())
            }
        }
    }

    # Fusionner les éventuelles configurations NIC VMSS Uniform récupérées via Az.Network
    foreach ($k in $VmssNicIpConfigs.Keys) {
        $entry = $VmssNicIpConfigs[$k]
        $lk = ([string]$k).ToLowerInvariant()
        $ipConfigById[$lk] = $entry
        $eip = [string](Get-ObjectPropertyValue -InputObject $entry -PropertyName 'IpAddress' -Default '')
        $enode = [string](Get-ObjectPropertyValue -InputObject $entry -PropertyName 'NodeName' -Default '')
        if (-not [string]::IsNullOrWhiteSpace($eip) -and -not [string]::IsNullOrWhiteSpace($enode)) {
            $ipKey = $eip.Trim().ToLowerInvariant()
            if (-not $nodeNamesByIp.ContainsKey($ipKey)) {
                $nodeNamesByIp[$ipKey] = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            }
            [void]$nodeNamesByIp[$ipKey].Add($enode.Trim())
        }
    }

    $resolveFrontendIp = {
        param($FrontendProps)
        $priv = [string](Get-ObjectPropertyValue -InputObject $FrontendProps -PropertyName 'privateIPAddress' -Default '')
        if (-not [string]::IsNullOrWhiteSpace($priv)) {
            return $priv.Trim()
        }
        $pubRef = Get-ObjectPropertyValue -InputObject $FrontendProps -PropertyName 'publicIPAddress'
        $pubId = [string](Get-ObjectPropertyValue -InputObject $pubRef -PropertyName 'id' -Default '')
        if ($pubId -and $pipById.ContainsKey($pubId.ToLowerInvariant())) {
            return $pipById[$pubId.ToLowerInvariant()].IpAddress
        }
        return ''
    }

    $resolveBackendIpConfigMember = {
        param([string]$IpcId)
        $idLower = $IpcId.ToLowerInvariant()
        if ($ipConfigById.ContainsKey($idLower)) {
            $info = $ipConfigById[$idLower]
            $displayName = if ($info.NodeName) { $info.NodeName } elseif ($info.IpAddress) { $info.IpAddress } else { Get-AzureResourceNameFromId -ResourceId $IpcId }
            return [PSCustomObject]@{
                Name      = $displayName
                IpAddress = [string]$info.IpAddress
                NodeName  = [string]$info.NodeName
            }
        }

        $vmssName = Get-AzureResourceNameFromId -ResourceId $IpcId -Segment 'virtualMachineScaleSets'
        if ($vmssName) {
            return [PSCustomObject]@{
                Name      = $vmssName
                IpAddress = ''
                NodeName  = $vmssName
            }
        }

        $fallbackName = Get-AzureResourceNameFromId -ResourceId $IpcId
        return [PSCustomObject]@{
            Name      = $fallbackName
            IpAddress = ''
            NodeName  = ''
        }
    }

    $lbList = [System.Collections.Generic.List[object]]::new()
    $parsedPools = [System.Collections.Generic.List[object]]::new()
    $parsedServices = [System.Collections.Generic.List[object]]::new()
    $skippedRedirectCount = 0

    # --- 1. Azure Load Balancers (L4) ---
    foreach ($lb in $LoadBalancers) {
        if ($null -eq $lb) { continue }
        $lbId = [string](Get-ObjectPropertyValue -InputObject $lb -PropertyName 'id' -Default '')
        if ([string]::IsNullOrWhiteSpace($lbId)) { continue }
        $lbName = [string](Get-ObjectPropertyValue -InputObject $lb -PropertyName 'name' -Default '')
        $lbRg = [string](Get-ObjectPropertyValue -InputObject $lb -PropertyName 'resourceGroup' -Default '')
        if ([string]::IsNullOrWhiteSpace($lbRg)) { $lbRg = Get-AzureResourceNameFromId -ResourceId $lbId -Segment 'resourceGroups' }
        $lbSub = [string](Get-ObjectPropertyValue -InputObject $lb -PropertyName 'subscriptionId' -Default '')
        if ([string]::IsNullOrWhiteSpace($lbSub)) { $lbSub = Get-AzureResourceNameFromId -ResourceId $lbId -Segment 'subscriptions' }
        $props = Get-ObjectPropertyValue -InputObject $lb -PropertyName 'properties'
        $provState = [string](Get-ObjectPropertyValue -InputObject $props -PropertyName 'provisioningState' -Default '')
        $lbStatus = ConvertTo-AzureOperationalStatus -ResourceKind 'LoadBalancer' -ProvisioningState $provState

        $lbList.Add([PSCustomObject]@{
                ResourceId     = $lbId.ToLowerInvariant()
                Name           = $lbName
                ResourceGroup  = $lbRg
                SubscriptionId = $lbSub
                ResourceType   = 'LoadBalancer'
                Status         = $lbStatus
            })

        # Frontend IPs
        $feById = @{}
        foreach ($fe in @(Get-ObjectPropertyValue -InputObject $props -PropertyName 'frontendIPConfigurations' -Default @())) {
            if ($null -eq $fe) { continue }
            $feId = [string](Get-ObjectPropertyValue -InputObject $fe -PropertyName 'id' -Default '')
            if ($feId) {
                $feById[$feId.ToLowerInvariant()] = & $resolveFrontendIp (Get-ObjectPropertyValue -InputObject $fe -PropertyName 'properties')
            }
        }

        # Map poolId -> loadDistribution & backendPort values from loadBalancingRules
        $lbDistByPoolId = @{}
        $lbBackendPortsByPoolKey = @{}
        $poolIdToKey = @{}
        $poolDisplayMap = @{}
        $rawPools = @(Get-ObjectPropertyValue -InputObject $props -PropertyName 'backendAddressPools' -Default @())
        foreach ($rp in $rawPools) {
            if ($null -eq $rp) { continue }
            $poolResId = [string](Get-ObjectPropertyValue -InputObject $rp -PropertyName 'id' -Default '')
            $pName = [string](Get-ObjectPropertyValue -InputObject $rp -PropertyName 'name' -Default '')
            if (-not $pName) { continue }
            $pKey = Format-AzureCorrelationId -LbResourceId $lbId -ItemType 'pool' -ItemName $pName
            if ($poolResId) { $poolIdToKey[$poolResId.ToLowerInvariant()] = $pKey }
            $poolDisplayMap[$pKey] = "$lbName/$pName"
        }

        $lbRules = @(Get-ObjectPropertyValue -InputObject $props -PropertyName 'loadBalancingRules' -Default @())
        foreach ($rule in $lbRules) {
            if ($null -eq $rule) { continue }
            $rProps = Get-ObjectPropertyValue -InputObject $rule -PropertyName 'properties'
            $rName = [string](Get-ObjectPropertyValue -InputObject $rule -PropertyName 'name' -Default '')
            if (-not $rName) { continue }

            $dist = [string](Get-ObjectPropertyValue -InputObject $rProps -PropertyName 'loadDistribution' -Default '')
            $feRef = Get-ObjectPropertyValue -InputObject $rProps -PropertyName 'frontendIPConfiguration'
            $feId = [string](Get-ObjectPropertyValue -InputObject $feRef -PropertyName 'id' -Default '')
            $feIp = if ($feId -and $feById.ContainsKey($feId.ToLowerInvariant())) { $feById[$feId.ToLowerInvariant()] } else { '' }

            $proto = [string](Get-ObjectPropertyValue -InputObject $rProps -PropertyName 'protocol' -Default 'Tcp')
            $fePortRaw = Get-ObjectPropertyValue -InputObject $rProps -PropertyName 'frontendPort'
            $bePortRaw = Get-ObjectPropertyValue -InputObject $rProps -PropertyName 'backendPort'
            $isHaPorts = ($proto -ieq 'All') -or ($null -ne $fePortRaw -and [string]$fePortRaw -eq '0')
            $portStr = if ($isHaPorts -or $null -eq $fePortRaw) { '' } else { [string]$fePortRaw }
            $bePortStr = if ($isHaPorts -or $null -eq $bePortRaw -or [string]$bePortRaw -eq '0') { '' } else { ([string]$bePortRaw).Trim() }
            $protoLower = $proto.Trim().ToLowerInvariant()

            $rulePoolKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            $singlePoolRef = Get-ObjectPropertyValue -InputObject $rProps -PropertyName 'backendAddressPool'
            $poolRefs = @()
            if ($null -ne $singlePoolRef) { $poolRefs += $singlePoolRef }
            foreach ($mp in @(Get-ObjectPropertyValue -InputObject $rProps -PropertyName 'backendAddressPools' -Default @())) {
                if ($null -ne $mp) { $poolRefs += $mp }
            }

            foreach ($pr in $poolRefs) {
                $prId = [string](Get-ObjectPropertyValue -InputObject $pr -PropertyName 'id' -Default '')
                if ([string]::IsNullOrWhiteSpace($prId)) { continue }
                $prIdLower = $prId.ToLowerInvariant()
                $pk = if ($poolIdToKey.ContainsKey($prIdLower)) {
                    $poolIdToKey[$prIdLower]
                }
                else {
                    Format-AzureCorrelationId -LbResourceId $lbId -ItemType 'pool' -ItemName (Get-AzureResourceNameFromId -ResourceId $prId)
                }
                [void]$rulePoolKeys.Add($pk)
                if (-not [string]::IsNullOrWhiteSpace($dist)) {
                    if (-not $lbDistByPoolId.ContainsKey($pk)) {
                        $lbDistByPoolId[$pk] = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                    }
                    [void]$lbDistByPoolId[$pk].Add($dist.Trim())
                }
                if (-not [string]::IsNullOrWhiteSpace($bePortStr)) {
                    if (-not $lbBackendPortsByPoolKey.ContainsKey($pk)) {
                        $lbBackendPortsByPoolKey[$pk] = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                    }
                    [void]$lbBackendPortsByPoolKey[$pk].Add($bePortStr)
                }
            }

            $inputUrl = Format-SnowInputUrl -IpAddress $feIp -Port $portStr -IpProtocol $protoLower
            $statusSummary = if ($isHaPorts) { "$($lbStatus.StatusSummary); haPorts=true" } else { $lbStatus.StatusSummary }

            $parsedServices.Add([PSCustomObject]@{
                    Key               = Format-AzureCorrelationId -LbResourceId $lbId -ItemType 'rule' -ItemName $rName
                    LbResourceId      = $lbId.ToLowerInvariant()
                    LbName            = $lbName
                    ResourceType      = 'LoadBalancer'
                    Name              = "$lbName/$rName"
                    ShortName         = $rName
                    CorrelationId     = Format-AzureCorrelationId -LbResourceId $lbId -ItemType 'rule' -ItemName $rName
                    IpAddress         = $feIp
                    Port              = $portStr
                    InputUrl          = [string]$inputUrl
                    OperationalStatus = $lbStatus.OperationalStatus
                    StatusSummary     = $statusSummary
                    Description       = "Azure LB L4 ($lbRg)"
                    PoolKeys          = @($rulePoolKeys | Sort-Object)
                    PoolDisplayMap    = $poolDisplayMap
                })
        }

        # Pools (tous, y compris orphelins)
        foreach ($rp in $rawPools) {
            if ($null -eq $rp) { continue }
            $pName = [string](Get-ObjectPropertyValue -InputObject $rp -PropertyName 'name' -Default '')
            if (-not $pName) { continue }
            $pKey = Format-AzureCorrelationId -LbResourceId $lbId -ItemType 'pool' -ItemName $pName
            $pProps = Get-ObjectPropertyValue -InputObject $rp -PropertyName 'properties'
            $poolPorts = @(if ($lbBackendPortsByPoolKey.ContainsKey($pKey)) { $lbBackendPortsByPoolKey[$pKey] | Sort-Object })
            $poolSinglePort = if ($poolPorts.Count -eq 1) { $poolPorts[0] } else { '' }

            $members = [System.Collections.Generic.List[object]]::new()
            $seenMemberKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

            foreach ($bip in @(Get-ObjectPropertyValue -InputObject $pProps -PropertyName 'backendIPConfigurations' -Default @())) {
                $bipId = [string](Get-ObjectPropertyValue -InputObject $bip -PropertyName 'id' -Default '')
                if ([string]::IsNullOrWhiteSpace($bipId)) { continue }
                $rawM = & $resolveBackendIpConfigMember $bipId
                $m = [PSCustomObject]@{
                    Name      = $rawM.Name
                    IpAddress = $rawM.IpAddress
                    NodeName  = $rawM.NodeName
                    Port      = $poolSinglePort
                    Ports     = $poolPorts
                }
                $mk = "$($m.IpAddress)|$($m.NodeName)|$($m.Name)"
                if ($seenMemberKeys.Add($mk)) { $members.Add($m) }
            }

            foreach ($ba in @(Get-ObjectPropertyValue -InputObject $pProps -PropertyName 'loadBalancerBackendAddresses' -Default @())) {
                if ($null -eq $ba) { continue }
                $baName = [string](Get-ObjectPropertyValue -InputObject $ba -PropertyName 'name' -Default '')
                $baProps = Get-ObjectPropertyValue -InputObject $ba -PropertyName 'properties'
                $baIp = [string](Get-ObjectPropertyValue -InputObject $baProps -PropertyName 'ipAddress' -Default '')
                $nodeName = ''
                if (-not [string]::IsNullOrWhiteSpace($baIp)) {
                    $ipKey = $baIp.Trim().ToLowerInvariant()
                    if ($nodeNamesByIp.ContainsKey($ipKey) -and $nodeNamesByIp[$ipKey].Count -eq 1) {
                        $nodeName = @($nodeNamesByIp[$ipKey])[0]
                    }
                }
                if ([string]::IsNullOrWhiteSpace($nodeName) -and -not [string]::IsNullOrWhiteSpace($baName) -and -not (Test-IsIpAddress -Value $baName)) {
                    $nodeName = $baName.Trim()
                }
                $displayName = if ($baName) { $baName } elseif ($baIp) { $baIp } else { $nodeName }
                if (-not [string]::IsNullOrWhiteSpace($baIp) -or -not [string]::IsNullOrWhiteSpace($nodeName)) {
                    $m = [PSCustomObject]@{
                        Name      = $displayName
                        IpAddress = $baIp.Trim()
                        NodeName  = $nodeName
                        Port      = $poolSinglePort
                        Ports     = $poolPorts
                    }
                    $mk = "$($m.IpAddress)|$($m.NodeName)|$($m.Name)"
                    if ($seenMemberKeys.Add($mk)) { $members.Add($m) }
                }
            }

            $distSummary = if ($lbDistByPoolId.ContainsKey($pKey)) {
                "loadDistribution=$((@($lbDistByPoolId[$pKey] | Sort-Object)) -join ',')"
            }
            else {
                ''
            }
            $poolStatusSummary = if ($distSummary) { "$($lbStatus.StatusSummary); $distSummary" } else { $lbStatus.StatusSummary }

            $parsedPools.Add([PSCustomObject]@{
                    Key               = $pKey
                    DisplayName       = "$lbName/$pName"
                    LbResourceId      = $lbId.ToLowerInvariant()
                    LbName            = $lbName
                    ResourceType      = 'LoadBalancer'
                    Name              = "$lbName/$pName"
                    ShortName         = $pName
                    CorrelationId     = $pKey
                    OperationalStatus = $lbStatus.OperationalStatus
                    StatusSummary     = $poolStatusSummary
                    Description       = "Azure LB L4 Pool ($lbRg)"
                    LoadBalancingMode = ''
                    Members           = @($members)
                })
        }
    }

    # --- 2. Azure Application Gateways (L7) ---
    foreach ($agw in $ApplicationGateways) {
        if ($null -eq $agw) { continue }
        $agwId = [string](Get-ObjectPropertyValue -InputObject $agw -PropertyName 'id' -Default '')
        if ([string]::IsNullOrWhiteSpace($agwId)) { continue }
        $agwName = [string](Get-ObjectPropertyValue -InputObject $agw -PropertyName 'name' -Default '')
        $agwRg = [string](Get-ObjectPropertyValue -InputObject $agw -PropertyName 'resourceGroup' -Default '')
        if ([string]::IsNullOrWhiteSpace($agwRg)) { $agwRg = Get-AzureResourceNameFromId -ResourceId $agwId -Segment 'resourceGroups' }
        $agwSub = [string](Get-ObjectPropertyValue -InputObject $agw -PropertyName 'subscriptionId' -Default '')
        if ([string]::IsNullOrWhiteSpace($agwSub)) { $agwSub = Get-AzureResourceNameFromId -ResourceId $agwId -Segment 'subscriptions' }
        $props = Get-ObjectPropertyValue -InputObject $agw -PropertyName 'properties'
        $provState = [string](Get-ObjectPropertyValue -InputObject $props -PropertyName 'provisioningState' -Default '')
        $opState = [string](Get-ObjectPropertyValue -InputObject $props -PropertyName 'operationalState' -Default '')
        $agwStatus = ConvertTo-AzureOperationalStatus -ResourceKind 'ApplicationGateway' -ProvisioningState $provState -OperationalState $opState

        $lbList.Add([PSCustomObject]@{
                ResourceId     = $agwId.ToLowerInvariant()
                Name           = $agwName
                ResourceGroup  = $agwRg
                SubscriptionId = $agwSub
                ResourceType   = 'ApplicationGateway'
                Status         = $agwStatus
            })

        $feById = @{}
        foreach ($fe in @(Get-ObjectPropertyValue -InputObject $props -PropertyName 'frontendIPConfigurations' -Default @())) {
            if ($null -eq $fe) { continue }
            $feId = [string](Get-ObjectPropertyValue -InputObject $fe -PropertyName 'id' -Default '')
            if ($feId) {
                $feById[$feId.ToLowerInvariant()] = & $resolveFrontendIp (Get-ObjectPropertyValue -InputObject $fe -PropertyName 'properties')
            }
        }

        $portById = @{}
        foreach ($fp in @(Get-ObjectPropertyValue -InputObject $props -PropertyName 'frontendPorts' -Default @())) {
            if ($null -eq $fp) { continue }
            $fpId = [string](Get-ObjectPropertyValue -InputObject $fp -PropertyName 'id' -Default '')
            $fpProps = Get-ObjectPropertyValue -InputObject $fp -PropertyName 'properties'
            $fpVal = Get-ObjectPropertyValue -InputObject $fpProps -PropertyName 'port'
            if ($fpId -and $null -ne $fpVal) {
                $portById[$fpId.ToLowerInvariant()] = [string]$fpVal
            }
        }

        $listenerById = @{}
        foreach ($lst in @(Get-ObjectPropertyValue -InputObject $props -PropertyName 'httpListeners' -Default @())) {
            if ($null -eq $lst) { continue }
            $lId = [string](Get-ObjectPropertyValue -InputObject $lst -PropertyName 'id' -Default '')
            if ($lId) {
                $listenerById[$lId.ToLowerInvariant()] = Get-ObjectPropertyValue -InputObject $lst -PropertyName 'properties'
            }
        }

        $urlPathMapById = @{}
        foreach ($upm in @(Get-ObjectPropertyValue -InputObject $props -PropertyName 'urlPathMaps' -Default @())) {
            if ($null -eq $upm) { continue }
            $upmId = [string](Get-ObjectPropertyValue -InputObject $upm -PropertyName 'id' -Default '')
            if ($upmId) {
                $urlPathMapById[$upmId.ToLowerInvariant()] = Get-ObjectPropertyValue -InputObject $upm -PropertyName 'properties'
            }
        }

        $backendSettingPortById = @{}
        foreach ($bsCollName in @('backendHttpSettingsCollection', 'backendSettingsCollection')) {
            foreach ($bs in @(Get-ObjectPropertyValue -InputObject $props -PropertyName $bsCollName -Default @())) {
                if ($null -eq $bs) { continue }
                $bsId = [string](Get-ObjectPropertyValue -InputObject $bs -PropertyName 'id' -Default '')
                $bsProps = Get-ObjectPropertyValue -InputObject $bs -PropertyName 'properties'
                $bsPortRaw = Get-ObjectPropertyValue -InputObject $bsProps -PropertyName 'port'
                $bsPortStr = if ($null -eq $bsPortRaw) { '' } else { ([string]$bsPortRaw).Trim() }
                if ($bsId -and -not [string]::IsNullOrWhiteSpace($bsPortStr) -and $bsPortStr -ne '0') {
                    $backendSettingPortById[$bsId.ToLowerInvariant()] = $bsPortStr
                }
            }
        }

        $poolIdToKey = @{}
        $poolDisplayMap = @{}
        $agwBackendPortsByPoolKey = @{}
        $rawPools = @(Get-ObjectPropertyValue -InputObject $props -PropertyName 'backendAddressPools' -Default @())
        foreach ($rp in $rawPools) {
            if ($null -eq $rp) { continue }
            $poolResId = [string](Get-ObjectPropertyValue -InputObject $rp -PropertyName 'id' -Default '')
            $pName = [string](Get-ObjectPropertyValue -InputObject $rp -PropertyName 'name' -Default '')
            if (-not $pName) { continue }
            $pKey = Format-AzureCorrelationId -LbResourceId $agwId -ItemType 'pool' -ItemName $pName
            if ($poolResId) { $poolIdToKey[$poolResId.ToLowerInvariant()] = $pKey }
            $poolDisplayMap[$pKey] = "$agwName/$pName"
        }

        $addAgwPoolPort = {
            param([string]$PoolKey, [string]$SettingId)
            if ([string]::IsNullOrWhiteSpace($PoolKey) -or [string]::IsNullOrWhiteSpace($SettingId)) { return }
            $sidLower = $SettingId.ToLowerInvariant()
            if (-not $backendSettingPortById.ContainsKey($sidLower)) { return }
            if (-not $agwBackendPortsByPoolKey.ContainsKey($PoolKey)) {
                $agwBackendPortsByPoolKey[$PoolKey] = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            }
            [void]$agwBackendPortsByPoolKey[$PoolKey].Add($backendSettingPortById[$sidLower])
        }

        $routingRules = @(Get-ObjectPropertyValue -InputObject $props -PropertyName 'requestRoutingRules' -Default @())
        foreach ($rule in $routingRules) {
            if ($null -eq $rule) { continue }
            $rName = [string](Get-ObjectPropertyValue -InputObject $rule -PropertyName 'name' -Default '')
            if (-not $rName) { continue }
            $rProps = Get-ObjectPropertyValue -InputObject $rule -PropertyName 'properties'

            # Exclure les règles de pure redirection HTTP -> HTTPS
            $redirectRef = Get-ObjectPropertyValue -InputObject $rProps -PropertyName 'redirectConfiguration'
            if ($null -ne $redirectRef -and -not [string]::IsNullOrWhiteSpace([string](Get-ObjectPropertyValue -InputObject $redirectRef -PropertyName 'id' -Default ''))) {
                $skippedRedirectCount++
                continue
            }

            $ruleType = [string](Get-ObjectPropertyValue -InputObject $rProps -PropertyName 'ruleType' -Default 'Basic')
            $upmRef = Get-ObjectPropertyValue -InputObject $rProps -PropertyName 'urlPathMap'
            $upmId = [string](Get-ObjectPropertyValue -InputObject $upmRef -PropertyName 'id' -Default '')

            $rulePoolKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            if ($ruleType -ieq 'PathBasedRouting' -or -not [string]::IsNullOrWhiteSpace($upmId)) {
                $upmProps = if ($upmId -and $urlPathMapById.ContainsKey($upmId.ToLowerInvariant())) { $urlPathMapById[$upmId.ToLowerInvariant()] } else { $null }
                if ($null -ne $upmProps) {
                    $defRedirect = Get-ObjectPropertyValue -InputObject $upmProps -PropertyName 'defaultRedirectConfiguration'
                    $defPoolRef = Get-ObjectPropertyValue -InputObject $upmProps -PropertyName 'defaultBackendAddressPool'
                    $defPoolId = [string](Get-ObjectPropertyValue -InputObject $defPoolRef -PropertyName 'id' -Default '')
                    if ($null -eq $defRedirect -and $defPoolId) {
                        $pk = if ($poolIdToKey.ContainsKey($defPoolId.ToLowerInvariant())) { $poolIdToKey[$defPoolId.ToLowerInvariant()] } else { Format-AzureCorrelationId -LbResourceId $agwId -ItemType 'pool' -ItemName (Get-AzureResourceNameFromId -ResourceId $defPoolId) }
                        [void]$rulePoolKeys.Add($pk)
                        $defBsRef = Get-ObjectPropertyValue -InputObject $upmProps -PropertyName 'defaultBackendHttpSettings'
                        if ($null -eq $defBsRef) { $defBsRef = Get-ObjectPropertyValue -InputObject $upmProps -PropertyName 'defaultBackendSettings' }
                        & $addAgwPoolPort $pk ([string](Get-ObjectPropertyValue -InputObject $defBsRef -PropertyName 'id' -Default ''))
                    }

                    foreach ($pathRule in @(Get-ObjectPropertyValue -InputObject $upmProps -PropertyName 'pathRules' -Default @())) {
                        if ($null -eq $pathRule) { continue }
                        $prProps = Get-ObjectPropertyValue -InputObject $pathRule -PropertyName 'properties'
                        if ($null -ne (Get-ObjectPropertyValue -InputObject $prProps -PropertyName 'redirectConfiguration')) {
                            continue
                        }
                        $prPoolRef = Get-ObjectPropertyValue -InputObject $prProps -PropertyName 'backendAddressPool'
                        $prPoolId = [string](Get-ObjectPropertyValue -InputObject $prPoolRef -PropertyName 'id' -Default '')
                        if ($prPoolId) {
                            $pk = if ($poolIdToKey.ContainsKey($prPoolId.ToLowerInvariant())) { $poolIdToKey[$prPoolId.ToLowerInvariant()] } else { Format-AzureCorrelationId -LbResourceId $agwId -ItemType 'pool' -ItemName (Get-AzureResourceNameFromId -ResourceId $prPoolId) }
                            [void]$rulePoolKeys.Add($pk)
                            $prBsRef = Get-ObjectPropertyValue -InputObject $prProps -PropertyName 'backendHttpSettings'
                            if ($null -eq $prBsRef) { $prBsRef = Get-ObjectPropertyValue -InputObject $prProps -PropertyName 'backendSettings' }
                            & $addAgwPoolPort $pk ([string](Get-ObjectPropertyValue -InputObject $prBsRef -PropertyName 'id' -Default ''))
                        }
                    }
                }

                if ($rulePoolKeys.Count -eq 0) {
                    $skippedRedirectCount++
                    continue
                }
            }
            else {
                $bapRef = Get-ObjectPropertyValue -InputObject $rProps -PropertyName 'backendAddressPool'
                $bapId = [string](Get-ObjectPropertyValue -InputObject $bapRef -PropertyName 'id' -Default '')
                if ($bapId) {
                    $pk = if ($poolIdToKey.ContainsKey($bapId.ToLowerInvariant())) { $poolIdToKey[$bapId.ToLowerInvariant()] } else { Format-AzureCorrelationId -LbResourceId $agwId -ItemType 'pool' -ItemName (Get-AzureResourceNameFromId -ResourceId $bapId) }
                    [void]$rulePoolKeys.Add($pk)
                    $bsRef = Get-ObjectPropertyValue -InputObject $rProps -PropertyName 'backendHttpSettings'
                    if ($null -eq $bsRef) { $bsRef = Get-ObjectPropertyValue -InputObject $rProps -PropertyName 'backendSettings' }
                    & $addAgwPoolPort $pk ([string](Get-ObjectPropertyValue -InputObject $bsRef -PropertyName 'id' -Default ''))
                }
            }

            $lstRef = Get-ObjectPropertyValue -InputObject $rProps -PropertyName 'httpListener'
            $lstId = [string](Get-ObjectPropertyValue -InputObject $lstRef -PropertyName 'id' -Default '')
            $lstProps = if ($lstId -and $listenerById.ContainsKey($lstId.ToLowerInvariant())) { $listenerById[$lstId.ToLowerInvariant()] } else { $null }

            $feIp = ''
            $fePort = ''
            $isHttps = $false
            $hostName = $null
            if ($null -ne $lstProps) {
                $lFeRef = Get-ObjectPropertyValue -InputObject $lstProps -PropertyName 'frontendIPConfiguration'
                $lFeId = [string](Get-ObjectPropertyValue -InputObject $lFeRef -PropertyName 'id' -Default '')
                if ($lFeId -and $feById.ContainsKey($lFeId.ToLowerInvariant())) {
                    $feIp = $feById[$lFeId.ToLowerInvariant()]
                }
                $lPortRef = Get-ObjectPropertyValue -InputObject $lstProps -PropertyName 'frontendPort'
                $lPortId = [string](Get-ObjectPropertyValue -InputObject $lPortRef -PropertyName 'id' -Default '')
                if ($lPortId -and $portById.ContainsKey($lPortId.ToLowerInvariant())) {
                    $fePort = $portById[$lPortId.ToLowerInvariant()]
                }
                $lProto = [string](Get-ObjectPropertyValue -InputObject $lstProps -PropertyName 'protocol' -Default 'Http')
                $isHttps = ($lProto -ieq 'Https')
                $singleHost = [string](Get-ObjectPropertyValue -InputObject $lstProps -PropertyName 'hostName' -Default '')
                $multiHosts = @(Get-ObjectPropertyValue -InputObject $lstProps -PropertyName 'hostNames' -Default @() | ForEach-Object { [string]$_ })
                $hostName = Resolve-AzureListenerHostName -SingleHostName $singleHost -HostNames $multiHosts
            }

            $inputUrl = Format-SnowInputUrl -HostName ([string]$hostName) -IpAddress $feIp -Port $fePort -HasClientSsl:$isHttps -HasHttpProfile:$true

            $parsedServices.Add([PSCustomObject]@{
                    Key               = Format-AzureCorrelationId -LbResourceId $agwId -ItemType 'rule' -ItemName $rName
                    LbResourceId      = $agwId.ToLowerInvariant()
                    LbName            = $agwName
                    ResourceType      = 'ApplicationGateway'
                    Name              = "$agwName/$rName"
                    ShortName         = $rName
                    CorrelationId     = Format-AzureCorrelationId -LbResourceId $agwId -ItemType 'rule' -ItemName $rName
                    IpAddress         = $feIp
                    Port              = $fePort
                    InputUrl          = [string]$inputUrl
                    OperationalStatus = $agwStatus.OperationalStatus
                    StatusSummary     = $agwStatus.StatusSummary
                    Description       = "Azure App Gateway ($agwRg)"
                    PoolKeys          = @($rulePoolKeys | Sort-Object)
                    PoolDisplayMap    = $poolDisplayMap
                })
        }

        foreach ($rp in $rawPools) {
            if ($null -eq $rp) { continue }
            $pName = [string](Get-ObjectPropertyValue -InputObject $rp -PropertyName 'name' -Default '')
            if (-not $pName) { continue }
            $pKey = Format-AzureCorrelationId -LbResourceId $agwId -ItemType 'pool' -ItemName $pName
            $poolPorts = @(if ($agwBackendPortsByPoolKey.ContainsKey($pKey)) { $agwBackendPortsByPoolKey[$pKey] | Sort-Object })
            $poolSinglePort = if ($poolPorts.Count -eq 1) { $poolPorts[0] } else { '' }

            $pProps = Get-ObjectPropertyValue -InputObject $rp -PropertyName 'properties'
            $members = [System.Collections.Generic.List[object]]::new()
            $seenMemberKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

            foreach ($bip in @(Get-ObjectPropertyValue -InputObject $pProps -PropertyName 'backendIPConfigurations' -Default @())) {
                $bipId = [string](Get-ObjectPropertyValue -InputObject $bip -PropertyName 'id' -Default '')
                if ([string]::IsNullOrWhiteSpace($bipId)) { continue }
                $rawM = & $resolveBackendIpConfigMember $bipId
                $m = [PSCustomObject]@{
                    Name      = $rawM.Name
                    IpAddress = $rawM.IpAddress
                    NodeName  = $rawM.NodeName
                    Port      = $poolSinglePort
                    Ports     = $poolPorts
                }
                $mk = "$($m.IpAddress)|$($m.NodeName)|$($m.Name)"
                if ($seenMemberKeys.Add($mk)) { $members.Add($m) }
            }

            foreach ($ba in @(Get-ObjectPropertyValue -InputObject $pProps -PropertyName 'backendAddresses' -Default @())) {
                if ($null -eq $ba) { continue }
                $baIp = [string](Get-ObjectPropertyValue -InputObject $ba -PropertyName 'ipAddress' -Default '')
                $baFqdn = [string](Get-ObjectPropertyValue -InputObject $ba -PropertyName 'fqdn' -Default '')
                if ([string]::IsNullOrWhiteSpace($baIp) -and [string]::IsNullOrWhiteSpace($baFqdn)) { continue }
                $nodeName = if (-not [string]::IsNullOrWhiteSpace($baFqdn)) {
                    $baFqdn.Trim()
                }
                elseif ($baIp) {
                    $ipKey = $baIp.Trim().ToLowerInvariant()
                    if ($nodeNamesByIp.ContainsKey($ipKey) -and $nodeNamesByIp[$ipKey].Count -eq 1) {
                        @($nodeNamesByIp[$ipKey])[0]
                    }
                    else {
                        ''
                    }
                }
                else {
                    ''
                }
                $displayName = if ($baFqdn) { $baFqdn.Trim() } else { $baIp.Trim() }
                $m = [PSCustomObject]@{
                    Name      = $displayName
                    IpAddress = $baIp.Trim()
                    NodeName  = $nodeName
                    Port      = $poolSinglePort
                    Ports     = $poolPorts
                }
                $mk = "$($m.IpAddress)|$($m.NodeName)|$($m.Name)"
                if ($seenMemberKeys.Add($mk)) { $members.Add($m) }
            }

            $parsedPools.Add([PSCustomObject]@{
                    Key               = $pKey
                    DisplayName       = "$agwName/$pName"
                    LbResourceId      = $agwId.ToLowerInvariant()
                    LbName            = $agwName
                    ResourceType      = 'ApplicationGateway'
                    Name              = "$agwName/$pName"
                    ShortName         = $pName
                    CorrelationId     = $pKey
                    OperationalStatus = $agwStatus.OperationalStatus
                    StatusSummary     = $agwStatus.StatusSummary
                    Description       = "Azure App Gateway Pool ($agwRg)"
                    LoadBalancingMode = 'round-robin'
                    Members           = @($members)
                })
        }
    }

    return [PSCustomObject]@{
        LoadBalancers            = @($lbList)
        Services                 = @($parsedServices)
        Pools                    = @($parsedPools)
        SkippedRedirectRuleCount = $skippedRedirectCount
        Warnings                 = $Warnings
    }
}

function Get-AzureLbInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string[]]$SubscriptionId = @(),

        [Parameter(Mandatory = $false)]
        [string[]]$ResourceGroupName = @(),

        [Parameter(Mandatory = $false)]
        [string[]]$LoadBalancerName = @(),

        [Parameter(Mandatory = $false)]
        [string[]]$ResourceType = @('LoadBalancer', 'ApplicationGateway'),

        [Parameter(Mandatory = $false)]
        [System.Collections.Generic.List[string]]$Warnings
    )

    if ($null -eq $Warnings) {
        $Warnings = [System.Collections.Generic.List[string]]::new()
    }

    $cleanSubs = @($SubscriptionId | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })
    $cleanRgs = @($ResourceGroupName | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })
    $cleanNames = @($LoadBalancerName | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })

    $rgClause = if ($cleanRgs.Count -gt 0) {
        " | where tolower(resourceGroup) in~ ($(ConvertTo-KqlStringList -Values $cleanRgs))"
    }
    else {
        ''
    }

    $nameClause = if ($cleanNames.Count -gt 0) {
        " | where tolower(name) in~ ($(ConvertTo-KqlStringList -Values $cleanNames))"
    }
    else {
        ''
    }

    $loadBalancers = @()
    if ($ResourceType -contains 'LoadBalancer') {
        Write-Host '  -> Extraction Azure Load Balancers (L4)...' -ForegroundColor DarkGray
        $lbQuery = "resources | where type == 'microsoft.network/loadbalancers'${rgClause}${nameClause} | project id, name, resourceGroup, subscriptionId, location, properties"
        $loadBalancers = @(Invoke-AzureResourceGraphQuery -Query $lbQuery -SubscriptionIds $cleanSubs)
    }

    $appGateways = @()
    if ($ResourceType -contains 'ApplicationGateway') {
        Write-Host '  -> Extraction Azure Application Gateways (L7)...' -ForegroundColor DarkGray
        $agwQuery = "resources | where type == 'microsoft.network/applicationgateways'${rgClause}${nameClause} | project id, name, resourceGroup, subscriptionId, location, properties"
        $appGateways = @(Invoke-AzureResourceGraphQuery -Query $agwQuery -SubscriptionIds $cleanSubs)
    }

    if ($loadBalancers.Count -eq 0 -and $appGateways.Count -eq 0) {
        return ConvertFrom-AzureLbData -Warnings $Warnings
    }

    Write-Host '  -> Extraction Public IPs, NICs, VMs et VMSS...' -ForegroundColor DarkGray
    $targetSubs = @(@($loadBalancers + $appGateways) | ForEach-Object { [string]$_.subscriptionId } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
    $pips = @(Invoke-AzureResourceGraphQuery -Query "resources | where type == 'microsoft.network/publicipaddresses' | project id, name, properties" -SubscriptionIds $targetSubs)
    $nics = @(Invoke-AzureResourceGraphQuery -Query "resources | where type == 'microsoft.network/networkinterfaces' | project id, name, resourceGroup, subscriptionId, properties" -SubscriptionIds $targetSubs)
    $vms = @(Invoke-AzureResourceGraphQuery -Query "resources | where type == 'microsoft.compute/virtualmachines' | project id, name, properties" -SubscriptionIds $targetSubs)
    $vmss = @(Invoke-AzureResourceGraphQuery -Query "resources | where type == 'microsoft.compute/virtualmachinescalesets' | project id, name, resourceGroup, subscriptionId" -SubscriptionIds $targetSubs)

    # Complément best-effort pour les NICs VMSS Uniform absentes de Resource Graph
    $vmssNicIpConfigs = @{}
    $knownNicIpcIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($n in $nics) {
        $nProps = Get-ObjectPropertyValue -InputObject $n -PropertyName 'properties'
        foreach ($ipc in @(Get-ObjectPropertyValue -InputObject $nProps -PropertyName 'ipConfigurations' -Default @())) {
            $ipcId = [string](Get-ObjectPropertyValue -InputObject $ipc -PropertyName 'id' -Default '')
            if ($ipcId) { [void]$knownNicIpcIds.Add($ipcId) }
        }
    }

    $missingVmssKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($res in @($loadBalancers + $appGateways)) {
        $rProps = Get-ObjectPropertyValue -InputObject $res -PropertyName 'properties'
        foreach ($bp in @(Get-ObjectPropertyValue -InputObject $rProps -PropertyName 'backendAddressPools' -Default @())) {
            $bpProps = Get-ObjectPropertyValue -InputObject $bp -PropertyName 'properties'
            foreach ($bip in @(Get-ObjectPropertyValue -InputObject $bpProps -PropertyName 'backendIPConfigurations' -Default @())) {
                $bipId = [string](Get-ObjectPropertyValue -InputObject $bip -PropertyName 'id' -Default '')
                if (-not $bipId -or $knownNicIpcIds.Contains($bipId)) { continue }
                $sub = Get-AzureResourceNameFromId -ResourceId $bipId -Segment 'subscriptions'
                $rg = Get-AzureResourceNameFromId -ResourceId $bipId -Segment 'resourceGroups'
                $vmssName = Get-AzureResourceNameFromId -ResourceId $bipId -Segment 'virtualMachineScaleSets'
                if ($sub -and $rg -and $vmssName) {
                    [void]$missingVmssKeys.Add("$sub|$rg|$vmssName")
                }
            }
        }
    }

    if ($missingVmssKeys.Count -gt 0) {
        try {
            Import-Module Az.Network -ErrorAction Stop
            foreach ($vk in $missingVmssKeys) {
                $parts = $vk.Split('|')
                $subId = $parts[0]
                $rgName = $parts[1]
                $vmssName = $parts[2]
                try {
                    Set-AzContext -SubscriptionId $subId -WhatIf:$false -Confirm:$false -ErrorAction Stop | Out-Null
                    $vmssNics = @(Get-AzNetworkInterface -ResourceGroupName $rgName -VirtualMachineScaleSetName $vmssName -ErrorAction Stop)
                    foreach ($vn in $vmssNics) {
                        foreach ($vipc in @($vn.IpConfigurations)) {
                            if ($vipc.Id) {
                                $vmssNicIpConfigs[$vipc.Id.ToLowerInvariant()] = [PSCustomObject]@{
                                    IpAddress = [string]$vipc.PrivateIpAddress
                                    NodeName  = $vmssName
                                }
                            }
                        }
                    }
                }
                catch {
                    $Warnings.Add("Impossible d'interroger les NICs VMSS '$vmssName' ($rgName) : $($_.Exception.Message)")
                }
            }
        }
        catch {
            $Warnings.Add("Module Az.Network indisponible pour résoudre les NICs VMSS Uniform : $($_.Exception.Message)")
        }
    }

    return ConvertFrom-AzureLbData `
        -LoadBalancers $loadBalancers `
        -ApplicationGateways $appGateways `
        -PublicIpAddresses $pips `
        -NetworkInterfaces $nics `
        -VirtualMachines $vms `
        -VirtualMachineScaleSets $vmss `
        -VmssNicIpConfigs $vmssNicIpConfigs `
        -Warnings $Warnings
}

#endregion

#region Résolution ServiceNow & Planification Azure

function Resolve-SnowAzureLbCis {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Session,

        [Parameter(Mandatory = $true)]
        [array]$LoadBalancers,

        [Parameter(Mandatory = $false)]
        [System.Collections.Generic.List[string]]$Warnings
    )

    if ($null -eq $Warnings) {
        $Warnings = [System.Collections.Generic.List[string]]::new()
    }

    $matchedByResourceId = @{}
    $skippedResourceIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $matchedSummary = [System.Collections.Generic.List[object]]::new()
    $skippedSummary = [System.Collections.Generic.List[object]]::new()

    $names = @($LoadBalancers | ForEach-Object { [string]$_.Name } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
    if ($names.Count -eq 0) {
        return [PSCustomObject]@{
            MatchedByResourceId = $matchedByResourceId
            SkippedResourceIds  = $skippedResourceIds
            MatchedSummary      = @()
            SkippedSummary      = @()
        }
    }

    $byNameCmp = @{}
    $byNameCloudLb = @{}

    foreach ($chunk in (Split-IntoChunks -Items $names -ChunkSize 25)) {
        $q = "nameIN$($chunk -join ',')"
        $fields = @('sys_id', 'name', 'sys_class_name')
        foreach ($r in (Get-SnowActiveRecords -Session $Session -Table 'cmdb_ci_cmp_resource' -Query $q -Fields $fields)) {
            $k = (Get-SnowFieldValue -Record $r -FieldName 'name').Trim().ToLowerInvariant()
            if (-not $byNameCmp.ContainsKey($k)) { $byNameCmp[$k] = [System.Collections.Generic.List[object]]::new() }
            $byNameCmp[$k].Add($r)
        }
        foreach ($r in (Get-SnowActiveRecords -Session $Session -Table 'cmdb_ci_cloud_load_balancer' -Query $q -Fields $fields)) {
            $k = (Get-SnowFieldValue -Record $r -FieldName 'name').Trim().ToLowerInvariant()
            if (-not $byNameCloudLb.ContainsKey($k)) { $byNameCloudLb[$k] = [System.Collections.Generic.List[object]]::new() }
            $byNameCloudLb[$k].Add($r)
        }
    }

    foreach ($lb in $LoadBalancers) {
        $nk = $lb.Name.Trim().ToLowerInvariant()
        $tableUsed = ''
        $candidates = @()

        if ($byNameCmp.ContainsKey($nk) -and $byNameCmp[$nk].Count -gt 0) {
            $candidates = @($byNameCmp[$nk])
            $tableUsed = 'cmdb_ci_cmp_resource'
        }
        elseif ($byNameCloudLb.ContainsKey($nk) -and $byNameCloudLb[$nk].Count -gt 0) {
            $candidates = @($byNameCloudLb[$nk])
            $tableUsed = 'cmdb_ci_cloud_load_balancer'
        }

        if ($candidates.Count -eq 1) {
            $chosen = $candidates[0]
            $ciInfo = [PSCustomObject]@{
                SysId     = Get-SnowFieldValue -Record $chosen -FieldName 'sys_id'
                Name      = Get-SnowFieldValue -Record $chosen -FieldName 'name'
                ClassName = $(Get-SnowFieldValue -Record $chosen -FieldName 'sys_class_name') ?? $tableUsed
                Table     = $tableUsed
            }
            $matchedByResourceId[$lb.ResourceId] = $ciInfo
            $matchedSummary.Add([PSCustomObject]@{ Name = $lb.Name; ResourceType = $lb.ResourceType; ResourceGroup = $lb.ResourceGroup; CiSysId = $ciInfo.SysId; CiClass = $ciInfo.ClassName })
        }
        elseif ($candidates.Count -gt 1) {
            [void]$skippedResourceIds.Add($lb.ResourceId)
            $ids = ($candidates | ForEach-Object { Get-SnowFieldValue -Record $_ -FieldName 'sys_id' }) -join ', '
            $Warnings.Add("Azure $($lb.ResourceType) '$($lb.Name)' ($($lb.ResourceGroup)) : $($candidates.Count) CIs actifs trouvés dans $tableUsed ($ids) — ignoré (ambiguïté).")
            $skippedSummary.Add([PSCustomObject]@{ Name = $lb.Name; Reason = "Ambigu ($($candidates.Count) CIs)" })
        }
        else {
            [void]$skippedResourceIds.Add($lb.ResourceId)
            $Warnings.Add("Azure $($lb.ResourceType) '$($lb.Name)' ($($lb.ResourceGroup)) : CI parent introuvable dans ServiceNow (cmdb_ci_cmp_resource / cmdb_ci_cloud_load_balancer) — ignoré.")
            $skippedSummary.Add([PSCustomObject]@{ Name = $lb.Name; Reason = 'Introuvable dans ServiceNow' })
        }
    }

    return [PSCustomObject]@{
        MatchedByResourceId = $matchedByResourceId
        SkippedResourceIds  = $skippedResourceIds
        MatchedSummary      = @($matchedSummary)
        SkippedSummary      = @($skippedSummary)
    }
}

function Get-SnowAzureExistingCmdbState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Session,

        [Parameter(Mandatory = $true)]
        $Inventory,

        [Parameter(Mandatory = $true)]
        $LbCiResolution,

        [Parameter(Mandatory = $false)]
        $LbMethodConfig = $null
    )

    if ($null -eq $LbMethodConfig) {
        $LbMethodConfig = [PSCustomObject]@{
            FieldName = 'load_balancing_method'
            Choices   = @()
        }
    }

    $poolFields = @('sys_id', 'name', 'correlation_id', 'load_balancer', 'discovery_source', 'operational_status', 'short_description', $LbMethodConfig.FieldName)
    $svcFields = @('sys_id', 'name', 'correlation_id', 'load_balancer', 'discovery_source', 'operational_status', 'short_description', 'ip_address', 'port', 'input_url')

    $resolvedLbSysIds = @($LbCiResolution.MatchedByResourceId.Values | ForEach-Object { [string]$_.SysId } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)

    $poolById = @{}
    foreach ($rec in (Get-SnowTableRecords -Session $Session -Table 'cmdb_ci_lb_pool' -Query 'correlation_idSTARTSWITHazure:' -Fields $poolFields)) {
        $sid = Get-SnowFieldValue -Record $rec -FieldName 'sys_id'
        if ($sid) { $poolById[$sid] = $rec }
    }
    $svcById = @{}
    foreach ($rec in (Get-SnowTableRecords -Session $Session -Table 'cmdb_ci_lb_service' -Query 'correlation_idSTARTSWITHazure:' -Fields $svcFields)) {
        $sid = Get-SnowFieldValue -Record $rec -FieldName 'sys_id'
        if ($sid) { $svcById[$sid] = $rec }
    }

    if ($resolvedLbSysIds.Count -gt 0) {
        foreach ($chunk in (Split-IntoChunks -Items $resolvedLbSysIds -ChunkSize 40)) {
            $q = "load_balancerIN$($chunk -join ',')"
            foreach ($rec in (Get-SnowTableRecords -Session $Session -Table 'cmdb_ci_lb_pool' -Query $q -Fields $poolFields)) {
                $sid = Get-SnowFieldValue -Record $rec -FieldName 'sys_id'
                if ($sid) { $poolById[$sid] = $rec }
            }
            foreach ($rec in (Get-SnowTableRecords -Session $Session -Table 'cmdb_ci_lb_service' -Query $q -Fields $svcFields)) {
                $sid = Get-SnowFieldValue -Record $rec -FieldName 'sys_id'
                if ($sid) { $svcById[$sid] = $rec }
            }
        }
    }

    $existingPools = @($poolById.Values)
    $existingServices = @($svcById.Values)

    # CIs préexistants sans correlation_id pour adoption (nom complet <lb>/<item> ou nom court <item>)
    $adoptablePools = [System.Collections.Generic.List[object]]::new()
    $poolNames = @($Inventory.Pools | ForEach-Object { @([string]$_.Name, [string]$_.ShortName) } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
    if ($poolNames.Count -gt 0) {
        foreach ($chunk in (Split-IntoChunks -Items $poolNames -ChunkSize 25)) {
            $q = "correlation_idISEMPTY^nameIN$($chunk -join ',')"
            foreach ($rec in (Get-SnowTableRecords -Session $Session -Table 'cmdb_ci_lb_pool' -Query $q -Fields $poolFields)) {
                $adoptablePools.Add($rec)
            }
        }
    }

    $adoptableServices = [System.Collections.Generic.List[object]]::new()
    $svcNames = @($Inventory.Services | ForEach-Object { @([string]$_.Name, [string]$_.ShortName) } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
    if ($svcNames.Count -gt 0) {
        foreach ($chunk in (Split-IntoChunks -Items $svcNames -ChunkSize 25)) {
            $q = "correlation_idISEMPTY^nameIN$($chunk -join ',')"
            foreach ($rec in (Get-SnowTableRecords -Session $Session -Table 'cmdb_ci_lb_service' -Query $q -Fields $svcFields)) {
                $adoptableServices.Add($rec)
            }
        }
    }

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

function New-AzureSyncPlan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Inventory,

        [Parameter(Mandatory = $true)]
        $LbCiResolution,

        [Parameter(Mandatory = $true)]
        $RelTypes,

        [Parameter(Mandatory = $true)]
        $MemberResolution,

        [Parameter(Mandatory = $false)]
        [string]$DiscoverySource = '',

        [Parameter(Mandatory = $false)]
        $LbMethodConfig = $null,

        [Parameter(Mandatory = $false)]
        [string[]]$SubscriptionFilter = @(),

        [Parameter(Mandatory = $false)]
        [string[]]$ResourceGroupFilter = @(),

        [Parameter(Mandatory = $false)]
        [string[]]$LoadBalancerNameFilter = @(),

        [Parameter(Mandatory = $false)]
        [string[]]$ResourceTypeFilter = @('LoadBalancer', 'ApplicationGateway'),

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

    $matchedMap = $LbCiResolution.MatchedByResourceId
    $skippedIds = $LbCiResolution.SkippedResourceIds
    $matchedLbSysIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($ci in $matchedMap.Values) {
        if ($ci.SysId) { [void]$matchedLbSysIds.Add($ci.SysId) }
    }

    $desiredPools = [System.Collections.Generic.List[object]]::new()
    foreach ($pool in @($Inventory.Pools)) {
        if (-not $matchedMap.ContainsKey($pool.LbResourceId)) { continue }
        $parentCi = $matchedMap[$pool.LbResourceId]
        $prefix = if ($pool.ResourceType -eq 'ApplicationGateway') { 'Azure AppGw Pool' } else { 'Azure LB Pool' }
        $shortDesc = Format-SnowShortDescription -Prefix $prefix -CiName $pool.Name -StatusSummary $pool.StatusSummary -Description $pool.Description

        $desiredPools.Add([PSCustomObject]@{
                Key               = $pool.Key
                Name              = $pool.Name
                ShortName         = $pool.ShortName
                CorrelationId     = $pool.CorrelationId
                LoadBalancerSysId = $parentCi.SysId
                OperationalStatus = $pool.OperationalStatus
                ShortDescription  = $shortDesc
                LoadBalancingMode = $pool.LoadBalancingMode
                SourceMemberCount = @($pool.Members).Count
            })
    }

    $desiredServices = [System.Collections.Generic.List[object]]::new()
    foreach ($svc in @($Inventory.Services)) {
        if (-not $matchedMap.ContainsKey($svc.LbResourceId)) { continue }
        $parentCi = $matchedMap[$svc.LbResourceId]
        $prefix = if ($svc.ResourceType -eq 'ApplicationGateway') { 'Azure AppGw Rule' } else { 'Azure LB Rule' }
        $shortDesc = Format-SnowShortDescription -Prefix $prefix -CiName $svc.Name -StatusSummary $svc.StatusSummary -Description $svc.Description

        $desiredServices.Add([PSCustomObject]@{
                Key               = $svc.Key
                Name              = $svc.Name
                ShortName         = $svc.ShortName
                CorrelationId     = $svc.CorrelationId
                LoadBalancerSysId = $parentCi.SysId
                OperationalStatus = $svc.OperationalStatus
                ShortDescription  = $shortDesc
                IpAddress         = $svc.IpAddress
                Port              = $svc.Port
                InputUrl          = $svc.InputUrl
                PoolKeys          = @($svc.PoolKeys)
                PoolDisplayMap    = $svc.PoolDisplayMap
            })
    }

    $scopePredicate = {
        param($Record)
        return (Test-AzureCiInScope `
                -Record $Record `
                -SubscriptionFilter $SubscriptionFilter `
                -ResourceGroupFilter $ResourceGroupFilter `
                -LoadBalancerNameFilter $LoadBalancerNameFilter `
                -ResourceTypeFilter $ResourceTypeFilter `
                -SkippedLbResourceIds $skippedIds `
                -MatchedLoadBalancerSysIds $matchedLbSysIds)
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

#endregion

#region Exécution principale

function Write-AzureSyncPlanSummary {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Plan,

        [Parameter(Mandatory = $true)]
        $Inventory,

        [Parameter(Mandatory = $true)]
        $LbCiResolution,

        [Parameter(Mandatory = $false)]
        $LbMethodConfig = $null,

        [Parameter(Mandatory = $false)]
        [string]$ScopeSummary = ''
    )

    $poolCreate = @($Plan.PoolActions | Where-Object { $_.Action -eq 'Create' }).Count
    $poolUpdate = @($Plan.PoolActions | Where-Object { $_.Action -in @('Update', 'AdoptUpdate') }).Count
    $poolAdopt = @($Plan.PoolActions | Where-Object { $_.Action -eq 'AdoptUpdate' }).Count
    $poolRetire = @($Plan.PoolActions | Where-Object { $_.Action -eq 'Retire' }).Count

    $svcCreate = @($Plan.ServiceActions | Where-Object { $_.Action -eq 'Create' }).Count
    $svcUpdate = @($Plan.ServiceActions | Where-Object { $_.Action -in @('Update', 'AdoptUpdate') }).Count
    $svcAdopt = @($Plan.ServiceActions | Where-Object { $_.Action -eq 'AdoptUpdate' }).Count
    $svcRetire = @($Plan.ServiceActions | Where-Object { $_.Action -eq 'Retire' }).Count
    $poolSkippedNoMember = [int](Get-ObjectPropertyValue -InputObject $Plan -PropertyName 'SkippedNoMemberPoolCount' -Default 0)
    $svcSkippedNoPool = [int](Get-ObjectPropertyValue -InputObject $Plan -PropertyName 'SkippedNoPoolServiceCount' -Default 0)

    Write-Host "`n==================== PLAN DE SYNCHRONISATION AZURE ====================" -ForegroundColor Cyan
    Write-Host "Load Balancers Azure  : $(@($LbCiResolution.MatchedSummary).Count) résolu(s) | $(@($LbCiResolution.SkippedSummary).Count) ignoré(s)"
    Write-Host "Règles Azure extraites: $($Inventory.Services.Count) (redirections AppGw exclues : $($Inventory.SkippedRedirectRuleCount))"
    Write-Host "Pools Azure extraits  : $($Inventory.Pools.Count)"
    if (-not [string]::IsNullOrWhiteSpace($ScopeSummary)) {
        Write-Host "Périmètre actif       : $ScopeSummary"
    }
    if ($null -ne $LbMethodConfig) {
        $lbModeInfo = if (@($LbMethodConfig.Choices).Count -gt 0) { "$(@($LbMethodConfig.Choices).Count) choix sys_choice" } else { 'mode fallback OOB' }
        Write-Host "Champ LB method       : $($LbMethodConfig.FieldName) ($lbModeInfo)"
    }
    Write-Host '-----------------------------------------------------------------------'
    Write-Host "LB Pools (cmdb_ci_lb_pool)       : +$poolCreate créer | ~$poolUpdate MAJ (dont $poolAdopt adoptés) | -$poolRetire retirer | ignorés sans membre CMDB : $poolSkippedNoMember"
    Write-Host "LB Services (cmdb_ci_lb_service) : +$svcCreate créer | ~$svcUpdate MAJ (dont $svcAdopt adoptés) | -$svcRetire retirer | ignorés sans pool : $svcSkippedNoPool"
    Write-Host "Relations (cmdb_rel_ci)          : +$($Plan.RelCreateActions.Count) créer | -$($Plan.RelDeleteActions.Count) supprimer"
    Write-Host "Avertissements                   : $($Plan.Warnings.Count)"
    Write-Host '=======================================================================' -ForegroundColor Cyan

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
    $startedAt = Get-Date

    $subFilter = @($SubscriptionId | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })
    $rgFilter = @($ResourceGroupName | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })
    $lbFilter = @($LoadBalancerName | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })

    $scopeParts = [System.Collections.Generic.List[string]]::new()
    $scopeParts.Add("Types=$($ResourceType -join ',')")
    if ($subFilter.Count -gt 0) { $scopeParts.Add("Subs=$($subFilter -join ',')") } else { $scopeParts.Add('Subs=Toutes') }
    if ($rgFilter.Count -gt 0) { $scopeParts.Add("RG=$($rgFilter -join ',')") }
    if ($lbFilter.Count -gt 0) { $scopeParts.Add("LB=$($lbFilter -join ',')") }
    $scopeSummary = $scopeParts -join ' | '

    $snowBaseUrl = Resolve-SnowBaseUrl -Instance $SnowInstance

    Write-Host '[1/5] Connexion à Azure (Az.Accounts)...' -ForegroundColor Cyan
    $azSession = Connect-AzureSession -TenantId $TenantId -SubscriptionId $subFilter -UseDeviceAuthentication:$UseDeviceAuthentication
    Write-Host "  -> Compte : $($azSession.AccountId) (tenant $($azSession.TenantId))" -ForegroundColor DarkGray

    Write-Host '[2/5] Extraction de l''inventaire Azure (Load Balancers & Application Gateways)...' -ForegroundColor Cyan
    $inventory = Get-AzureLbInventory `
        -SubscriptionId $subFilter `
        -ResourceGroupName $rgFilter `
        -LoadBalancerName $lbFilter `
        -ResourceType @($ResourceType) `
        -Warnings $warnings

    Write-Host "[3/5] Connexion OAuth2 PKCE à ServiceNow ($snowBaseUrl)..." -ForegroundColor Cyan
    $snowSession = Connect-ServiceNowOAuth -BaseUrl $snowBaseUrl -ClientId $SnowClientId -RedirectUri $RedirectUri

    Write-Host '[4/5] Résolution CMDB et calcul du différentiel...' -ForegroundColor Cyan
    $relTypes = Resolve-SnowRelTypes -Session $snowSession
    $lbMethodConfig = Get-SnowLbMethodConfig -Session $snowSession -Warnings $warnings
    $lbCiRes = Resolve-SnowAzureLbCis -Session $snowSession -LoadBalancers $inventory.LoadBalancers -Warnings $warnings

    $activePools = @($inventory.Pools | Where-Object { $lbCiRes.MatchedByResourceId.ContainsKey($_.LbResourceId) })
    $memberRes = Get-SnowPoolMemberData -Session $snowSession -Pools $activePools -Warnings $warnings
    $existingState = Get-SnowAzureExistingCmdbState -Session $snowSession -Inventory $inventory -LbCiResolution $lbCiRes -LbMethodConfig $lbMethodConfig

    $plan = New-AzureSyncPlan `
        -Inventory $inventory `
        -LbCiResolution $lbCiRes `
        -RelTypes $relTypes `
        -MemberResolution $memberRes `
        -DiscoverySource $DiscoverySource `
        -LbMethodConfig $lbMethodConfig `
        -SubscriptionFilter $subFilter `
        -ResourceGroupFilter $rgFilter `
        -LoadBalancerNameFilter $lbFilter `
        -ResourceTypeFilter @($ResourceType) `
        -ExistingPools $existingState.ExistingPools `
        -ExistingServices $existingState.ExistingServices `
        -AdoptablePools $existingState.AdoptablePools `
        -AdoptableServices $existingState.AdoptableServices `
        -ExistingRelations $existingState.ExistingRelations `
        -Warnings $warnings

    Write-AzureSyncPlanSummary -Plan $plan -Inventory $inventory -LbCiResolution $lbCiRes -LbMethodConfig $lbMethodConfig -ScopeSummary $scopeSummary

    $totalChanges = $plan.PoolActions.Count + $plan.ServiceActions.Count + $plan.RelCreateActions.Count + $plan.RelDeleteActions.Count
    if ($totalChanges -eq 0) {
        Write-Host 'Aucune modification nécessaire : ServiceNow CMDB est déjà synchronisé avec le périmètre Azure.' -ForegroundColor Green
    }
    else {
        Write-Host '[5/5] Application des modifications...' -ForegroundColor Cyan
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
    Write-Host '===========================================================' -ForegroundColor Cyan

    if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
        $reportObj = [PSCustomObject]@{
            Timestamp            = (Get-Date).ToString('o')
            SourceTitle          = 'Azure LB / App Gateway'
            SourceTarget         = if ($azSession.TenantId) { "Tenant $($azSession.TenantId)" } else { 'Azure' }
            SnowInstance         = $snowBaseUrl
            WhatIf               = [bool]$WhatIfPreference
            ScopeSummary         = $scopeSummary
            MatchedLoadBalancers = @($lbCiRes.MatchedSummary)
            SkippedLoadBalancers = @($lbCiRes.SkippedSummary)
            Summary              = [PSCustomObject]@{
                Applied  = $applied
                Skipped  = $skipped
                WhatIf   = $whatIfC
                Failed   = $failed
                Warnings = $warnings.Count
            }
            Outcomes             = @($outcomes)
            Warnings             = @($warnings)
        }
        $exportedPath = Export-SyncReport -ReportPath $ReportPath -ReportData $reportObj
        Write-Host "Rapport exporté : $exportedPath" -ForegroundColor Green
    }

    if ($failed -gt 0) {
        exit 1
    }
}

#endregion
