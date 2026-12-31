#Requires -Version 7.0
<#
.SYNOPSIS
    Suite de tests unitaires autonome (sans dépendance Pester v5) pour Sync-F5ToServiceNow.ps1.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$scriptPath = Join-Path $PSScriptRoot '..\Sync-F5ToServiceNow.ps1'
. $scriptPath -F5Fqdn 'test-f5.local' -SnowInstance 'test' -SnowClientId 'test-client-id'

$script:Passed = 0
$script:Failed = 0
$script:Failures = [System.Collections.Generic.List[string]]::new()

function Assert-Equal {
    param(
        $Actual,
        $Expected,
        [string]$Message
    )
    if ($Actual -ceq $Expected) {
        $script:Passed++
        Write-Host "  [PASS] $Message" -ForegroundColor Green
    }
    else {
        $script:Failed++
        $msg = "$Message (attendu: '$Expected', obtenu: '$Actual')"
        $script:Failures.Add($msg)
        Write-Host "  [FAIL] $msg" -ForegroundColor Red
    }
}

function Assert-True {
    param(
        [bool]$Condition,
        [string]$Message
    )
    if ($Condition) {
        $script:Passed++
        Write-Host "  [PASS] $Message" -ForegroundColor Green
    }
    else {
        $script:Failed++
        $script:Failures.Add($Message)
        Write-Host "  [FAIL] $Message" -ForegroundColor Red
    }
}

Write-Host "`n=== 1. Normalisation URL ServiceNow & PKCE ===" -ForegroundColor Cyan
Assert-Equal (Resolve-SnowBaseUrl 'mycompany') 'https://mycompany.service-now.com' 'Nom court -> URL HTTPS'
Assert-Equal (Resolve-SnowBaseUrl 'mycompany.service-now.com') 'https://mycompany.service-now.com' 'FQDN -> URL HTTPS'
Assert-Equal (Resolve-SnowBaseUrl 'https://mycompany.service-now.com/') 'https://mycompany.service-now.com' 'URL avec slash final -> normalisée'

Assert-Equal (Add-SnowOrderBySysId '') 'ORDERBYsys_id' 'Pagination query vide -> ORDERBYsys_id'
Assert-Equal (Add-SnowOrderBySysId 'name=foo') 'name=foo^ORDERBYsys_id' 'Pagination query simple -> ajout ORDERBYsys_id'
Assert-Equal (Add-SnowOrderBySysId 'name=foo^ORDERBYname') 'name=foo^ORDERBYname' 'Pagination query déjà triée -> inchangée'

$pkce = New-PkceCodePair
Assert-True ($pkce.CodeVerifier.Length -ge 43 -and $pkce.CodeVerifier -notmatch '[+/=]') 'CodeVerifier Base64URL valide'
Assert-True ($pkce.CodeChallenge.Length -eq 43 -and $pkce.CodeChallenge -notmatch '[+/=]') 'CodeChallenge SHA-256 Base64URL (43 chars)'
Assert-True ($pkce.State.Length -ge 16 -and $pkce.State -notmatch '[+/=]') 'State Base64URL valide'

# Vérification exactitude SHA-256(verifier) == challenge
$sha = [System.Security.Cryptography.SHA256]::Create()
$expectedChallenge = ConvertTo-Base64Url -Bytes ($sha.ComputeHash([System.Text.Encoding]::ASCII.GetBytes($pkce.CodeVerifier)))
$sha.Dispose()
Assert-Equal $pkce.CodeChallenge $expectedChallenge 'CodeChallenge correspond exactement au SHA-256 du CodeVerifier'

Write-Host "`n=== 2. Parsing destinations F5 (IPv4 / IPv6 / route domain) ===" -ForegroundColor Cyan
$d1 = ConvertFrom-F5Destination '/Common/10.1.2.3:443'
Assert-Equal $d1.Partition 'Common' 'IPv4 simple - partition'
Assert-Equal $d1.IpAddress '10.1.2.3' 'IPv4 simple - IP'
Assert-Equal $d1.Port '443' 'IPv4 simple - port'
Assert-Equal $d1.RouteDomain $null 'IPv4 simple - route domain null'

$d2 = ConvertFrom-F5Destination '/Prod/10.1.2.3%10:8443'
Assert-Equal $d2.Partition 'Prod' 'IPv4 route domain - partition'
Assert-Equal $d2.IpAddress '10.1.2.3' 'IPv4 route domain - IP nettoyée'
Assert-Equal $d2.Port '8443' 'IPv4 route domain - port'
Assert-Equal $d2.RouteDomain '10' 'IPv4 route domain - ID extrait'

$d3 = ConvertFrom-F5Destination '/Common/10.1.2.3:any'
Assert-Equal $d3.Port $null 'IPv4 port any -> null'

$d4 = ConvertFrom-F5Destination '/App/2001:db8::1.443'
Assert-Equal $d4.Partition 'App' 'IPv6 - partition'
Assert-Equal $d4.IpAddress '2001:db8::1' 'IPv6 - IP'
Assert-Equal $d4.Port '443' 'IPv6 - port'

$d5 = ConvertFrom-F5Destination '/App/2001:db8::1%20.443'
Assert-Equal $d5.IpAddress '2001:db8::1' 'IPv6 route domain - IP nettoyée'
Assert-Equal $d5.RouteDomain '20' 'IPv6 route domain - ID extrait'
Assert-Equal $d5.Port '443' 'IPv6 route domain - port'

$d6 = ConvertFrom-F5Destination '/Common/::.any'
Assert-Equal $d6.IpAddress '::' 'IPv6 ::.any - IP'
Assert-Equal $d6.Port $null 'IPv6 ::.any - port null'

$d7 = ConvertFrom-F5Destination '/Common/myapp.app/10.1.2.3:443'
Assert-Equal $d7.Partition 'Common' 'iApp IPv4 - partition'
Assert-Equal $d7.IpAddress '10.1.2.3' 'iApp IPv4 - IP nettoyée'
Assert-Equal $d7.Port '443' 'iApp IPv4 - port'

$d8 = ConvertFrom-F5Destination '/Prod/web.app/2001:db8::9%12.8443'
Assert-Equal $d8.Partition 'Prod' 'iApp IPv6 route domain - partition'
Assert-Equal $d8.IpAddress '2001:db8::9' 'iApp IPv6 route domain - IP nettoyée'
Assert-Equal $d8.RouteDomain '12' 'iApp IPv6 route domain - ID extrait'
Assert-Equal $d8.Port '8443' 'iApp IPv6 route domain - port'

Assert-Equal (ConvertTo-F5RestPath '/Common/pol_routing') '~Common~pol_routing' 'ConvertTo-F5RestPath standard'
Assert-Equal (ConvertTo-F5RestPath '/Prod/app.app/pol_routing') '~Prod~app.app~pol_routing' 'ConvertTo-F5RestPath iApp'

Write-Host "`n=== 3. Parsing stats F5 ===" -ForegroundColor Cyan
$mockStats = [PSCustomObject]@{
    entries = [PSCustomObject]@{
        'https://localhost/mgmt/tm/ltm/virtual/~Common~vs_web/stats' = [PSCustomObject]@{
            nestedStats = [PSCustomObject]@{
                entries = [PSCustomObject]@{
                    tmName = [PSCustomObject]@{ description = '/Common/vs_web' }
                    'status.availabilityState' = [PSCustomObject]@{ description = 'offline' }
                    'status.enabledState'      = [PSCustomObject]@{ description = 'enabled' }
                    'status.statusReason'      = [PSCustomObject]@{ description = 'No pool members available' }
                }
            }
        }
    }
}
$statsMap = ConvertFrom-F5Stats -StatsResponse $mockStats
Assert-True ($statsMap.ContainsKey('/Common/vs_web')) 'Stats indexées par tmName.description'
Assert-Equal $statsMap['/Common/vs_web'].AvailabilityState 'offline' 'AvailabilityState extrait'
Assert-Equal $statsMap['/Common/vs_web'].EnabledState 'enabled' 'EnabledState extrait'
Assert-Equal $statsMap['/Common/vs_web'].StatusReason 'No pool members available' 'StatusReason extrait'

Write-Host "`n=== 4. Extraction VS pools (default + LTM policy + iRules + dynamic warning + forwarding filter) ===" -ForegroundColor Cyan
$f5Warnings = [System.Collections.Generic.List[string]]::new()
$mockPolicies = @(
    [PSCustomObject]@{
        fullPath = '/Common/pol_routing'
        subPath  = ''
        rulesReference = [PSCustomObject]@{
            items = @(
                [PSCustomObject]@{
                    actionsReference = [PSCustomObject]@{
                        items = @(
                            [PSCustomObject]@{ pool = '/Common/pool_policy' }
                        )
                    }
                }
            )
        }
    }
)
$mockRules = @(
    [PSCustomObject]@{
        fullPath = '/Common/irule_routing'
        apiAnonymous = @"
when HTTP_REQUEST {
    # pool /Common/pool_commented_out
    log local0. "pool down for maintenance"
    log local0. "pool `$should_not_warn"
    if { [HTTP::uri] starts_with "/api" } {
        pool pool_irule_static
    } elseif { [HTTP::uri] starts_with "/inline" } { { pool pool_inline }
    } elseif { [HTTP::uri] starts_with "/semi" } {
        HTTP::uri "/"; pool "/App/pool_semi"
    } elseif { [HTTP::uri] starts_with "/quoted" } {
        pool "/App/pool_quoted"
    } else {
        pool `$target_pool
    }
}
"@
    }
)
$mockPools = @(
    [PSCustomObject]@{
        fullPath = '/Common/pool_default'; name = 'pool_default'; partition = 'Common'
        membersReference = [PSCustomObject]@{ items = @(
            [PSCustomObject]@{ fullPath = '/Common/10.0.0.10:443'; name = '10.0.0.10:443'; address = '10.0.0.10%5' }
        ) }
    },
    [PSCustomObject]@{
        fullPath = '/Common/pool_policy'; name = 'pool_policy'; partition = 'Common'
        membersReference = [PSCustomObject]@{ items = @() }
    },
    [PSCustomObject]@{
        fullPath = '/Common/pool_irule_static'; name = 'pool_irule_static'; partition = 'Common'
        membersReference = [PSCustomObject]@{ items = @() }
    },
    [PSCustomObject]@{
        fullPath = '/Common/pool_inline'; name = 'pool_inline'; partition = 'Common'
        membersReference = [PSCustomObject]@{ items = @() }
    },
    [PSCustomObject]@{
        fullPath = '/App/pool_semi'; name = 'pool_semi'; partition = 'App'
        membersReference = [PSCustomObject]@{ items = @() }
    },
    [PSCustomObject]@{
        fullPath = '/App/pool_quoted'; name = 'pool_quoted'; partition = 'App'
        membersReference = [PSCustomObject]@{ items = @() }
    },
    [PSCustomObject]@{
        fullPath = '/Common/pool_orphan'; name = 'pool_orphan'; partition = 'Common'
        membersReference = [PSCustomObject]@{ items = @() }
    }
)
$mockVs = @(
    [PSCustomObject]@{
        fullPath = '/Common/vs_web'; name = 'vs_web'; partition = 'Common'
        destination = '/Common/10.1.2.3:443'; ipProtocol = 'tcp'; pool = '/Common/pool_default'
        profilesReference = [PSCustomObject]@{ items = @(
            [PSCustomObject]@{ name = 'http'; context = 'all' },
            [PSCustomObject]@{ name = 'clientssl-custom'; context = 'clientside' }
        ) }
        policiesReference = [PSCustomObject]@{ items = @( [PSCustomObject]@{ fullPath = '/Common/pol_routing' } ) }
        rules = @('/Common/irule_routing')
    },
    [PSCustomObject]@{
        fullPath = '/Common/vs_ipfwd'; name = 'vs_ipfwd'; partition = 'Common'
        destination = '/Common/0.0.0.0:0'; ipForward = $true
    },
    [PSCustomObject]@{
        fullPath = '/Common/vs_l2fwd'; name = 'vs_l2fwd'; partition = 'Common'
        destination = '/Common/0.0.0.0:0'; l2Forward = $true
    }
)

$inv = ConvertFrom-F5LtmData -VirtualServers $mockVs -VirtualStats $mockStats -Pools $mockPools -Policies $mockPolicies -Rules $mockRules -Warnings $f5Warnings
Assert-Equal $inv.VirtualServers.Count 1 'VS ipForward et l2Forward exclus'
Assert-Equal $inv.SkippedForwardingCount 2 'Compteur forwarding exclus = 2'
Assert-Equal $inv.Pools.Count 7 'Tous les pools inclus (y compris pool orphelin)'
Assert-Equal $inv.Pools[0].Members[0].IpAddress '10.0.0.10' 'Route domain retiré de IP membre'
Assert-Equal $inv.Pools[0].Members[0].RouteDomain '5' 'Route domain conservé dans propriété dédiée'

$vsPools = @($inv.VirtualServers[0].Pools)
Assert-True ($vsPools -contains '/Common/pool_default') 'Pool par défaut détecté'
Assert-True ($vsPools -contains '/Common/pool_policy') 'Pool LTM Policy détecté'
Assert-True ($vsPools -contains '/Common/pool_irule_static') 'Pool iRule statique détecté'
Assert-True ($vsPools -contains '/Common/pool_inline') 'Pool iRule inline après { détecté'
Assert-True ($vsPools -contains '/App/pool_semi') 'Pool iRule après ; détecté'
Assert-True ($vsPools -contains '/App/pool_quoted') 'Pool iRule entre guillemets détecté'
Assert-True ($vsPools -notcontains '/Common/pool_commented_out') 'Pool commenté ignoré'
Assert-True ($vsPools -notcontains '/Common/down') 'Faux positif log "pool down" ignoré'
Assert-True (@($f5Warnings | Where-Object { $_ -like '*dynamique*' }).Count -eq 1) 'Warning émis uniquement pour pool $target_pool (pas log)'
Assert-True ($inv.VirtualServers[0].HasClientSsl -eq $true) 'Profil clientssl détecté sur VS'
Assert-True ($inv.VirtualServers[0].HasHttpProfile -eq $true) 'Profil http détecté sur VS'

Write-Host "`n=== 5. Nommage CI, correlation_id & mapping statuts ===" -ForegroundColor Cyan
Assert-Equal (Format-SnowCiName -Name 'vs_web' -Partition 'Common') 'vs_web' 'Partition Common sans préfixe'
Assert-Equal (Format-SnowCiName -Name '/Common/pool_web' -Partition 'Common') 'pool_web' 'Partition Common retire un éventuel /Common/ initial'
Assert-Equal (Format-SnowCiName -Name 'vs_web' -Partition 'Prod') 'Prod/vs_web' 'Partition != Common avec préfixe'

$n1 = ConvertFrom-F5NodeName 'hWEB01-PRD_192.0.2.10'
Assert-Equal $n1.Hostname 'WEB01-PRD' 'h<hostname>_<ip> extrait hostname'
Assert-Equal $n1.IpAddress '192.0.2.10' 'h<hostname>_<ip> extrait IP'
Assert-Equal $n1.Matched $true 'h<hostname>_<ip> Matched = true'

$n2 = ConvertFrom-F5NodeName 'hSRV_WEB_01_10.0.0.5'
Assert-Equal $n2.Hostname 'SRV_WEB_01' 'h<hostname>_<ip> préserve les underscores internes du hostname'

$n3 = ConvertFrom-F5NodeName 'hNormalHost'
Assert-Equal $n3.Hostname 'hNormalHost' 'Nom commençant par h sans _<ip> inchangé'
Assert-Equal $n3.Matched $false 'Nom commençant par h sans _<ip> Matched = false'

$mH = ConvertFrom-F5PoolMember ([PSCustomObject]@{ fullPath = '/Common/hWEB01-PRD_192.0.2.10:443'; name = 'hWEB01-PRD_192.0.2.10:443'; address = 'any6' })
Assert-Equal $mH.NodeName 'WEB01-PRD' 'ConvertFrom-F5PoolMember normalise NodeName h<hostname>_<ip>'
Assert-Equal $mH.IpAddress '192.0.2.10' 'ConvertFrom-F5PoolMember récupère IP depuis h<hostname>_<ip> si address=any6'

$hWarnings = [System.Collections.Generic.List[string]]::new()
$hRes = Resolve-SnowPoolMembers -Pools @([PSCustomObject]@{ FullPath = '/Common/web_prd_pool'; Members = @($mH) }) `
    -ServerRecordsByName @([PSCustomObject]@{ sys_id = 'ci_web1'; name = 'WEB01-PRD'; fqdn = 'web01-prd.example.com'; sys_class_name = 'cmdb_ci_linux_server' }) `
    -Warnings $hWarnings
Assert-True (@($hRes.PoolToMemberCis['/Common/web_prd_pool']) -contains 'ci_web1') 'Membre h<hostname>_<ip> résolu par hostname extrait'
Assert-Equal (Format-CorrelationId -F5Fqdn 'F5-PROD.Example.com' -Type 'vs' -FullPath '/Common/vs_web') 'f5:f5-prod.example.com:vs:/Common/vs_web' 'correlation_id normalisé en minuscules'

$stOnline = ConvertTo-SnowStatus -AvailabilityState 'available' -EnabledState 'enabled'
Assert-Equal $stOnline.OperationalStatus '1' 'Available/Enabled -> operational_status=1'
Assert-True ($null -eq $stOnline.PSObject.Properties['InstallStatus']) 'InstallStatus absent du mapping'

$stOffline = ConvertTo-SnowStatus -AvailabilityState 'offline' -EnabledState 'enabled'
Assert-Equal $stOffline.OperationalStatus '1' 'Offline healthcheck reste Operational (1)'

$stDisabled = ConvertTo-SnowStatus -AvailabilityState 'offline' -EnabledState 'disabled'
Assert-Equal $stDisabled.OperationalStatus '2' 'Disabled admin -> operational_status=2'

$stRetired = ConvertTo-SnowStatus -Disappeared
Assert-Equal $stRetired.OperationalStatus '6' 'Disparu -> Retired (operational_status=6)'

Write-Host "`n=== 6. Résolution membres (IP directe, IP secondaire, fallback nom, ambigu, introuvable) ===" -ForegroundColor Cyan
$mWarnings = [System.Collections.Generic.List[string]]::new()
$testPools = @(
    [PSCustomObject]@{
        FullPath = '/Common/p_test'
        Members  = @(
            [PSCustomObject]@{ Name = '10.0.0.1:443'; IpAddress = '10.0.0.1'; NodeName = 'srv1' },
            [PSCustomObject]@{ Name = '10.0.0.2:443'; IpAddress = '10.0.0.2'; NodeName = 'srv2' },
            [PSCustomObject]@{ Name = '10.0.0.3:443'; IpAddress = '10.0.0.3'; NodeName = 'srv3.example.com' },
            [PSCustomObject]@{ Name = '10.0.0.4:443'; IpAddress = '10.0.0.4'; NodeName = 'ambig' },
            [PSCustomObject]@{ Name = '10.0.0.5:443'; IpAddress = '10.0.0.5'; NodeName = 'unknown' }
        )
    }
)
$mRes = Resolve-SnowPoolMembers -Pools $testPools `
    -ServerRecordsByIp @( [PSCustomObject]@{ sys_id = 'ci_srv1'; name = 'srv1'; ip_address = '10.0.0.1'; sys_class_name = 'cmdb_ci_linux_server' } ) `
    -CloudRecordsByIp @( [PSCustomObject]@{ sys_id = 'ci_amb1'; name = 'amb1'; ip_address = '10.0.0.4'; sys_class_name = 'cmdb_ci_cmp_resource' },
                         [PSCustomObject]@{ sys_id = 'ci_amb2'; name = 'amb2'; ip_address = '10.0.0.4'; sys_class_name = 'cmdb_ci_cmp_resource' } ) `
    -IpAddressRecords @( [PSCustomObject]@{ ip_address = '10.0.0.2'; 'nic.cmdb_ci' = 'ci_srv2' } ) `
    -SecondaryValidatedCis @( [PSCustomObject]@{ sys_id = 'ci_srv2'; name = 'srv2'; sys_class_name = 'cmdb_ci_win_server' } ) `
    -ServerRecordsByName @( [PSCustomObject]@{ sys_id = 'ci_srv3'; name = 'srv3'; fqdn = 'srv3.example.com'; sys_class_name = 'cmdb_ci_linux_server' } ) `
    -Warnings $mWarnings

$resolvedIds = @($mRes.PoolToMemberCis['/Common/p_test'])
Assert-Equal $resolvedIds.Count 3 '3 membres résolus (IP directe + IP secondaire + fallback FQDN)'
Assert-True ($resolvedIds -contains 'ci_srv1' -and $resolvedIds -contains 'ci_srv2' -and $resolvedIds -contains 'ci_srv3') 'Bons sys_ids sélectionnés'
Assert-Equal $mRes.AmbiguousCount 1 '1 membre ambigu détecté et ignoré'
Assert-Equal $mRes.UnresolvedCount 1 '1 membre introuvable détecté et ignoré'

Write-Host "`n=== 7. Diff CMDB, adoption, retrait scopé par partition & protection Business Service ===" -ForegroundColor Cyan
$relTypes = [PSCustomObject]@{ DependsOnSysId = 'rel_dep' }
$f5Ci = [PSCustomObject]@{ SysId = 'ci_f5'; Name = 'f5-prod.example.com'; ClassName = 'cmdb_ci_netgear' }

$planInv = [PSCustomObject]@{
    PartitionFilter = @('Prod')
    Pools = @(
        [PSCustomObject]@{ FullPath = '/Prod/p_adopt'; Name = 'p_adopt'; Partition = 'Prod'; Description = ''; ConfigDisabled = $false; AvailabilityState = 'available'; EnabledState = 'enabled'; StatusReason = ''; Members = @() }
    )
    VirtualServers = @(
        [PSCustomObject]@{ FullPath = '/Prod/vs_active'; Name = 'vs_active'; Partition = 'Prod'; IpAddress = '10.10.1.1'; Port = '443'; Description = ''; ConfigDisabled = $false; AvailabilityState = 'available'; EnabledState = 'enabled'; StatusReason = ''; Pools = @('/Prod/p_adopt') }
    )
}
$planMemberRes = [PSCustomObject]@{
    PoolToMemberCis  = @{ '/Prod/p_adopt' = @('ci_srv1') }
    ResolvedCiSysIds = [System.Collections.Generic.HashSet[string]]::new([string[]]@('ci_srv1'), [System.StringComparer]::OrdinalIgnoreCase)
    CiMetaBySysId    = @{ 'ci_srv1' = [PSCustomObject]@{ SysId = 'ci_srv1'; Name = 'srv1'; ClassName = 'cmdb_ci_linux_server' } }
}

$existingPools = @(
    [PSCustomObject]@{ sys_id = 'p_gone_prod'; name = 'Prod/p_gone'; correlation_id = 'f5:f5-prod.example.com:pool:/Prod/p_gone'; load_balancer = 'ci_f5'; operational_status = '1' },
    [PSCustomObject]@{ sys_id = 'p_other_part'; name = 'Dev/p_dev'; correlation_id = 'f5:f5-prod.example.com:pool:/Dev/p_dev'; load_balancer = 'ci_f5'; operational_status = '1' },
    [PSCustomObject]@{ sys_id = 'p_legacy_unprefixed'; name = 'p_legacy'; correlation_id = ''; load_balancer = 'ci_f5'; operational_status = '1' }
)
$adoptablePools = @(
    [PSCustomObject]@{ sys_id = 'p_adopt_id'; name = 'Prod/p_adopt'; correlation_id = ''; load_balancer = ''; discovery_source = ''; operational_status = '1'; short_description = '' }
)
$existingServices = @(
    [PSCustomObject]@{ sys_id = 'svc_active_id'; name = 'Prod/vs_active'; correlation_id = 'f5:f5-prod.example.com:vs:/Prod/vs_active'; load_balancer = 'ci_f5'; discovery_source = 'F5-LTM-Sync'; operational_status = '1'; short_description = 'F5 VS Prod/vs_active [availability=available; enabled=enabled]'; ip_address = '10.10.1.1'; port = '443' }
)
$existingRels = @(
    # Business service -> LB service (NE DOIT JAMAIS ETRE SUPPRIME)
    [PSCustomObject]@{ sys_id = 'r_bs'; parent = 'bs_env_1'; child = 'svc_active_id'; type = 'rel_dep'; 'child.sys_class_name' = 'cmdb_ci_lb_service' },
    # Lien obsolète LB service -> ancien LB pool (DOIT ETRE SUPPRIME)
    [PSCustomObject]@{ sys_id = 'r_obs_pool'; parent = 'svc_active_id'; child = 'p_gone_prod'; type = 'rel_dep'; 'child.sys_class_name' = 'cmdb_ci_lb_pool' },
    # Lien obsolète LB pool -> serveur (DOIT ETRE SUPPRIME)
    [PSCustomObject]@{ sys_id = 'r_obs_srv'; parent = 'p_gone_prod'; child = 'ci_old_srv'; type = 'rel_dep'; 'child.sys_class_name' = 'cmdb_ci_linux_server' },
    # Lien sortant sur un pool d'une AUTRE partition (NE DOIT PAS ETRE SUPPRIME avec -Partition Prod)
    [PSCustomObject]@{ sys_id = 'r_dev_keep'; parent = 'p_other_part'; child = 'ci_dev_srv'; type = 'rel_dep'; 'child.sys_class_name' = 'cmdb_ci_linux_server' },
    # Lien Hosted on::Hosts vers F5 (DOIT ETRE CONSERVE)
    [PSCustomObject]@{ sys_id = 'r_host_keep'; parent = 'svc_active_id'; child = 'ci_f5'; type = 'rel_host'; 'child.sys_class_name' = 'cmdb_ci_netgear' }
)

$plan = New-SyncPlan -F5Fqdn 'f5-prod.example.com' -F5HostCi $f5Ci -Inventory $planInv -RelTypes $relTypes -MemberResolution $planMemberRes `
    -ExistingPools $existingPools -AdoptablePools $adoptablePools -ExistingServices $existingServices -ExistingRelations $existingRels

$adoptPoolAction = @($plan.PoolActions | Where-Object { $_.Action -eq 'AdoptUpdate' -and $_.SysId -eq 'p_adopt_id' })
Assert-True ($adoptPoolAction.Count -eq 1) 'Pool préexistant sans correlation_id adopté'
Assert-True (-not $adoptPoolAction[0].Fields.ContainsKey('install_status')) 'AdoptUpdate ne touche jamais install_status'

$retirePoolAction = @($plan.PoolActions | Where-Object { $_.Action -eq 'Retire' -and $_.SysId -eq 'p_gone_prod' })
Assert-True ($retirePoolAction.Count -eq 1) 'Pool disparu de la partition filtrée retiré'
Assert-True (-not $retirePoolAction[0].Fields.ContainsKey('install_status')) 'Retire ne touche jamais install_status'
Assert-Equal $retirePoolAction[0].Fields['operational_status'] '6' 'Retire positionne operational_status=6'
Assert-True (@($plan.PoolActions | Where-Object { $_.Action -eq 'Retire' -and $_.SysId -eq 'p_other_part' }).Count -eq 0) 'Pool d''une autre partition NON retiré'
Assert-True (@($plan.PoolActions | Where-Object { $_.Action -eq 'Retire' -and $_.SysId -eq 'p_legacy_unprefixed' }).Count -eq 0) 'Pool legacy sans préfixe ni correlation_id NON retiré sous filtre partition'

$deletedRelIds = @($plan.RelDeleteActions | ForEach-Object { $_.RelSysId })
Assert-True ($deletedRelIds -notcontains 'r_bs') 'Relation Business service -> LB service JAMAIS supprimée'
Assert-True ($deletedRelIds -notcontains 'r_dev_keep') 'Relation hors partition filtrée NON supprimée'
Assert-True ($deletedRelIds -notcontains 'r_host_keep') 'Relation Hosted on::Hosts conservée'
Assert-True ($deletedRelIds -contains 'r_obs_pool') 'Relation obsolète LB service -> LB pool supprimée'
Assert-True ($deletedRelIds -contains 'r_obs_srv') 'Relation obsolète LB pool -> Server supprimée'

$createdRelDescs = @($plan.RelCreateActions | ForEach-Object { "$($_.ParentKey)|$($_.TypeSysId)|$($_.ChildKey)" })
Assert-True ($createdRelDescs -contains 'svc_active_id|rel_dep|p_adopt_id') 'Nouvelle relation LB service -> LB pool planifiée'
Assert-True ($createdRelDescs -contains 'p_adopt_id|rel_dep|ci_srv1') 'Nouvelle relation LB pool -> Server planifiée'
Assert-True (@($plan.RelCreateActions | Where-Object { $_.ChildKey -eq 'ci_f5' }).Count -eq 0) 'Aucune relation créée vers l''appliance F5 (ni Hosted on::Hosts ni Depends on::Used by)'

# Vérification absence totale de /Common/ dans name, short_description et descriptions de relations pour la partition Common
$commonInv = [PSCustomObject]@{
    PartitionFilter = @()
    Pools = @(
        [PSCustomObject]@{ FullPath = '/Common/p_common'; Name = 'p_common'; Partition = 'Common'; Description = ''; ConfigDisabled = $false; AvailabilityState = 'available'; EnabledState = 'enabled'; StatusReason = ''; Members = @() }
    )
    VirtualServers = @(
        [PSCustomObject]@{ FullPath = '/Common/vs_common'; Name = 'vs_common'; Partition = 'Common'; IpAddress = '10.10.2.1'; Port = '443'; Description = ''; ConfigDisabled = $false; AvailabilityState = 'available'; EnabledState = 'enabled'; StatusReason = ''; Pools = @('/Common/p_common') }
    )
}
$commonMemberRes = [PSCustomObject]@{
    PoolToMemberCis  = @{ '/Common/p_common' = @('ci_srv1') }
    ResolvedCiSysIds = [System.Collections.Generic.HashSet[string]]::new([string[]]@('ci_srv1'), [System.StringComparer]::OrdinalIgnoreCase)
    CiMetaBySysId    = @{ 'ci_srv1' = [PSCustomObject]@{ SysId = 'ci_srv1'; Name = 'srv1'; ClassName = 'cmdb_ci_linux_server' } }
}
$commonPlan = New-SyncPlan -F5Fqdn 'f5-prod.example.com' -F5HostCi $f5Ci -Inventory $commonInv -RelTypes $relTypes -MemberResolution $commonMemberRes
Assert-Equal $commonPlan.PoolActions[0].Fields['name'] 'p_common' 'Pool Common name sans /Common/'
Assert-True ($commonPlan.PoolActions[0].Fields['short_description'] -notmatch '/Common/') 'Pool Common short_description sans /Common/'
Assert-Equal $commonPlan.ServiceActions[0].Fields['name'] 'vs_common' 'VS Common name sans /Common/'
Assert-True ($commonPlan.ServiceActions[0].Fields['short_description'] -notmatch '/Common/') 'VS Common short_description sans /Common/'
Assert-True (@($commonPlan.RelCreateActions | Where-Object { $_.Description -match '/Common/' }).Count -eq 0) 'Descriptions relations Common sans /Common/'
Assert-True (@($commonPlan.RelCreateActions | Where-Object { $_.ChildKey -eq 'ci_f5' }).Count -eq 0) 'Aucune relation créée entre LB service Common et appliance F5'

Write-Host "`n=== 8. Export rapports (HTML / JSON / CSV) en mode -WhatIf ===" -ForegroundColor Cyan
$tempReportDir = Join-Path ([System.IO.Path]::GetTempPath()) "f5-snow-report-test-$([Guid]::NewGuid().ToString('N'))"
try {
    $sampleReport = [PSCustomObject]@{
        Timestamp    = '2026-12-22T19:30:00+01:00'
        F5Fqdn       = 'f5-test.example.com'
        F5HostCi     = [PSCustomObject]@{ SysId = 'ci_f5'; Name = 'f5-test.example.com'; ClassName = 'cmdb_ci_netgear' }
        SnowInstance = 'https://mycompany.service-now.com'
        WhatIf       = $true
        Partition    = @('Prod')
        Summary      = [PSCustomObject]@{ Applied = 0; Skipped = 0; WhatIf = 1; Failed = 0; Warnings = 1 }
        Outcomes     = @(
            [PSCustomObject]@{ Type = 'Pool'; Action = 'Create'; Target = 'Prod/p_<tag>'; Details = 'operational_status=1'; Status = 'WhatIf'; SysId = ''; Error = '' }
        )
        Warnings     = @('Warning avec <caractere> & special')
    }

    $prevWhatIf = $WhatIfPreference
    try {
        $WhatIfPreference = $true
        $htmlPath = Export-SyncReport -ReportPath (Join-Path $tempReportDir 'sub\report.html') -ReportData $sampleReport
        $jsonPath = Export-SyncReport -ReportPath (Join-Path $tempReportDir 'sub\report.json') -ReportData $sampleReport
        $csvPath  = Export-SyncReport -ReportPath (Join-Path $tempReportDir 'sub\report.csv') -ReportData $sampleReport
    }
    finally {
        $WhatIfPreference = $prevWhatIf
    }

    Assert-True (Test-Path -LiteralPath $htmlPath) 'Rapport HTML écrit même avec $WhatIfPreference=$true'
    Assert-True (Test-Path -LiteralPath $jsonPath) 'Rapport JSON écrit même avec $WhatIfPreference=$true'
    Assert-True (Test-Path -LiteralPath $csvPath) 'Rapport CSV écrit même avec $WhatIfPreference=$true'

    $htmlContent = Get-Content -LiteralPath $htmlPath -Raw -Encoding utf8
    Assert-True ($htmlContent -match '<html') 'HTML valide généré'
    Assert-True ($htmlContent -match 'f5-test\.example\.com') 'HTML contient le FQDN F5'
    Assert-True ($htmlContent -match 'SIMULATION \(-WhatIf\)') 'HTML contient le badge -WhatIf'
    Assert-True ($htmlContent -match 'Prod/p_&lt;tag&gt;') 'HTML échappe correctement les balises dans Outcomes'
    Assert-True ($htmlContent -match 'Warning avec &lt;caractere&gt; &amp; special') 'HTML échappe correctement les Warnings'
}
finally {
    if (Test-Path -LiteralPath $tempReportDir) {
        Remove-Item -LiteralPath $tempReportDir -Recurse -Force -WhatIf:$false -Confirm:$false
    }
}

Write-Host "`n=== 9. Mapping Load balancing method (fallback OOB & sys_choice dynamique) ===" -ForegroundColor Cyan
Assert-Equal (Resolve-SnowLbMethodFieldName -PropertyNames @('sys_id', 'load_balancer', 'load_balancing_method')) 'load_balancing_method' 'Détecte load_balancing_method (ignore load_balancer)'
Assert-Equal (Resolve-SnowLbMethodFieldName -PropertyNames @('sys_id', 'load_balancer', 'load_balance_method')) 'load_balance_method' 'Détecte load_balance_method'
Assert-Equal (Resolve-SnowLbMethodFieldName -PropertyNames @('sys_id', 'load_balancer', 'lb_method')) 'lb_method' 'Détecte lb_method'
Assert-Equal (Resolve-SnowLbMethodFieldName -PropertyNames @('sys_id', 'load_balancer', 'method')) 'method' 'Détecte method'
Assert-Equal (Resolve-SnowLbMethodFieldName -PropertyNames @('sys_id', 'load_balancer', 'name')) $null 'Retourne null si aucune colonne LB method présente'

Assert-Equal (ConvertTo-SnowLbMethod -F5Mode 'round-robin') 'round-robin' 'Fallback OOB: round-robin -> round-robin'
Assert-Equal (ConvertTo-SnowLbMethod -F5Mode 'least-connections-member') 'least-connections-member' 'Fallback OOB: least-connections-member -> least-connections-member'
Assert-Equal (ConvertTo-SnowLbMethod -F5Mode 'fastest-app-response') 'fastest-app-response' 'Fallback OOB: fastest-app-response -> fastest-app-response'
Assert-Equal (ConvertTo-SnowLbMethod -F5Mode 'ratio-node') 'ratio-node' 'Fallback OOB: ratio-node -> ratio-node'
Assert-Equal (ConvertTo-SnowLbMethod -F5Mode 'dynamic-ratio-member') 'dynamic-ratio-member' 'Fallback OOB: dynamic-ratio-member -> dynamic-ratio-member'
Assert-Equal (ConvertTo-SnowLbMethod -F5Mode 'dynamic-ratio-node') 'dynamic-ratio-node' 'Fallback OOB: dynamic-ratio-node -> dynamic-ratio-node'
Assert-Equal (ConvertTo-SnowLbMethod -F5Mode 'observed-member') 'observed-member' 'Fallback OOB: observed-member -> observed-member'
Assert-Equal (ConvertTo-SnowLbMethod -F5Mode 'predictive-node') 'predictive-node' 'Fallback OOB: predictive-node -> predictive-node'
Assert-Equal (ConvertTo-SnowLbMethod -F5Mode 'least-sessions') 'least-sessions' 'Fallback OOB: least-sessions -> least-sessions'
Assert-Equal (ConvertTo-SnowLbMethod -F5Mode 'custom-unknown-algo') $null 'Fallback OOB: mode inconnu -> null'

$specificChoices = @(
    [PSCustomObject]@{ Value = 'least-connections-member'; Label = 'Least Connections (member)'; Labels = @('Least Connections (member)') },
    [PSCustomObject]@{ Value = 'least-connections'; Label = 'Least Connections'; Labels = @('Least Connections') }
)
Assert-Equal (ConvertTo-SnowLbMethod -F5Mode 'least-connections-member' -Choices $specificChoices) 'least-connections-member' 'sys_choice spécifique prioritaire sur générique'

$genericChoices = @(
    [PSCustomObject]@{ Value = 'round_robin'; Label = 'Round Robin'; Labels = @('Round Robin') },
    [PSCustomObject]@{ Value = 'least_conn'; Label = 'Least Connections'; Labels = @('Least Connections') }
)
Assert-Equal (ConvertTo-SnowLbMethod -F5Mode 'least-connections-member' -Choices $genericChoices) 'least_conn' 'sys_choice générique retourne exact DB value'
Assert-Equal (ConvertTo-SnowLbMethod -F5Mode 'round-robin' -Choices $genericChoices) 'round_robin' 'sys_choice round-robin retourne round_robin'
Assert-Equal (ConvertTo-SnowLbMethod -F5Mode 'observed-member' -Choices $genericChoices) $null 'sys_choice strict: mode absent -> null'

$lbWarnings = [System.Collections.Generic.List[string]]::new()
$lbInv = [PSCustomObject]@{
    PartitionFilter = @()
    Pools = @(
        [PSCustomObject]@{ FullPath = '/Common/p_rr'; Name = 'p_rr'; Partition = 'Common'; LoadBalancingMode = 'round-robin'; Description = ''; ConfigDisabled = $false; AvailabilityState = 'available'; EnabledState = 'enabled'; StatusReason = ''; Members = @([PSCustomObject]@{ Name = '10.0.0.1:80'; IpAddress = '10.0.0.1'; Port = '80'; NodeName = '' }) },
        [PSCustomObject]@{ FullPath = '/Common/p_obs'; Name = 'p_obs'; Partition = 'Common'; LoadBalancingMode = 'observed-member'; Description = ''; ConfigDisabled = $false; AvailabilityState = 'available'; EnabledState = 'enabled'; StatusReason = ''; Members = @([PSCustomObject]@{ Name = '10.0.0.2:80'; IpAddress = '10.0.0.2'; Port = '80'; NodeName = '' }) }
    )
    VirtualServers = @(
        [PSCustomObject]@{ FullPath = '/Common/vs_lb_test'; Name = 'vs_lb_test'; Partition = 'Common'; IpAddress = '192.0.2.30'; Port = '443'; IpProtocol = 'tcp'; HasClientSsl = $true; HasHttpProfile = $true; Description = ''; ConfigDisabled = $false; AvailabilityState = 'available'; EnabledState = 'enabled'; StatusReason = ''; Pools = @('/Common/p_rr', '/Common/p_obs') }
    )
}
$lbCfg = [PSCustomObject]@{ FieldName = 'load_balance_method'; Choices = $genericChoices }
$lbMemberRes = [PSCustomObject]@{
    PoolToMemberCis   = @{
        '/Common/p_rr'  = @('ci_srv1')
        '/Common/p_obs' = @('ci_srv1')
    }
    ResolvedCiSysIds  = [System.Collections.Generic.HashSet[string]]::new([string[]]@('ci_srv1'), [System.StringComparer]::OrdinalIgnoreCase)
    CiMetaBySysId     = @{ 'ci_srv1' = [PSCustomObject]@{ SysId = 'ci_srv1'; Name = 'srv1'; ClassName = 'cmdb_ci_linux_server' } }
    UnresolvedMembers = @()
}
$lbPlan = New-SyncPlan -F5Fqdn 'f5-prod.example.com' -F5HostCi $f5Ci -Inventory $lbInv -RelTypes $relTypes -MemberResolution $lbMemberRes -LbMethodConfig $lbCfg -Warnings $lbWarnings
$pRrAction = @($lbPlan.PoolActions | Where-Object { $_.Name -eq 'p_rr' })[0]
$pObsAction = @($lbPlan.PoolActions | Where-Object { $_.Name -eq 'p_obs' })[0]
Assert-Equal $pRrAction.Fields['load_balance_method'] 'round_robin' 'New-SyncPlan remplit load_balance_method avec choix mappé'
Assert-True (-not $pObsAction.Fields.ContainsKey('load_balance_method')) 'New-SyncPlan omet load_balance_method si aucun choix ne correspond'
Assert-True (@($lbWarnings | Where-Object { $_ -like '*observed-member*' }).Count -eq 1) 'New-SyncPlan émet un warning pour méthode sans choix correspondant'

Write-Host "`n=== 10. Formatage input_url (cmdb_ci_lb_service) ===" -ForegroundColor Cyan
Assert-Equal (Format-SnowInputUrl -IpAddress '192.0.2.10' -Port '443' -IpProtocol 'tcp' -HasClientSsl $true -HasHttpProfile $true) 'https://192.0.2.10' 'HTTPS 443 omet le port par défaut'
Assert-Equal (Format-SnowInputUrl -IpAddress '192.0.2.10' -Port '8443' -IpProtocol 'tcp' -HasClientSsl $true -HasHttpProfile $true) 'https://192.0.2.10:8443' 'HTTPS 8443 conserve le port'
Assert-Equal (Format-SnowInputUrl -IpAddress '192.0.2.10' -Port '80' -IpProtocol 'tcp' -HasClientSsl $false -HasHttpProfile $true) 'http://192.0.2.10' 'HTTP 80 omet le port par défaut'
Assert-Equal (Format-SnowInputUrl -IpAddress '192.0.2.10' -Port '8080' -IpProtocol 'tcp' -HasClientSsl $false -HasHttpProfile $true) 'http://192.0.2.10:8080' 'HTTP 8080 conserve le port'
Assert-Equal (Format-SnowInputUrl -IpAddress '192.0.2.10' -Port '3389' -IpProtocol 'tcp' -HasClientSsl $false -HasHttpProfile $false) 'tcp://192.0.2.10:3389' 'TCP sans HTTP/SSL -> tcp://ip:port'
Assert-Equal (Format-SnowInputUrl -IpAddress '192.0.2.10' -Port '53' -IpProtocol 'udp' -HasClientSsl $false -HasHttpProfile $false) 'udp://192.0.2.10:53' 'UDP -> udp://ip:port'
Assert-Equal (Format-SnowInputUrl -IpAddress '2001:db8::1' -Port '8443' -IpProtocol 'tcp' -HasClientSsl $true -HasHttpProfile $false) 'https://[2001:db8::1]:8443' 'IPv6 encadrée par crochets'
Assert-Equal (Format-SnowInputUrl -IpAddress '192.0.2.10' -Port '' -IpProtocol 'tcp' -HasClientSsl $false -HasHttpProfile $false) 'tcp://192.0.2.10' 'Port vide -> sans :port'
Assert-Equal (Format-SnowInputUrl -IpAddress '' -Port '443' -IpProtocol 'tcp' -HasClientSsl $true -HasHttpProfile $false) $null 'IP vide -> null'

$urlInv = [PSCustomObject]@{
    PartitionFilter = @()
    Pools = @(
        [PSCustomObject]@{ FullPath = '/Common/p_https'; Name = 'p_https'; Partition = 'Common'; Description = ''; ConfigDisabled = $false; AvailabilityState = 'available'; EnabledState = 'enabled'; StatusReason = ''; Members = @() }
    )
    VirtualServers = @(
        [PSCustomObject]@{ FullPath = '/Common/vs_https'; Name = 'vs_https'; Partition = 'Common'; IpAddress = '192.0.2.20'; Port = '443'; IpProtocol = 'tcp'; HasClientSsl = $true; HasHttpProfile = $true; Description = ''; ConfigDisabled = $false; AvailabilityState = 'available'; EnabledState = 'enabled'; StatusReason = ''; Pools = @('/Common/p_https') }
    )
}
$urlMemberRes = [PSCustomObject]@{
    PoolToMemberCis   = @{ '/Common/p_https' = @('ci_srv1') }
    ResolvedCiSysIds  = [System.Collections.Generic.HashSet[string]]::new([string[]]@('ci_srv1'), [System.StringComparer]::OrdinalIgnoreCase)
    CiMetaBySysId     = @{ 'ci_srv1' = [PSCustomObject]@{ SysId = 'ci_srv1'; Name = 'srv1'; ClassName = 'cmdb_ci_linux_server' } }
    UnresolvedMembers = @()
}
$urlPlan = New-SyncPlan -F5Fqdn 'f5-prod.example.com' -F5HostCi $f5Ci -Inventory $urlInv -RelTypes $relTypes -MemberResolution $urlMemberRes
Assert-Equal $urlPlan.ServiceActions[0].Fields['input_url'] 'https://192.0.2.20' 'New-SyncPlan renseigne input_url sur cmdb_ci_lb_service'

Write-Host "`n=== 11. Membres de pool de classe Load Balancer Service (cmdb_ci_lb_service) ===" -ForegroundColor Cyan
$epExplicit = Get-SnowLbServiceEndpointInfo -Record ([PSCustomObject]@{ sys_id = 'lb_1'; name = 'vip-https'; ip_address = '10.10.1.50'; port = '8443'; input_url = 'https://api.example.com:8443'; sys_class_name = 'cmdb_ci_lb_service' })
Assert-Equal $epExplicit.IpAddress '10.10.1.50' 'Endpoint info extrait ip_address'
Assert-Equal $epExplicit.Port '8443' 'Endpoint info extrait port explicite'
Assert-Equal $epExplicit.UrlHost 'api.example.com' 'Endpoint info extrait host d''input_url'

$epHttpsDef = Get-SnowLbServiceEndpointInfo -Record ([PSCustomObject]@{ sys_id = 'lb_2'; name = 'vip-443'; ip_address = ''; port = ''; input_url = 'https://10.10.1.50'; sys_class_name = 'cmdb_ci_lb_service' })
Assert-Equal $epHttpsDef.IpAddress '10.10.1.50' 'Endpoint info fallback IP depuis input_url'
Assert-Equal $epHttpsDef.Port '443' 'Endpoint info déduit port 443 pour https://'

$epHttpDef = Get-SnowLbServiceEndpointInfo -Record ([PSCustomObject]@{ sys_id = 'lb_3'; name = 'vip-80'; ip_address = '10.10.1.50'; port = '0'; input_url = 'http://web.example.com'; sys_class_name = 'cmdb_ci_lb_service' })
Assert-Equal $epHttpDef.Port '80' 'Endpoint info déduit port 80 pour http:// (port=0)'

$epAll = Get-SnowLbServiceEndpointInfo -Record ([PSCustomObject]@{ sys_id = 'lb_4'; name = 'vip-ha'; ip_address = '10.10.1.60'; port = ''; input_url = 'all://10.10.1.60'; sys_class_name = 'cmdb_ci_lb_service' })
Assert-Equal $epAll.Port '' 'Endpoint info conserve port vide (wildcard) pour all://'

$epIpv6 = Get-SnowLbServiceEndpointInfo -Record ([PSCustomObject]@{ sys_id = 'lb_5'; name = 'vip-v6'; ip_address = ''; port = ''; input_url = 'https://[2001:db8::50]:9443'; sys_class_name = 'cmdb_ci_lb_service' })
Assert-Equal $epIpv6.IpAddress '2001:db8::50' 'Endpoint info extrait IPv6 depuis input_url'
Assert-Equal $epIpv6.Port '9443' 'Endpoint info extrait port IPv6'

$lbRecsIp = @(
    [PSCustomObject]@{ sys_id = 'lbs_443'; name = 'vip-app-443'; ip_address = '10.10.1.50'; port = '443'; input_url = 'https://10.10.1.50'; sys_class_name = 'cmdb_ci_lb_service' },
    [PSCustomObject]@{ sys_id = 'lbs_80'; name = 'vip-app-80'; ip_address = '10.10.1.50'; port = '80'; input_url = 'http://10.10.1.50'; sys_class_name = 'cmdb_ci_lb_service' },
    [PSCustomObject]@{ sys_id = 'lbs_ha'; name = 'vip-ha'; ip_address = '10.10.1.60'; port = ''; input_url = 'all://10.10.1.60'; sys_class_name = 'cmdb_ci_lb_service' },
    [PSCustomObject]@{ sys_id = 'lbs_single'; name = 'vip-single'; ip_address = '10.10.1.70'; port = '8080'; input_url = 'http://10.10.1.70:8080'; sys_class_name = 'cmdb_ci_lb_service' },
    [PSCustomObject]@{ sys_id = 'lbs_prio'; name = 'vip-prio'; ip_address = '10.10.1.80'; port = '443'; input_url = 'https://10.10.1.80'; sys_class_name = 'cmdb_ci_lb_service' }
)
$lbRecsName = @(
    [PSCustomObject]@{ sys_id = 'lbs_host_exact'; name = 'rule-api'; ip_address = '10.10.2.10'; port = '443'; input_url = 'https://api.example.com'; sys_class_name = 'cmdb_ci_lb_service' },
    [PSCustomObject]@{ sys_id = 'lbs_host_other'; name = 'rule-my-api'; ip_address = '10.10.2.11'; port = '443'; input_url = 'https://my-api.example.com'; sys_class_name = 'cmdb_ci_lb_service' }
)
$srvPrio = @(
    [PSCustomObject]@{ sys_id = 'srv_prio'; name = 'srv01'; ip_address = '10.10.1.80'; sys_class_name = 'cmdb_ci_linux_server' }
)
$lbMemberPools = @(
    [PSCustomObject]@{ FullPath = '/Common/p_443'; Members = @([PSCustomObject]@{ Name = '10.10.1.50:443'; IpAddress = '10.10.1.50'; Port = '443'; NodeName = '' }) },
    [PSCustomObject]@{ FullPath = '/Common/p_mismatch'; Members = @([PSCustomObject]@{ Name = '10.10.1.50:8080'; IpAddress = '10.10.1.50'; Port = '8080'; NodeName = '' }) },
    [PSCustomObject]@{ FullPath = '/Common/p_ha'; Members = @([PSCustomObject]@{ Name = '10.10.1.60:8443'; IpAddress = '10.10.1.60'; Port = '8443'; NodeName = '' }) },
    [PSCustomObject]@{ FullPath = '/Common/p_ambig'; Members = @([PSCustomObject]@{ Name = '10.10.1.50:0'; IpAddress = '10.10.1.50'; Port = '0'; NodeName = '' }) },
    [PSCustomObject]@{ FullPath = '/Common/p_single'; Members = @([PSCustomObject]@{ Name = '10.10.1.70:0'; IpAddress = '10.10.1.70'; Port = ''; NodeName = '' }) },
    [PSCustomObject]@{ FullPath = '/Common/p_prio'; Members = @([PSCustomObject]@{ Name = '10.10.1.80:443'; IpAddress = '10.10.1.80'; Port = '443'; NodeName = '' }) },
    [PSCustomObject]@{ FullPath = '/Common/p_host'; Members = @([PSCustomObject]@{ Name = 'api.example.com:443'; IpAddress = ''; Port = '443'; NodeName = 'api.example.com' }) }
)
$lbMemberWarnings = [System.Collections.Generic.List[string]]::new()
$lbMRes = Resolve-SnowPoolMembers -Pools $lbMemberPools `
    -ServerRecordsByIp $srvPrio `
    -LbServiceRecordsByIp $lbRecsIp `
    -LbServiceRecordsByName $lbRecsName `
    -Warnings $lbMemberWarnings

Assert-Equal ($lbMRes.PoolToMemberCis['/Common/p_443'] -join ',') 'lbs_443' 'IP+port désambiguïse 10.10.1.50:443 vs :80'
Assert-Equal $lbMRes.PoolToMemberCis['/Common/p_mismatch'].Count 0 'Port explicite 8080 ne matche ni :80 ni :443'
Assert-Equal ($lbMRes.PoolToMemberCis['/Common/p_ha'] -join ',') 'lbs_ha' 'Fallback wildcard port vide (all://) matche 8443'
Assert-Equal $lbMRes.PoolToMemberCis['/Common/p_ambig'].Count 0 'Port 0 avec 2 LB services sur même IP -> ambiguïté'
Assert-Equal ($lbMRes.PoolToMemberCis['/Common/p_single'] -join ',') 'lbs_single' 'Port vide avec 1 seul LB service sur même IP -> résolu'
Assert-Equal ($lbMRes.PoolToMemberCis['/Common/p_prio'] -join ',') 'srv_prio' 'Priorité : cmdb_ci_server gagne sur cmdb_ci_lb_service'
Assert-Equal ($lbMRes.PoolToMemberCis['/Common/p_host'] -join ',') 'lbs_host_exact' 'Match exact par host d''input_url (pas de faux positif my-api)'
Assert-True ($lbMRes.AmbiguousCount -eq 1) 'AmbiguousCount = 1 pour port 0 sur 2 LB services'
Assert-True ($lbMRes.UnresolvedCount -eq 1) 'UnresolvedCount = 1 pour port 8080 absent'

# New-SyncPlan : création lien LB pool -> LB service, suppression lien obsolète, anti-boucle 2 sauts
$cycWarnings = [System.Collections.Generic.List[string]]::new()
$cycInv = [PSCustomObject]@{
    PartitionFilter = @()
    Pools = @(
        [PSCustomObject]@{ FullPath = '/Common/p_chain'; Name = 'p_chain'; Partition = 'Common'; LoadBalancingMode = ''; Description = ''; ConfigDisabled = $false; AvailabilityState = 'available'; EnabledState = 'enabled'; StatusReason = ''; Members = @() },
        [PSCustomObject]@{ FullPath = '/Common/p_loop'; Name = 'p_loop'; Partition = 'Common'; LoadBalancingMode = ''; Description = ''; ConfigDisabled = $false; AvailabilityState = 'available'; EnabledState = 'enabled'; StatusReason = ''; Members = @() }
    )
    VirtualServers = @(
        [PSCustomObject]@{ FullPath = '/Common/vs_front'; Name = 'vs_front'; Partition = 'Common'; IpAddress = '192.0.2.90'; Port = '443'; IpProtocol = 'tcp'; HasClientSsl = $true; HasHttpProfile = $true; Description = ''; ConfigDisabled = $false; AvailabilityState = 'available'; EnabledState = 'enabled'; StatusReason = ''; Pools = @('/Common/p_chain') },
        [PSCustomObject]@{ FullPath = '/Common/vs_loop'; Name = 'vs_loop'; Partition = 'Common'; IpAddress = '192.0.2.91'; Port = '443'; IpProtocol = 'tcp'; HasClientSsl = $true; HasHttpProfile = $true; Description = ''; ConfigDisabled = $false; AvailabilityState = 'available'; EnabledState = 'enabled'; StatusReason = ''; Pools = @('/Common/p_loop') }
    )
}
$cycExistingPools = @(
    [PSCustomObject]@{ sys_id = 'p_chain_id'; name = 'p_chain'; correlation_id = 'f5:f5-prod.example.com:pool:/common/p_chain'; load_balancer = $f5Ci.SysId; discovery_source = 'F5-LTM-Sync'; operational_status = '1'; short_description = '' },
    [PSCustomObject]@{ sys_id = 'p_loop_id'; name = 'p_loop'; correlation_id = 'f5:f5-prod.example.com:pool:/common/p_loop'; load_balancer = $f5Ci.SysId; discovery_source = 'F5-LTM-Sync'; operational_status = '1'; short_description = '' }
)
$cycExistingSvcs = @(
    [PSCustomObject]@{ sys_id = 'vs_front_id'; name = 'vs_front'; correlation_id = 'f5:f5-prod.example.com:vs:/common/vs_front'; load_balancer = $f5Ci.SysId; discovery_source = 'F5-LTM-Sync'; operational_status = '1'; short_description = ''; ip_address = '192.0.2.90'; port = '443'; input_url = 'https://192.0.2.90' },
    [PSCustomObject]@{ sys_id = 'vs_loop_id'; name = 'vs_loop'; correlation_id = 'f5:f5-prod.example.com:vs:/common/vs_loop'; load_balancer = $f5Ci.SysId; discovery_source = 'F5-LTM-Sync'; operational_status = '1'; short_description = ''; ip_address = '192.0.2.91'; port = '443'; input_url = 'https://192.0.2.91' }
)
$cycExistingRels = @(
    [PSCustomObject]@{ sys_id = 'r_keep_svc'; parent = 'vs_front_id'; child = 'p_chain_id'; type = $relTypes.DependsOnSysId; 'child.sys_class_name' = 'cmdb_ci_lb_pool' },
    [PSCustomObject]@{ sys_id = 'r_keep_bs'; parent = 'bs_1'; child = 'vs_front_id'; type = $relTypes.DependsOnSysId; 'child.sys_class_name' = 'cmdb_ci_lb_service' },
    [PSCustomObject]@{ sys_id = 'r_obs_lbs'; parent = 'p_chain_id'; child = 'lbs_old_target'; type = $relTypes.DependsOnSysId; 'child.sys_class_name' = 'cmdb_ci_lb_service' }
)
$cycMemberRes = [PSCustomObject]@{
    PoolToMemberCis   = @{
        '/Common/p_chain' = @('lbs_443')
        '/Common/p_loop'  = @('vs_loop_id', 'ci_srv1')
    }
    ResolvedCiSysIds  = [System.Collections.Generic.HashSet[string]]::new([string[]]@('lbs_443', 'vs_loop_id', 'ci_srv1'), [System.StringComparer]::OrdinalIgnoreCase)
    CiMetaBySysId     = @{
        'lbs_443'    = [PSCustomObject]@{ SysId = 'lbs_443'; Name = 'vip-app-443'; ClassName = 'cmdb_ci_lb_service' }
        'vs_loop_id' = [PSCustomObject]@{ SysId = 'vs_loop_id'; Name = 'vs_loop'; ClassName = 'cmdb_ci_lb_service' }
        'ci_srv1'    = [PSCustomObject]@{ SysId = 'ci_srv1'; Name = 'srv1'; ClassName = 'cmdb_ci_linux_server' }
    }
    UnresolvedMembers = @()
}
$cycPlan = New-SyncPlan -F5Fqdn 'f5-prod.example.com' -F5HostCi $f5Ci -Inventory $cycInv -RelTypes $relTypes -MemberResolution $cycMemberRes `
    -ExistingPools $cycExistingPools -ExistingServices $cycExistingSvcs -ExistingRelations $cycExistingRels -Warnings $cycWarnings

Assert-True (@($cycPlan.RelCreateActions | Where-Object { $_.ParentKey -eq 'p_chain_id' -and $_.ChildKey -eq 'lbs_443' }).Count -eq 1) 'New-SyncPlan crée la relation LB pool -> LB service'
Assert-True (@($cycPlan.RelCreateActions | Where-Object { $_.ParentKey -eq 'p_loop_id' -and $_.ChildKey -eq 'vs_loop_id' }).Count -eq 0) 'New-SyncPlan bloque la boucle 2 sauts vs_loop -> p_loop -> vs_loop'
Assert-True (@($cycWarnings | Where-Object { $_ -like '*circulaire*' }).Count -eq 1) 'New-SyncPlan émet un avertissement de boucle circulaire évitée'
Assert-True (@($cycPlan.RelDeleteActions | ForEach-Object { $_.RelSysId }) -contains 'r_obs_lbs') 'New-SyncPlan supprime le lien obsolète LB pool -> LB service'
Assert-True (@($cycPlan.RelDeleteActions | ForEach-Object { $_.RelSysId }) -notcontains 'r_keep_svc') 'New-SyncPlan préserve le lien actif LB service -> LB pool'
Assert-True (@($cycPlan.RelDeleteActions | ForEach-Object { $_.RelSysId }) -notcontains 'r_keep_bs') 'New-SyncPlan préserve le lien Business service -> LB service'

Write-Host "`n=== 12. Exclusion des LB Pools sans enfant CMDB, cascade LB Services & détail des updates ===" -ForegroundColor Cyan
$npWarnings = [System.Collections.Generic.List[string]]::new()
$npInv = [PSCustomObject]@{
    PartitionFilter = @('Prod')
    Pools = @(
        [PSCustomObject]@{ FullPath = '/Prod/p_valid'; Name = 'p_valid'; Partition = 'Prod'; LoadBalancingMode = ''; Description = ''; ConfigDisabled = $false; AvailabilityState = 'available'; EnabledState = 'enabled'; StatusReason = ''; Members = @([PSCustomObject]@{ Name = '10.10.1.10:80'; IpAddress = '10.10.1.10'; Port = '80'; NodeName = '' }) },
        [PSCustomObject]@{ FullPath = '/Prod/p_no_cmdb'; Name = 'p_no_cmdb'; Partition = 'Prod'; LoadBalancingMode = ''; Description = ''; ConfigDisabled = $false; AvailabilityState = 'available'; EnabledState = 'enabled'; StatusReason = ''; Members = @([PSCustomObject]@{ Name = '10.99.0.10:80'; IpAddress = '10.99.0.10'; Port = '80'; NodeName = '' }) },
        [PSCustomObject]@{ FullPath = '/Prod/p_empty_new'; Name = 'p_empty_new'; Partition = 'Prod'; LoadBalancingMode = ''; Description = ''; ConfigDisabled = $false; AvailabilityState = 'available'; EnabledState = 'enabled'; StatusReason = ''; Members = @() },
        [PSCustomObject]@{ FullPath = '/Prod/p_empty_existing'; Name = 'p_empty_existing'; Partition = 'Prod'; LoadBalancingMode = ''; Description = ''; ConfigDisabled = $false; AvailabilityState = 'available'; EnabledState = 'enabled'; StatusReason = ''; Members = @() },
        [PSCustomObject]@{ FullPath = '/Prod/p_orphan_with_cmdb'; Name = 'p_orphan_with_cmdb'; Partition = 'Prod'; LoadBalancingMode = ''; Description = ''; ConfigDisabled = $false; AvailabilityState = 'available'; EnabledState = 'enabled'; StatusReason = ''; Members = @([PSCustomObject]@{ Name = '10.10.1.11:80'; IpAddress = '10.10.1.11'; Port = '80'; NodeName = '' }) }
    )
    VirtualServers = @(
        [PSCustomObject]@{ FullPath = '/Prod/vs_nopool_new'; Name = 'vs_nopool_new'; Partition = 'Prod'; IpAddress = '192.0.2.100'; Port = '80'; IpProtocol = 'tcp'; HasClientSsl = $false; HasHttpProfile = $true; Description = ''; ConfigDisabled = $false; AvailabilityState = 'available'; EnabledState = 'enabled'; StatusReason = ''; Pools = @() },
        [PSCustomObject]@{ FullPath = '/Prod/vs_cascade_new'; Name = 'vs_cascade_new'; Partition = 'Prod'; IpAddress = '192.0.2.103'; Port = '443'; IpProtocol = 'tcp'; HasClientSsl = $true; HasHttpProfile = $true; Description = ''; ConfigDisabled = $false; AvailabilityState = 'available'; EnabledState = 'enabled'; StatusReason = ''; Pools = @('/Prod/p_no_cmdb') },
        [PSCustomObject]@{ FullPath = '/Prod/vs_cascade_existing'; Name = 'vs_cascade_existing'; Partition = 'Prod'; IpAddress = '192.0.2.101'; Port = '443'; IpProtocol = 'tcp'; HasClientSsl = $true; HasHttpProfile = $true; Description = ''; ConfigDisabled = $false; AvailabilityState = 'available'; EnabledState = 'enabled'; StatusReason = ''; Pools = @('/Prod/p_empty_existing') },
        [PSCustomObject]@{ FullPath = '/Prod/vs_partial'; Name = 'vs_partial'; Partition = 'Prod'; IpAddress = '192.0.2.104'; Port = '443'; IpProtocol = 'tcp'; HasClientSsl = $true; HasHttpProfile = $true; Description = ''; ConfigDisabled = $false; AvailabilityState = 'available'; EnabledState = 'enabled'; StatusReason = ''; Pools = @('/Prod/p_no_cmdb', '/Prod/p_valid') },
        [PSCustomObject]@{ FullPath = '/Prod/vs_cross_part'; Name = 'vs_cross_part'; Partition = 'Prod'; IpAddress = '192.0.2.102'; Port = '443'; IpProtocol = 'tcp'; HasClientSsl = $true; HasHttpProfile = $true; Description = ''; ConfigDisabled = $false; AvailabilityState = 'available'; EnabledState = 'enabled'; StatusReason = ''; Pools = @('/Common/p_external') }
    )
}
$npMemberRes = [PSCustomObject]@{
    PoolToMemberCis   = @{
        '/Prod/p_valid'            = @('ci_srv_valid')
        '/Prod/p_orphan_with_cmdb' = @('ci_srv_valid')
    }
    ResolvedCiSysIds  = [System.Collections.Generic.HashSet[string]]::new([string[]]@('ci_srv_valid'), [System.StringComparer]::OrdinalIgnoreCase)
    CiMetaBySysId     = @{ 'ci_srv_valid' = [PSCustomObject]@{ SysId = 'ci_srv_valid'; Name = 'srv-valid'; ClassName = 'cmdb_ci_linux_server' } }
    UnresolvedMembers = @()
}
$npExistingPools = @(
    [PSCustomObject]@{ sys_id = 'p_empty_ext_id'; name = 'Prod/p_empty_existing'; correlation_id = 'f5:f5-prod.example.com:pool:/prod/p_empty_existing'; load_balancer = $f5Ci.SysId; discovery_source = 'F5-LTM-Sync'; operational_status = '1'; short_description = '' },
    [PSCustomObject]@{ sys_id = 'p_orphan_ext_id'; name = 'Prod/p_orphan_with_cmdb'; correlation_id = 'f5:f5-prod.example.com:pool:/Prod/p_orphan_with_cmdb'; load_balancer = $f5Ci.SysId; operational_status = '1'; short_description = '' }
)
$npExistingSvcs = @(
    [PSCustomObject]@{ sys_id = 'vs_cas_ext_id'; name = 'Prod/vs_cascade_existing'; correlation_id = 'f5:f5-prod.example.com:vs:/prod/vs_cascade_existing'; load_balancer = $f5Ci.SysId; discovery_source = 'F5-LTM-Sync'; operational_status = '1'; short_description = '' }
)
$npExistingRels = @(
    [PSCustomObject]@{ sys_id = 'r_np_obs_pool'; parent = 'vs_cas_ext_id'; child = 'p_empty_ext_id'; type = $relTypes.DependsOnSysId; 'child.sys_class_name' = 'cmdb_ci_lb_pool' },
    [PSCustomObject]@{ sys_id = 'r_np_obs_srv'; parent = 'p_empty_ext_id'; child = 'srv_old_id'; type = $relTypes.DependsOnSysId; 'child.sys_class_name' = 'cmdb_ci_linux_server' },
    [PSCustomObject]@{ sys_id = 'r_np_keep_bs'; parent = 'bs_np_1'; child = 'vs_cas_ext_id'; type = $relTypes.DependsOnSysId; 'child.sys_class_name' = 'cmdb_ci_lb_service' }
)
$npPlan = New-SyncPlan -F5Fqdn 'f5-prod.example.com' -F5HostCi $f5Ci -Inventory $npInv -RelTypes $relTypes -MemberResolution $npMemberRes `
    -ExistingPools $npExistingPools -ExistingServices $npExistingSvcs -ExistingRelations $npExistingRels -Warnings $npWarnings

Assert-Equal $npPlan.SkippedPoolCount 4 'SkippedPoolCount = 4 (p_no_cmdb + p_empty_new + p_empty_existing + p_orphan_with_cmdb)'
Assert-Equal $npPlan.SkippedNoPoolServiceCount 3 'SkippedNoPoolServiceCount = 3 (vs_nopool_new + vs_cascade_new + vs_cascade_existing)'
Assert-True (@($npPlan.PoolActions | Where-Object { $_.Name -eq 'Prod/p_orphan_with_cmdb' -and $_.Action -eq 'Create' }).Count -eq 0) 'Pool orphelin avec membre CMDB non créé'
Assert-True (@($npPlan.PoolActions | Where-Object { $_.Action -eq 'Retire' -and $_.SysId -eq 'p_orphan_ext_id' -and $_.Fields['operational_status'] -eq '6' }).Count -eq 1) 'Pool existant devenu orphelin (sans VS parent) retiré (6)'
Assert-True (@($npWarnings | Where-Object { $_ -like '*p_orphan_with_cmdb*aucun LB service parent actif*' }).Count -eq 1) 'Warning explicite pour pool sans LB service parent actif'
Assert-True (@($npPlan.PoolActions | Where-Object { $_.Name -eq 'Prod/p_no_cmdb' }).Count -eq 0) 'Pool avec membre absent de CMDB non créé'
Assert-True (@($npPlan.PoolActions | Where-Object { $_.Name -eq 'Prod/p_empty_new' }).Count -eq 0) 'Pool sans membre source non créé'
$npRetirePool = @($npPlan.PoolActions | Where-Object { $_.Action -eq 'Retire' -and $_.SysId -eq 'p_empty_ext_id' })[0]
Assert-Equal $npRetirePool.Fields['operational_status'] '6' 'Pool existant sans membre CMDB passé en Retired (6)'
Assert-Equal $npRetirePool.FieldChanges['operational_status'].Old '1' 'FieldChanges Retire pool : Old=1'
Assert-Equal $npRetirePool.FieldChanges['operational_status'].New '6' 'FieldChanges Retire pool : New=6'
Assert-True (@($npPlan.ServiceActions | Where-Object { $_.Name -eq 'Prod/vs_nopool_new' }).Count -eq 0) 'VS sans pool absent de CMDB non créé'
Assert-True (@($npPlan.ServiceActions | Where-Object { $_.Name -eq 'Prod/vs_cascade_new' }).Count -eq 0) 'Cascade : VS dont le seul pool est exclu non créé'
Assert-True (@($npPlan.ServiceActions | Where-Object { $_.Action -eq 'Retire' -and $_.SysId -eq 'vs_cas_ext_id' -and $_.Fields['operational_status'] -eq '6' }).Count -eq 1) 'Cascade : VS existant dont le seul pool est exclu retiré (6)'
Assert-True (@($npPlan.ServiceActions | Where-Object { $_.Action -eq 'Create' -and $_.Name -eq 'Prod/vs_partial' }).Count -eq 1) 'VS avec 1 pool exclu + 1 pool valide conservé'
Assert-True (@($npPlan.RelCreateActions | Where-Object { $_.ParentKey -eq 'NEW:vs:/Prod/vs_partial' -and $_.ChildKey -eq 'NEW:pool:/Prod/p_valid' }).Count -eq 1) 'VS partiel lié uniquement au pool valide'
Assert-True (@($npWarnings | Where-Object { $_ -like "*absent de l'inventaire*" -and $_ -like '*p_no_cmdb*' }).Count -eq 0) 'Aucun warning parasite absent inventaire pour pool exclu p_no_cmdb'
Assert-True (@($npPlan.ServiceActions | Where-Object { $_.Action -eq 'Create' -and $_.Name -eq 'Prod/vs_cross_part' }).Count -eq 1) 'VS avec pool hors filtre partition conservé'
Assert-True (@($npPlan.RelDeleteActions | ForEach-Object { $_.RelSysId }) -contains 'r_np_obs_pool') 'Ancien lien LB service exclu -> LB pool exclu supprimé'
Assert-True (@($npPlan.RelDeleteActions | ForEach-Object { $_.RelSysId }) -contains 'r_np_obs_srv') 'Ancien lien LB pool exclu -> Serveur supprimé'
Assert-True (@($npPlan.RelDeleteActions | ForEach-Object { $_.RelSysId }) -notcontains 'r_np_keep_bs') 'Lien entrant Business service -> LB service préservé'
Assert-True (@($npWarnings | Where-Object { $_ -like '*aucun membre résolu en CMDB*' }).Count -eq 1) 'Warning explicite pour pool sans membre résolu en CMDB'

# Détails lisibles des Updates dans Format-SnowActionDetails & HTML
$updDetails = Format-SnowActionDetails -Action $adoptPoolAction[0]
Assert-True ($updDetails -match "load_balancer\s*:\s*'\(vide\)'\s*->\s*'ci_f5'") 'Format-SnowActionDetails explique old -> new (vide)'
$htmlDiffReport = [PSCustomObject]@{
    Timestamp    = '2026-12-31T11:15:00+01:00'
    F5Fqdn       = 'f5-test.example.com'
    SnowInstance = 'https://mycompany.service-now.com'
    WhatIf       = $true
    Partition    = @('Prod')
    Summary      = [PSCustomObject]@{ Applied = 0; Skipped = 0; WhatIf = 1; Failed = 0; Warnings = 0 }
    Outcomes     = @(
        [PSCustomObject]@{ Type = 'Pool'; Action = 'Update'; Target = 'Prod/p_upd'; Details = "operational_status : '2' -> '1'; short_description : 'old; desc' -> 'new <desc>'"; Status = 'WhatIf'; SysId = 'p_1'; Error = '' }
    )
    Warnings     = @()
}
$diffHtml = ConvertTo-SyncHtmlReport -ReportData $htmlDiffReport
Assert-True ($diffHtml -match 'diff-line') 'HTML affiche chaque champ modifié dans un bloc diff-line'
Assert-True ($diffHtml -match "old; desc") 'HTML conserve les points-virgules à l''intérieur d''une valeur'
Assert-True ($diffHtml -match 'new &lt;desc&gt;') 'HTML encode correctement les caractères spéciaux dans new'
Assert-True ($diffHtml -match '&rarr;') 'HTML affiche la flèche old -> new'

Write-Host "`n=== 13. discovery_source opt-in & vérification post-écriture ===" -ForegroundColor Cyan
$dsInv = [PSCustomObject]@{
    PartitionFilter = @()
    Pools = @(
        [PSCustomObject]@{ FullPath = '/Common/p_ds'; Name = 'p_ds'; Partition = 'Common'; Description = ''; ConfigDisabled = $false; AvailabilityState = 'available'; EnabledState = 'enabled'; StatusReason = ''; Members = @([PSCustomObject]@{ Name = '10.10.1.10:80'; IpAddress = '10.10.1.10'; Port = '80'; NodeName = '' }) }
    )
    VirtualServers = @(
        [PSCustomObject]@{ FullPath = '/Common/vs_ds'; Name = 'vs_ds'; Partition = 'Common'; IpAddress = '192.0.2.50'; Port = '443'; IpProtocol = 'tcp'; HasClientSsl = $true; HasHttpProfile = $true; Description = ''; ConfigDisabled = $false; AvailabilityState = 'available'; EnabledState = 'enabled'; StatusReason = ''; Pools = @('/Common/p_ds') }
    )
}
$dsMemberRes = [PSCustomObject]@{
    PoolToMemberCis   = @{ '/Common/p_ds' = @('ci_srv_ds') }
    ResolvedCiSysIds  = [System.Collections.Generic.HashSet[string]]::new([string[]]@('ci_srv_ds'), [System.StringComparer]::OrdinalIgnoreCase)
    CiMetaBySysId     = @{ 'ci_srv_ds' = [PSCustomObject]@{ SysId = 'ci_srv_ds'; Name = 'srv-ds'; ClassName = 'cmdb_ci_linux_server' } }
    UnresolvedMembers = @()
}
$dsExistingPool = @(
    [PSCustomObject]@{ sys_id = 'p_ds_id'; name = 'p_ds'; correlation_id = 'f5:f5-prod.example.com:pool:/Common/p_ds'; load_balancer = $f5Ci.SysId; discovery_source = ''; operational_status = '1'; short_description = 'F5 Pool p_ds [availability=available; enabled=enabled]' }
)
$dsPlanDefault = New-SyncPlan -F5Fqdn 'f5-prod.example.com' -F5HostCi $f5Ci -Inventory $dsInv -RelTypes $relTypes -MemberResolution $dsMemberRes -ExistingPools $dsExistingPool
Assert-Equal $dsPlanDefault.PoolActions.Count 0 'discovery_source omis par défaut -> 0 Update si seul discovery_source est vide'

$dsPlanCreate = New-SyncPlan -F5Fqdn 'f5-prod.example.com' -F5HostCi $f5Ci -Inventory $dsInv -RelTypes $relTypes -MemberResolution $dsMemberRes
Assert-True (-not $dsPlanCreate.PoolActions[0].Fields.ContainsKey('discovery_source')) 'discovery_source absent du Create par défaut'

$dsPlanOptIn = New-SyncPlan -F5Fqdn 'f5-prod.example.com' -F5HostCi $f5Ci -Inventory $dsInv -RelTypes $relTypes -MemberResolution $dsMemberRes -ExistingPools $dsExistingPool -DiscoverySource 'Manual Entry'
Assert-Equal $dsPlanOptIn.PoolActions[0].Fields['discovery_source'] 'Manual Entry' 'discovery_source inclus lorsque -DiscoverySource est fourni'

$savedWarnings = [System.Collections.Generic.List[string]]::new()
$mockResultOk = [PSCustomObject]@{
    name          = 'p_ds'
    load_balancer = [PSCustomObject]@{ value = 'ci_f5'; link = 'https://mycompany.service-now.com/api/now/table/cmdb_ci/ci_f5' }
    port          = '443'
}
$mismOk = @(Test-SnowSavedFields -ResultRecord $mockResultOk -SentFields @{ name = 'p_ds'; load_balancer = 'ci_f5'; port = '443' } -ObjectType 'pool' -ObjectName 'p_ds' -Warnings $savedWarnings)
Assert-Equal $mismOk.Count 0 'Test-SnowSavedFields silencieux quand tous les champs correspondent (incl. référence)'
Assert-Equal $savedWarnings.Count 0 'Aucun warning quand tous les champs sont enregistrés'

$mockResultDrop = [PSCustomObject]@{
    name             = 'p_ds'
    discovery_source = ''
    input_url        = 'http://192.0.2.1'
}
$mismDrop = @(Test-SnowSavedFields -ResultRecord $mockResultDrop -SentFields @{ name = 'p_ds'; discovery_source = 'Manual Entry'; input_url = 'https://192.0.2.1' } -ObjectType 'service' -ObjectName 'vs_ds' -Warnings $savedWarnings)
Assert-Equal ($mismDrop -join ',') 'discovery_source,input_url' 'Test-SnowSavedFields détecte les champs ignorés ou altérés'
Assert-Equal $savedWarnings.Count 2 'Test-SnowSavedFields émet 1 warning par champ non enregistré'

Write-Host "`n=== 14. Extraction F5 APM (Access Profile -> Access Policy -> Macros -> resource-assign -> Pools) ===" -ForegroundColor Cyan
$apmMockVs = @(
    [PSCustomObject]@{
        fullPath = '/Common/vs_portal_https'; name = 'vs_portal_https'; partition = 'Common'
        destination = '/Common/192.0.2.77:443'; ipProtocol = 'tcp'
        profilesReference = [PSCustomObject]@{ items = @([PSCustomObject]@{ fullPath = '/Common/ap_portal'; name = 'ap_portal'; partition = 'Common'; context = 'all' }) }
    }
)
$apmMockPools = @(
    [PSCustomObject]@{ fullPath = '/Common/pool_direct'; name = 'pool_direct'; partition = 'Common'; membersReference = [PSCustomObject]@{ items = @() } },
    [PSCustomObject]@{ fullPath = '/Common/pool_macro'; name = 'pool_macro'; partition = 'Common'; membersReference = [PSCustomObject]@{ items = @() } },
    [PSCustomObject]@{ fullPath = '/Common/pool_nested'; name = 'pool_nested'; partition = 'Common'; membersReference = [PSCustomObject]@{ items = @() } },
    [PSCustomObject]@{ fullPath = '/Common/pool_unused'; name = 'pool_unused'; partition = 'Common'; membersReference = [PSCustomObject]@{ items = @() } }
)
$apmMockProfiles = @(
    [PSCustomObject]@{ fullPath = '/Common/ap_portal'; name = 'ap_portal'; partition = 'Common'; accessPolicy = '/Common/ap_portal' }
)
$apmMockPolicies = @(
    [PSCustomObject]@{
        fullPath = '/Common/ap_portal'; name = 'ap_portal'; partition = 'Common'
        macros = @('/Common/macro_app1')
        items  = @([PSCustomObject]@{ name = 'item_direct'; partition = 'Common' })
    },
    [PSCustomObject]@{
        fullPath = '/Common/macro_app1'; name = 'macro_app1'; partition = 'Common'
        macros = @('/Common/macro_nested')
        items  = @([PSCustomObject]@{ name = 'item_macro'; partition = 'Common' })
    },
    [PSCustomObject]@{
        fullPath = '/Common/macro_nested'; name = 'macro_nested'; partition = 'Common'
        macros = @('/Common/macro_app1') # cycle volontaire pour vérifier la protection anti-boucle
        items  = @([PSCustomObject]@{ name = 'item_nested'; partition = 'Common' })
    }
)
$apmMockItems = @(
    [PSCustomObject]@{ fullPath = '/Common/item_direct'; name = 'item_direct'; partition = 'Common'; agents = @([PSCustomObject]@{ name = 'ra_direct'; partition = 'Common'; type = 'resource-assign' }) },
    [PSCustomObject]@{ fullPath = '/Common/item_macro'; name = 'item_macro'; partition = 'Common'; agents = @([PSCustomObject]@{ name = 'ra_macro'; partition = 'Common'; type = 'resource-assign' }, [PSCustomObject]@{ name = 'ad_auth'; partition = 'Common'; type = 'ad-auth' }) },
    [PSCustomObject]@{ fullPath = '/Common/item_nested'; name = 'item_nested'; partition = 'Common'; agents = @([PSCustomObject]@{ name = 'ra_nested'; partition = 'Common'; type = 'resource-assign' }) }
)
$apmMockRa = @(
    [PSCustomObject]@{ fullPath = '/Common/ra_direct'; name = 'ra_direct'; partition = 'Common'; rules = @([PSCustomObject]@{ pool = '/Common/pool_direct' }) },
    [PSCustomObject]@{ fullPath = '/Common/ra_macro'; name = 'ra_macro'; partition = 'Common'; rules = @([PSCustomObject]@{ expression = 'expr {1}'; pool = '/Common/pool_macro' }) },
    [PSCustomObject]@{ fullPath = '/Common/ra_nested'; name = 'ra_nested'; partition = 'Common'; rules = @([PSCustomObject]@{ pool = '/Common/pool_nested' }) }
)
$apmInv = ConvertFrom-F5LtmData -VirtualServers $apmMockVs -Pools $apmMockPools `
    -ApmProfiles $apmMockProfiles -ApmPolicies $apmMockPolicies -ApmPolicyItems $apmMockItems -ApmResourceAssignAgents $apmMockRa
$apmVsPools = @($apmInv.VirtualServers[0].Pools)
Assert-Equal $apmVsPools.Count 3 'APM : 3 pools extraits (direct + macro + macro imbriquée avec cycle)'
Assert-True ($apmVsPools -contains '/Common/pool_direct') 'APM : pool direct détecté'
Assert-True ($apmVsPools -contains '/Common/pool_macro') 'APM : pool via macro détecté'
Assert-True ($apmVsPools -contains '/Common/pool_nested') 'APM : pool via macro imbriquée détecté'
Assert-True ($apmVsPools -notcontains '/Common/pool_unused') 'APM : pool non assigné exclu'

Write-Host "`n==================== RESULTAT TESTS ====================" -ForegroundColor Cyan
Write-Host "PASS : $script:Passed | FAIL : $script:Failed"
if ($script:Failed -gt 0) {
    Write-Host "Échecs :" -ForegroundColor Red
    foreach ($f in $script:Failures) { Write-Host "  - $f" -ForegroundColor Red }
    exit 1
}
exit 0
