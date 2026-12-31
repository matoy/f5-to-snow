#Requires -Version 7.0
<#
.SYNOPSIS
    Suite de tests unitaires autonome (sans dépendance Pester v5) pour Sync-AzureLbToServiceNow.ps1.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$scriptPath = Join-Path $PSScriptRoot '..\Sync-AzureLbToServiceNow.ps1'
. $scriptPath -SnowInstance 'test' -SnowClientId 'test-client-id'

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

Write-Host "`n=== 1. Correlation IDs & Test-AzureCiInScope ===" -ForegroundColor Cyan
$lbId = '/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-prod/providers/Microsoft.Network/loadBalancers/lb-web-prd'
$agwId = '/subscriptions/22222222-2222-2222-2222-222222222222/resourceGroups/rg-edge/providers/Microsoft.Network/applicationGateways/agw-edge-prd'

$cidRule = Format-AzureCorrelationId -LbResourceId $lbId -ItemType 'rule' -ItemName 'Rule-HTTPS'
Assert-Equal $cidRule 'azure:/subscriptions/11111111-1111-1111-1111-111111111111/resourcegroups/rg-prod/providers/microsoft.network/loadbalancers/lb-web-prd:rule:rule-https' 'Format-AzureCorrelationId normalise en minuscules'

$parsedCid = ConvertFrom-AzureCorrelationId -CorrelationId $cidRule
Assert-Equal $parsedCid.SubscriptionId '11111111-1111-1111-1111-111111111111' 'Souscription extraite'
Assert-Equal $parsedCid.ResourceGroupName 'rg-prod' 'ResourceGroup extrait'
Assert-Equal $parsedCid.ResourceType 'LoadBalancer' 'ResourceType LoadBalancer extrait'
Assert-Equal $parsedCid.LbName 'lb-web-prd' 'LbName extrait'
Assert-Equal $parsedCid.ItemType 'rule' 'ItemType rule extrait'

$recLb = [PSCustomObject]@{ correlation_id = $cidRule; load_balancer = 'ci_lb' }
$recF5 = [PSCustomObject]@{ correlation_id = 'f5:f5-prod.example.com:vs:/Common/vs_web'; load_balancer = 'ci_f5' }
$skippedSet = [System.Collections.Generic.HashSet[string]]::new([string[]]@($lbId.ToLowerInvariant()), [System.StringComparer]::OrdinalIgnoreCase)

Assert-True (Test-AzureCiInScope -Record $recLb) 'Scope complet inclut LB Azure'
Assert-True (Test-AzureCiInScope -Record $recLb -SubscriptionFilter @('11111111-1111-1111-1111-111111111111')) 'Filtre souscription correspondant inclus'
Assert-True (-not (Test-AzureCiInScope -Record $recLb -SubscriptionFilter @('99999999-9999-9999-9999-999999999999'))) 'Filtre autre souscription exclu'
Assert-True (Test-AzureCiInScope -Record $recLb -ResourceGroupFilter @('RG-PROD')) 'Filtre RG insensible à la casse inclus'
Assert-True (-not (Test-AzureCiInScope -Record $recLb -ResourceGroupFilter @('rg-dev'))) 'Filtre autre RG exclu'
Assert-True (-not (Test-AzureCiInScope -Record $recLb -LoadBalancerNameFilter @('lb-other'))) 'Filtre autre LB exclu'
Assert-True (-not (Test-AzureCiInScope -Record $recLb -ResourceTypeFilter @('ApplicationGateway'))) 'Filtre ResourceType ApplicationGateway exclut LB L4'
Assert-True (-not (Test-AzureCiInScope -Record $recLb -SkippedLbResourceIds $skippedSet)) 'LB ignoré (parent manquant/ambigu) protégé du retrait'
Assert-True (-not (Test-AzureCiInScope -Record $recF5)) 'CI F5 / non-Azure jamais retiré par le script Azure'
Assert-True (Test-AzureCiInScope -Record $recLb -SubscriptionFilter @('') -ResourceGroupFilter @('') -LoadBalancerNameFilter @('')) 'Filtres @('''') traités comme absence de filtre'

Write-Host "`n=== 2. Statuts opérationnels & résolution hostName multi-site ===" -ForegroundColor Cyan
Assert-Equal (ConvertTo-AzureOperationalStatus -ResourceKind 'LoadBalancer' -ProvisioningState 'Succeeded').OperationalStatus '1' 'LB L4 Succeeded -> 1'
Assert-Equal (ConvertTo-AzureOperationalStatus -ResourceKind 'LoadBalancer' -ProvisioningState 'Failed').OperationalStatus '2' 'LB L4 Failed -> 2'
Assert-Equal (ConvertTo-AzureOperationalStatus -ResourceKind 'ApplicationGateway' -ProvisioningState 'Succeeded' -OperationalState 'Running').OperationalStatus '1' 'AppGw Running -> 1'
Assert-Equal (ConvertTo-AzureOperationalStatus -ResourceKind 'ApplicationGateway' -ProvisioningState 'Succeeded' -OperationalState 'Stopped').OperationalStatus '2' 'AppGw Stopped -> 2'
Assert-Equal (ConvertTo-AzureOperationalStatus -ResourceKind 'ApplicationGateway' -ProvisioningState 'Succeeded' -OperationalState 'Stopping').OperationalStatus '2' 'AppGw Stopping -> 2'
Assert-Equal (ConvertTo-AzureOperationalStatus -ResourceKind 'ApplicationGateway' -ProvisioningState 'Failed' -OperationalState '').OperationalStatus '2' 'AppGw Failed sans operationalState -> 2'

Assert-Equal (Resolve-AzureListenerHostName -SingleHostName 'api.example.com') 'api.example.com' 'HostName simple résolu'
Assert-Equal (Resolve-AzureListenerHostName -HostNames @('*.example.com', 'portal.example.com', 'alt.example.com')) 'portal.example.com' 'HostNames ignore wildcard et prend le 1er FQDN exact'
Assert-Equal (Resolve-AzureListenerHostName -HostNames @('*.example.com', '*.internal.example.com')) $null 'HostNames uniquement wildcards -> null (fallback IP)'

Write-Host "`n=== 3. Extraction Azure LB (L4) & Application Gateway (L7) ===" -ForegroundColor Cyan
$pipId = '/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-prod/providers/Microsoft.Network/publicIPAddresses/pip-lb-web'
$agwPipId = '/subscriptions/22222222-2222-2222-2222-222222222222/resourceGroups/rg-edge/providers/Microsoft.Network/publicIPAddresses/pip-agw-edge'
$vm1Id = '/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-prod/providers/Microsoft.Compute/virtualMachines/vm-web-01'
$nic1Id = '/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-prod/providers/Microsoft.Network/networkInterfaces/nic-web-01'
$nic1IpcId = "$nic1Id/ipConfigurations/ipconfig1"
$vmssIpcId = '/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-prod/providers/Microsoft.Compute/virtualMachineScaleSets/vmss-api/virtualMachines/0/networkInterfaces/nic0/ipConfigurations/ipconfig0'

$mockPips = @(
    [PSCustomObject]@{ id = $pipId; name = 'pip-lb-web'; properties = [PSCustomObject]@{ ipAddress = '192.0.2.50'; dnsSettings = [PSCustomObject]@{ fqdn = 'lb-web.example.com' } } },
    [PSCustomObject]@{ id = $agwPipId; name = 'pip-agw-edge'; properties = [PSCustomObject]@{ ipAddress = '192.0.2.60' } }
)
$mockVms = @(
    [PSCustomObject]@{ id = $vm1Id; name = 'vm-web-01'; properties = [PSCustomObject]@{ osProfile = [PSCustomObject]@{ computerName = 'WEB01-PRD' } } }
)
$mockNics = @(
    [PSCustomObject]@{
        id = $nic1Id; name = 'nic-web-01'
        properties = [PSCustomObject]@{
            virtualMachine   = [PSCustomObject]@{ id = $vm1Id }
            ipConfigurations = @([PSCustomObject]@{ id = $nic1IpcId; properties = [PSCustomObject]@{ privateIPAddress = '10.10.1.10' } })
        }
    }
)
$mockVmssConfigs = @{
    $vmssIpcId.ToLowerInvariant() = [PSCustomObject]@{ IpAddress = '10.10.2.20'; NodeName = 'vmss-api' }
}

$mockLb = @(
    [PSCustomObject]@{
        id = $lbId; name = 'lb-web-prd'; resourceGroup = 'rg-prod'; subscriptionId = '11111111-1111-1111-1111-111111111111'
        properties = [PSCustomObject]@{
            provisioningState        = 'Succeeded'
            frontendIPConfigurations = @(
                [PSCustomObject]@{ id = "$lbId/frontendIPConfigurations/fe-pub"; properties = [PSCustomObject]@{ publicIPAddress = [PSCustomObject]@{ id = $pipId } } },
                [PSCustomObject]@{ id = "$lbId/frontendIPConfigurations/fe-priv"; properties = [PSCustomObject]@{ privateIPAddress = '10.10.0.4' } }
            )
            backendAddressPools      = @(
                [PSCustomObject]@{
                    id = "$lbId/backendAddressPools/pool-nic"; name = 'pool-nic'
                    properties = [PSCustomObject]@{
                        backendIPConfigurations      = @([PSCustomObject]@{ id = $nic1IpcId }, [PSCustomObject]@{ id = $vmssIpcId })
                        loadBalancerBackendAddresses = @([PSCustomObject]@{ name = 'addr-ip'; properties = [PSCustomObject]@{ ipAddress = '10.10.1.11' } })
                    }
                },
                [PSCustomObject]@{
                    id = "$lbId/backendAddressPools/pool-orphan"; name = 'pool-orphan'
                    properties = [PSCustomObject]@{ backendIPConfigurations = @(); loadBalancerBackendAddresses = @() }
                }
            )
            loadBalancingRules       = @(
                [PSCustomObject]@{
                    name = 'rule-https'
                    properties = [PSCustomObject]@{
                        protocol                = 'Tcp'
                        frontendPort            = 443
                        loadDistribution        = 'SourceIP'
                        frontendIPConfiguration = [PSCustomObject]@{ id = "$lbId/frontendIPConfigurations/fe-pub" }
                        backendAddressPool      = [PSCustomObject]@{ id = "$lbId/backendAddressPools/pool-nic" }
                    }
                },
                [PSCustomObject]@{
                    name = 'rule-haports'
                    properties = [PSCustomObject]@{
                        protocol                = 'All'
                        frontendPort            = 0
                        loadDistribution        = 'Default'
                        frontendIPConfiguration = [PSCustomObject]@{ id = "$lbId/frontendIPConfigurations/fe-priv" }
                        backendAddressPools     = @([PSCustomObject]@{ id = "$lbId/backendAddressPools/pool-nic" })
                    }
                }
            )
            inboundNatRules          = @([PSCustomObject]@{ name = 'nat-ssh' })
            outboundRules            = @([PSCustomObject]@{ name = 'out-default' })
        }
    }
)

$mockAgw = @(
    [PSCustomObject]@{
        id = $agwId; name = 'agw-edge-prd'; resourceGroup = 'rg-edge'; subscriptionId = '22222222-2222-2222-2222-222222222222'
        properties = [PSCustomObject]@{
            provisioningState        = 'Succeeded'
            operationalState         = 'Running'
            frontendIPConfigurations = @(
                [PSCustomObject]@{ id = "$agwId/frontendIPConfigurations/fe-agw"; properties = [PSCustomObject]@{ publicIPAddress = [PSCustomObject]@{ id = $agwPipId } } }
            )
            frontendPorts            = @(
                [PSCustomObject]@{ id = "$agwId/frontendPorts/port-443"; properties = [PSCustomObject]@{ port = 443 } },
                [PSCustomObject]@{ id = "$agwId/frontendPorts/port-80"; properties = [PSCustomObject]@{ port = 80 } }
            )
            httpListeners            = @(
                [PSCustomObject]@{
                    id = "$agwId/httpListeners/lst-https"
                    properties = [PSCustomObject]@{
                        protocol                = 'Https'
                        hostNames               = @('*.example.com', 'api.example.com')
                        frontendIPConfiguration = [PSCustomObject]@{ id = "$agwId/frontendIPConfigurations/fe-agw" }
                        frontendPort            = [PSCustomObject]@{ id = "$agwId/frontendPorts/port-443" }
                    }
                },
                [PSCustomObject]@{
                    id = "$agwId/httpListeners/lst-wild"
                    properties = [PSCustomObject]@{
                        protocol                = 'Http'
                        hostNames               = @('*.wildcard-only.example.com')
                        frontendIPConfiguration = [PSCustomObject]@{ id = "$agwId/frontendIPConfigurations/fe-agw" }
                        frontendPort            = [PSCustomObject]@{ id = "$agwId/frontendPorts/port-80" }
                    }
                }
            )
            backendAddressPools      = @(
                [PSCustomObject]@{
                    id = "$agwId/backendAddressPools/pool-app"; name = 'pool-app'
                    properties = [PSCustomObject]@{ backendAddresses = @([PSCustomObject]@{ fqdn = 'app01.example.com' }, [PSCustomObject]@{ ipAddress = '10.20.1.5' }) }
                },
                [PSCustomObject]@{
                    id = "$agwId/backendAddressPools/pool-static"; name = 'pool-static'
                    properties = [PSCustomObject]@{ backendAddresses = @([PSCustomObject]@{ ipAddress = '10.20.1.6' }) }
                }
            )
            urlPathMaps              = @(
                [PSCustomObject]@{
                    id = "$agwId/urlPathMaps/upm-main"
                    properties = [PSCustomObject]@{
                        defaultBackendAddressPool = [PSCustomObject]@{ id = "$agwId/backendAddressPools/pool-app" }
                        pathRules                 = @(
                            [PSCustomObject]@{ properties = [PSCustomObject]@{ backendAddressPool = [PSCustomObject]@{ id = "$agwId/backendAddressPools/pool-static" } } },
                            [PSCustomObject]@{ properties = [PSCustomObject]@{ redirectConfiguration = [PSCustomObject]@{ id = "$agwId/redirectConfigurations/red-old" } } }
                        )
                    }
                }
            )
            requestRoutingRules      = @(
                [PSCustomObject]@{
                    name = 'rule-redirect'
                    properties = [PSCustomObject]@{
                        ruleType              = 'Basic'
                        httpListener          = [PSCustomObject]@{ id = "$agwId/httpListeners/lst-wild" }
                        redirectConfiguration = [PSCustomObject]@{ id = "$agwId/redirectConfigurations/red-https" }
                    }
                },
                [PSCustomObject]@{
                    name = 'rule-path'
                    properties = [PSCustomObject]@{
                        ruleType     = 'PathBasedRouting'
                        httpListener = [PSCustomObject]@{ id = "$agwId/httpListeners/lst-https" }
                        urlPathMap   = [PSCustomObject]@{ id = "$agwId/urlPathMaps/upm-main" }
                    }
                },
                [PSCustomObject]@{
                    name = 'rule-basic-wild'
                    properties = [PSCustomObject]@{
                        ruleType           = 'Basic'
                        httpListener       = [PSCustomObject]@{ id = "$agwId/httpListeners/lst-wild" }
                        backendAddressPool = [PSCustomObject]@{ id = "$agwId/backendAddressPools/pool-app" }
                    }
                }
            )
        }
    }
)

$azInv = ConvertFrom-AzureLbData `
    -LoadBalancers $mockLb `
    -ApplicationGateways $mockAgw `
    -PublicIpAddresses $mockPips `
    -NetworkInterfaces $mockNics `
    -VirtualMachines $mockVms `
    -VmssNicIpConfigs $mockVmssConfigs

Assert-Equal $azInv.LoadBalancers.Count 2 '2 LBs Azure extraits (LB L4 + AppGw)'
Assert-Equal $azInv.Pools.Count 4 '4 pools extraits (y compris pool orphelin LB L4)'
Assert-Equal $azInv.Services.Count 4 '4 règles extraites (NAT, Outbound et redirection AppGw exclues)'
Assert-Equal $azInv.SkippedRedirectRuleCount 1 '1 règle de redirection AppGw exclue'

$svcHttps = @($azInv.Services | Where-Object { $_.Name -eq 'lb-web-prd/rule-https' })[0]
Assert-Equal $svcHttps.IpAddress '192.0.2.50' 'LB L4 Public IP résolue'
Assert-Equal $svcHttps.Port '443' 'LB L4 port 443 extrait'
Assert-Equal $svcHttps.InputUrl 'tcp://192.0.2.50:443' 'LB L4 input_url tcp://ip:port'

$svcHa = @($azInv.Services | Where-Object { $_.Name -eq 'lb-web-prd/rule-haports' })[0]
Assert-Equal $svcHa.Port '' 'LB L4 HA Ports -> port vide'
Assert-Equal $svcHa.InputUrl 'all://10.10.0.4' 'LB L4 HA Ports -> input_url all://ip'

$poolNic = @($azInv.Pools | Where-Object { $_.Name -eq 'lb-web-prd/pool-nic' })[0]
Assert-Equal $poolNic.LoadBalancingMode '' 'LB L4 pool load_balancing_method laissé vide'
Assert-True ($poolNic.StatusSummary -match 'loadDistribution=Default,SourceIP') 'LB L4 pool trace loadDistribution dans StatusSummary'
Assert-Equal $poolNic.Members.Count 3 'LB L4 pool extrait membres NIC/VM + VMSS + IP-based'
Assert-True (@($poolNic.Members | Where-Object { $_.NodeName -eq 'WEB01-PRD' -and $_.IpAddress -eq '10.10.1.10' }).Count -eq 1) 'Membre NIC -> computerName VM + IP privée'
Assert-True (@($poolNic.Members | Where-Object { $_.NodeName -eq 'vmss-api' -and $_.IpAddress -eq '10.10.2.20' }).Count -eq 1) 'Membre VMSS Uniform résolu'

$svcPath = @($azInv.Services | Where-Object { $_.Name -eq 'agw-edge-prd/rule-path' })[0]
Assert-Equal $svcPath.InputUrl 'https://api.example.com' 'AppGw multi-site utilise 1er hostName non-wildcard et omet :443'
Assert-Equal $svcPath.PoolKeys.Count 2 'AppGw PathBasedRouting collecte les 2 pools du urlPathMap (redirection exclue)'

$svcWild = @($azInv.Services | Where-Object { $_.Name -eq 'agw-edge-prd/rule-basic-wild' })[0]
Assert-Equal $svcWild.InputUrl 'http://192.0.2.60' 'AppGw wildcard seul fallback sur Public IP frontend (omet :80)'

$poolApp = @($azInv.Pools | Where-Object { $_.Name -eq 'agw-edge-prd/pool-app' })[0]
Assert-Equal $poolApp.LoadBalancingMode 'round-robin' 'AppGw pool load_balancing_method = round-robin'

Write-Host "`n=== 4. Plan CMDB Azure (adoption, retraits scopés, skip LB parent, sécurité Business Service) ===" -ForegroundColor Cyan
$relTypes = [PSCustomObject]@{ DependsOnSysId = 'rel_dep' }
$lbCiRes = [PSCustomObject]@{
    MatchedByResourceId = @{
        $agwId.ToLowerInvariant() = [PSCustomObject]@{ SysId = 'ci_agw'; Name = 'agw-edge-prd'; ClassName = 'cmdb_ci_cmp_resource'; Table = 'cmdb_ci_cmp_resource' }
    }
    SkippedResourceIds  = [System.Collections.Generic.HashSet[string]]::new([string[]]@($lbId.ToLowerInvariant()), [System.StringComparer]::OrdinalIgnoreCase)
}

$memberRes = [PSCustomObject]@{
    PoolToMemberCis  = @{
        (Format-AzureCorrelationId -LbResourceId $agwId -ItemType 'pool' -ItemName 'pool-app') = @('ci_srv_app')
    }
    ResolvedCiSysIds = [System.Collections.Generic.HashSet[string]]::new([string[]]@('ci_srv_app'), [System.StringComparer]::OrdinalIgnoreCase)
    CiMetaBySysId    = @{ 'ci_srv_app' = [PSCustomObject]@{ SysId = 'ci_srv_app'; Name = 'app01'; ClassName = 'cmdb_ci_linux_server' } }
}

$existingPools = @(
    [PSCustomObject]@{ sys_id = 'p_skipped_lb'; name = 'lb-web-prd/pool-old'; correlation_id = (Format-AzureCorrelationId -LbResourceId $lbId -ItemType 'pool' -ItemName 'pool-old'); load_balancer = 'ci_lb_old'; operational_status = '1' },
    [PSCustomObject]@{ sys_id = 'p_gone_agw'; name = 'agw-edge-prd/pool-old'; correlation_id = (Format-AzureCorrelationId -LbResourceId $agwId -ItemType 'pool' -ItemName 'pool-old'); load_balancer = 'ci_agw'; operational_status = '1' },
    [PSCustomObject]@{ sys_id = 'p_other_sub'; name = 'agw-other/pool-x'; correlation_id = 'azure:/subscriptions/99999999-9999-9999-9999-999999999999/resourcegroups/rg-x/providers/microsoft.network/applicationgateways/agw-other:pool:pool-x'; load_balancer = 'ci_agw_other'; operational_status = '1' }
)
$adoptablePools = @(
    [PSCustomObject]@{ sys_id = 'p_adopt_short'; name = 'pool-app'; correlation_id = ''; load_balancer = 'ci_agw'; discovery_source = ''; operational_status = '1'; short_description = ''; load_balancing_method = '' }
)
$existingRels = @(
    [PSCustomObject]@{ sys_id = 'r_bs'; parent = 'bs_env_1'; child = 'p_gone_agw'; type = 'rel_dep'; 'child.sys_class_name' = 'cmdb_ci_lb_pool' },
    [PSCustomObject]@{ sys_id = 'r_obs'; parent = 'p_gone_agw'; child = 'ci_old_srv'; type = 'rel_dep'; 'child.sys_class_name' = 'cmdb_ci_linux_server' },
    [PSCustomObject]@{ sys_id = 'r_skipped'; parent = 'p_skipped_lb'; child = 'ci_skip_srv'; type = 'rel_dep'; 'child.sys_class_name' = 'cmdb_ci_linux_server' }
)

$plan = New-AzureSyncPlan `
    -Inventory $azInv `
    -LbCiResolution $lbCiRes `
    -RelTypes $relTypes `
    -MemberResolution $memberRes `
    -SubscriptionFilter @('22222222-2222-2222-2222-222222222222') `
    -ExistingPools $existingPools `
    -AdoptablePools $adoptablePools `
    -ExistingRelations $existingRels

Assert-True (@($plan.PoolActions | Where-Object { $_.Action -eq 'AdoptUpdate' -and $_.SysId -eq 'p_adopt_short' -and $_.Fields['load_balancing_method'] -eq 'round-robin' }).Count -eq 1) 'Pool préexistant adopté par nom court + même load_balancer avec round-robin'
Assert-True (@($plan.PoolActions | Where-Object { $_.Action -eq 'Retire' -and $_.SysId -eq 'p_gone_agw' }).Count -eq 1) 'Pool disparu de l''AppGw actif retiré'
Assert-True (@($plan.PoolActions | Where-Object { $_.Action -eq 'Retire' -and $_.SysId -eq 'p_skipped_lb' }).Count -eq 0) 'Pool d''un LB ignoré NON retiré'
Assert-True (@($plan.PoolActions | Where-Object { $_.Action -eq 'Retire' -and $_.SysId -eq 'p_other_sub' }).Count -eq 0) 'Pool d''une autre souscription NON retiré'
Assert-True (@($plan.RelCreateActions | Where-Object { $_.ChildKey -eq 'ci_agw' }).Count -eq 0) 'Aucune relation cmdb_rel_ci créée vers le CI AppGw parent'
Assert-True (@($plan.RelDeleteActions | ForEach-Object { $_.RelSysId }) -notcontains 'r_bs') 'Relation entrante Business service jamais supprimée'
Assert-True (@($plan.RelDeleteActions | ForEach-Object { $_.RelSysId }) -contains 'r_obs') 'Relation obsolète pool -> serveur supprimée'
Assert-True (@($plan.RelDeleteActions | ForEach-Object { $_.RelSysId }) -notcontains 'r_skipped') 'Relation sur LB ignoré NON supprimée'

Write-Host "`n=== 5. Export rapport HTML/JSON/CSV Azure en mode -WhatIf ===" -ForegroundColor Cyan
$tempDir = Join-Path ([System.IO.Path]::GetTempPath()) "az-snow-report-test-$([Guid]::NewGuid().ToString('N'))"
try {
    $azReport = [PSCustomObject]@{
        Timestamp            = '2026-12-23T12:00:00+01:00'
        SourceTitle          = 'Azure LB / App Gateway'
        SourceTarget         = 'Tenant 00000000-0000-0000-0000-000000000000'
        SnowInstance         = 'https://mycompany.service-now.com'
        WhatIf               = $true
        ScopeSummary         = 'Types=LoadBalancer,ApplicationGateway | Subs=Toutes'
        MatchedLoadBalancers = @([PSCustomObject]@{ Name = 'agw-edge-prd' })
        SkippedLoadBalancers = @([PSCustomObject]@{ Name = 'lb-web-prd' })
        Summary              = [PSCustomObject]@{ Applied = 0; Skipped = 0; WhatIf = 1; Failed = 0; Warnings = 0 }
        Outcomes             = @([PSCustomObject]@{ Type = 'Pool'; Action = 'Create'; Target = 'agw-edge-prd/pool-app'; Details = 'load_balancing_method=round-robin'; Status = 'WhatIf'; SysId = ''; Error = '' })
        Warnings             = @()
    }
    $prevWhatIf = $WhatIfPreference
    try {
        $WhatIfPreference = $true
        $htmlPath = Export-SyncReport -ReportPath (Join-Path $tempDir 'azure-report.html') -ReportData $azReport
    }
    finally {
        $WhatIfPreference = $prevWhatIf
    }
    $html = Get-Content -LiteralPath $htmlPath -Raw -Encoding utf8
    Assert-True ($html -match 'Azure LB / App Gateway') 'HTML Azure affiche le bon titre source'
    Assert-True ($html -match 'Load Balancers Azure') 'HTML Azure affiche la section Load Balancers Azure'
    Assert-True ($html -match '1\s+r(?:\xE9|&#233;|&eacute;)solu\(s\),\s+1\s+ignor(?:\xE9|&#233;|&eacute;)\(s\)') 'HTML Azure affiche le résumé des LBs résolus/ignorés'
}
finally {
    if (Test-Path -LiteralPath $tempDir) {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -WhatIf:$false -Confirm:$false
    }
}

Write-Host "`n=== 6. Membres de pool de classe Load Balancer Service & ports backend Azure ===" -ForegroundColor Cyan
$ilbId = '/subscriptions/22222222-2222-2222-2222-222222222222/resourceGroups/rg-net/providers/Microsoft.Network/loadBalancers/ilb-app-prd'
$agwChainId = '/subscriptions/22222222-2222-2222-2222-222222222222/resourceGroups/rg-edge/providers/Microsoft.Network/applicationGateways/agw-chain-prd'

$mockChainIlb = @(
    [PSCustomObject]@{
        id = $ilbId; name = 'ilb-app-prd'; resourceGroup = 'rg-net'; subscriptionId = '22222222-2222-2222-2222-222222222222'
        properties = [PSCustomObject]@{
            provisioningState = 'Succeeded'
            frontendIPConfigurations = @(
                [PSCustomObject]@{ id = "$ilbId/frontendIPConfigurations/fe-ilb"; properties = [PSCustomObject]@{ privateIPAddress = '10.20.0.10' } }
            )
            backendAddressPools = @(
                [PSCustomObject]@{ id = "$ilbId/backendAddressPools/pool-ilb-multi"; name = 'pool-ilb-multi'; properties = [PSCustomObject]@{ loadBalancerBackendAddresses = @([PSCustomObject]@{ name = '10.20.1.10'; properties = [PSCustomObject]@{ ipAddress = '10.20.1.10' } }) } }
            )
            loadBalancingRules = @(
                [PSCustomObject]@{ name = 'rule-8443'; properties = [PSCustomObject]@{ protocol = 'Tcp'; frontendPort = 8443; backendPort = 9443; frontendIPConfiguration = [PSCustomObject]@{ id = "$ilbId/frontendIPConfigurations/fe-ilb" }; backendAddressPool = [PSCustomObject]@{ id = "$ilbId/backendAddressPools/pool-ilb-multi" } } },
                [PSCustomObject]@{ name = 'rule-8080'; properties = [PSCustomObject]@{ protocol = 'Tcp'; frontendPort = 8080; backendPort = 8081; frontendIPConfiguration = [PSCustomObject]@{ id = "$ilbId/frontendIPConfigurations/fe-ilb" }; backendAddressPool = [PSCustomObject]@{ id = "$ilbId/backendAddressPools/pool-ilb-multi" } } }
            )
        }
    }
)
$mockChainAgw = @(
    [PSCustomObject]@{
        id = $agwChainId; name = 'agw-chain-prd'; resourceGroup = 'rg-edge'; subscriptionId = '22222222-2222-2222-2222-222222222222'
        properties = [PSCustomObject]@{
            provisioningState = 'Succeeded'; operationalState = 'Running'
            frontendIPConfigurations = @(
                [PSCustomObject]@{ id = "$agwChainId/frontendIPConfigurations/fe-pub"; properties = [PSCustomObject]@{ privateIPAddress = '198.51.100.10' } }
            )
            frontendPorts = @(
                [PSCustomObject]@{ id = "$agwChainId/frontendPorts/fp-443"; properties = [PSCustomObject]@{ port = 443 } }
            )
            httpListeners = @(
                [PSCustomObject]@{ id = "$agwChainId/httpListeners/lst-https"; properties = [PSCustomObject]@{ protocol = 'Https'; hostName = 'portal.example.com'; frontendIPConfiguration = [PSCustomObject]@{ id = "$agwChainId/frontendIPConfigurations/fe-pub" }; frontendPort = [PSCustomObject]@{ id = "$agwChainId/frontendPorts/fp-443" } } }
            )
            backendHttpSettingsCollection = @(
                [PSCustomObject]@{ id = "$agwChainId/backendHttpSettingsCollection/bhs-8443"; properties = [PSCustomObject]@{ port = 8443 } },
                [PSCustomObject]@{ id = "$agwChainId/backendHttpSettingsCollection/bhs-8080"; properties = [PSCustomObject]@{ port = 8080 } }
            )
            backendAddressPools = @(
                [PSCustomObject]@{ id = "$agwChainId/backendAddressPools/pool-to-ilb"; name = 'pool-to-ilb'; properties = [PSCustomObject]@{ backendAddresses = @([PSCustomObject]@{ ipAddress = '10.20.0.10' }) } },
                [PSCustomObject]@{ id = "$agwChainId/backendAddressPools/pool-to-ilb-multi"; name = 'pool-to-ilb-multi'; properties = [PSCustomObject]@{ backendAddresses = @([PSCustomObject]@{ ipAddress = '10.20.0.10' }) } }
            )
            urlPathMaps = @(
                [PSCustomObject]@{
                    id = "$agwChainId/urlPathMaps/upm-multi"
                    properties = [PSCustomObject]@{
                        defaultBackendAddressPool = [PSCustomObject]@{ id = "$agwChainId/backendAddressPools/pool-to-ilb-multi" }
                        defaultBackendHttpSettings = [PSCustomObject]@{ id = "$agwChainId/backendHttpSettingsCollection/bhs-8443" }
                        pathRules = @(
                            [PSCustomObject]@{ properties = [PSCustomObject]@{ backendAddressPool = [PSCustomObject]@{ id = "$agwChainId/backendAddressPools/pool-to-ilb-multi" }; backendHttpSettings = [PSCustomObject]@{ id = "$agwChainId/backendHttpSettingsCollection/bhs-8080" } } }
                        )
                    }
                }
            )
            requestRoutingRules = @(
                [PSCustomObject]@{ name = 'rule-ilb-single'; properties = [PSCustomObject]@{ ruleType = 'Basic'; httpListener = [PSCustomObject]@{ id = "$agwChainId/httpListeners/lst-https" }; backendAddressPool = [PSCustomObject]@{ id = "$agwChainId/backendAddressPools/pool-to-ilb" }; backendHttpSettings = [PSCustomObject]@{ id = "$agwChainId/backendHttpSettingsCollection/bhs-8443" } } },
                [PSCustomObject]@{ name = 'rule-ilb-multi'; properties = [PSCustomObject]@{ ruleType = 'PathBasedRouting'; httpListener = [PSCustomObject]@{ id = "$agwChainId/httpListeners/lst-https" }; urlPathMap = [PSCustomObject]@{ id = "$agwChainId/urlPathMaps/upm-multi" } } }
            )
        }
    }
)

$chainInv = ConvertFrom-AzureLbData -LoadBalancers $mockChainIlb -ApplicationGateways $mockChainAgw
$ilbPoolMulti = @($chainInv.Pools | Where-Object { $_.Name -eq 'ilb-app-prd/pool-ilb-multi' })[0]
Assert-Equal ($ilbPoolMulti.Members[0].Ports -join ',') '8081,9443' 'LB L4 pool extrait tous les backendPorts'
Assert-Equal $ilbPoolMulti.Members[0].Port '' 'LB L4 pool multi-ports laisse Port vide'

$agwPoolSingle = @($chainInv.Pools | Where-Object { $_.Name -eq 'agw-chain-prd/pool-to-ilb' })[0]
Assert-Equal $agwPoolSingle.Members[0].Port '8443' 'AppGw pool extrait le port backendHttpSettings (8443)'
Assert-Equal ($agwPoolSingle.Members[0].Ports -join ',') '8443' 'AppGw pool renseigne Ports=8443'

$agwPoolMulti = @($chainInv.Pools | Where-Object { $_.Name -eq 'agw-chain-prd/pool-to-ilb-multi' })[0]
Assert-Equal ($agwPoolMulti.Members[0].Ports -join ',') '8080,8443' 'AppGw pool PathBasedRouting extrait tous les ports backend'

# Même run : AppGw pool pointe vers les règles ILB nouvellement créées (NEW:vs:...)
$chainWarnings = [System.Collections.Generic.List[string]]::new()
$chainLbCiRes = [PSCustomObject]@{
    MatchedByResourceId = @{
        $ilbId.ToLowerInvariant()      = [PSCustomObject]@{ SysId = 'ci_ilb'; Name = 'ilb-app-prd'; ClassName = 'cmdb_ci_cmp_resource'; Table = 'cmdb_ci_cmp_resource' }
        $agwChainId.ToLowerInvariant() = [PSCustomObject]@{ SysId = 'ci_agw_chain'; Name = 'agw-chain-prd'; ClassName = 'cmdb_ci_cmp_resource'; Table = 'cmdb_ci_cmp_resource' }
    }
    SkippedResourceIds  = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
}
$chainMemberRes = Resolve-SnowPoolMembers -Pools $chainInv.Pools `
    -ServerRecordsByIp @([PSCustomObject]@{ sys_id = 'ci_ilb_srv'; name = 'ilb-backend-01'; ip_address = '10.20.1.10'; sys_class_name = 'cmdb_ci_linux_server' }) `
    -Warnings $chainWarnings
$chainPlan = New-AzureSyncPlan `
    -Inventory $chainInv `
    -LbCiResolution $chainLbCiRes `
    -RelTypes $relTypes `
    -MemberResolution $chainMemberRes `
    -Warnings $chainWarnings

$ilb8443Key = "NEW:vs:$(Format-AzureCorrelationId -LbResourceId $ilbId -ItemType 'rule' -ItemName 'rule-8443')"
$ilb8080Key = "NEW:vs:$(Format-AzureCorrelationId -LbResourceId $ilbId -ItemType 'rule' -ItemName 'rule-8080')"
$agwPoolSingleKey = "NEW:pool:$($agwPoolSingle.Key)"
$agwPoolMultiKey = "NEW:pool:$($agwPoolMulti.Key)"

Assert-True (@($chainPlan.RelCreateActions | Where-Object { $_.ParentKey -eq $agwPoolSingleKey -and $_.ChildKey -eq $ilb8443Key }).Count -eq 1) 'Same-run : AppGw pool (port 8443) lié à la règle ILB 8443 créée dans le même run'
Assert-True (@($chainPlan.RelCreateActions | Where-Object { $_.ParentKey -eq $agwPoolMultiKey -and $_.ChildKey -eq $ilb8443Key }).Count -eq 1) 'Same-run : AppGw pool multi-ports lié à la règle ILB 8443'
Assert-True (@($chainPlan.RelCreateActions | Where-Object { $_.ParentKey -eq $agwPoolMultiKey -and $_.ChildKey -eq $ilb8080Key }).Count -eq 1) 'Same-run : AppGw pool multi-ports lié à la règle ILB 8080'
Assert-True (@($chainWarnings | Where-Object { $_ -like '*pool-to-ilb*introuvable*' }).Count -eq 0) 'Same-run : avertissement introuvable retiré après résolution planifiée'

# Cascade multi-sauts : sans le serveur backend 10.20.1.10 en CMDB, toute la chaîne ILB + AppGw est exclue
$emptyChainWarnings = [System.Collections.Generic.List[string]]::new()
$emptyChainMemberRes = Resolve-SnowPoolMembers -Pools $chainInv.Pools -Warnings $emptyChainWarnings
$emptyChainPlan = New-AzureSyncPlan `
    -Inventory $chainInv `
    -LbCiResolution $chainLbCiRes `
    -RelTypes $relTypes `
    -MemberResolution $emptyChainMemberRes `
    -Warnings $emptyChainWarnings
Assert-Equal $emptyChainPlan.PoolActions.Count 0 'Cascade multi-sauts : 0 pool créé si le serveur backend final est absent de CMDB'
Assert-Equal $emptyChainPlan.ServiceActions.Count 0 'Cascade multi-sauts : 0 LB service créé (ILB + AppGw exclus en cascade)'
Assert-Equal $emptyChainPlan.SkippedPoolCount 3 'Cascade multi-sauts : 3 pools exclus'
Assert-Equal $emptyChainPlan.SkippedNoPoolServiceCount 4 'Cascade multi-sauts : 4 services exclus'

# LB service existant + nettoyage relation obsolète LB pool -> LB service
$extWarnings = [System.Collections.Generic.List[string]]::new()
$extMemberRes = Resolve-SnowPoolMembers -Pools @($agwPoolSingle) `
    -LbServiceRecordsByIp @([PSCustomObject]@{ sys_id = 'ci_ilb_rule_8443'; name = 'ilb-app-prd/rule-8443'; ip_address = '10.20.0.10'; port = '8443'; input_url = 'tcp://10.20.0.10:8443'; sys_class_name = 'cmdb_ci_lb_service' }) `
    -Warnings $extWarnings
$extExistingPools = @(
    [PSCustomObject]@{ sys_id = 'ci_agw_pool_s'; name = 'agw-chain-prd/pool-to-ilb'; correlation_id = $agwPoolSingle.CorrelationId; load_balancer = 'ci_agw_chain'; discovery_source = 'Azure-LB-Sync'; operational_status = '1'; short_description = ''; load_balancing_method = 'round-robin' }
)
$extExistingRels = @(
    [PSCustomObject]@{ sys_id = 'r_bs_agw'; parent = 'bs_portal'; child = 'ci_agw_pool_s'; type = 'rel_dep'; 'child.sys_class_name' = 'cmdb_ci_lb_pool' },
    [PSCustomObject]@{ sys_id = 'r_obs_ilb'; parent = 'ci_agw_pool_s'; child = 'ci_ilb_rule_old'; type = 'rel_dep'; 'child.sys_class_name' = 'cmdb_ci_lb_service' }
)
$extParentSvc = [PSCustomObject]@{
    Key = (Format-AzureCorrelationId -LbResourceId $agwChainId -ItemType 'rule' -ItemName 'rule-ilb-single')
    LbResourceId = $agwChainId.ToLowerInvariant(); LbName = 'agw-chain-prd'; ResourceType = 'ApplicationGateway'
    Name = 'agw-chain-prd/rule-ilb-single'; ShortName = 'rule-ilb-single'
    CorrelationId = (Format-AzureCorrelationId -LbResourceId $agwChainId -ItemType 'rule' -ItemName 'rule-ilb-single')
    IpAddress = '198.51.100.10'; Port = '443'; InputUrl = 'https://portal.example.com'
    OperationalStatus = '1'; StatusSummary = 'state=Running'; Description = 'Azure App Gateway'
    PoolKeys = @($agwPoolSingle.Key); PoolDisplayMap = @{ $agwPoolSingle.Key = $agwPoolSingle.Name }
}
$extPlan = New-AzureSyncPlan `
    -Inventory ([PSCustomObject]@{ Pools = @($agwPoolSingle); Services = @($extParentSvc) }) `
    -LbCiResolution $chainLbCiRes `
    -RelTypes $relTypes `
    -MemberResolution $extMemberRes `
    -ExistingPools $extExistingPools `
    -ExistingRelations $extExistingRels `
    -Warnings $extWarnings

Assert-True (@($extPlan.RelCreateActions | Where-Object { $_.ParentKey -eq 'ci_agw_pool_s' -and $_.ChildKey -eq 'ci_ilb_rule_8443' }).Count -eq 1) 'Existant : lien AppGw pool -> ILB LB service créé'
Assert-True (@($extPlan.RelDeleteActions | ForEach-Object { $_.RelSysId }) -contains 'r_obs_ilb') 'Existant : lien obsolète AppGw pool -> LB service supprimé'
Assert-True (@($extPlan.RelDeleteActions | ForEach-Object { $_.RelSysId }) -notcontains 'r_bs_agw') 'Existant : lien Business service préservé'

Write-Host "`n=== 7. Connexion Azure (détection session/expiration, -WhatIf:`$false, Device Code) ===" -ForegroundColor Cyan
$chkNull = Test-AzureContextValid -Context $null
Assert-True $chkNull.NeedsLogin 'Contexte null -> NeedsLogin = true'
Assert-True ($chkNull.Reason -like '*aucune session*') 'Contexte null -> raison explicite'

$mockCtx = [PSCustomObject]@{
    Account = [PSCustomObject]@{ Id = 'admin@example.com' }
    Tenant  = [PSCustomObject]@{ Id = '11111111-1111-1111-1111-111111111111' }
}
$chkOk = Test-AzureContextValid -Context $mockCtx -TenantId '11111111-1111-1111-1111-111111111111' -TokenProbe { 'ok' }
Assert-True (-not $chkOk.NeedsLogin) 'Contexte valide + bon tenant + probe OK -> NeedsLogin = false'

$chkTenant = Test-AzureContextValid -Context $mockCtx -TenantId '99999999-9999-9999-9999-999999999999' -TokenProbe { 'ok' }
Assert-True $chkTenant.NeedsLogin 'Tenant différent -> NeedsLogin = true'
Assert-True ($chkTenant.Reason -like '*99999999-9999-9999-9999-999999999999*') 'Tenant différent -> raison mentionne le tenant cible'

$chkExpired = Test-AzureContextValid -Context $mockCtx -TokenProbe { throw 'AADSTS700082 token expired' }
Assert-True $chkExpired.NeedsLogin 'Token expiré (probe lève une erreur) -> NeedsLogin = true'
Assert-True ($chkExpired.Reason -like '*expir*') 'Token expiré -> raison explicite'

$lpDefault = Get-AzureConnectParameters
Assert-Equal $lpDefault['WhatIf'] $false 'Get-AzureConnectParameters force WhatIf = false'
Assert-Equal $lpDefault['Confirm'] $false 'Get-AzureConnectParameters force Confirm = false'
Assert-True (-not $lpDefault.ContainsKey('Tenant')) 'Get-AzureConnectParameters omet Tenant si vide'
Assert-True (-not $lpDefault.ContainsKey('Subscription')) 'Get-AzureConnectParameters omet Subscription si vide'
Assert-True (-not $lpDefault.ContainsKey('UseDeviceAuthentication')) 'Get-AzureConnectParameters omet UseDeviceAuthentication par défaut'

$lpFull = Get-AzureConnectParameters -TenantId ' 11111111-1111-1111-1111-111111111111 ' -SubscriptionId @('', ' 22222222-2222-2222-2222-222222222222 ', '33333333-3333-3333-3333-333333333333') -UseDeviceAuthentication
Assert-Equal $lpFull['Tenant'] '11111111-1111-1111-1111-111111111111' 'Get-AzureConnectParameters nettoie Tenant'
Assert-Equal $lpFull['Subscription'] '22222222-2222-2222-2222-222222222222' 'Get-AzureConnectParameters prend la 1re Subscription non vide'
Assert-Equal $lpFull['UseDeviceAuthentication'] $true 'Get-AzureConnectParameters active UseDeviceAuthentication'

Write-Host "`n=== 8. Exclusion des LB Pools Azure sans enfant CMDB & cascade LB Services ===" -ForegroundColor Cyan
$npAzWarnings = [System.Collections.Generic.List[string]]::new()
$npAzSubId = '22222222-2222-2222-2222-222222222222'
$npAzLbId = "/subscriptions/$npAzSubId/resourceGroups/rg-net/providers/Microsoft.Network/loadBalancers/lb-np-prd"
$npAzCiRes = [PSCustomObject]@{
    MatchedByResourceId = @{
        $npAzLbId.ToLowerInvariant() = [PSCustomObject]@{ SysId = 'ci_np_lb'; Name = 'lb-np-prd'; ClassName = 'cmdb_ci_cmp_resource'; Table = 'cmdb_ci_cmp_resource' }
    }
    SkippedResourceIds  = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
}
$npAzInv = [PSCustomObject]@{
    Pools = @(
        [PSCustomObject]@{ Key = (Format-AzureCorrelationId -LbResourceId $npAzLbId -ItemType 'pool' -ItemName 'pool-valid'); DisplayName = 'lb-np-prd/pool-valid'; LbResourceId = $npAzLbId.ToLowerInvariant(); LbName = 'lb-np-prd'; ResourceType = 'LoadBalancer'; Name = 'lb-np-prd/pool-valid'; ShortName = 'pool-valid'; CorrelationId = (Format-AzureCorrelationId -LbResourceId $npAzLbId -ItemType 'pool' -ItemName 'pool-valid'); OperationalStatus = '1'; StatusSummary = 'provisioning=Succeeded'; Description = 'Azure LB L4 Pool'; LoadBalancingMode = ''; Members = @([PSCustomObject]@{ Name = '10.99.1.20'; IpAddress = '10.99.1.20'; NodeName = '' }) },
        [PSCustomObject]@{ Key = (Format-AzureCorrelationId -LbResourceId $npAzLbId -ItemType 'pool' -ItemName 'pool-orphan-cmdb'); DisplayName = 'lb-np-prd/pool-orphan-cmdb'; LbResourceId = $npAzLbId.ToLowerInvariant(); LbName = 'lb-np-prd'; ResourceType = 'LoadBalancer'; Name = 'lb-np-prd/pool-orphan-cmdb'; ShortName = 'pool-orphan-cmdb'; CorrelationId = (Format-AzureCorrelationId -LbResourceId $npAzLbId -ItemType 'pool' -ItemName 'pool-orphan-cmdb'); OperationalStatus = '1'; StatusSummary = 'provisioning=Succeeded'; Description = 'Azure LB L4 Pool'; LoadBalancingMode = ''; Members = @([PSCustomObject]@{ Name = '10.99.1.21'; IpAddress = '10.99.1.21'; NodeName = '' }) },
        [PSCustomObject]@{ Key = (Format-AzureCorrelationId -LbResourceId $npAzLbId -ItemType 'pool' -ItemName 'pool-no-cmdb'); DisplayName = 'lb-np-prd/pool-no-cmdb'; LbResourceId = $npAzLbId.ToLowerInvariant(); LbName = 'lb-np-prd'; ResourceType = 'LoadBalancer'; Name = 'lb-np-prd/pool-no-cmdb'; ShortName = 'pool-no-cmdb'; CorrelationId = (Format-AzureCorrelationId -LbResourceId $npAzLbId -ItemType 'pool' -ItemName 'pool-no-cmdb'); OperationalStatus = '1'; StatusSummary = 'provisioning=Succeeded'; Description = 'Azure LB L4 Pool'; LoadBalancingMode = ''; Members = @([PSCustomObject]@{ Name = '10.99.1.10'; IpAddress = '10.99.1.10'; NodeName = '' }) },
        [PSCustomObject]@{ Key = (Format-AzureCorrelationId -LbResourceId $npAzLbId -ItemType 'pool' -ItemName 'pool-isolated-old'); DisplayName = 'lb-np-prd/pool-isolated-old'; LbResourceId = $npAzLbId.ToLowerInvariant(); LbName = 'lb-np-prd'; ResourceType = 'LoadBalancer'; Name = 'lb-np-prd/pool-isolated-old'; ShortName = 'pool-isolated-old'; CorrelationId = (Format-AzureCorrelationId -LbResourceId $npAzLbId -ItemType 'pool' -ItemName 'pool-isolated-old'); OperationalStatus = '1'; StatusSummary = 'provisioning=Succeeded'; Description = 'Azure LB L4 Pool'; LoadBalancingMode = ''; Members = @() }
    )
    Services = @(
        [PSCustomObject]@{ Key = (Format-AzureCorrelationId -LbResourceId $npAzLbId -ItemType 'rule' -ItemName 'rule-valid'); LbResourceId = $npAzLbId.ToLowerInvariant(); LbName = 'lb-np-prd'; ResourceType = 'LoadBalancer'; Name = 'lb-np-prd/rule-valid'; ShortName = 'rule-valid'; CorrelationId = (Format-AzureCorrelationId -LbResourceId $npAzLbId -ItemType 'rule' -ItemName 'rule-valid'); IpAddress = '192.0.2.203'; Port = '443'; InputUrl = 'tcp://192.0.2.203:443'; OperationalStatus = '1'; StatusSummary = 'provisioning=Succeeded'; Description = 'Azure LB L4'; PoolKeys = @((Format-AzureCorrelationId -LbResourceId $npAzLbId -ItemType 'pool' -ItemName 'pool-valid')); PoolDisplayMap = @{} },
        [PSCustomObject]@{ Key = (Format-AzureCorrelationId -LbResourceId $npAzLbId -ItemType 'rule' -ItemName 'rule-nopool-new'); LbResourceId = $npAzLbId.ToLowerInvariant(); LbName = 'lb-np-prd'; ResourceType = 'LoadBalancer'; Name = 'lb-np-prd/rule-nopool-new'; ShortName = 'rule-nopool-new'; CorrelationId = (Format-AzureCorrelationId -LbResourceId $npAzLbId -ItemType 'rule' -ItemName 'rule-nopool-new'); IpAddress = '192.0.2.200'; Port = '80'; InputUrl = 'tcp://192.0.2.200:80'; OperationalStatus = '1'; StatusSummary = 'provisioning=Succeeded'; Description = 'Azure LB L4'; PoolKeys = @(); PoolDisplayMap = @{} },
        [PSCustomObject]@{ Key = (Format-AzureCorrelationId -LbResourceId $npAzLbId -ItemType 'rule' -ItemName 'rule-cascade-new'); LbResourceId = $npAzLbId.ToLowerInvariant(); LbName = 'lb-np-prd'; ResourceType = 'LoadBalancer'; Name = 'lb-np-prd/rule-cascade-new'; ShortName = 'rule-cascade-new'; CorrelationId = (Format-AzureCorrelationId -LbResourceId $npAzLbId -ItemType 'rule' -ItemName 'rule-cascade-new'); IpAddress = '192.0.2.202'; Port = '8443'; InputUrl = 'tcp://192.0.2.202:8443'; OperationalStatus = '1'; StatusSummary = 'provisioning=Succeeded'; Description = 'Azure LB L4'; PoolKeys = @((Format-AzureCorrelationId -LbResourceId $npAzLbId -ItemType 'pool' -ItemName 'pool-no-cmdb')); PoolDisplayMap = @{} },
        [PSCustomObject]@{ Key = (Format-AzureCorrelationId -LbResourceId $npAzLbId -ItemType 'rule' -ItemName 'rule-nopool-old'); LbResourceId = $npAzLbId.ToLowerInvariant(); LbName = 'lb-np-prd'; ResourceType = 'LoadBalancer'; Name = 'lb-np-prd/rule-nopool-old'; ShortName = 'rule-nopool-old'; CorrelationId = (Format-AzureCorrelationId -LbResourceId $npAzLbId -ItemType 'rule' -ItemName 'rule-nopool-old'); IpAddress = '192.0.2.201'; Port = '443'; InputUrl = 'tcp://192.0.2.201:443'; OperationalStatus = '1'; StatusSummary = 'provisioning=Succeeded'; Description = 'Azure LB L4'; PoolKeys = @(); PoolDisplayMap = @{} }
    )
}
$npAzExistingPools = @(
    [PSCustomObject]@{ sys_id = 'az_pool_iso_old'; name = 'lb-np-prd/pool-isolated-old'; correlation_id = (Format-AzureCorrelationId -LbResourceId $npAzLbId -ItemType 'pool' -ItemName 'pool-isolated-old'); load_balancer = 'ci_np_lb'; operational_status = '1' }
)
$npAzExistingSvcs = @(
    [PSCustomObject]@{ sys_id = 'az_svc_np_old'; name = 'lb-np-prd/rule-nopool-old'; correlation_id = (Format-AzureCorrelationId -LbResourceId $npAzLbId -ItemType 'rule' -ItemName 'rule-nopool-old'); load_balancer = 'ci_np_lb'; operational_status = '1' }
)
$npAzMemberRes = [PSCustomObject]@{
    PoolToMemberCis   = @{
        (Format-AzureCorrelationId -LbResourceId $npAzLbId -ItemType 'pool' -ItemName 'pool-valid')       = @('ci_az_srv_valid')
        (Format-AzureCorrelationId -LbResourceId $npAzLbId -ItemType 'pool' -ItemName 'pool-orphan-cmdb') = @('ci_az_srv_valid')
    }
    ResolvedCiSysIds  = [System.Collections.Generic.HashSet[string]]::new([string[]]@('ci_az_srv_valid'), [System.StringComparer]::OrdinalIgnoreCase)
    CiMetaBySysId     = @{ 'ci_az_srv_valid' = [PSCustomObject]@{ SysId = 'ci_az_srv_valid'; Name = 'az-srv-valid'; ClassName = 'cmdb_ci_linux_server' } }
    UnresolvedMembers = @()
}
$npAzPlan = New-AzureSyncPlan `
    -Inventory $npAzInv `
    -LbCiResolution $npAzCiRes `
    -RelTypes $relTypes `
    -MemberResolution $npAzMemberRes `
    -ExistingPools $npAzExistingPools `
    -ExistingServices $npAzExistingSvcs `
    -Warnings $npAzWarnings

Assert-Equal $npAzPlan.SkippedNoPoolServiceCount 3 'Azure : SkippedNoPoolServiceCount = 3'
Assert-Equal $npAzPlan.SkippedPoolCount 3 'Azure : SkippedPoolCount = 3 (pool-orphan-cmdb + pool-no-cmdb + pool-isolated-old)'
Assert-True (@($npAzPlan.ServiceActions | Where-Object { $_.Name -eq 'lb-np-prd/rule-nopool-new' }).Count -eq 0) 'Azure : règle sans pool non créée'
Assert-True (@($npAzPlan.ServiceActions | Where-Object { $_.Name -eq 'lb-np-prd/rule-cascade-new' }).Count -eq 0) 'Azure : règle dont le seul pool est exclu non créée (cascade)'
Assert-True (@($npAzPlan.ServiceActions | Where-Object { $_.Action -eq 'Retire' -and $_.SysId -eq 'az_svc_np_old' -and $_.Fields['operational_status'] -eq '6' }).Count -eq 1) 'Azure : règle existante sans pool retirée (6)'
Assert-True (@($npAzPlan.PoolActions | Where-Object { $_.Action -eq 'Create' -and $_.Name -eq 'lb-np-prd/pool-valid' }).Count -eq 1) 'Azure : pool avec règle parente ET membre CMDB conservé'
Assert-True (@($npAzPlan.PoolActions | Where-Object { $_.Name -eq 'lb-np-prd/pool-orphan-cmdb' }).Count -eq 0) 'Azure : pool orphelin avec membre CMDB non créé'
Assert-True (@($npAzWarnings | Where-Object { $_ -like '*pool-orphan-cmdb*aucun LB service parent actif*' }).Count -eq 1) 'Azure : warning explicite pour pool sans règle parente active'
Assert-True (@($npAzPlan.PoolActions | Where-Object { $_.Name -eq 'lb-np-prd/pool-no-cmdb' }).Count -eq 0) 'Azure : pool sans membre résolu en CMDB non créé'
$npAzRetPool = @($npAzPlan.PoolActions | Where-Object { $_.Action -eq 'Retire' -and $_.SysId -eq 'az_pool_iso_old' })[0]
Assert-Equal $npAzRetPool.Fields['operational_status'] '6' 'Azure : pool existant sans membre retiré (6)'
Assert-Equal $npAzRetPool.FieldChanges['operational_status'].Old '1' 'Azure : FieldChanges Retire pool Old=1'
Assert-Equal $npAzRetPool.FieldChanges['operational_status'].New '6' 'Azure : FieldChanges Retire pool New=6'
Assert-True (-not $npAzRetPool.Fields.ContainsKey('discovery_source')) 'Azure : discovery_source omis par défaut sur Retire'

$dsAzPlanOptIn = New-AzureSyncPlan `
    -Inventory $npAzInv `
    -LbCiResolution $npAzCiRes `
    -RelTypes $relTypes `
    -MemberResolution $npAzMemberRes `
    -DiscoverySource 'Manual Entry' `
    -ExistingPools $npAzExistingPools `
    -ExistingServices $npAzExistingSvcs `
    -Warnings ([System.Collections.Generic.List[string]]::new())
$dsAzRetPool = @($dsAzPlanOptIn.PoolActions | Where-Object { $_.Action -eq 'Retire' -and $_.SysId -eq 'az_pool_iso_old' })[0]
Assert-Equal $dsAzRetPool.Fields['discovery_source'] 'Manual Entry' 'Azure : discovery_source inclus si -DiscoverySource est fourni'

Write-Host "`n==================== RESULTAT TESTS AZURE ====================" -ForegroundColor Cyan
Write-Host "PASS : $script:Passed | FAIL : $script:Failed"
if ($script:Failed -gt 0) {
    Write-Host 'Échecs :' -ForegroundColor Red
    foreach ($f in $script:Failures) { Write-Host "  - $f" -ForegroundColor Red }
    exit 1
}
exit 0
