#Requires -Version 7.0
Set-StrictMode -Version Latest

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

#endregion

#region CMDB Mapping & Resolution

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

function Format-SnowInputUrl {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$IpAddress = '',

        [Parameter(Mandatory = $false)]
        [string]$HostName = '',

        [Parameter(Mandatory = $false)]
        [string]$Port = '',

        [Parameter(Mandatory = $false)]
        [string]$IpProtocol = '',

        [Parameter(Mandatory = $false)]
        [bool]$HasClientSsl = $false,

        [Parameter(Mandatory = $false)]
        [bool]$HasHttpProfile = $false
    )

    $targetHost = if (-not [string]::IsNullOrWhiteSpace($HostName)) {
        $HostName.Trim()
    }
    elseif (-not [string]::IsNullOrWhiteSpace($IpAddress)) {
        $IpAddress.Trim()
    }
    else {
        return $null
    }

    $hostPart = if ($targetHost.Contains(':') -and -not $targetHost.StartsWith('[')) {
        "[$targetHost]"
    }
    else {
        $targetHost
    }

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
            OperationalStatus = '6'
            StatusLabel       = 'Retired'
            StatusSummary     = 'Absent de la source'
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
            OperationalStatus = '2'
            StatusLabel       = 'Non-Operational'
            StatusSummary     = ($summaryParts -join '; ')
        }
    }

    # Note : si availability=offline (healthcheck KO), on conserve Operational (1)
    # et on trace l'état détaillé dans short_description.
    return [PSCustomObject]@{
        OperationalStatus = '1'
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

    # Correspondance algorithme LB -> candidats classés (du plus spécifique au plus standard).
    # En mode fallback (sans sys_choice), retourne directement la valeur OOB exacte ($modeKey).
    $mapping = @{
        'round-robin'                        = @('round-robin', 'Round Robin')
        'least-connections-member'           = @('least-connections-member', 'Least Connections (member)', 'least-connections', 'Least Connections')
        'least-connections-node'             = @('least-connections-node', 'Least Connections (node)', 'least-connections', 'Least Connections')
        'weighted-least-connections-member'  = @('weighted-least-connections-member', 'Weighted Least Connections (member)', 'weighted-least-connections', 'Weighted Least Connections', 'least-connections', 'Least Connections')
        'weighted-least-connections-node'    = @('weighted-least-connections-node', 'Weighted Least Connections (node)', 'weighted-least-connections', 'Weighted Least Connections', 'least-connections', 'Least Connections')
        'least-sessions'                     = @('least-sessions', 'Least Sessions', 'least-connections', 'Least Connections')
        'ratio-member'                       = @('ratio-member', 'Ratio (member)', 'ratio', 'Ratio', 'weighted-round-robin', 'Weighted Round Robin')
        'ratio-node'                         = @('ratio-node', 'Ratio (node)', 'ratio', 'Ratio', 'weighted-round-robin', 'Weighted Round Robin')
        'ratio-session'                      = @('ratio-session', 'Ratio (session)', 'ratio', 'Ratio')
        'ratio-least-connections-member'     = @('ratio-least-connections-member', 'Ratio Least Connections (member)', 'weighted-least-connections', 'Weighted Least Connections', 'least-connections', 'Least Connections', 'ratio', 'Ratio')
        'ratio-least-connections-node'       = @('ratio-least-connections-node', 'Ratio Least Connections (node)', 'weighted-least-connections', 'Weighted Least Connections', 'least-connections', 'Least Connections', 'ratio', 'Ratio')
        'dynamic-ratio-member'               = @('dynamic-ratio-member', 'Dynamic Ratio (member)', 'dynamic-ratio', 'Dynamic Ratio', 'ratio', 'Ratio')
        'dynamic-ratio-node'                 = @('dynamic-ratio-node', 'Dynamic Ratio (node)', 'dynamic-ratio', 'Dynamic Ratio', 'ratio', 'Ratio')
        'fastest-node'                       = @('fastest-node', 'Fastest (node)', 'fastest-response', 'Fastest Response', 'fastest', 'Fastest')
        'fastest-app-response'               = @('fastest-app-response', 'Fastest (application)', 'fastest-response', 'Fastest Response', 'fastest', 'Fastest')
        'observed-member'                    = @('observed-member', 'Observed (member)', 'observed', 'Observed')
        'observed-node'                      = @('observed-node', 'Observed (node)', 'observed', 'Observed')
        'predictive-member'                  = @('predictive-member', 'Predictive (member)', 'predictive', 'Predictive')
        'predictive-node'                    = @('predictive-node', 'Predictive (node)', 'predictive', 'Predictive')
    }

    if (-not $mapping.ContainsKey($modeKey)) {
        return $null
    }

    if ($null -eq $Choices -or $Choices.Count -eq 0) {
        return $modeKey
    }

    $candidates = $mapping[$modeKey]
    $normalizeKey = { param([string]$s) ($s -replace '[^a-zA-Z0-9]', '').ToLowerInvariant() }

    foreach ($candidate in $candidates) {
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

    # Étape 1 : inspecter directement un enregistrement réel de cmdb_ci_lb_pool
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

    # Étape 2 : fallback via sys_dictionary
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
            Write-Verbose "Aucun choix actif trouvé dans sys_choice pour cmdb_ci_lb_pool.$detectedField — utilisation des valeurs standards F5/OOB en fallback."
        }
    }
    catch {
        Write-Verbose "Impossible de lire sys_choice pour Load balancing method ($($_.Exception.Message)) — utilisation des valeurs standards F5/OOB en fallback."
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
        -Query 'name=Depends on::Used by' `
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

function Get-SnowLbServiceEndpointInfo {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Record
    )

    $sysId = Get-SnowFieldValue -Record $Record -FieldName 'sys_id'
    $name = Get-SnowFieldValue -Record $Record -FieldName 'name'
    $className = Get-SnowFieldValue -Record $Record -FieldName 'sys_class_name'
    if ([string]::IsNullOrWhiteSpace($className)) {
        $className = 'cmdb_ci_lb_service'
    }

    $ipRaw = Get-SnowFieldValue -Record $Record -FieldName 'ip_address'
    $ip = if ([string]::IsNullOrWhiteSpace($ipRaw)) { '' } else { $ipRaw.Trim().ToLowerInvariant() }

    $portRaw = Get-SnowFieldValue -Record $Record -FieldName 'port'
    $port = if ([string]::IsNullOrWhiteSpace($portRaw)) { '' } else { $portRaw.Trim() }
    if ($port -eq '0' -or $port -eq '*') {
        $port = ''
    }

    $inputUrlRaw = Get-SnowFieldValue -Record $Record -FieldName 'input_url'
    $inputUrl = if ([string]::IsNullOrWhiteSpace($inputUrlRaw)) { '' } else { $inputUrlRaw.Trim() }

    $urlHost = ''
    if (-not [string]::IsNullOrWhiteSpace($inputUrl)) {
        $urlMatch = [regex]::Match($inputUrl, '^(?<scheme>[a-zA-Z][a-zA-Z0-9+.-]*)://(?:\[(?<ipv6>[^\]]+)\]|(?<host>[^:/?#]+))(?::(?<port>\d+))?')
        if ($urlMatch.Success) {
            $scheme = $urlMatch.Groups['scheme'].Value.ToLowerInvariant()
            $ipv6Group = $urlMatch.Groups['ipv6'].Value
            $hostGroup = $urlMatch.Groups['host'].Value
            $urlHost = if (-not [string]::IsNullOrWhiteSpace($ipv6Group)) {
                $ipv6Group.Trim().ToLowerInvariant()
            }
            elseif (-not [string]::IsNullOrWhiteSpace($hostGroup)) {
                $hostGroup.Trim().ToLowerInvariant()
            }
            else {
                ''
            }

            if ([string]::IsNullOrWhiteSpace($ip) -and -not [string]::IsNullOrWhiteSpace($urlHost) -and (Test-IsIpAddress -Value $urlHost)) {
                $ip = $urlHost
            }

            if ([string]::IsNullOrWhiteSpace($port)) {
                $urlPort = $urlMatch.Groups['port'].Value.Trim()
                if (-not [string]::IsNullOrWhiteSpace($urlPort) -and $urlPort -ne '0') {
                    $port = $urlPort
                }
                elseif ($scheme -eq 'https') {
                    $port = '443'
                }
                elseif ($scheme -eq 'http') {
                    $port = '80'
                }
            }
        }
    }

    return [PSCustomObject]@{
        SysId     = $sysId
        Name      = $name
        ClassName = $className
        IpAddress = $ip
        Port      = $port
        UrlHost   = $urlHost
    }
}

function Get-MemberTargetPorts {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Member
    )

    $portSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    $portsProp = Get-ObjectPropertyValue -InputObject $Member -PropertyName 'Ports' -Default @()
    foreach ($p in @($portsProp)) {
        if ($null -eq $p) { continue }
        $ps = ([string]$p).Trim()
        if (-not [string]::IsNullOrWhiteSpace($ps) -and $ps -ne '0' -and $ps -ne '*') {
            [void]$portSet.Add($ps)
        }
    }

    $singlePort = Get-ObjectPropertyValue -InputObject $Member -PropertyName 'Port' -Default ''
    if ($null -ne $singlePort) {
        $ps = ([string]$singlePort).Trim()
        if (-not [string]::IsNullOrWhiteSpace($ps) -and $ps -ne '0' -and $ps -ne '*') {
            [void]$portSet.Add($ps)
        }
    }

    return @($portSet | Sort-Object)
}

function Resolve-SnowLbServiceByKey {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [array]$Candidates = @(),

        [Parameter(Mandatory = $false)]
        [string[]]$TargetPorts = @()
    )

    $uniqueCandidates = [System.Collections.Generic.List[object]]::new()
    $seenSysIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($c in $Candidates) {
        if ($null -eq $c -or [string]::IsNullOrWhiteSpace($c.SysId)) { continue }
        if ($seenSysIds.Add($c.SysId)) {
            $uniqueCandidates.Add($c)
        }
    }

    $resolved = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $ambiguous = [System.Collections.Generic.List[object]]::new()
    $missing = [System.Collections.Generic.List[string]]::new()

    if ($uniqueCandidates.Count -eq 0) {
        foreach ($tp in $TargetPorts) { $missing.Add($tp) }
        return [PSCustomObject]@{
            ResolvedSysIds = @()
            AmbiguousPorts = @()
            MissingPorts   = @($missing)
            HasAnyMatch    = $false
        }
    }

    if ($TargetPorts.Count -eq 0) {
        if ($uniqueCandidates.Count -eq 1) {
            [void]$resolved.Add($uniqueCandidates[0].SysId)
        }
        else {
            $ambiguous.Add([PSCustomObject]@{
                    Port   = ''
                    SysIds = @($uniqueCandidates | ForEach-Object { $_.SysId } | Sort-Object)
                })
        }
    }
    else {
        foreach ($tp in $TargetPorts) {
            $exactMatches = @($uniqueCandidates | Where-Object { $_.Port -eq $tp })
            if ($exactMatches.Count -eq 1) {
                [void]$resolved.Add($exactMatches[0].SysId)
                continue
            }
            if ($exactMatches.Count -gt 1) {
                $ambiguous.Add([PSCustomObject]@{
                        Port   = $tp
                        SysIds = @($exactMatches | ForEach-Object { $_.SysId } | Sort-Object)
                    })
                continue
            }

            $wildcardMatches = @($uniqueCandidates | Where-Object { [string]::IsNullOrWhiteSpace($_.Port) })
            if ($wildcardMatches.Count -eq 1) {
                [void]$resolved.Add($wildcardMatches[0].SysId)
            }
            elseif ($wildcardMatches.Count -gt 1) {
                $ambiguous.Add([PSCustomObject]@{
                        Port   = $tp
                        SysIds = @($wildcardMatches | ForEach-Object { $_.SysId } | Sort-Object)
                    })
            }
            else {
                $missing.Add($tp)
            }
        }
    }

    return [PSCustomObject]@{
        ResolvedSysIds = @($resolved | Sort-Object)
        AmbiguousPorts = @($ambiguous)
        MissingPorts   = @($missing)
        HasAnyMatch    = ($resolved.Count -gt 0 -or $ambiguous.Count -gt 0)
    }
}

function Add-SnowLbServiceIndexEntry {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$Index,

        [Parameter(Mandatory = $true)]
        [string]$Key,

        [Parameter(Mandatory = $true)]
        $Info
    )

    if ([string]::IsNullOrWhiteSpace($Key) -or $null -eq $Info -or [string]::IsNullOrWhiteSpace($Info.SysId)) {
        return
    }
    if (-not $Index.ContainsKey($Key)) {
        $Index[$Key] = [System.Collections.Generic.List[object]]::new()
    }
    $already = $false
    foreach ($existing in $Index[$Key]) {
        if ($existing.SysId -ieq $Info.SysId) {
            $already = $true
            break
        }
    }
    if (-not $already) {
        $Index[$Key].Add($Info)
    }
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
        [array]$LbServiceRecordsByIp = @(),

        [Parameter(Mandatory = $false)]
        [array]$LbServiceRecordsByName = @(),

        [Parameter(Mandatory = $false)]
        [System.Collections.Generic.List[string]]$Warnings
    )

    if ($null -eq $Warnings) {
        $Warnings = [System.Collections.Generic.List[string]]::new()
    }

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

    $lbByIp = @{}
    $lbByName = @{}
    $lbByHost = @{}
    foreach ($rec in @($LbServiceRecordsByIp + $LbServiceRecordsByName)) {
        if ($null -eq $rec) { continue }
        $info = Get-SnowLbServiceEndpointInfo -Record $rec
        if ([string]::IsNullOrWhiteSpace($info.SysId)) { continue }

        $ciMetaBySysId[$info.SysId] = [PSCustomObject]@{
            SysId     = $info.SysId
            Name      = $info.Name
            ClassName = $info.ClassName
        }

        if (-not [string]::IsNullOrWhiteSpace($info.IpAddress)) {
            Add-SnowLbServiceIndexEntry -Index $lbByIp -Key $info.IpAddress -Info $info
        }
        if (-not [string]::IsNullOrWhiteSpace($info.Name)) {
            Add-SnowLbServiceIndexEntry -Index $lbByName -Key $info.Name.Trim().ToLowerInvariant() -Info $info
        }
        if (-not [string]::IsNullOrWhiteSpace($info.UrlHost) -and -not (Test-IsIpAddress -Value $info.UrlHost)) {
            Add-SnowLbServiceIndexEntry -Index $lbByHost -Key $info.UrlHost -Info $info
        }
    }

    $poolToMemberCis = @{}
    $allResolvedSysIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $unresolvedMembers = [System.Collections.Generic.List[object]]::new()
    $unresolvedCount = 0
    $ambiguousCount = 0

    foreach ($pool in $Pools) {
        $poolKey = [string](Get-ObjectPropertyValue -InputObject $pool -PropertyName 'Key' -Default '')
        if ([string]::IsNullOrWhiteSpace($poolKey)) {
            $poolKey = [string](Get-ObjectPropertyValue -InputObject $pool -PropertyName 'FullPath' -Default '')
        }

        $poolDisplayName = [string](Get-ObjectPropertyValue -InputObject $pool -PropertyName 'DisplayName' -Default '')
        if ([string]::IsNullOrWhiteSpace($poolDisplayName)) {
            $poolDisplayName = $poolKey -replace '(?i)^/Common/', ''
            if ($poolDisplayName.StartsWith('/')) {
                $poolDisplayName = $poolDisplayName.TrimStart('/')
            }
        }

        $resolvedForPool = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

        foreach ($member in @($pool.Members)) {
            $ipKey = if (-not [string]::IsNullOrWhiteSpace($member.IpAddress)) { $member.IpAddress.Trim().ToLowerInvariant() } else { '' }
            $targetPorts = @(Get-MemberTargetPorts -Member $member)
            $handled = $false

            # Tier 1 : Server / Cloud resource par IP (directe + secondaire)
            if ($ipKey -and $ipToCis.ContainsKey($ipKey)) {
                $handled = $true
                $candidates = @($ipToCis[$ipKey])
                if ($candidates.Count -gt 1) {
                    $ambiguousCount++
                    $Warnings.Add("Pool '$poolDisplayName' : membre '$($member.Name)' ambigu via IP '$($member.IpAddress)' ($($candidates.Count) CIs trouvés : $($candidates -join ', ')) — ignoré.")
                }
                else {
                    $sysId = $candidates[0]
                    [void]$resolvedForPool.Add($sysId)
                    [void]$allResolvedSysIds.Add($sysId)
                }
                continue
            }

            # Tier 2 : LB Service par IP (+ désambiguïsation port)
            if ($ipKey -and $lbByIp.ContainsKey($ipKey)) {
                $lbRes = Resolve-SnowLbServiceByKey -Candidates @($lbByIp[$ipKey]) -TargetPorts $targetPorts
                if ($lbRes.HasAnyMatch) {
                    $handled = $true
                    foreach ($sid in $lbRes.ResolvedSysIds) {
                        [void]$resolvedForPool.Add($sid)
                        [void]$allResolvedSysIds.Add($sid)
                    }
                    foreach ($amb in $lbRes.AmbiguousPorts) {
                        $ambiguousCount++
                        $portLabel = if ($amb.Port) { ":$($amb.Port)" } else { '' }
                        $Warnings.Add("Pool '$poolDisplayName' : membre '$($member.Name)' ambigu via LB service IP '$($member.IpAddress)$portLabel' ($($amb.SysIds.Count) CIs trouvés : $($amb.SysIds -join ', ')) — ignoré.")
                    }
                    if ($lbRes.ResolvedSysIds.Count -gt 0) {
                        foreach ($mp in $lbRes.MissingPorts) {
                            $Warnings.Add("Pool '$poolDisplayName' : membre '$($member.Name)' (IP=$($member.IpAddress), port=$mp) introuvable parmi les LB services — ignoré.")
                        }
                    }
                    continue
                }
            }

            # Tier 3 : Server / Cloud resource par nom / FQDN
            if (-not $handled -and -not [string]::IsNullOrWhiteSpace($member.NodeName)) {
                $nodeFull = $member.NodeName.Trim().ToLowerInvariant()
                $nodeShort = $nodeFull.Split('.')[0]
                $candidates = $null
                $methodUsed = $null

                if ($nameToCis.ContainsKey($nodeFull)) {
                    $candidates = @($nameToCis[$nodeFull])
                    $methodUsed = "nom '$($member.NodeName)'"
                }
                elseif ($nodeShort -and $nameToCis.ContainsKey($nodeShort)) {
                    $candidates = @($nameToCis[$nodeShort])
                    $methodUsed = "nom court '$nodeShort'"
                }

                if ($null -ne $candidates -and $candidates.Count -gt 0) {
                    $handled = $true
                    if ($candidates.Count -gt 1) {
                        $ambiguousCount++
                        $Warnings.Add("Pool '$poolDisplayName' : membre '$($member.Name)' ambigu via $methodUsed ($($candidates.Count) CIs trouvés : $($candidates -join ', ')) — ignoré.")
                    }
                    else {
                        $sysId = $candidates[0]
                        [void]$resolvedForPool.Add($sysId)
                        [void]$allResolvedSysIds.Add($sysId)
                    }
                    continue
                }

                # Tier 4 : LB Service par nom exact / host d'input_url (+ désambiguïsation port)
                $lbCandidates = @()
                $lbMethodUsed = ''
                if ($lbByName.ContainsKey($nodeFull)) {
                    $lbCandidates = @($lbByName[$nodeFull])
                    $lbMethodUsed = "LB service nom '$($member.NodeName)'"
                }
                elseif ($lbByHost.ContainsKey($nodeFull)) {
                    $lbCandidates = @($lbByHost[$nodeFull])
                    $lbMethodUsed = "LB service host '$($member.NodeName)'"
                }

                if ($lbCandidates.Count -gt 0) {
                    $lbRes = Resolve-SnowLbServiceByKey -Candidates $lbCandidates -TargetPorts $targetPorts
                    if ($lbRes.HasAnyMatch) {
                        $handled = $true
                        foreach ($sid in $lbRes.ResolvedSysIds) {
                            [void]$resolvedForPool.Add($sid)
                            [void]$allResolvedSysIds.Add($sid)
                        }
                        foreach ($amb in $lbRes.AmbiguousPorts) {
                            $ambiguousCount++
                            $portLabel = if ($amb.Port) { ":$($amb.Port)" } else { '' }
                            $Warnings.Add("Pool '$poolDisplayName' : membre '$($member.Name)' ambigu via $lbMethodUsed$portLabel ($($amb.SysIds.Count) CIs trouvés : $($amb.SysIds -join ', ')) — ignoré.")
                        }
                        if ($lbRes.ResolvedSysIds.Count -gt 0) {
                            foreach ($mp in $lbRes.MissingPorts) {
                                $Warnings.Add("Pool '$poolDisplayName' : membre '$($member.Name)' (Node=$($member.NodeName), port=$mp) introuvable parmi les LB services — ignoré.")
                            }
                        }
                        continue
                    }
                }
            }

            if (-not $handled) {
                $unresolvedCount++
                $warnMsg = "Pool '$poolDisplayName' : membre '$($member.Name)' (IP=$($member.IpAddress), Node=$($member.NodeName)) introuvable dans ServiceNow — ignoré."
                $Warnings.Add($warnMsg)
                $unresolvedMembers.Add([PSCustomObject]@{
                        PoolKey         = $poolKey
                        PoolDisplayName = $poolDisplayName
                        Member          = $member
                        WarningMessage  = $warnMsg
                    })
            }
        }

        $poolToMemberCis[$poolKey] = @($resolvedForPool | Sort-Object)
    }

    return [PSCustomObject]@{
        PoolToMemberCis   = $poolToMemberCis
        ResolvedCiSysIds  = $allResolvedSysIds
        CiMetaBySysId     = $ciMetaBySysId
        UnresolvedMembers = @($unresolvedMembers)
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
    $allFullNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($pool in $Pools) {
        foreach ($member in @($pool.Members)) {
            if (-not [string]::IsNullOrWhiteSpace($member.IpAddress)) {
                [void]$allIps.Add($member.IpAddress.Trim())
            }
            if (-not [string]::IsNullOrWhiteSpace($member.NodeName)) {
                $n = $member.NodeName.Trim()
                [void]$allNames.Add($n)
                [void]$allFullNames.Add($n)
                $short = $n.Split('.')[0]
                if ($short) { [void]$allNames.Add($short) }
            }
        }
    }

    $serverByIp = [System.Collections.Generic.List[object]]::new()
    $cloudByIp = [System.Collections.Generic.List[object]]::new()
    $lbServiceByIp = [System.Collections.Generic.List[object]]::new()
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
            foreach ($r in (Get-SnowActiveRecords -Session $Session -Table 'cmdb_ci_lb_service' -Query $q -Fields @('sys_id', 'name', 'ip_address', 'port', 'input_url', 'sys_class_name'))) {
                $lbServiceByIp.Add($r)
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

    $lbServiceByName = [System.Collections.Generic.List[object]]::new()
    if ($allFullNames.Count -gt 0) {
        # Lots réduits à 10 car chaque nom génère un input_urlLIKE afin d'éviter HTTP 414 URI Too Long
        foreach ($chunk in (Split-IntoChunks -Items @($allFullNames) -ChunkSize 10)) {
            $nameList = $chunk -join ','
            $likeClauses = ($chunk | ForEach-Object { "input_urlLIKE$_" }) -join '^OR'
            $q = "nameIN$nameList^OR$likeClauses"
            foreach ($r in (Get-SnowActiveRecords -Session $Session -Table 'cmdb_ci_lb_service' -Query $q -Fields @('sys_id', 'name', 'ip_address', 'port', 'input_url', 'sys_class_name'))) {
                $lbServiceByName.Add($r)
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
        -LbServiceRecordsByIp @($lbServiceByIp) `
        -LbServiceRecordsByName @($lbServiceByName) `
        -Warnings $Warnings
}

function Get-FieldChangeDetails {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $ExistingRecord,

        [Parameter(Mandatory = $true)]
        [hashtable]$DesiredFields
    )

    $changes = @{}
    $fieldChanges = @{}
    foreach ($key in $DesiredFields.Keys) {
        $desiredVal = if ($null -eq $DesiredFields[$key]) { '' } else { [string]$DesiredFields[$key] }
        $existingVal = Get-SnowFieldValue -Record $ExistingRecord -FieldName $key
        if ($null -eq $existingVal) { $existingVal = '' }

        if ($existingVal -cne $desiredVal) {
            $changes[$key] = $desiredVal
            $fieldChanges[$key] = [PSCustomObject]@{
                Old = $existingVal
                New = $desiredVal
            }
        }
    }

    return [PSCustomObject]@{
        Diff         = $changes
        FieldChanges = $fieldChanges
    }
}

function Get-FieldDiff {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $ExistingRecord,

        [Parameter(Mandatory = $true)]
        [hashtable]$DesiredFields
    )

    return (Get-FieldChangeDetails -ExistingRecord $ExistingRecord -DesiredFields $DesiredFields).Diff
}

function Format-SnowActionDetails {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Action
    )

    $fieldChanges = Get-ObjectPropertyValue -InputObject $Action -PropertyName 'FieldChanges'
    if ($fieldChanges -is [System.Collections.IDictionary] -and $fieldChanges.Count -gt 0) {
        $parts = foreach ($k in ($fieldChanges.Keys | Sort-Object)) {
            $fc = $fieldChanges[$k]
            $oldVal = [string](Get-ObjectPropertyValue -InputObject $fc -PropertyName 'Old' -Default '')
            $newVal = [string](Get-ObjectPropertyValue -InputObject $fc -PropertyName 'New' -Default '')
            $oldDisp = if ([string]::IsNullOrWhiteSpace($oldVal)) { '(vide)' } else { $oldVal }
            $newDisp = if ([string]::IsNullOrWhiteSpace($newVal)) { '(vide)' } else { $newVal }
            "$k : '$oldDisp' -> '$newDisp'"
        }
        return ($parts -join '; ')
    }

    $fields = Get-ObjectPropertyValue -InputObject $Action -PropertyName 'Fields'
    if ($fields -is [System.Collections.IDictionary] -and $fields.Count -gt 0) {
        $parts = foreach ($k in ($fields.Keys | Sort-Object)) {
            "$k=$($fields[$k])"
        }
        return ($parts -join '; ')
    }

    return ''
}

function Test-IsPoolMemberClass {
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

    return ($ClassName -match '^(cmdb_ci_server|cmdb_ci_.*_server|cmdb_ci_cmp_resource|cmdb_ci_cloud_.*|cmdb_ci_vm_instance|cmdb_ci_azure_.*|cmdb_ci_aws_.*|cmdb_ci_gcp_.*|cmdb_ci_lb_service)$')
}

#endregion

#region Moteur unifié de diff, application et reporting

function New-SnowCmdbSyncPlan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [array]$DesiredPools = @(),

        [Parameter(Mandatory = $false)]
        [array]$DesiredServices = @(),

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
        [scriptblock]$ScopePredicate = { param($Record) $null -ne $Record -or $true },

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

    $poolActions = [System.Collections.Generic.List[object]]::new()
    $serviceActions = [System.Collections.Generic.List[object]]::new()
    $hasDiscoverySource = -not [string]::IsNullOrWhiteSpace($DiscoverySource)
    $discoverySourceClean = if ($hasDiscoverySource) { $DiscoverySource.Trim() } else { '' }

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

    # --- PHASE 1 : MATCHING PRELIMINAIRE POOLS & SERVICES ---
    $managedPoolSysIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($sid in $existingPoolsBySysId.Keys) {
        [void]$managedPoolSysIds.Add($sid)
    }

    $managedServiceSysIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($sid in $existingServicesBySysId.Keys) {
        [void]$managedServiceSysIds.Add($sid)
    }

    $prelimPools = @{}
    $prelimPoolTargetKey = @{}
    $poolBySourceKey = @{}
    foreach ($pool in $DesiredPools) {
        if ($null -eq $pool) { continue }
        $srcKey = [string]$pool.Key
        $ciName = [string]$pool.Name
        $shortName = [string](Get-ObjectPropertyValue -InputObject $pool -PropertyName 'ShortName' -Default '')
        $corrId = [string]$pool.CorrelationId
        $lbSysId = [string]$pool.LoadBalancerSysId
        $poolBySourceKey[$srcKey] = $pool

        $match = $null
        $adopted = $false
        $adoptWarn = ''
        if ($existingPoolsByCorr.ContainsKey($corrId.ToLowerInvariant())) {
            $match = $existingPoolsByCorr[$corrId.ToLowerInvariant()]
        }
        else {
            $nameCandidates = @()
            if ($adoptablePoolsByName.ContainsKey($ciName.ToLowerInvariant())) {
                $nameCandidates = @($adoptablePoolsByName[$ciName.ToLowerInvariant()] | Where-Object {
                        $lb = Get-SnowFieldValue -Record $_ -FieldName 'load_balancer'
                        [string]::IsNullOrWhiteSpace($lb) -or $lb -eq $lbSysId
                    })
            }
            if ($nameCandidates.Count -eq 1) {
                $match = $nameCandidates[0]
                $adopted = $true
            }
            elseif ($nameCandidates.Count -gt 1) {
                $adoptWarn = "Pool '$ciName' : plusieurs CIs préexistants sans correlation_id nommés '$ciName' — création d'un nouveau CI."
            }
            elseif (-not [string]::IsNullOrWhiteSpace($shortName) -and $shortName -ine $ciName -and $adoptablePoolsByName.ContainsKey($shortName.ToLowerInvariant())) {
                $shortCandidates = @($adoptablePoolsByName[$shortName.ToLowerInvariant()] | Where-Object {
                        $lb = Get-SnowFieldValue -Record $_ -FieldName 'load_balancer'
                        $lb -eq $lbSysId
                    })
                if ($shortCandidates.Count -eq 1) {
                    $match = $shortCandidates[0]
                    $adopted = $true
                }
                elseif ($shortCandidates.Count -gt 1) {
                    $adoptWarn = "Pool '$ciName' : plusieurs CIs préexistants sans correlation_id nommés '$shortName' sur le même load_balancer — création d'un nouveau CI."
                }
            }
        }

        $targetKey = if ($null -eq $match) {
            "NEW:pool:$srcKey"
        }
        else {
            Get-SnowFieldValue -Record $match -FieldName 'sys_id'
        }
        $prelimPoolTargetKey[$srcKey] = $targetKey
        $prelimPools[$srcKey] = [PSCustomObject]@{
            Pool      = $pool
            Match     = $match
            Adopted   = $adopted
            AdoptWarn = $adoptWarn
            TargetKey = $targetKey
        }
    }

    $prelimServices = @{}
    $prelimSvcTargetKey = @{}
    $svcSourceKeyByTargetKey = @{}
    $updatedEndpointSvcTargetKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $svcBySourceKey = @{}
    foreach ($svc in $DesiredServices) {
        if ($null -eq $svc) { continue }
        $srcKey = [string]$svc.Key
        $ciName = [string]$svc.Name
        $shortName = [string](Get-ObjectPropertyValue -InputObject $svc -PropertyName 'ShortName' -Default '')
        $corrId = [string]$svc.CorrelationId
        $lbSysId = [string]$svc.LoadBalancerSysId
        $ipAddr = [string](Get-ObjectPropertyValue -InputObject $svc -PropertyName 'IpAddress' -Default '')
        $port = [string](Get-ObjectPropertyValue -InputObject $svc -PropertyName 'Port' -Default '')
        $inputUrl = [string](Get-ObjectPropertyValue -InputObject $svc -PropertyName 'InputUrl' -Default '')
        $svcBySourceKey[$srcKey] = $svc

        $match = $null
        $adopted = $false
        $adoptWarn = ''
        if ($existingServicesByCorr.ContainsKey($corrId.ToLowerInvariant())) {
            $match = $existingServicesByCorr[$corrId.ToLowerInvariant()]
        }
        else {
            $nameCandidates = @()
            if ($adoptableServicesByName.ContainsKey($ciName.ToLowerInvariant())) {
                $nameCandidates = @($adoptableServicesByName[$ciName.ToLowerInvariant()] | Where-Object {
                        $lb = Get-SnowFieldValue -Record $_ -FieldName 'load_balancer'
                        $ip = Get-SnowFieldValue -Record $_ -FieldName 'ip_address'
                        $lbOk = [string]::IsNullOrWhiteSpace($lb) -or $lb -eq $lbSysId
                        $ipOk = [string]::IsNullOrWhiteSpace($ip) -or [string]::IsNullOrWhiteSpace($ipAddr) -or $ip -eq $ipAddr
                        $lbOk -and $ipOk
                    })
            }
            if ($nameCandidates.Count -eq 1) {
                $match = $nameCandidates[0]
                $adopted = $true
            }
            elseif ($nameCandidates.Count -gt 1) {
                $adoptWarn = "Service '$ciName' : plusieurs CIs préexistants sans correlation_id nommés '$ciName' — création d'un nouveau CI."
            }
            elseif (-not [string]::IsNullOrWhiteSpace($shortName) -and $shortName -ine $ciName -and $adoptableServicesByName.ContainsKey($shortName.ToLowerInvariant())) {
                $shortCandidates = @($adoptableServicesByName[$shortName.ToLowerInvariant()] | Where-Object {
                        $lb = Get-SnowFieldValue -Record $_ -FieldName 'load_balancer'
                        $ip = Get-SnowFieldValue -Record $_ -FieldName 'ip_address'
                        $lbOk = ($lb -eq $lbSysId)
                        $ipOk = [string]::IsNullOrWhiteSpace($ip) -or [string]::IsNullOrWhiteSpace($ipAddr) -or $ip -eq $ipAddr
                        $lbOk -and $ipOk
                    })
                if ($shortCandidates.Count -eq 1) {
                    $match = $shortCandidates[0]
                    $adopted = $true
                }
                elseif ($shortCandidates.Count -gt 1) {
                    $adoptWarn = "Service '$ciName' : plusieurs CIs préexistants sans correlation_id nommés '$shortName' sur le même load_balancer — création d'un nouveau CI."
                }
            }
        }

        $targetKey = if ($null -eq $match) {
            "NEW:vs:$srcKey"
        }
        else {
            Get-SnowFieldValue -Record $match -FieldName 'sys_id'
        }
        $prelimSvcTargetKey[$srcKey] = $targetKey
        $svcSourceKeyByTargetKey[$targetKey] = $srcKey

        if ($null -ne $match) {
            $endpointCheck = @{}
            if (-not [string]::IsNullOrWhiteSpace($ipAddr)) { $endpointCheck['ip_address'] = $ipAddr }
            if (-not [string]::IsNullOrWhiteSpace($port)) { $endpointCheck['port'] = $port }
            if (-not [string]::IsNullOrWhiteSpace($inputUrl)) { $endpointCheck['input_url'] = $inputUrl }
            if ($endpointCheck.Count -gt 0) {
                $epDiff = Get-FieldDiff -ExistingRecord $match -DesiredFields $endpointCheck
                if ($epDiff.Count -gt 0) {
                    [void]$updatedEndpointSvcTargetKeys.Add($targetKey)
                }
            }
        }

        $prelimServices[$srcKey] = [PSCustomObject]@{
            Service   = $svc
            Match     = $match
            Adopted   = $adopted
            AdoptWarn = $adoptWarn
            TargetKey = $targetKey
        }
    }

    # --- PHASE 2 : MEMBRES DE POOLS (INCLUANT LB SERVICES SAME-RUN) ---
    $activePoolSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($pool in $DesiredPools) {
        if ($null -ne $pool) { [void]$activePoolSet.Add([string]$pool.Key) }
    }

    $activeSvcSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $excludedPoolReasons = @{}
    $excludedSvcReasons = @{}
    foreach ($svc in $DesiredServices) {
        if ($null -eq $svc) { continue }
        $srcKey = [string]$svc.Key
        $rawPoolKeys = @(Get-ObjectPropertyValue -InputObject $svc -PropertyName 'PoolKeys' -Default @() | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
        if ($rawPoolKeys.Count -eq 0) {
            $excludedSvcReasons[$srcKey] = 'aucun pool identifié'
            continue
        }
        [void]$activeSvcSet.Add($srcKey)
    }

    # Relations externes existantes vers nos pools (anti-boucle 2 sauts)
    $externalPoolParents = @{}
    foreach ($rel in $ExistingRelations) {
        if ($null -eq $rel) { continue }
        $parentId = Get-SnowFieldValue -Record $rel -FieldName 'parent'
        $childId = Get-SnowFieldValue -Record $rel -FieldName 'child'
        $typeId = Get-SnowFieldValue -Record $rel -FieldName 'type'
        if (-not $parentId -or -not $childId -or $typeId -ne $RelTypes.DependsOnSysId) { continue }
        if ($managedPoolSysIds.Contains($childId) -and -not $managedServiceSysIds.Contains($parentId)) {
            if (-not $externalPoolParents.ContainsKey($childId)) {
                $externalPoolParents[$childId] = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            }
            [void]$externalPoolParents[$childId].Add($parentId)
        }
    }

    # Copie mutable de PoolToMemberCis
    $workingPoolMembers = @{}
    foreach ($pk in $MemberResolution.PoolToMemberCis.Keys) {
        $set = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($sid in @($MemberResolution.PoolToMemberCis[$pk])) {
            if (-not [string]::IsNullOrWhiteSpace($sid)) { [void]$set.Add($sid) }
        }
        $workingPoolMembers[$pk] = $set
    }

    # Index préliminaire des LB services créés ou modifiés (endpoint) dans ce même run
    $plannedLbByIp = @{}
    $plannedLbByName = @{}
    $plannedLbByHost = @{}
    $plannedMetaByKey = @{}
    foreach ($svc in $DesiredServices) {
        if ($null -eq $svc) { continue }
        $srcKey = [string]$svc.Key
        if (-not $activeSvcSet.Contains($srcKey)) { continue }
        $svcKey = $prelimSvcTargetKey[$srcKey]
        if ([string]::IsNullOrWhiteSpace($svcKey)) { continue }
        if (-not ($svcKey.StartsWith('NEW:') -or $updatedEndpointSvcTargetKeys.Contains($svcKey))) { continue }

        $pseudoRec = @{
            sys_id         = $svcKey
            name           = [string]$svc.Name
            sys_class_name = 'cmdb_ci_lb_service'
            ip_address     = [string](Get-ObjectPropertyValue -InputObject $svc -PropertyName 'IpAddress' -Default '')
            port           = [string](Get-ObjectPropertyValue -InputObject $svc -PropertyName 'Port' -Default '')
            input_url      = [string](Get-ObjectPropertyValue -InputObject $svc -PropertyName 'InputUrl' -Default '')
        }
        $info = Get-SnowLbServiceEndpointInfo -Record $pseudoRec
        if ([string]::IsNullOrWhiteSpace($info.SysId)) { continue }

        $plannedMetaByKey[$info.SysId] = [PSCustomObject]@{
            SysId     = $info.SysId
            Name      = $info.Name
            ClassName = $info.ClassName
        }
        if (-not [string]::IsNullOrWhiteSpace($info.IpAddress)) {
            Add-SnowLbServiceIndexEntry -Index $plannedLbByIp -Key $info.IpAddress -Info $info
        }
        if (-not [string]::IsNullOrWhiteSpace($info.Name)) {
            Add-SnowLbServiceIndexEntry -Index $plannedLbByName -Key $info.Name.Trim().ToLowerInvariant() -Info $info
        }
        if (-not [string]::IsNullOrWhiteSpace($info.UrlHost) -and -not (Test-IsIpAddress -Value $info.UrlHost)) {
            Add-SnowLbServiceIndexEntry -Index $plannedLbByHost -Key $info.UrlHost -Info $info
        }
    }

    $sameRunResolutions = [System.Collections.Generic.List[object]]::new()
    $unresolvedMembers = @(Get-ObjectPropertyValue -InputObject $MemberResolution -PropertyName 'UnresolvedMembers' -Default @())
    if ($unresolvedMembers.Count -gt 0 -and ($plannedLbByIp.Count -gt 0 -or $plannedLbByName.Count -gt 0 -or $plannedLbByHost.Count -gt 0)) {
        foreach ($item in $unresolvedMembers) {
            if ($null -eq $item -or $null -eq $item.Member) { continue }
            $member = $item.Member
            $ipKey = if (-not [string]::IsNullOrWhiteSpace($member.IpAddress)) { $member.IpAddress.Trim().ToLowerInvariant() } else { '' }
            $targetPorts = @(Get-MemberTargetPorts -Member $member)
            $lbRes = $null
            $methodLabel = ''

            if ($ipKey -and $plannedLbByIp.ContainsKey($ipKey)) {
                $candidateRes = Resolve-SnowLbServiceByKey -Candidates @($plannedLbByIp[$ipKey]) -TargetPorts $targetPorts
                if ($candidateRes.HasAnyMatch) {
                    $lbRes = $candidateRes
                    $methodLabel = "LB service planifié IP '$($member.IpAddress)'"
                }
            }

            if ($null -eq $lbRes -and -not [string]::IsNullOrWhiteSpace($member.NodeName)) {
                $nodeFull = $member.NodeName.Trim().ToLowerInvariant()
                $plannedCandidates = @()
                if ($plannedLbByName.ContainsKey($nodeFull)) {
                    $plannedCandidates = @($plannedLbByName[$nodeFull])
                    $methodLabel = "LB service planifié nom '$($member.NodeName)'"
                }
                elseif ($plannedLbByHost.ContainsKey($nodeFull)) {
                    $plannedCandidates = @($plannedLbByHost[$nodeFull])
                    $methodLabel = "LB service planifié host '$($member.NodeName)'"
                }
                if ($plannedCandidates.Count -gt 0) {
                    $candidateRes = Resolve-SnowLbServiceByKey -Candidates $plannedCandidates -TargetPorts $targetPorts
                    if ($candidateRes.HasAnyMatch) {
                        $lbRes = $candidateRes
                    }
                }
            }

            if ($null -ne $lbRes -and $lbRes.HasAnyMatch) {
                if (-not $workingPoolMembers.ContainsKey($item.PoolKey)) {
                    $workingPoolMembers[$item.PoolKey] = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                }
                foreach ($sid in $lbRes.ResolvedSysIds) {
                    [void]$workingPoolMembers[$item.PoolKey].Add($sid)
                }
                $sameRunResolutions.Add([PSCustomObject]@{
                        PoolKey         = $item.PoolKey
                        PoolDisplayName = $item.PoolDisplayName
                        Member          = $member
                        WarningMessage  = $item.WarningMessage
                        MethodLabel     = $methodLabel
                        ResolvedSysIds  = @($lbRes.ResolvedSysIds)
                        AmbiguousPorts  = @($lbRes.AmbiguousPorts)
                        MissingPorts    = @($lbRes.MissingPorts)
                    })
            }
        }
    }

    # --- PHASE 3 : ELAGAGE A POINT FIXE (POOLS SANS ENFANT CMDB + CASCADE SERVICES) ---
    $changed = $true
    while ($changed) {
        $changed = $false

        $currentPoolParents = @{}
        foreach ($epKey in $externalPoolParents.Keys) {
            $parentSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($p in $externalPoolParents[$epKey]) { [void]$parentSet.Add($p) }
            $currentPoolParents[$epKey] = $parentSet
        }
        foreach ($svcKey in $activeSvcSet) {
            $svcObj = $svcBySourceKey[$svcKey]
            $svcTargetKey = $prelimSvcTargetKey[$svcKey]
            foreach ($pk in @(Get-ObjectPropertyValue -InputObject $svcObj -PropertyName 'PoolKeys' -Default @())) {
                if ([string]::IsNullOrWhiteSpace([string]$pk)) { continue }
                $pkStr = [string]$pk
                if (-not $prelimPoolTargetKey.ContainsKey($pkStr)) { continue }
                $ptk = $prelimPoolTargetKey[$pkStr]
                if (-not $currentPoolParents.ContainsKey($ptk)) {
                    $currentPoolParents[$ptk] = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                }
                [void]$currentPoolParents[$ptk].Add($svcTargetKey)
            }
        }

        # 3a. Exclure tout pool sans LB service parent actif OU sans aucun membre valide en CMDB
        foreach ($pool in $DesiredPools) {
            if ($null -eq $pool) { continue }
            $srcKey = [string]$pool.Key
            if (-not $activePoolSet.Contains($srcKey)) { continue }

            $pTargetKey = $prelimPoolTargetKey[$srcKey]
            $hasParentService = ($currentPoolParents.ContainsKey($pTargetKey) -and $currentPoolParents[$pTargetKey].Count -gt 0)
            $rawCandidates = @(if ($workingPoolMembers.ContainsKey($srcKey)) { $workingPoolMembers[$srcKey] })
            $validCount = 0
            foreach ($m in $rawCandidates) {
                if ($svcSourceKeyByTargetKey.ContainsKey($m) -and $excludedSvcReasons.ContainsKey($svcSourceKeyByTargetKey[$m])) {
                    continue
                }
                if ($m -eq $pTargetKey -or ($currentPoolParents.ContainsKey($pTargetKey) -and $currentPoolParents[$pTargetKey].Contains($m))) {
                    continue
                }
                $validCount++
            }

            if (-not $hasParentService -or $validCount -eq 0) {
                [void]$activePoolSet.Remove($srcKey)
                $smcProp = Get-ObjectPropertyValue -InputObject $pool -PropertyName 'SourceMemberCount'
                if ($null -ne $smcProp) {
                    $srcMemberCount = [int]$smcProp
                }
                else {
                    $srcMemberCount = @(Get-ObjectPropertyValue -InputObject $pool -PropertyName 'Members' -Default @() | Where-Object { $null -ne $_ }).Count
                }

                if (-not $hasParentService -and $validCount -eq 0) {
                    if ($srcMemberCount -eq 0 -and $rawCandidates.Count -eq 0) {
                        $excludedPoolReasons[$srcKey] = 'aucun LB service parent et aucun membre configuré à la source'
                    }
                    else {
                        $excludedPoolReasons[$srcKey] = 'aucun LB service parent et aucun membre résolu en CMDB'
                    }
                }
                elseif (-not $hasParentService) {
                    $excludedPoolReasons[$srcKey] = 'aucun LB service parent actif'
                }
                elseif ($srcMemberCount -eq 0 -and $rawCandidates.Count -eq 0) {
                    $excludedPoolReasons[$srcKey] = 'aucun membre configuré à la source'
                }
                elseif ($rawCandidates.Count -gt 0) {
                    $excludedPoolReasons[$srcKey] = 'aucun membre valide en CMDB (membre circulaire ou service cible exclu)'
                }
                else {
                    $excludedPoolReasons[$srcKey] = 'aucun membre résolu en CMDB'
                }
                $changed = $true
            }
        }

        # 3b. Exclure en cascade tout LB service sans aucun pool survivant
        foreach ($svc in $DesiredServices) {
            if ($null -eq $svc) { continue }
            $srcKey = [string]$svc.Key
            if (-not $activeSvcSet.Contains($srcKey)) { continue }

            $survivingPoolKeys = @(Get-ObjectPropertyValue -InputObject $svc -PropertyName 'PoolKeys' -Default @() | Where-Object {
                    -not [string]::IsNullOrWhiteSpace([string]$_) -and -not $excludedPoolReasons.ContainsKey([string]$_)
                })
            if ($survivingPoolKeys.Count -eq 0) {
                [void]$activeSvcSet.Remove($srcKey)
                $excludedSvcReasons[$srcKey] = 'aucun pool valide en CMDB (tous ses pools ont été exclus faute de membre en CMDB)'
                $changed = $true
            }
        }
    }

    # --- PHASE 4 : AVERTISSEMENTS, ACTIONS & RELATIONS POUR LES CIs SURVIVANTS ---
    foreach ($sr in $sameRunResolutions) {
        if (-not $activePoolSet.Contains($sr.PoolKey)) { continue }
        $survivingResolved = @($sr.ResolvedSysIds | Where-Object {
                -not ($svcSourceKeyByTargetKey.ContainsKey($_) -and $excludedSvcReasons.ContainsKey($svcSourceKeyByTargetKey[$_]))
            })
        if ($survivingResolved.Count -gt 0 -or $sr.AmbiguousPorts.Count -gt 0) {
            if (-not [string]::IsNullOrWhiteSpace($sr.WarningMessage)) {
                [void]$Warnings.Remove($sr.WarningMessage)
            }
            foreach ($amb in $sr.AmbiguousPorts) {
                $portLabel = if ($amb.Port) { ":$($amb.Port)" } else { '' }
                $Warnings.Add("Pool '$($sr.PoolDisplayName)' : membre '$($sr.Member.Name)' ambigu via $($sr.MethodLabel)$portLabel ($($amb.SysIds.Count) CIs trouvés : $($amb.SysIds -join ', ')) — ignoré.")
            }
            if ($survivingResolved.Count -gt 0) {
                foreach ($mp in $sr.MissingPorts) {
                    $Warnings.Add("Pool '$($sr.PoolDisplayName)' : membre '$($sr.Member.Name)' (port=$mp) introuvable parmi les LB services — ignoré.")
                }
            }
        }
    }

    $skippedPoolCount = 0
    foreach ($pool in $DesiredPools) {
        if ($null -eq $pool) { continue }
        $srcKey = [string]$pool.Key
        if ($excludedPoolReasons.ContainsKey($srcKey)) {
            $skippedPoolCount++
            $Warnings.Add("Pool '$($pool.Name)' : $($excludedPoolReasons[$srcKey]) — ignoré en CMDB.")
        }
    }

    $skippedNoPoolServiceCount = 0
    foreach ($svc in $DesiredServices) {
        if ($null -eq $svc) { continue }
        $srcKey = [string]$svc.Key
        if ($excludedSvcReasons.ContainsKey($srcKey)) {
            $skippedNoPoolServiceCount++
            $Warnings.Add("Service '$($svc.Name)' : $($excludedSvcReasons[$srcKey]) — ignoré en CMDB.")
        }
    }

    # --- PLAN POOLS ---
    $matchedPoolSysIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $poolKeyBySourceKey = @{}
    $poolNameBySourceKey = @{}
    $activeDesiredPools = [System.Collections.Generic.List[object]]::new()

    foreach ($pool in $DesiredPools) {
        if ($null -eq $pool) { continue }
        $srcKey = [string]$pool.Key
        if (-not $activePoolSet.Contains($srcKey)) { continue }

        $activeDesiredPools.Add($pool)
        $info = $prelimPools[$srcKey]
        $ciName = [string]$pool.Name
        $corrId = [string]$pool.CorrelationId
        $lbSysId = [string]$pool.LoadBalancerSysId
        $poolNameBySourceKey[$srcKey] = $ciName
        if (-not [string]::IsNullOrWhiteSpace($info.AdoptWarn)) {
            $Warnings.Add($info.AdoptWarn)
        }

        $desired = @{
            name               = $ciName
            correlation_id     = $corrId
            load_balancer      = $lbSysId
            operational_status = [string]$pool.OperationalStatus
            short_description  = [string]$pool.ShortDescription
        }
        if ($hasDiscoverySource) {
            $desired['discovery_source'] = $discoverySourceClean
        }

        $lbMode = [string](Get-ObjectPropertyValue -InputObject $pool -PropertyName 'LoadBalancingMode' -Default '')
        if (-not [string]::IsNullOrWhiteSpace($lbMode)) {
            $mappedLbMethod = ConvertTo-SnowLbMethod -F5Mode $lbMode -Choices @($LbMethodConfig.Choices)
            if (-not [string]::IsNullOrWhiteSpace($mappedLbMethod)) {
                $desired[$LbMethodConfig.FieldName] = $mappedLbMethod
            }
            else {
                $Warnings.Add("Pool '$ciName' : méthode d'équilibrage '$lbMode' sans correspondance dans ServiceNow ($($LbMethodConfig.FieldName)) — champ ignoré.")
            }
        }

        if ($null -eq $info.Match) {
            $placeholder = $info.TargetKey
            $poolKeyBySourceKey[$srcKey] = $placeholder
            $poolActions.Add([PSCustomObject]@{
                    Action       = 'Create'
                    Table        = 'cmdb_ci_lb_pool'
                    SysId        = $null
                    Key          = $placeholder
                    FullPath     = $srcKey
                    Name         = $ciName
                    Adopted      = $false
                    Fields       = $desired
                    FieldChanges = @{}
                })
        }
        else {
            $sid = $info.TargetKey
            [void]$matchedPoolSysIds.Add($sid)
            [void]$managedPoolSysIds.Add($sid)
            $poolKeyBySourceKey[$srcKey] = $sid

            $diffResult = Get-FieldChangeDetails -ExistingRecord $info.Match -DesiredFields $desired
            if ($diffResult.Diff.Count -gt 0) {
                $poolActions.Add([PSCustomObject]@{
                        Action       = if ($info.Adopted) { 'AdoptUpdate' } else { 'Update' }
                        Table        = 'cmdb_ci_lb_pool'
                        SysId        = $sid
                        Key          = $sid
                        FullPath     = $srcKey
                        Name         = $ciName
                        Adopted      = $info.Adopted
                        Fields       = $diffResult.Diff
                        FieldChanges = $diffResult.FieldChanges
                    })
            }
        }
    }

    # Pools disparus / exclus -> Retired (filtré par ScopePredicate)
    foreach ($rec in $ExistingPools) {
        if ($null -eq $rec) { continue }
        $sid = Get-SnowFieldValue -Record $rec -FieldName 'sys_id'
        if (-not $sid -or $matchedPoolSysIds.Contains($sid)) { continue }

        if (-not (& $ScopePredicate $rec)) {
            continue
        }

        $oper = Get-SnowFieldValue -Record $rec -FieldName 'operational_status'
        if ($oper -eq '6') {
            continue
        }

        $retireDesired = @{
            operational_status = '6'
        }
        if ($hasDiscoverySource) {
            $retireDesired['discovery_source'] = $discoverySourceClean
        }
        $retireDiff = Get-FieldChangeDetails -ExistingRecord $rec -DesiredFields $retireDesired

        $poolActions.Add([PSCustomObject]@{
                Action       = 'Retire'
                Table        = 'cmdb_ci_lb_pool'
                SysId        = $sid
                Key          = $sid
                FullPath     = Get-SnowFieldValue -Record $rec -FieldName 'correlation_id'
                Name         = Get-SnowFieldValue -Record $rec -FieldName 'name'
                Adopted      = $false
                Fields       = $retireDesired
                FieldChanges = $retireDiff.FieldChanges
            })
    }

    # --- PLAN SERVICES ---
    $matchedServiceSysIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $serviceKeyBySourceKey = @{}
    $activeDesiredServices = [System.Collections.Generic.List[object]]::new()

    foreach ($svc in $DesiredServices) {
        if ($null -eq $svc) { continue }
        $srcKey = [string]$svc.Key
        if (-not $activeSvcSet.Contains($srcKey)) { continue }

        $activeDesiredServices.Add($svc)
        $info = $prelimServices[$srcKey]
        $ciName = [string]$svc.Name
        $corrId = [string]$svc.CorrelationId
        $lbSysId = [string]$svc.LoadBalancerSysId
        $ipAddr = [string](Get-ObjectPropertyValue -InputObject $svc -PropertyName 'IpAddress' -Default '')
        $port = [string](Get-ObjectPropertyValue -InputObject $svc -PropertyName 'Port' -Default '')
        $inputUrl = [string](Get-ObjectPropertyValue -InputObject $svc -PropertyName 'InputUrl' -Default '')
        if (-not [string]::IsNullOrWhiteSpace($info.AdoptWarn)) {
            $Warnings.Add($info.AdoptWarn)
        }

        $desired = @{
            name               = $ciName
            correlation_id     = $corrId
            load_balancer      = $lbSysId
            operational_status = [string]$svc.OperationalStatus
            short_description  = [string]$svc.ShortDescription
        }
        if ($hasDiscoverySource) {
            $desired['discovery_source'] = $discoverySourceClean
        }
        if (-not [string]::IsNullOrWhiteSpace($ipAddr)) {
            $desired['ip_address'] = $ipAddr
        }
        if (-not [string]::IsNullOrWhiteSpace($port)) {
            $desired['port'] = $port
        }
        if (-not [string]::IsNullOrWhiteSpace($inputUrl)) {
            $desired['input_url'] = $inputUrl
        }

        if ($null -eq $info.Match) {
            $placeholder = $info.TargetKey
            $serviceKeyBySourceKey[$srcKey] = $placeholder
            $serviceActions.Add([PSCustomObject]@{
                    Action       = 'Create'
                    Table        = 'cmdb_ci_lb_service'
                    SysId        = $null
                    Key          = $placeholder
                    FullPath     = $srcKey
                    Name         = $ciName
                    Adopted      = $false
                    Fields       = $desired
                    FieldChanges = @{}
                })
        }
        else {
            $sid = $info.TargetKey
            [void]$matchedServiceSysIds.Add($sid)
            [void]$managedServiceSysIds.Add($sid)
            $serviceKeyBySourceKey[$srcKey] = $sid

            $diffResult = Get-FieldChangeDetails -ExistingRecord $info.Match -DesiredFields $desired
            if ($diffResult.Diff.Count -gt 0) {
                $serviceActions.Add([PSCustomObject]@{
                        Action       = if ($info.Adopted) { 'AdoptUpdate' } else { 'Update' }
                        Table        = 'cmdb_ci_lb_service'
                        SysId        = $sid
                        Key          = $sid
                        FullPath     = $srcKey
                        Name         = $ciName
                        Adopted      = $info.Adopted
                        Fields       = $diffResult.Diff
                        FieldChanges = $diffResult.FieldChanges
                    })
            }
        }
    }

    # Services disparus / exclus -> Retired (filtré par ScopePredicate)
    foreach ($rec in $ExistingServices) {
        if ($null -eq $rec) { continue }
        $sid = Get-SnowFieldValue -Record $rec -FieldName 'sys_id'
        if (-not $sid -or $matchedServiceSysIds.Contains($sid)) { continue }

        if (-not (& $ScopePredicate $rec)) {
            continue
        }

        $oper = Get-SnowFieldValue -Record $rec -FieldName 'operational_status'
        if ($oper -eq '6') {
            continue
        }

        $retireDesired = @{
            operational_status = '6'
        }
        if ($hasDiscoverySource) {
            $retireDesired['discovery_source'] = $discoverySourceClean
        }
        $retireDiff = Get-FieldChangeDetails -ExistingRecord $rec -DesiredFields $retireDesired

        $serviceActions.Add([PSCustomObject]@{
                Action       = 'Retire'
                Table        = 'cmdb_ci_lb_service'
                SysId        = $sid
                Key          = $sid
                FullPath     = Get-SnowFieldValue -Record $rec -FieldName 'correlation_id'
                Name         = Get-SnowFieldValue -Record $rec -FieldName 'name'
                Adopted      = $false
                Fields       = $retireDesired
                FieldChanges = $retireDiff.FieldChanges
            })
    }

    # --- PLAN RELATIONS ---
    # Aucune relation cmdb_rel_ci n'est créée vers le CI load_balancer parent.
    $desiredRelMap = @{}

    # 1. LB service (parent) --[Depends on::Used by]--> LB pool (child)
    $poolParentServices = @{}
    foreach ($epKey in $externalPoolParents.Keys) {
        $parentSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($p in $externalPoolParents[$epKey]) { [void]$parentSet.Add($p) }
        $poolParentServices[$epKey] = $parentSet
    }
    foreach ($svc in $activeDesiredServices) {
        $svcKey = $serviceKeyBySourceKey[[string]$svc.Key]
        $svcDisplay = [string]$svc.Name
        $poolDisplayMap = Get-ObjectPropertyValue -InputObject $svc -PropertyName 'PoolDisplayMap' -Default @{}
        foreach ($poolKey in @(Get-ObjectPropertyValue -InputObject $svc -PropertyName 'PoolKeys' -Default @())) {
            if ([string]::IsNullOrWhiteSpace([string]$poolKey)) { continue }
            $pk = [string]$poolKey
            if ($excludedPoolReasons.ContainsKey($pk)) { continue }

            $poolDisplay = if ($poolNameBySourceKey.ContainsKey($pk)) {
                $poolNameBySourceKey[$pk]
            }
            elseif ($poolDisplayMap -is [System.Collections.IDictionary] -and $poolDisplayMap.Contains($pk)) {
                [string]$poolDisplayMap[$pk]
            }
            else {
                ($pk -replace '(?i)^/Common/', '').TrimStart('/')
            }

            if (-not $poolKeyBySourceKey.ContainsKey($pk)) {
                $Warnings.Add("Service '$svcDisplay' référence le pool '$poolDisplay' absent de l'inventaire extrait — relation ignorée.")
                continue
            }

            $pTargetKey = $poolKeyBySourceKey[$pk]
            $rk = "$svcKey|$($RelTypes.DependsOnSysId)|$pTargetKey"
            $desiredRelMap[$rk] = [PSCustomObject]@{
                ParentKey   = $svcKey
                TypeSysId   = $RelTypes.DependsOnSysId
                ChildKey    = $pTargetKey
                Description = "LB service '$svcDisplay' Depends on::Used by LB pool '$poolDisplay'"
            }
            if (-not $poolParentServices.ContainsKey($pTargetKey)) {
                $poolParentServices[$pTargetKey] = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            }
            [void]$poolParentServices[$pTargetKey].Add($svcKey)
        }
    }

    # 2. LB pool (parent) --[Depends on::Used by]--> Server / Cloud resource / LB service (child)
    foreach ($pool in $activeDesiredPools) {
        $srcKey = [string]$pool.Key
        $pTargetKey = $poolKeyBySourceKey[$srcKey]
        $poolDisplay = [string]$pool.Name
        $memberSysIds = @()
        if ($workingPoolMembers.ContainsKey($srcKey)) {
            $memberSysIds = @($workingPoolMembers[$srcKey] | Sort-Object)
        }
        foreach ($mSysId in $memberSysIds) {
            if ($svcSourceKeyByTargetKey.ContainsKey($mSysId) -and $excludedSvcReasons.ContainsKey($svcSourceKeyByTargetKey[$mSysId])) {
                continue
            }

            $meta = if ($MemberResolution.CiMetaBySysId.ContainsKey($mSysId)) {
                $MemberResolution.CiMetaBySysId[$mSysId].Name
            }
            elseif ($plannedMetaByKey.ContainsKey($mSysId)) {
                $plannedMetaByKey[$mSysId].Name
            }
            else {
                $mSysId
            }

            if ($mSysId -eq $pTargetKey -or ($poolParentServices.ContainsKey($pTargetKey) -and $poolParentServices[$pTargetKey].Contains($mSysId))) {
                $Warnings.Add("Pool '$poolDisplay' : relation circulaire évitée vers le LB service '$meta' ($mSysId) qui dépend déjà de ce pool — ignorée.")
                continue
            }

            $rk = "$pTargetKey|$($RelTypes.DependsOnSysId)|$mSysId"
            $desiredRelMap[$rk] = [PSCustomObject]@{
                ParentKey   = $pTargetKey
                TypeSysId   = $RelTypes.DependsOnSysId
                ChildKey    = $mSysId
                Description = "LB pool '$poolDisplay' Depends on::Used by '$meta'"
            }
        }
    }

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

        $parentRec = if ($isManagedServiceParent) { $existingServicesBySysId[$parentId] } else { $existingPoolsBySysId[$parentId] }
        if (-not (& $ScopePredicate $parentRec)) {
            continue
        }

        if ($desiredRelMap.ContainsKey($rk)) {
            continue
        }

        # Ne jamais supprimer les relations d'un autre type que Depends on::Used by (ex: relations manuelles)
        if ($typeId -ne $RelTypes.DependsOnSysId) {
            continue
        }

        $shouldDelete = $false
        $desc = ''
        if ($isManagedServiceParent -and ($childClass -eq 'cmdb_ci_lb_pool' -or $managedPoolSysIds.Contains($childId))) {
            $shouldDelete = $true
            $desc = "Suppression lien obsolète LB service ($parentId) -> LB pool ($childId)"
        }
        elseif ($isManagedPoolParent -and (Test-IsPoolMemberClass -ClassName $childClass -ChildSysId $childId -KnownServerCloudSysIds $MemberResolution.ResolvedCiSysIds)) {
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
        PoolActions               = @($poolActions)
        ServiceActions            = @($serviceActions)
        RelCreateActions          = @($relCreateActions)
        RelDeleteActions          = @($relDeleteActions)
        SkippedNoPoolServiceCount = $skippedNoPoolServiceCount
        SkippedPoolCount          = $skippedPoolCount
        Warnings                  = $Warnings
    }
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

function Test-SnowSavedFields {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        $ResultRecord,

        [Parameter(Mandatory = $true)]
        [hashtable]$SentFields,

        [Parameter(Mandatory = $true)]
        [string]$ObjectType,

        [Parameter(Mandatory = $true)]
        [string]$ObjectName,

        [Parameter(Mandatory = $false)]
        [System.Collections.Generic.List[string]]$Warnings
    )

    $mismatches = [System.Collections.Generic.List[string]]::new()
    if ($null -eq $ResultRecord) {
        return @($mismatches)
    }

    foreach ($field in ($SentFields.Keys | Sort-Object)) {
        $expected = if ($null -eq $SentFields[$field]) { '' } else { [string]$SentFields[$field] }
        if ([string]::IsNullOrWhiteSpace($expected)) { continue }

        $saved = Get-SnowFieldValue -Record $ResultRecord -FieldName $field
        if ($null -eq $saved) { $saved = '' }

        if ($saved -cne $expected) {
            $savedDisp = if ([string]::IsNullOrWhiteSpace($saved)) { '(vide)' } else { $saved }
            $warnMsg = "ServiceNow n'a pas enregistré '$field' = '$expected' sur le $ObjectType '$ObjectName' (valeur retournée : '$savedDisp') — vérifiez l'ACL d'écriture, la liste de choix ou une Business Rule."
            if ($null -ne $Warnings) { $Warnings.Add($warnMsg) }
            Write-Warning $warnMsg
            $mismatches.Add($field)
        }
    }

    return @($mismatches)
}

function Invoke-SnowSyncPlan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $SnowSession,

        [Parameter(Mandatory = $true)]
        $Plan,

        [Parameter(Mandatory = $true)]
        $LbMethodConfig,

        [Parameter(Mandatory = $true)]
        $Cmdlet,

        [Parameter(Mandatory = $false)]
        [switch]$WhatIfMode,

        [Parameter(Mandatory = $false)]
        [switch]$Force,

        [Parameter(Mandatory = $false)]
        [System.Collections.Generic.List[string]]$Warnings
    )

    $outcomes = [System.Collections.Generic.List[object]]::new()
    $keyToSysId = @{}

    # --- 1. POOLS ---
    foreach ($act in $Plan.PoolActions) {
        $target = "$($act.Table): $($act.Name)"
        $fieldDetails = Format-SnowActionDetails -Action $act
        $desc = if ($act.Action -in @('Update', 'AdoptUpdate', 'Retire')) {
            "$($act.Action) ($fieldDetails)"
        }
        else {
            "$($act.Action) ($($act.Fields.Keys -join ', '))"
        }
        $shouldRun = Confirm-SyncAction -Cmdlet $Cmdlet -Target $target -Action $desc -WhatIfMode:$WhatIfMode -Force:$Force

        if (-not $shouldRun) {
            $outcomes.Add([PSCustomObject]@{ Type = 'Pool'; Action = $act.Action; Target = $act.Name; Details = $fieldDetails; Status = $(if ($WhatIfMode) { 'WhatIf' } else { 'Skipped' }); SysId = $act.SysId; Error = '' })
            continue
        }

        try {
            if ($act.Action -eq 'Create') {
                $resp = Invoke-SnowApi -Session $SnowSession -Path "/api/now/table/$($act.Table)" -Method 'Post' -Body $act.Fields
                $newId = Get-SnowFieldValue -Record $resp.result -FieldName 'sys_id'
                $keyToSysId[$act.Key] = $newId
                $savedId = $newId
            }
            else {
                $resp = Invoke-SnowApi -Session $SnowSession -Path "/api/now/table/$($act.Table)/$($act.SysId)" -Method 'Patch' -Body $act.Fields
                $savedId = $act.SysId
            }

            [void](Test-SnowSavedFields -ResultRecord $resp.result -SentFields $act.Fields -ObjectType 'pool' -ObjectName $act.Name -Warnings $Warnings)

            $outcomes.Add([PSCustomObject]@{ Type = 'Pool'; Action = $act.Action; Target = $act.Name; Details = $fieldDetails; Status = 'Applied'; SysId = $savedId; Error = '' })
        }
        catch {
            $outcomes.Add([PSCustomObject]@{ Type = 'Pool'; Action = $act.Action; Target = $act.Name; Details = $fieldDetails; Status = 'Failed'; SysId = $act.SysId; Error = $_.Exception.Message })
            Write-Error "Échec sur pool '$($act.Name)' : $($_.Exception.Message)" -ErrorAction Continue
        }
    }

    # --- 2. SERVICES ---
    foreach ($act in $Plan.ServiceActions) {
        $target = "$($act.Table): $($act.Name)"
        $fieldDetails = Format-SnowActionDetails -Action $act
        $desc = if ($act.Action -in @('Update', 'AdoptUpdate', 'Retire')) {
            "$($act.Action) ($fieldDetails)"
        }
        else {
            "$($act.Action) ($($act.Fields.Keys -join ', '))"
        }
        $shouldRun = Confirm-SyncAction -Cmdlet $Cmdlet -Target $target -Action $desc -WhatIfMode:$WhatIfMode -Force:$Force

        if (-not $shouldRun) {
            $outcomes.Add([PSCustomObject]@{ Type = 'Service'; Action = $act.Action; Target = $act.Name; Details = $fieldDetails; Status = $(if ($WhatIfMode) { 'WhatIf' } else { 'Skipped' }); SysId = $act.SysId; Error = '' })
            continue
        }

        try {
            if ($act.Action -eq 'Create') {
                $resp = Invoke-SnowApi -Session $SnowSession -Path "/api/now/table/$($act.Table)" -Method 'Post' -Body $act.Fields
                $newId = Get-SnowFieldValue -Record $resp.result -FieldName 'sys_id'
                $keyToSysId[$act.Key] = $newId
                $savedId = $newId
            }
            else {
                $resp = Invoke-SnowApi -Session $SnowSession -Path "/api/now/table/$($act.Table)/$($act.SysId)" -Method 'Patch' -Body $act.Fields
                $savedId = $act.SysId
            }

            [void](Test-SnowSavedFields -ResultRecord $resp.result -SentFields $act.Fields -ObjectType 'service' -ObjectName $act.Name -Warnings $Warnings)

            $outcomes.Add([PSCustomObject]@{ Type = 'Service'; Action = $act.Action; Target = $act.Name; Details = $fieldDetails; Status = 'Applied'; SysId = $savedId; Error = '' })
        }
        catch {
            $outcomes.Add([PSCustomObject]@{ Type = 'Service'; Action = $act.Action; Target = $act.Name; Details = $fieldDetails; Status = 'Failed'; SysId = $act.SysId; Error = $_.Exception.Message })
            Write-Error "Échec sur service '$($act.Name)' : $($_.Exception.Message)" -ErrorAction Continue
        }
    }

    # --- 3. CREATION RELATIONS ---
    foreach ($rel in $Plan.RelCreateActions) {
        $parentId = if ($rel.ParentKey.StartsWith('NEW:')) { $keyToSysId[$rel.ParentKey] } else { $rel.ParentKey }
        $childId = if ($rel.ChildKey.StartsWith('NEW:')) { $keyToSysId[$rel.ChildKey] } else { $rel.ChildKey }

        $shouldRun = Confirm-SyncAction -Cmdlet $Cmdlet -Target $rel.Description -Action 'CreateRelation' -WhatIfMode:$WhatIfMode -Force:$Force

        if (-not $shouldRun) {
            $outcomes.Add([PSCustomObject]@{ Type = 'Relation'; Action = 'Create'; Target = $rel.Description; Details = ''; Status = $(if ($WhatIfMode) { 'WhatIf' } else { 'Skipped' }); SysId = ''; Error = '' })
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
            $resp = Invoke-SnowApi -Session $SnowSession -Path '/api/now/table/cmdb_rel_ci' -Method 'Post' -Body $body
            $relId = Get-SnowFieldValue -Record $resp.result -FieldName 'sys_id'
            $outcomes.Add([PSCustomObject]@{ Type = 'Relation'; Action = 'Create'; Target = $rel.Description; Details = "parent=$parentId; child=$childId"; Status = 'Applied'; SysId = $relId; Error = '' })
        }
        catch {
            $outcomes.Add([PSCustomObject]@{ Type = 'Relation'; Action = 'Create'; Target = $rel.Description; Details = "parent=$parentId; child=$childId"; Status = 'Failed'; SysId = ''; Error = $_.Exception.Message })
            Write-Error "Échec création relation '$($rel.Description)' : $($_.Exception.Message)" -ErrorAction Continue
        }
    }

    # --- 4. SUPPRESSION RELATIONS OBSOLETES ---
    foreach ($rel in $Plan.RelDeleteActions) {
        $shouldRun = Confirm-SyncAction -Cmdlet $Cmdlet -Target $rel.Description -Action 'DeleteRelation' -WhatIfMode:$WhatIfMode -Force:$Force

        if (-not $shouldRun) {
            $outcomes.Add([PSCustomObject]@{ Type = 'Relation'; Action = 'Delete'; Target = $rel.Description; Details = "parent=$($rel.ParentId); child=$($rel.ChildId)"; Status = $(if ($WhatIfMode) { 'WhatIf' } else { 'Skipped' }); SysId = $rel.RelSysId; Error = '' })
            continue
        }

        try {
            Invoke-SnowApi -Session $SnowSession -Path "/api/now/table/cmdb_rel_ci/$($rel.RelSysId)" -Method 'Delete' | Out-Null
            $outcomes.Add([PSCustomObject]@{ Type = 'Relation'; Action = 'Delete'; Target = $rel.Description; Details = "parent=$($rel.ParentId); child=$($rel.ChildId)"; Status = 'Applied'; SysId = $rel.RelSysId; Error = '' })
        }
        catch {
            $outcomes.Add([PSCustomObject]@{ Type = 'Relation'; Action = 'Delete'; Target = $rel.Description; Details = "parent=$($rel.ParentId); child=$($rel.ChildId)"; Status = 'Failed'; SysId = $rel.RelSysId; Error = $_.Exception.Message })
            Write-Error "Échec suppression relation '$($rel.Description)' : $($_.Exception.Message)" -ErrorAction Continue
        }
    }

    return @($outcomes)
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

    $sourceTitle = Get-ObjectPropertyValue -InputObject $ReportData -PropertyName 'SourceTitle' -Default ''
    $f5Fqdn = Get-ObjectPropertyValue -InputObject $ReportData -PropertyName 'F5Fqdn' -Default ''
    $sourceTarget = Get-ObjectPropertyValue -InputObject $ReportData -PropertyName 'SourceTarget' -Default $f5Fqdn

    if ([string]::IsNullOrWhiteSpace($sourceTitle)) {
        $sourceTitle = 'F5 LTM'
    }

    $metaItems = [System.Collections.Generic.List[string]]::new()
    if (-not [string]::IsNullOrWhiteSpace($f5Fqdn)) {
        $metaItems.Add("<div><strong>F5 BIG-IP :</strong> $(& $enc $f5Fqdn)</div>")
    }
    elseif (-not [string]::IsNullOrWhiteSpace($sourceTarget)) {
        $metaItems.Add("<div><strong>Source :</strong> $(& $enc $sourceTarget)</div>")
    }

    $metaItems.Add("<div><strong>ServiceNow :</strong> $(& $enc $ReportData.SnowInstance)</div>")

    $f5HostCi = Get-ObjectPropertyValue -InputObject $ReportData -PropertyName 'F5HostCi'
    if ($null -ne $f5HostCi) {
        $hostCiText = "$($f5HostCi.Name) [$($f5HostCi.ClassName)] ($($f5HostCi.SysId))"
        $metaItems.Add("<div><strong>Appliance CI :</strong> $(& $enc $hostCiText)</div>")
    }

    $matchedLbs = Get-ObjectPropertyValue -InputObject $ReportData -PropertyName 'MatchedLoadBalancers'
    if ($null -ne $matchedLbs) {
        $skippedLbs = Get-ObjectPropertyValue -InputObject $ReportData -PropertyName 'SkippedLoadBalancers' -Default @()
        $lbSummary = "$(@($matchedLbs).Count) résolu(s), $(@($skippedLbs).Count) ignoré(s)"
        $metaItems.Add("<div><strong>Load Balancers Azure :</strong> $(& $enc $lbSummary)</div>")
    }

    $partition = Get-ObjectPropertyValue -InputObject $ReportData -PropertyName 'Partition'
    $scopeSummary = Get-ObjectPropertyValue -InputObject $ReportData -PropertyName 'ScopeSummary' -Default ''
    if (-not [string]::IsNullOrWhiteSpace($scopeSummary)) {
        $metaItems.Add("<div><strong>Périmètre :</strong> $(& $enc $scopeSummary)</div>")
    }
    elseif ($null -ne $partition) {
        $partitionText = if (@($partition).Count -gt 0 -and ($partition -join '').Trim()) {
            ($partition -join ', ')
        }
        else {
            'Toutes'
        }
        $metaItems.Add("<div><strong>Partitions :</strong> $(& $enc $partitionText)</div>")
    }

    $metaItems.Add("<div><strong>Horodatage :</strong> $(& $enc $ReportData.Timestamp)</div>")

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
                'WhatIf' { 'status-whatif' }
                'Skipped' { 'status-skipped' }
                'Failed' { 'status-failed' }
                default { 'status-skipped' }
            }
            $details = [string](Get-ObjectPropertyValue -InputObject $o -PropertyName 'Details' -Default '')
            $diffMatches = [regex]::Matches($details, '(?<field>[a-zA-Z0-9_.]+)\s*:\s*''(?<old>.*?)''\s*->\s*''(?<new>.*?)''(?=(?:;\s+[a-zA-Z0-9_.]+\s*:\s*''|$))')
            if ($diffMatches.Count -gt 0) {
                $diffLines = foreach ($dm in $diffMatches) {
                    $df = & $enc $dm.Groups['field'].Value
                    $do = & $enc $dm.Groups['old'].Value
                    $dn = & $enc $dm.Groups['new'].Value
                    "<div class=`"diff-line`"><span class=`"diff-field`">$df</span> : <span class=`"diff-old`">'$do'</span> &rarr; <span class=`"diff-new`">'$dn'</span></div>"
                }
                $detailsHtml = "<div class=`"diff-list`">$($diffLines -join '')</div>"
            }
            else {
                $detailsHtml = & $enc $details
            }
            [void]$rowsSb.AppendLine(
                "<tr>" +
                "<td>$(& $enc $o.Type)</td>" +
                "<td>$(& $enc $o.Action)</td>" +
                "<td class=`"mono`">$(& $enc $o.Target)</td>" +
                "<td class=`"details`">$detailsHtml</td>" +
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
    $pageTitle = if (-not [string]::IsNullOrWhiteSpace($sourceTarget)) {
        "Rapport $sourceTitle -> ServiceNow - $sourceTarget"
    }
    else {
        "Rapport $sourceTitle -> ServiceNow"
    }

    return @"
<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>$(& $enc $pageTitle)</title>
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
  .diff-list { display: flex; flex-direction: column; gap: 3px; }
  .diff-line { line-height: 1.35; }
  .diff-field { font-weight: 600; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .8rem; color: #111827; }
  .diff-old { color: #991b1b; }
  .diff-new { color: #166534; font-weight: 500; }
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
    .diff-field { color: #f3f4f6; }
    .diff-old { color: #fca5a5; }
    .diff-new { color: #86efac; }
    .warnings-list { color: #fcd34d; }
  }
</style>
</head>
<body>
<div class="container">
  <header>
    <div class="title-row">
      <h1>Rapport de synchronisation $(& $enc $sourceTitle) &rarr; ServiceNow CMDB</h1>
      <span class="badge $modeClass">$(& $enc $modeLabel)</span>
    </div>
    <div class="meta">
      $($metaItems -join "`n      ")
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

#endregion

Export-ModuleMember -Function *
